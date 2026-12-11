use std::ffi::CString;
use std::io::{self, BufRead, Write};
use zeltun::ffi::{
    ghost_lane_driver_available, start_ghost_lane, start_ghost_lane_recovering,
    zeltun_get_stats_ex, zeltun_set_options, zeltun_set_rules, zeltun_start, zeltun_start_wfp_tcp,
    zeltun_stop, ZeltunStatsEx,
};
use zeltun::relay::get_working_set_mb;
use zeltun::router::SplitMode;

const MODE_COMMAND: &str = "mode <global|include|exclude> [app paths]";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Backend {
    Auto,
    Wintun,
    GhostLane,
    WfpTcp,
}

impl Backend {
    fn name(self) -> &'static str {
        match self {
            Self::Auto => "Automatic",
            Self::Wintun => "Wintun",
            Self::GhostLane => "Wintun + Ghost Lane",
            Self::WfpTcp => "WFP TCP",
        }
    }
}

fn print_banner() {
    println!("\n  ███████╗███████╗██╗  ████████╗██╗   ██╗███╗   ██╗\n  ╚══███╔╝██╔════╝██║  ╚══██╔══╝██║   ██║████╗  ██║\n    ███╔╝ █████╗  ██║     ██║   ██║   ██║██╔██╗ ██║\n   ███╔╝  ██╔══╝  ██║     ██║   ██║   ██║██║╚██╗██║\n  ███████╗███████╗███████╗██║   ╚██████╔╝██║ ╚████║\n  ╚══════╝╚══════╝╚══════╝╚═╝    ╚═════╝ ╚═╝  ╚═══╝\n  ZELTUN (RUST ENGINE v2.5.0) • ULTRA-LOW LATENCY CORE\n");
}

fn parse_mode_str(s: &str) -> Option<SplitMode> {
    match s.to_ascii_lowercase().as_str() {
        "global" | "0" => Some(SplitMode::Global),
        "include" | "whitelist" | "1" => Some(SplitMode::Include),
        "exclude" | "blacklist" | "2" => Some(SplitMode::Exclude),
        _ => None,
    }
}

fn mode_name(mode: SplitMode) -> &'static str {
    match mode {
        SplitMode::Global => "Global (All Proxied)",
        SplitMode::Include => "Include (Per-App Proxy)",
        SplitMode::Exclude => "Exclude (Bypass Selected)",
    }
}

fn split_command(input: &str) -> (&str, &str) {
    let input = input.trim();
    match input.split_once(char::is_whitespace) {
        Some((command, remainder)) => (command, remainder.trim()),
        None => (input, ""),
    }
}

fn has_target_apps(list: &str) -> bool {
    list.split([',', ';', '\n', '\r'])
        .any(|app| !app.trim().is_empty())
}

fn main() {
    print_banner();

    let args: Vec<String> = std::env::args().collect();
    let mut socks_addr = "127.0.0.1:10808".to_string();
    let mut if_index = 0u32;
    let mut mode = SplitMode::Global;
    let mut apps_csv = String::new();
    let mut opt_flags = zeltun::config::DEFAULT_OPTS;
    let mut tcp_mss = zeltun::config::DEFAULT_TCP_MSS;
    let mut backend = Backend::Auto;
    let mut require_exclude = false;
    let mut recover_ghost_lane = false;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--socks" => {
                if i + 1 < args.len() {
                    socks_addr = args[i + 1].clone();
                    i += 1;
                }
            }
            "--iface" => {
                if i + 1 < args.len() {
                    if_index = args[i + 1].parse().unwrap_or(0);
                    i += 1;
                }
            }
            "--mode" => {
                let Some(parsed) = args.get(i + 1).and_then(|value| parse_mode_str(value)) else {
                    eprintln!("Use --mode global, --mode include, or --mode exclude");
                    std::process::exit(2);
                };
                mode = parsed;
                i += 1;
            }
            "--apps" => {
                if i + 1 < args.len() {
                    apps_csv = args[i + 1].clone();
                    i += 1;
                }
            }
            flag @ ("--ghost-lane"
            | "--ghost-lane-exclude"
            | "--recover-ghost-lane"
            | "--mullvad"
            | "--mullvad-exclude"
            | "--recover-mullvad"
            | "--wfp-tcp"
            | "--wintun") => {
                let requested = match flag {
                    "--wfp-tcp" => Backend::WfpTcp,
                    "--wintun" => Backend::Wintun,
                    _ => Backend::GhostLane,
                };
                if backend != Backend::Auto && backend != requested {
                    eprintln!("Choose one backend with --ghost-lane, --wintun, or --wfp-tcp. --recover-ghost-lane selects Ghost Lane.");
                    std::process::exit(2);
                }
                backend = requested;
                require_exclude |= matches!(flag, "--ghost-lane-exclude" | "--mullvad-exclude");
                recover_ghost_lane |= matches!(flag, "--recover-ghost-lane" | "--recover-mullvad");
            }
            "--opts" => {
                if i + 1 < args.len() {
                    opt_flags = args[i + 1].parse().unwrap_or(zeltun::config::DEFAULT_OPTS);
                    i += 1;
                }
            }
            "--mss" => {
                if i + 1 < args.len() {
                    tcp_mss = args[i + 1]
                        .parse()
                        .unwrap_or(zeltun::config::DEFAULT_TCP_MSS);
                    i += 1;
                }
            }
            "--help" | "-h" => {
                println!("Usage: zeltun-rs [OPTIONS]\nOptions:\n  --socks <ADDR>     SOCKS5 upstream address [default: 127.0.0.1:10808]\n  --iface <INDEX>    Physical network adapter index [default: 0]\n  --mode <MODE>      Split tunnel mode: global | include | exclude [default: global]\n  --apps <APPS>      Target apps separated by semicolons. Native Exclude requires full executable paths.\n  --opts <FLAGS>     Runtime optimizer flags [default: 57]\n  --mss <BYTES>      TCP MSS clamp ceiling [default: 1360]");
                println!("  --ghost-lane      Require Ghost Lane. The CLI selects it automatically when its device is present.");
                println!(
                    "  --recover-ghost-lane  Recover an abandoned Ghost Lane session, then start."
                );
                println!("  --wintun          Use Wintun with userspace split routing.");
                println!("  --wfp-tcp         Optional TCP Include backend. Requires full executable paths.");
                return;
            }
            _ => {}
        }
        i += 1;
    }

    if backend == Backend::WfpTcp && mode != SplitMode::Include {
        eprintln!("WFP TCP requires --mode include");
        std::process::exit(2);
    }
    if require_exclude && mode != SplitMode::Exclude {
        eprintln!("The Ghost Lane Exclude flag requires --mode exclude");
        std::process::exit(2);
    }
    if backend == Backend::Auto {
        backend = match ghost_lane_driver_available() {
            Ok(true) => Backend::GhostLane,
            Ok(false) => Backend::Wintun,
            Err(error) => {
                eprintln!("[ERROR] {error}");
                std::process::exit(1);
            }
        };
    }
    if backend == Backend::GhostLane && mode != SplitMode::Global && !has_target_apps(&apps_csv) {
        eprintln!("Provide --apps with at least one full executable path for Include or Exclude");
        std::process::exit(2);
    }

    let mut if_name = String::new();
    if backend != Backend::WfpTcp {
        if if_index == 0 {
            let phy = zeltun::driver::detect_physical_adapter();
            if_index = phy.if_index;
            if_name = phy.adapter_name;
        } else if let Some((alias, _)) = zeltun::driver::adapter::get_adapter_details(if_index) {
            if_name = alias;
        }
    }

    zeltun_set_options(opt_flags, tcp_mss);

    println!("[INIT] Network Backend : {}", backend.name());
    println!("[INIT] SOCKS5 Upstream : {}", socks_addr);
    if !if_name.is_empty() {
        println!("[INIT] Physical Adapter: {} (Index: {})", if_name, if_index);
    } else if backend != Backend::WfpTcp {
        println!("[INIT] Physical IfIndex: {}", if_index);
    }
    println!("[INIT] Split Mode      : {}", mode_name(mode));
    if !apps_csv.is_empty() {
        println!("[INIT] Target Apps     : {}", apps_csv);
    }
    println!(
        "[INIT] Tun Optimizers  : Flags=0x{:02X} ({}), MSS={}",
        opt_flags, opt_flags, tcp_mss
    );

    let c_socks = CString::new(socks_addr.as_str()).unwrap();
    let c_apps = CString::new(apps_csv.as_str()).unwrap();
    let ret = match backend {
        Backend::GhostLane if recover_ghost_lane => {
            start_ghost_lane_recovering(&socks_addr, if_index, 0x400000, mode, &apps_csv)
        }
        Backend::GhostLane => start_ghost_lane(&socks_addr, if_index, 0x400000, mode, &apps_csv),
        Backend::WfpTcp => zeltun_start_wfp_tcp(c_socks.as_ptr(), c_apps.as_ptr()),
        Backend::Wintun => {
            let ret = zeltun_set_rules(mode as u8, c_apps.as_ptr());
            if ret == 0 {
                zeltun_start(c_socks.as_ptr(), if_index, 0x400000)
            } else {
                ret
            }
        }
        Backend::Auto => unreachable!(),
    };
    if ret != 0 {
        eprintln!("[ERROR] {}", zeltun::config::get_last_error_str());
        std::process::exit(1);
    }

    println!("\nEngine started successfully.\nType 'stats' to view metrics.\nType 'opts <flags> [mss]' to live-tune optimizers.");
    if backend != Backend::WfpTcp {
        println!(
            "Type '{MODE_COMMAND}' to switch routing. Omit the list to reuse the current apps."
        );
    }
    println!("Type 'mode' to show routing or 'stop' to exit.\n");

    let stdin = io::stdin();
    let mut stdout = io::stdout();

    let mut lines = stdin.lock().lines();
    loop {
        print!("zeltun> ");
        let _ = stdout.flush();
        let Some(line) = lines.next() else { break };
        let Ok(line) = line else { break };
        let (command, arguments) = split_command(&line);

        match command.to_ascii_lowercase().as_str() {
            "" => {}
            "stats" => {
                let mut stats = ZeltunStatsEx::default();
                zeltun_get_stats_ex(&mut stats);
                let (rx, tx) = (stats.rx_bytes, stats.tx_bytes);
                let ram = get_working_set_mb();
                println!("--------------------------------------------------");
                println!("  Working Set RAM : {:.2} MB", ram);
                println!(
                    "  RX Transferred  : {:.2} MB ({} bytes)",
                    rx as f64 / (1024.0 * 1024.0),
                    rx
                );
                println!(
                    "  TX Transferred  : {:.2} MB ({} bytes)",
                    tx as f64 / (1024.0 * 1024.0),
                    tx
                );
                println!("  Proxied bytes   : {}", stats.proxy_bytes);
                println!("  Relayed direct  : {} bytes", stats.direct_bytes);
                println!(
                    "  TCP / UDP active: {} / {}",
                    stats.active_tcp_conns, stats.active_udp_sessions
                );
                println!("  Drops          : {}", stats.dropped_packets);
                if backend == Backend::GhostLane && mode == SplitMode::Exclude {
                    println!("  Native IPv4 Exclude bypasses these counters.");
                }
                println!("--------------------------------------------------");
            }
            "opts" => {
                let mut values = arguments.split_whitespace();
                let Some(flags) = values.next() else {
                    println!("Usage: opts <flags> [mss]");
                    continue;
                };
                let flags = flags.parse().unwrap_or(zeltun::config::DEFAULT_OPTS);
                let mss = values
                    .next()
                    .and_then(|value| value.parse().ok())
                    .unwrap_or(zeltun::config::DEFAULT_TCP_MSS);
                if zeltun_set_options(flags, mss) == 0 {
                    println!(
                        "[UPDATED] Options Flags: 0x{:02X} ({}), MSS: {}",
                        flags, flags, mss
                    );
                } else {
                    eprintln!("[ERROR] {}", zeltun::config::get_last_error_str());
                }
            }
            "mode" => {
                if arguments.is_empty() {
                    println!("Current mode: {} on {}", mode_name(mode), backend.name());
                    if !apps_csv.is_empty() {
                        println!("Selected apps: {apps_csv}");
                    }
                    continue;
                }
                if backend == Backend::WfpTcp {
                    eprintln!("Restart WFP TCP to change routing rules");
                    continue;
                }
                let (requested, paths) = split_command(arguments);
                let Some(new_mode) = parse_mode_str(requested) else {
                    eprintln!("Unknown mode '{requested}'. Usage: {MODE_COMMAND}");
                    continue;
                };
                let new_apps = if paths.is_empty() { &apps_csv } else { paths };
                if backend == Backend::GhostLane
                    && new_mode != SplitMode::Global
                    && !has_target_apps(new_apps)
                {
                    eprintln!("Enter at least one full executable path: {MODE_COMMAND}");
                    continue;
                }
                let Ok(c_apps) = CString::new(new_apps) else {
                    eprintln!("Executable paths cannot contain a NUL character");
                    continue;
                };
                if zeltun_set_rules(new_mode as u8, c_apps.as_ptr()) != 0 {
                    eprintln!("[ERROR] {}", zeltun::config::get_last_error_str());
                    continue;
                }
                mode = new_mode;
                if !paths.is_empty() {
                    apps_csv = paths.to_owned();
                }
                println!("[UPDATED] {} for new connections", mode_name(mode));
                if mode != SplitMode::Global && !apps_csv.is_empty() {
                    println!("[UPDATED] Target apps: {apps_csv}");
                }
            }
            "stop" | "exit" | "quit" => {
                println!("Stopping Zeltun engine...");
                break;
            }
            "help" => {
                println!("Available commands:\n  stats                   - View RAM and traffic metrics\n  opts <flags> [mss]      - Hot-tune engine options\n  mode                    - Show the current routing mode and app list");
                if backend != Backend::WfpTcp {
                    println!("  {MODE_COMMAND} - Switch mode for new connections");
                    println!("  Separate multiple full paths with semicolons. Omit paths to reuse the list.");
                }
                println!("  stop                    - Stop engine and exit");
            }
            other => println!(
                "Unknown command: '{}'. Type 'help' for available commands.",
                other
            ),
        }
    }
    if zeltun_stop() != 0 {
        eprintln!("[ERROR] {}", zeltun::config::get_last_error_str());
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mode_command_preserves_executable_paths_with_spaces() {
        let paths = r#""C:\Apps\My  Browser\browser.exe";C:\Apps\Discord\discord.exe"#;
        let line = format!("  mode   Exclude {paths}  ");
        let (command, arguments) = split_command(&line);
        let (requested, list) = split_command(arguments);
        assert_eq!(command, "mode");
        assert_eq!(parse_mode_str(requested), Some(SplitMode::Exclude));
        assert_eq!(list, paths);
        assert_eq!(split_command("mode include"), ("mode", "include"));
        assert_eq!(parse_mode_str("excldue"), None);
        assert!(!has_target_apps(" ; "));
    }
}
