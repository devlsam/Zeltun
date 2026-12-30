use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use super::adapter::{assign_ip_to_adapter, configure_ipv4_interface};
use super::routes::*;
use crate::config::{fmt_ipv4, live_config};
use crate::ffi::ROUTER;
use crate::proc::RESOLVER;
use crate::router::is_private_ip;

/// Applies interface metric, IPv4 address, MTU, and DNS/NRPT using native Win32 APIs with `netsh` fallback.
pub fn setup_adapter_interface(adapter_name: &str, tun_if_index: u32, tun_ip: [u8; 4], mtu: u32) {
    let ip_ok = assign_ip_to_adapter(tun_if_index, tun_ip, 16).is_ok();
    let if_ok = configure_ipv4_interface(tun_if_index, mtu).is_ok();

    if !if_ok {
        let mtu_arg = format!("mtu={}", mtu);
        run_quiet("netsh", &["interface", "ipv4", "set", "interface", adapter_name, "metric=1", "dadtransmits=0", "store=active"]);
        run_quiet("netsh", &["interface", "ipv4", "set", "subinterface", adapter_name, &mtu_arg, "store=active"]);
    }
    if !ip_ok {
        let tun_ip_str = fmt_ipv4(tun_ip);
        let name_arg = format!("name={}", adapter_name);
        let addr_arg = format!("address={}", tun_ip_str);
        run_quiet("netsh", &["interface", "ipv4", "set", "address", &name_arg, "source=static", &addr_arg, "mask=255.255.0.0", "store=active"]);
    }
    apply_adapter_dns_and_nrpt_inner(adapter_name, tun_if_index, false);
}

/// Ensures the inbound Windows Firewall allow rule for the virtual TUN subnet is present.
pub(crate) fn ensure_adapter_firewall_rule(adapter_name: &str, tun_ip: [u8; 4]) {
    if adapter_name.is_empty() {
        return;
    }
    let fw_rule = format!("{}-IN", adapter_name);
    let subnet = format!("{}.{}.0.0/16", tun_ip[0], tun_ip[1]);
    run_quiet("netsh", &["advfirewall", "firewall", "delete", "rule", &format!("name={}", fw_rule)]);
    run_quiet("netsh", &["advfirewall", "firewall", "add", "rule", &format!("name={}", fw_rule), "dir=in", "action=allow", &format!("remoteip={}", subnet), "enable=yes"]);
}

/// Syncs proxy process remote IPs and user-configured bypass IPs into both SplitRouter and OS /32 routes.
pub fn sync_bypass_routes(
    socks_port: u16,
    phys_gw: &str,
    phys_if: u32,
    bypassed: &Arc<Mutex<Vec<[u8; 4]>>>,
) {
    sync_bypass_routes_if_running(socks_port, phys_gw, phys_if, bypassed, None);
}

pub(crate) fn sync_bypass_routes_if_running(
    socks_port: u16,
    phys_gw: &str,
    phys_if: u32,
    bypassed: &Arc<Mutex<Vec<[u8; 4]>>>,
    running: Option<&AtomicBool>,
) {
    let Ok(mut installed) = bypassed.lock() else { return };
    if running.is_some_and(|active| !active.load(Ordering::Acquire)) {
        return;
    }
    let mut targets: Vec<[u8; 4]> = live_config().custom_bypass_ips();

    if let Some((proxy_pid, _, _)) = RESOLVER.resolve_process_by_port(socks_port) {
        if let Some(r) = ROUTER.get() {
            r.set_proxy_pid(proxy_pid);
        }
        let is_in_process = proxy_pid == std::process::id();
        if !is_in_process || targets.is_empty() {
            for ip in RESOLVER.get_process_remote_ips(proxy_pid) {
                if !is_private_ip(ip) && !crate::relay::is_direct_dialed_ip(ip) {
                    targets.push(ip);
                }
            }
        }
    }

    for ip in targets {
        if is_private_ip(ip) {
            continue;
        }
        if let Some(r) = ROUTER.get() {
            if r.add_bypassed_ip(ip) {
                let ip_s = fmt_ipv4(ip);
                install_bypass_route(&ip_s, phys_gw, phys_if);
                if !installed.contains(&ip) {
                    installed.push(ip);
                }
            }
        }
    }
}

/// Moves tracked /32 bypass routes onto a new physical gateway/interface during network handoff.
pub fn migrate_bypass_routes(old_gw: &str, new_gw: &str, new_if: u32, bypassed: &Arc<Mutex<Vec<[u8; 4]>>>) {
    if let Ok(g) = bypassed.lock() {
        for &ip in g.iter() {
            let ip_s = fmt_ipv4(ip);
            remove_bypass_route(&ip_s, old_gw);
            install_bypass_route(&ip_s, new_gw, new_if);
        }
    }
}

/// Cleans leftover routes and NRPT rules via native Win32 APIs without spawning `netsh advfirewall`.
pub(crate) fn cleanup_stale_tun_state_fast(tun_gw: &str) {
    remove_two_halves_routes(tun_gw);
    revert_nrpt_and_smhnr();
}

pub fn cleanup_stale_tun_state(adapter_name: &str, tun_gw: &str) {
    cleanup_stale_tun_state_fast(tun_gw);
    if !adapter_name.is_empty() {
        run_quiet("netsh", &["advfirewall", "firewall", "delete", "rule", &format!("name={}-IN", adapter_name)]);
    }
    if !adapter_name.eq_ignore_ascii_case("BYPTUN-CORE") {
        run_quiet("netsh", &["advfirewall", "firewall", "delete", "rule", "name=BYPTUN-CORE-IN"]);
    }
}

