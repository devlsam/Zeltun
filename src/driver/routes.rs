use std::os::windows::process::CommandExt;
use std::process::{Command, Stdio};
use std::sync::OnceLock;

use windows_sys::Win32::Foundation::{
    ERROR_FILE_NOT_FOUND, ERROR_OBJECT_ALREADY_EXISTS, ERROR_PATH_NOT_FOUND, HMODULE,
};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    ConvertInterfaceIndexToLuid, CreateIpForwardEntry2, DeleteIpForwardEntry2, FreeMibTable,
    GetIpForwardTable2, InitializeIpForwardEntry, MIB_IPFORWARD_ROW2, MIB_IPFORWARD_TABLE2,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};
use windows_sys::Win32::System::LibraryLoader::{
    GetModuleHandleW, GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32,
};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteTreeW, RegDeleteValueW, RegOpenKeyExW, RegSetValueExW,
    HKEY, HKEY_LOCAL_MACHINE, KEY_SET_VALUE, REG_DWORD, REG_MULTI_SZ, REG_OPTION_NON_VOLATILE,
};

use super::adapter::{set_adapter_dns_native, CREATE_NO_WINDOW};
use crate::config::{fmt_ipv4, live_config, parse_ipv4};

const MIB_IPPROTO_NETMGMT: i32 = 3;
const DNS_CLIENT_POLICY_KEY: &str = r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient";
const NRPT_BYPTUN_KEY: &str =
    r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig\ByptunRule";

pub fn run_quiet(program: &str, args: &[&str]) {
    let _ = Command::new(program)
        .args(args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .status();
}

fn wide_z(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

pub(crate) fn encode_reg_multi_sz(entries: &[&str]) -> Vec<u8> {
    let mut units = Vec::new();
    for entry in entries {
        units.extend(entry.encode_utf16());
        units.push(0);
    }
    units.push(0);
    let mut bytes = Vec::with_capacity(units.len() * 2);
    for u in units {
        bytes.extend_from_slice(&u.to_le_bytes());
    }
    bytes
}

fn reg_create_key(subkey: &str) -> Option<HKEY> {
    let subkey_w = wide_z(subkey);
    let mut key: HKEY = std::ptr::null_mut();
    let status = unsafe {
        RegCreateKeyExW(
            HKEY_LOCAL_MACHINE,
            subkey_w.as_ptr(),
            0,
            std::ptr::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_SET_VALUE,
            std::ptr::null(),
            &mut key,
            std::ptr::null_mut(),
        )
    };
    if status == 0 { Some(key) } else { None }
}

fn reg_set_dword(key: HKEY, name: &str, value: u32) -> bool {
    let name_w = wide_z(name);
    let bytes = value.to_le_bytes();
    unsafe {
        RegSetValueExW(key, name_w.as_ptr(), 0, REG_DWORD, bytes.as_ptr(), bytes.len() as u32) == 0
    }
}

fn reg_set_multi_sz(key: HKEY, name: &str, entries: &[&str]) -> bool {
    let name_w = wide_z(name);
    let bytes = encode_reg_multi_sz(entries);
    unsafe {
        RegSetValueExW(
            key,
            name_w.as_ptr(),
            0,
            REG_MULTI_SZ,
            bytes.as_ptr(),
            bytes.len() as u32,
        ) == 0
    }
}

fn enforce_nrpt_and_smhnr_native(dns_servers: &str) -> bool {
    let Some(policy_key) = reg_create_key(DNS_CLIENT_POLICY_KEY) else {
        return false;
    };
    let ok_smhnr = reg_set_dword(policy_key, "DisableSmartNameResolution", 1);
    unsafe { RegCloseKey(policy_key) };
    if !ok_smhnr {
        return false;
    }

    let Some(rule_key) = reg_create_key(NRPT_BYPTUN_KEY) else {
        return false;
    };
    let ok = reg_set_multi_sz(rule_key, "Name", &["."])
        && reg_set_multi_sz(rule_key, "GenericDNSServers", &[dns_servers])
        && reg_set_dword(rule_key, "ConfigOptions", 8)
        && reg_set_dword(rule_key, "Version", 2);
    unsafe { RegCloseKey(rule_key) };
    ok
}

fn revert_nrpt_and_smhnr_native() -> bool {
    let rule_w = wide_z(NRPT_BYPTUN_KEY);
    let del_tree = unsafe { RegDeleteTreeW(HKEY_LOCAL_MACHINE, rule_w.as_ptr()) };
    if del_tree != 0 && del_tree != ERROR_FILE_NOT_FOUND && del_tree != ERROR_PATH_NOT_FOUND {
        return false;
    }

    let policy_w = wide_z(DNS_CLIENT_POLICY_KEY);
    let mut key: HKEY = std::ptr::null_mut();
    let open = unsafe {
        RegOpenKeyExW(HKEY_LOCAL_MACHINE, policy_w.as_ptr(), 0, KEY_SET_VALUE, &mut key)
    };
    if open == ERROR_FILE_NOT_FOUND || open == ERROR_PATH_NOT_FOUND {
        return true;
    }
    if open != 0 {
        return false;
    }
    let val_w = wide_z("DisableSmartNameResolution");
    let del_val = unsafe { RegDeleteValueW(key, val_w.as_ptr()) };
    unsafe { RegCloseKey(key) };
    del_val == 0 || del_val == ERROR_FILE_NOT_FOUND
}

pub fn enforce_nrpt_and_smhnr(dns_servers: &str) {
    if enforce_nrpt_and_smhnr_native(dns_servers) {
        return;
    }
    run_quiet(
        "reg",
        &[
            "add",
            r"HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient",
            "/v",
            "DisableSmartNameResolution",
            "/t",
            "REG_DWORD",
            "/d",
            "1",
            "/f",
        ],
    );

    let reg_path = r"HKLM\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig\ByptunRule";
    run_quiet("reg", &["add", reg_path, "/v", "Name", "/t", "REG_MULTI_SZ", "/d", ".", "/f"]);
    run_quiet("reg", &["add", reg_path, "/v", "GenericDNSServers", "/t", "REG_MULTI_SZ", "/d", dns_servers, "/f"]);
    run_quiet("reg", &["add", reg_path, "/v", "ConfigOptions", "/t", "REG_DWORD", "/d", "8", "/f"]);
    run_quiet("reg", &["add", reg_path, "/v", "Version", "/t", "REG_DWORD", "/d", "2", "/f"]);
}

pub fn revert_nrpt_and_smhnr() {
    if revert_nrpt_and_smhnr_native() {
        return;
    }
    run_quiet(
        "reg",
        &[
            "delete",
            r"HKLM\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig\ByptunRule",
            "/f",
        ],
    );
    run_quiet(
        "reg",
        &[
            "delete",
            r"HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient",
            "/v",
            "DisableSmartNameResolution",
            "/f",
        ],
    );
}

type FnDnsFlushResolverCache = unsafe extern "system" fn() -> i32;

fn resolve_dns_flush_resolver_cache() -> Option<FnDnsFlushResolverCache> {
    static FN: OnceLock<Option<FnDnsFlushResolverCache>> = OnceLock::new();
    *FN.get_or_init(|| unsafe {
        let dll_w = wide_z("dnsapi.dll");
        let mut module: HMODULE = GetModuleHandleW(dll_w.as_ptr());
        if module.is_null() {
            module = LoadLibraryExW(
                dll_w.as_ptr(),
                std::ptr::null_mut(),
                LOAD_LIBRARY_SEARCH_SYSTEM32,
            );
        }
        if module.is_null() {
            return None;
        }
        let proc = GetProcAddress(module, c"DnsFlushResolverCache".as_ptr().cast())?;
        Some(std::mem::transmute::<unsafe extern "system" fn() -> isize, FnDnsFlushResolverCache>(proc))
    })
}

/// Flushes the Windows DNS resolver cache directly via `dnsapi.dll`, falling back to `ipconfig /flushdns`.
pub fn flush_dns_cache() {
    if let Some(flush) = resolve_dns_flush_resolver_cache() {
        if unsafe { flush() } != 0 {
            return;
        }
    }
    run_quiet("ipconfig", &["/flushdns"]);
}

/// Applies Primary/Secondary DNS to the named adapter and updates NRPT + Windows DNS cache.
pub fn apply_adapter_dns_and_nrpt(adapter_name: &str) {
    apply_adapter_dns_and_nrpt_inner(adapter_name, live_config().tun_if_index(), true);
}

pub(crate) fn apply_adapter_dns_and_nrpt_inner(
    adapter_name: &str,
    tun_if_index: u32,
    flush_cache: bool,
) {
    let cfg = live_config();
    let p_dns = fmt_ipv4(cfg.primary_dns());
    let s_dns_opt = cfg.secondary_dns().map(fmt_ipv4);

    if !set_adapter_dns_native(tun_if_index, adapter_name, &p_dns, s_dns_opt.as_deref()) {
        let name_arg = format!("name={}", adapter_name);
        run_quiet(
            "netsh",
            &["interface", "ip", "set", "dns", &name_arg, "static", &p_dns, "primary", "validate=no"],
        );
        if let Some(ref s_dns) = s_dns_opt {
            run_quiet(
                "netsh",
                &["interface", "ip", "add", "dns", &name_arg, s_dns, "index=2", "validate=no"],
            );
        }
    }

    if cfg.enable_nrpt() {
        enforce_nrpt_and_smhnr(&p_dns);
    } else {
        revert_nrpt_and_smhnr();
    }
    if flush_cache {
        flush_dns_cache();
    }
}

fn add_ipv4_route_native(
    dst_ip: [u8; 4],
    prefix_len: u8,
    gw_ip: [u8; 4],
    if_idx: u32,
    metric: u32,
) -> Result<(), u32> {
    unsafe {
        let mut row: MIB_IPFORWARD_ROW2 = std::mem::zeroed();
        InitializeIpForwardEntry(&mut row);
        if if_idx > 0 {
            row.InterfaceIndex = if_idx;
            let _ = ConvertInterfaceIndexToLuid(if_idx, &mut row.InterfaceLuid);
        }
        row.DestinationPrefix.Prefix.si_family = AF_INET;
        row.DestinationPrefix.Prefix.Ipv4.sin_family = AF_INET;
        row.DestinationPrefix.Prefix.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(dst_ip);
        row.DestinationPrefix.PrefixLength = prefix_len;
        row.NextHop.si_family = AF_INET;
        row.NextHop.Ipv4.sin_family = AF_INET;
        row.NextHop.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(gw_ip);
        row.Metric = metric;
        row.Protocol = MIB_IPPROTO_NETMGMT;
        let ret = CreateIpForwardEntry2(&row);
        if ret == 0 || ret == ERROR_OBJECT_ALREADY_EXISTS {
            Ok(())
        } else {
            Err(ret)
        }
    }
}

fn delete_ipv4_routes_native(dst_ip: [u8; 4], prefix_len: u8, gw_ip: Option<[u8; 4]>) -> bool {
    unsafe {
        let mut table: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
        if GetIpForwardTable2(AF_INET, &mut table) != 0 || table.is_null() {
            return false;
        }
        let count = (*table).NumEntries as usize;
        let rows = std::slice::from_raw_parts((*table).Table.as_ptr(), count);
        for row in rows {
            if row.DestinationPrefix.Prefix.si_family != AF_INET
                || row.DestinationPrefix.PrefixLength != prefix_len
            {
                continue;
            }
            let row_dst = row.DestinationPrefix.Prefix.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes();
            if row_dst != dst_ip {
                continue;
            }
            if let Some(expected_gw) = gw_ip {
                let row_gw = row.NextHop.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes();
                if row_gw != expected_gw {
                    continue;
                }
            }
            let _ = DeleteIpForwardEntry2(row);
        }
        FreeMibTable(table as *const _);
        true
    }
}

fn add_ipv6_route_native(dst_ip: [u8; 16], prefix_len: u8, if_idx: u32, metric: u32) -> Result<(), u32> {
    unsafe {
        let mut row: MIB_IPFORWARD_ROW2 = std::mem::zeroed();
        InitializeIpForwardEntry(&mut row);
        row.InterfaceIndex = if_idx;
        let _ = ConvertInterfaceIndexToLuid(if_idx, &mut row.InterfaceLuid);
        row.DestinationPrefix.Prefix.si_family = AF_INET6;
        row.DestinationPrefix.Prefix.Ipv6.sin6_family = AF_INET6;
        row.DestinationPrefix.Prefix.Ipv6.sin6_addr.u.Byte = dst_ip;
        row.DestinationPrefix.PrefixLength = prefix_len;
        row.NextHop.si_family = AF_INET6;
        row.NextHop.Ipv6.sin6_family = AF_INET6;
        row.NextHop.Ipv6.sin6_addr.u.Byte = [0u8; 16];
        row.Metric = metric;
        row.Protocol = MIB_IPPROTO_NETMGMT;
        let ret = CreateIpForwardEntry2(&row);
        if ret == 0 || ret == ERROR_OBJECT_ALREADY_EXISTS {
            Ok(())
        } else {
            Err(ret)
        }
    }
}

fn delete_ipv6_routes_native(dst_ip: [u8; 16], prefix_len: u8) -> bool {
    unsafe {
        let mut table: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
        if GetIpForwardTable2(AF_INET6, &mut table) != 0 || table.is_null() {
            return false;
        }
        let count = (*table).NumEntries as usize;
        let rows = std::slice::from_raw_parts((*table).Table.as_ptr(), count);
        for row in rows {
            if row.DestinationPrefix.Prefix.si_family != AF_INET6
                || row.DestinationPrefix.PrefixLength != prefix_len
                || row.InterfaceIndex != 1
                || row.NextHop.Ipv6.sin6_addr.u.Byte != [0u8; 16]
            {
                continue;
            }
            if row.DestinationPrefix.Prefix.Ipv6.sin6_addr.u.Byte == dst_ip {
                let _ = DeleteIpForwardEntry2(row);
            }
        }
        FreeMibTable(table as *const _);
        true
    }
}

fn try_install_ipv4_two_halves(tun_if_index: u32, tun_gw: &str) -> Result<(), String> {
    let gw_ip = parse_ipv4(tun_gw);
    let tun_if_str = format!("{}", tun_if_index);
    for (network, dst_bytes) in [("0.0.0.0", [0, 0, 0, 0]), ("128.0.0.0", [128, 0, 0, 0])] {
        if let Some(gw) = gw_ip {
            if add_ipv4_route_native(dst_bytes, 1, gw, tun_if_index, 1).is_ok() {
                continue;
            }
        }
        let output = Command::new("route")
            .args(["add", network, "mask", "128.0.0.0", tun_gw, "metric", "1", "if", &tun_if_str])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|error| format!("Install Wintun route {network}/1: {error}"))?;
        if !output.status.success() {
            let detail = if output.stderr.is_empty() { &output.stdout } else { &output.stderr };
            return Err(format!(
                "Install Wintun route {network}/1: {} {}",
                output.status, String::from_utf8_lossy(detail).trim()
            ));
        }
    }
    Ok(())
}

pub fn remove_ipv4_two_halves(tun_gw: &str) {
    if let Some(gw) = parse_ipv4(tun_gw) {
        if delete_ipv4_routes_native([0, 0, 0, 0], 1, Some(gw))
            && delete_ipv4_routes_native([128, 0, 0, 0], 1, Some(gw))
        {
            return;
        }
    }
    run_quiet("route", &["delete", "0.0.0.0", "mask", "128.0.0.0", tun_gw]);
    run_quiet("route", &["delete", "128.0.0.0", "mask", "128.0.0.0", tun_gw]);
}

const IPV6_LOWER_HALF: [u8; 16] = [0; 16];
const IPV6_UPPER_HALF: [u8; 16] = [0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

pub fn install_ipv6_blackhole() {
    if add_ipv6_route_native(IPV6_LOWER_HALF, 1, 1, 5).is_err() {
        run_quiet("route", &["add", "::/1", "::", "if", "1", "metric", "5"]);
    }
    if add_ipv6_route_native(IPV6_UPPER_HALF, 1, 1, 5).is_err() {
        run_quiet("route", &["add", "8000::/1", "::", "if", "1", "metric", "5"]);
    }
}

pub fn remove_ipv6_blackhole() {
    if delete_ipv6_routes_native(IPV6_LOWER_HALF, 1)
        && delete_ipv6_routes_native(IPV6_UPPER_HALF, 1)
    {
        return;
    }
    run_quiet("route", &["delete", "::/1", "::", "if", "1"]);
    run_quiet("route", &["delete", "8000::/1", "::", "if", "1"]);
}

pub(crate) fn try_install_two_halves_routes(tun_if_index: u32, tun_gw: &str) -> Result<(), String> {
    try_install_ipv4_two_halves(tun_if_index, tun_gw)?;
    if live_config().ipv6_block() {
        install_ipv6_blackhole();
    }
    Ok(())
}

pub fn remove_two_halves_routes(tun_gw: &str) {
    remove_ipv4_two_halves(tun_gw);
    remove_ipv6_blackhole();
}

pub fn install_bypass_route(ip_str: &str, gw: &str, if_idx: u32) {
    if if_idx > 0 {
        if let (Some(dst), Some(gw_ip)) = (parse_ipv4(ip_str), parse_ipv4(gw)) {
            if add_ipv4_route_native(dst, 32, gw_ip, if_idx, 1).is_ok() {
                return;
            }
        }
        let if_str = format!("{}", if_idx);
        run_quiet("route", &["add", ip_str, "mask", "255.255.255.255", gw, "metric", "1", "if", &if_str]);
    } else {
        run_quiet("route", &["add", ip_str, "mask", "255.255.255.255", gw, "metric", "1"]);
    }
}

pub fn remove_bypass_route(ip_str: &str, gw: &str) {
    if let (Some(dst), Some(gw_ip)) = (parse_ipv4(ip_str), parse_ipv4(gw)) {
        if delete_ipv4_routes_native(dst, 32, Some(gw_ip)) {
            return;
        }
    }
    run_quiet("route", &["delete", ip_str, "mask", "255.255.255.255", gw]);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_reg_multi_sz_produces_double_nul_utf16() {
        let encoded = encode_reg_multi_sz(&["."]);
        assert_eq!(encoded, vec![b'.', 0, 0, 0, 0, 0]);
        let multi = encode_reg_multi_sz(&["1.1.1.1", "8.8.8.8"]);
        assert!(multi.ends_with(&[0, 0, 0, 0]));
    }

    #[test]
    fn flush_dns_cache_executes_without_error() {
        flush_dns_cache();
    }
}
