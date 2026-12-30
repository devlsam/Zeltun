pub use super::adapter_detect::*;

use std::sync::OnceLock;
use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::HMODULE;
use windows_sys::Win32::NetworkManagement::IpHelper::{
    ConvertInterfaceAliasToLuid, ConvertInterfaceIndexToLuid, ConvertInterfaceLuidToGuid,
    CreateUnicastIpAddressEntry, GetIfEntry2, GetIpInterfaceEntry, InitializeIpInterfaceEntry,
    InitializeUnicastIpAddressEntry, SetIpInterfaceEntry, DNS_INTERFACE_SETTINGS,
    DNS_INTERFACE_SETTINGS_VERSION1, DNS_SETTING_NAMESERVER, MIB_IF_ROW2, MIB_IPINTERFACE_ROW,
    MIB_UNICASTIPADDRESS_ROW,
};
use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows_sys::Win32::Networking::WinSock::AF_INET;
use windows_sys::Win32::System::LibraryLoader::{
    GetModuleHandleW, GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32,
};

pub const CREATE_NO_WINDOW: u32 = 0x08000000;

#[derive(Debug, Clone)]
pub struct PhysicalAdapterInfo {
    pub adapter_name: String,
    pub gateway: String,
    pub lan_ip: [u8; 4],
    pub if_index: u32,
    pub metric: u32,
}

pub fn assign_ip_to_adapter(if_index: u32, ip: [u8; 4], prefix_len: u8) -> Result<(), u32> {
    unsafe {
        let mut row: MIB_UNICASTIPADDRESS_ROW = std::mem::zeroed();
        InitializeUnicastIpAddressEntry(&mut row);
        row.InterfaceIndex = if_index;
        row.Address.si_family = AF_INET;
        row.Address.Ipv4.sin_family = AF_INET;
        row.Address.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(ip);
        row.OnLinkPrefixLength = prefix_len;
        row.DadState = 4; // IpDadStatePreferred = 4

        let ret = CreateUnicastIpAddressEntry(&row);
        if ret == 0 || ret == 5010 { // ERROR_OBJECT_ALREADY_EXISTS = 5010
            Ok(())
        } else {
            Err(ret)
        }
    }
}

/// Sets IPv4 interface metric=1, disables DAD transmits, and applies MTU via Win32 IpHelper.
pub fn configure_ipv4_interface(if_index: u32, mtu: u32) -> Result<(), u32> {
    if if_index == 0 {
        return Err(87); // ERROR_INVALID_PARAMETER
    }
    unsafe {
        let mut row: MIB_IPINTERFACE_ROW = std::mem::zeroed();
        InitializeIpInterfaceEntry(&mut row);
        row.Family = AF_INET;
        row.InterfaceIndex = if_index;
        let get_ret = GetIpInterfaceEntry(&mut row);
        if get_ret != 0 {
            return Err(get_ret);
        }
        // Windows requires SitePrefixLength = 0 for IPv4 SetIpInterfaceEntry.
        row.SitePrefixLength = 0;
        row.UseAutomaticMetric = 0;
        row.Metric = 1;
        row.DadTransmits = 0;
        if (576..=9000).contains(&mtu) {
            row.NlMtu = mtu;
        }
        let set_ret = SetIpInterfaceEntry(&mut row);
        if set_ret == 0 {
            Ok(())
        } else {
            Err(set_ret)
        }
    }
}

type FnSetInterfaceDnsSettings =
    unsafe extern "system" fn(interface: GUID, settings: *const DNS_INTERFACE_SETTINGS) -> u32;

fn resolve_set_interface_dns_settings() -> Option<FnSetInterfaceDnsSettings> {
    static FN: OnceLock<Option<FnSetInterfaceDnsSettings>> = OnceLock::new();
    *FN.get_or_init(|| unsafe {
        let dll_w: Vec<u16> = "iphlpapi.dll\0".encode_utf16().collect();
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
        let proc = GetProcAddress(module, c"SetInterfaceDnsSettings".as_ptr().cast())?;
        Some(std::mem::transmute::<unsafe extern "system" fn() -> isize, FnSetInterfaceDnsSettings>(proc))
    })
}

/// Applies static IPv4 DNS servers directly via `SetInterfaceDnsSettings` (Win10 2004+).
/// Returns `false` if unsupported or on error so callers can fall back to `netsh`.
pub fn set_adapter_dns_native(
    if_index: u32,
    adapter_name: &str,
    primary_dns: &str,
    secondary_dns: Option<&str>,
) -> bool {
    let Some(set_dns) = resolve_set_interface_dns_settings() else {
        return false;
    };
    let mut luid = NET_LUID_LH { Value: 0 };
    let luid_ok = unsafe {
        if if_index > 0 && ConvertInterfaceIndexToLuid(if_index, &mut luid) == 0 {
            true
        } else if !adapter_name.is_empty() {
            let alias_w: Vec<u16> = adapter_name.encode_utf16().chain([0]).collect();
            ConvertInterfaceAliasToLuid(alias_w.as_ptr(), &mut luid) == 0
        } else {
            false
        }
    };
    if !luid_ok {
        return false;
    }
    let mut guid: GUID = unsafe { std::mem::zeroed() };
    if unsafe { ConvertInterfaceLuidToGuid(&luid, &mut guid) } != 0 {
        return false;
    }
    let servers = match secondary_dns {
        Some(sec) if !sec.is_empty() => format!("{primary_dns},{sec}"),
        _ => primary_dns.to_string(),
    };
    let mut servers_w: Vec<u16> = servers.encode_utf16().chain([0]).collect();
    let settings = DNS_INTERFACE_SETTINGS {
        Version: DNS_INTERFACE_SETTINGS_VERSION1,
        Flags: DNS_SETTING_NAMESERVER as u64,
        NameServer: servers_w.as_mut_ptr(),
        ..unsafe { std::mem::zeroed() }
    };
    unsafe { set_dns(guid, &settings) == 0 }
}

pub fn is_virtual_adapter_name(name: &str) -> bool {
    let name_lower = name.to_lowercase();
    const VIRTUAL_KEYWORDS: &[&str] = &[
        "wintun", "tap", "tun", "vpn", "virtual", "vmware",
        "vbox", "virtualbox", "hyper-v", "vethernet", "wsl",
        "loopback", "pseudo", "teredo", "isatap", "wireguard",
    ];
    for kw in VIRTUAL_KEYWORDS {
        if name_lower.contains(kw) {
            return true;
        }
    }
    false
}

pub fn get_adapter_details(if_index: u32) -> Option<(String, String)> {
    unsafe {
        let mut if_row: MIB_IF_ROW2 = std::mem::zeroed();
        if_row.InterfaceIndex = if_index;
        if GetIfEntry2(&mut if_row) == 0 {
            let desc_len = if_row.Description.iter().position(|&c| c == 0).unwrap_or(if_row.Description.len());
            let desc = String::from_utf16_lossy(&if_row.Description[..desc_len]);
            let alias_len = if_row.Alias.iter().position(|&c| c == 0).unwrap_or(if_row.Alias.len());
            let alias = String::from_utf16_lossy(&if_row.Alias[..alias_len]);
            return Some((alias, desc));
        }
    }
    None
}

pub fn is_virtual_adapter(if_index: u32) -> bool {
    if if_index == 0 {
        return false;
    }
    if let Some((alias, desc)) = get_adapter_details(if_index) {
        return is_virtual_adapter_name(&alias) || is_virtual_adapter_name(&desc);
    }
    false
}
