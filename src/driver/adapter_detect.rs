use std::os::windows::process::CommandExt;
use std::process::Command;
use windows_sys::Win32::Foundation::ERROR_INSUFFICIENT_BUFFER;
use windows_sys::Win32::NetworkManagement::IpHelper::{
    FreeMibTable, GetIpForwardTable, GetUnicastIpAddressTable, MIB_IPFORWARDROW,
    MIB_IPFORWARDTABLE, MIB_UNICASTIPADDRESS_TABLE,
};
use windows_sys::Win32::Networking::WinSock::AF_INET;

use super::adapter::{get_adapter_details, is_virtual_adapter_name, PhysicalAdapterInfo, CREATE_NO_WINDOW};

pub fn find_interface_by_ip(target_ip: [u8; 4]) -> Option<u32> {
    let mut table_ptr: *mut MIB_UNICASTIPADDRESS_TABLE = std::ptr::null_mut();
    let res = unsafe { GetUnicastIpAddressTable(AF_INET, &mut table_ptr) };
    if res == 0 && !table_ptr.is_null() {
        let count = unsafe { (*table_ptr).NumEntries };
        let entries = unsafe { std::slice::from_raw_parts((*table_ptr).Table.as_ptr(), count as usize) };
        let mut found = None;
        for entry in entries {
            let addr_u32 = unsafe { entry.Address.Ipv4.sin_addr.S_un.S_addr };
            if addr_u32.to_ne_bytes() == target_ip {
                found = Some(entry.InterfaceIndex);
                break;
            }
        }
        unsafe { FreeMibTable(table_ptr as *const _) };
        return found;
    }
    None
}

pub fn find_ip_by_interface(if_index: u32) -> Option<[u8; 4]> {
    let mut table_ptr: *mut MIB_UNICASTIPADDRESS_TABLE = std::ptr::null_mut();
    let res = unsafe { GetUnicastIpAddressTable(AF_INET, &mut table_ptr) };
    if res == 0 && !table_ptr.is_null() {
        let count = unsafe { (*table_ptr).NumEntries };
        let entries = unsafe { std::slice::from_raw_parts((*table_ptr).Table.as_ptr(), count as usize) };
        let mut found = None;
        for entry in entries {
            if entry.InterfaceIndex == if_index {
                let addr_u32 = unsafe { entry.Address.Ipv4.sin_addr.S_un.S_addr };
                let ip = addr_u32.to_ne_bytes();
                if ip[0] != 127
                    && ip[0] != 0
                    && !(ip[0] == 169 && ip[1] == 254)
                    && !(ip[0] == 198 && (ip[1] == 18 || ip[1] == 19))
                {
                    found = Some(ip);
                    break;
                }
            }
        }
        unsafe { FreeMibTable(table_ptr as *const _) };
        return found;
    }
    None
}

fn is_excluded_gateway(gw: [u8; 4]) -> bool {
    gw == [0, 0, 0, 0]
        || gw[0] == 127
        || (gw[0] == 10 && gw[1] == 255)
        || (gw[0] == 172 && gw[1] == 19)
        || (gw[0] == 198 && (gw[1] == 18 || gw[1] == 19))
        || (gw[0] == 169 && gw[1] == 254)
}

pub fn find_gateway_by_interface(if_index: u32) -> Option<String> {
    if if_index == 0 {
        return None;
    }
    let mut size: u32 = 0;
    let first = unsafe { GetIpForwardTable(std::ptr::null_mut(), &mut size, 0) };
    if first != ERROR_INSUFFICIENT_BUFFER && first != 0 {
        return None;
    }
    if size < std::mem::size_of::<MIB_IPFORWARDTABLE>() as u32 {
        return None;
    }
    let mut buf = vec![0u8; size as usize];
    let table_ptr = buf.as_mut_ptr() as *mut MIB_IPFORWARDTABLE;
    if unsafe { GetIpForwardTable(table_ptr, &mut size, 0) } != 0 {
        return None;
    }
    let num_entries = unsafe { (*table_ptr).dwNumEntries } as usize;
    let rows_ptr = unsafe { std::ptr::addr_of!((*table_ptr).table) as *const MIB_IPFORWARDROW };
    let header_bytes = (rows_ptr as usize).saturating_sub(buf.as_ptr() as usize);
    let max_entries = buf
        .len()
        .saturating_sub(header_bytes)
        / std::mem::size_of::<MIB_IPFORWARDROW>();
    let rows = unsafe { std::slice::from_raw_parts(rows_ptr, num_entries.min(max_entries)) };

    rows.iter()
        .filter(|row| row.dwForwardDest == 0 && row.dwForwardMask == 0 && row.dwForwardIfIndex == if_index)
        .filter_map(|row| {
            let gw = row.dwForwardNextHop.to_ne_bytes();
            (!is_excluded_gateway(gw)).then_some((row.dwForwardMetric1, gw))
        })
        .min_by_key(|(metric, _)| *metric)
        .map(|(_, gw)| format!("{}.{}.{}.{}", gw[0], gw[1], gw[2], gw[3]))
}

fn detect_physical_adapter_via_iphlpapi() -> Option<PhysicalAdapterInfo> {
    let mut size: u32 = 0;
    let first = unsafe { GetIpForwardTable(std::ptr::null_mut(), &mut size, 0) };
    if first != ERROR_INSUFFICIENT_BUFFER && first != 0 {
        return None;
    }
    if size < std::mem::size_of::<MIB_IPFORWARDTABLE>() as u32 {
        return None;
    }
    let mut buf = vec![0u8; size as usize];
    let table_ptr = buf.as_mut_ptr() as *mut MIB_IPFORWARDTABLE;
    if unsafe { GetIpForwardTable(table_ptr, &mut size, 0) } != 0 {
        return None;
    }
    let num_entries = unsafe { (*table_ptr).dwNumEntries } as usize;
    let rows_ptr = unsafe { std::ptr::addr_of!((*table_ptr).table) as *const MIB_IPFORWARDROW };
    let header_bytes = (rows_ptr as usize).saturating_sub(buf.as_ptr() as usize);
    let max_entries = buf
        .len()
        .saturating_sub(header_bytes)
        / std::mem::size_of::<MIB_IPFORWARDROW>();
    let rows = unsafe { std::slice::from_raw_parts(rows_ptr, num_entries.min(max_entries)) };

    let mut candidates = Vec::new();
    for row in rows {
        if row.dwForwardDest != 0 || row.dwForwardMask != 0 {
            continue;
        }
        let gw_ip = row.dwForwardNextHop.to_ne_bytes();
        if is_excluded_gateway(gw_ip) {
            continue;
        }
        let if_idx = row.dwForwardIfIndex;
        let (alias, desc) = get_adapter_details(if_idx).unwrap_or_default();
        if is_virtual_adapter_name(&alias) || is_virtual_adapter_name(&desc) {
            continue;
        }
        let Some(lan_ip) = find_ip_by_interface(if_idx) else {
            continue;
        };
        candidates.push(PhysicalAdapterInfo {
            adapter_name: if !alias.is_empty() { alias } else { desc },
            gateway: format!("{}.{}.{}.{}", gw_ip[0], gw_ip[1], gw_ip[2], gw_ip[3]),
            lan_ip,
            if_index: if_idx,
            metric: row.dwForwardMetric1,
        });
    }
    candidates.into_iter().min_by_key(|c| c.metric)
}

pub fn detect_physical_adapter() -> PhysicalAdapterInfo {
    if let Some(best) = detect_physical_adapter_via_iphlpapi() {
        return best;
    }

    let mut candidates: Vec<PhysicalAdapterInfo> = Vec::new();

    if let Ok(output) = Command::new("route").args(["print", "0.0.0.0"]).creation_flags(CREATE_NO_WINDOW).output() {
        let stdout = String::from_utf8_lossy(&output.stdout);
        for line in stdout.lines() {
            let fields: Vec<&str> = line.split_whitespace().collect();
            if fields.len() >= 5 && fields[0] == "0.0.0.0" && fields[1] == "0.0.0.0" {
                let (gw, iface_str) = (fields[2], fields[3]);
                let metric = fields[4].parse::<u32>().unwrap_or(999);

                if gw == "On-link" || gw == "0.0.0.0" || gw.starts_with("127.")
                    || gw.starts_with("10.255.") || gw.starts_with("172.19.")
                    || gw.starts_with("198.18.") || gw.starts_with("198.19.") || gw.starts_with("169.254.")
                { continue; }

                if iface_str.starts_with("127.") || iface_str.starts_with("169.254.")
                    || iface_str.starts_with("198.18.") || iface_str.starts_with("198.19.")
                { continue; }

                let Ok(lan_ip_parsed) = iface_str.parse::<std::net::Ipv4Addr>() else { continue; };
                let lan_ip = lan_ip_parsed.octets();

                if let Some(if_idx) = find_interface_by_ip(lan_ip) {
                    let (alias, desc) = get_adapter_details(if_idx).unwrap_or(("Ethernet".to_string(), "".to_string()));
                    if is_virtual_adapter_name(&alias) || is_virtual_adapter_name(&desc) {
                        continue;
                    }
                    candidates.push(PhysicalAdapterInfo {
                        adapter_name: if !alias.is_empty() { alias } else { desc },
                        gateway: gw.to_string(),
                        lan_ip,
                        if_index: if_idx,
                        metric,
                    });
                }
            }
        }
    }

    if let Some(best) = candidates.into_iter().min_by_key(|c| c.metric) {
        return best;
    }

    PhysicalAdapterInfo {
        adapter_name: String::new(),
        gateway: String::new(),
        lan_ip: [0, 0, 0, 0],
        if_index: 0,
        metric: u32::MAX,
    }
}
