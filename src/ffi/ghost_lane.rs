use std::ffi::{c_char, CStr};
use std::sync::atomic::Ordering;

use crate::ghost_lane::GhostLaneDriver;
use crate::router::SplitMode;

use super::diag_hooks::cstr_to_opt;
use super::{start_wintun, DEFAULT_SOCKS_ADDR, ENGINE_TRANSITION, RUNNING};

pub const ZELTUN_GHOST_LANE_RECOVER_ABANDONED: u32 = 1;

#[no_mangle]
pub extern "C" fn zeltun_start_ghost_lane_exclude(
    socks_addr: *const c_char,
    phys_if_index: u32,
    ring_capacity: u32,
    excluded_paths: *const c_char,
) -> i32 {
    super::ffi_boundary(-1, || {
        let Some(paths) = (unsafe { cstr_to_opt(excluded_paths) }) else {
            crate::config::set_last_error("Ghost Lane Exclude needs a list of executable paths");
            return -1;
        };
        if paths.split([';', '\n', '\r']).all(|path| path.trim().is_empty()) {
            crate::config::set_last_error("Ghost Lane Exclude needs a list of executable paths");
            return -1;
        }
        let address = unsafe { cstr_to_opt(socks_addr) };
        start_ghost_lane(
            address.as_deref().unwrap_or(DEFAULT_SOCKS_ADDR),
            phys_if_index,
            ring_capacity,
            SplitMode::Exclude,
            &paths,
        )
    })
}

pub fn ghost_lane_driver_available() -> Result<bool, String> {
    GhostLaneDriver::available()
}

#[no_mangle]
pub extern "C" fn zeltun_ghost_lane_available() -> i32 {
    super::ffi_boundary(-1, || {
        match ghost_lane_driver_available() {
            Ok(available) => i32::from(available),
            Err(error) => {
                crate::config::set_last_error(error);
                -1
            }
        }
    })
}

#[no_mangle]
pub extern "C" fn zeltun_start_ghost_lane(
    socks_addr: *const c_char,
    phys_if_index: u32,
    ring_capacity: u32,
    mode: u8,
    apps: *const c_char,
    flags: u32,
) -> i32 {
    start_ghost_lane_from_ffi(socks_addr, phys_if_index, ring_capacity, mode, apps, flags, true)
}

fn start_ghost_lane_from_ffi(
    socks_addr: *const c_char,
    phys_if_index: u32,
    ring_capacity: u32,
    mode: u8,
    apps: *const c_char,
    flags: u32,
    allow_armed_exclude: bool,
) -> i32 {
    super::ffi_boundary(-1, || {
        if mode > SplitMode::Exclude as u8 || flags & !ZELTUN_GHOST_LANE_RECOVER_ABANDONED != 0 {
            crate::config::set_last_error("Invalid Ghost Lane startup mode or flags");
            return -1;
        }
        let address = if socks_addr.is_null() {
            DEFAULT_SOCKS_ADDR
        } else if let Ok(address) = unsafe { CStr::from_ptr(socks_addr).to_str() } {
            address
        } else {
            crate::config::set_last_error("SOCKS5 address must be valid UTF-8");
            return -1;
        };
        match address.parse::<std::net::SocketAddr>() {
            Ok(endpoint) if endpoint.port() != 0 && !endpoint.ip().is_unspecified() => {}
            _ => {
                crate::config::set_last_error(
                    "Ghost Lane requires a SOCKS5 IP address and nonzero port",
                );
                return -1;
            }
        }
        let apps = if apps.is_null() {
            ""
        } else if let Ok(list) = unsafe { CStr::from_ptr(apps).to_str() } {
            list
        } else {
            crate::config::set_last_error("Executable paths must be valid UTF-8");
            return -1;
        };
        let mode = SplitMode::from(mode);
        if !allow_armed_exclude && mode == SplitMode::Exclude
            && apps.split([';', '\n', '\r']).all(|path| path.trim().is_empty())
        {
            crate::config::set_last_error("Ghost Lane Exclude needs a list of executable paths");
            return -1;
        }
        start_ghost_lane_internal(
            address,
            phys_if_index,
            ring_capacity,
            mode,
            apps,
            flags & ZELTUN_GHOST_LANE_RECOVER_ABANDONED != 0,
        )
    })
}

#[no_mangle]
pub extern "C" fn zeltun_recover_ghost_lane() -> i32 {
    super::ffi_boundary(-1, || {
        let Ok(_transition) = ENGINE_TRANSITION.try_lock() else {
            crate::config::logbuf::set_transition_error();
            return -1;
        };
        if RUNNING.load(Ordering::Acquire) {
            crate::config::set_last_error("Stop the active Zeltun engine before recovering Ghost Lane");
            return -1;
        }
        match GhostLaneDriver::prepare("", true) {
            Ok(_) => {
                crate::config::clear_last_error();
                0
            }
            Err(error) => {
                crate::config::set_last_error(error);
                -1
            }
        }
    })
}

pub fn start_ghost_lane(
    socks_addr: &str,
    phys_if_index: u32,
    ring_capacity: u32,
    mode: SplitMode,
    apps: &str,
) -> i32 {
    start_ghost_lane_internal(socks_addr, phys_if_index, ring_capacity, mode, apps, false)
}

pub fn start_ghost_lane_recovering(
    socks_addr: &str,
    phys_if_index: u32,
    ring_capacity: u32,
    mode: SplitMode,
    apps: &str,
) -> i32 {
    start_ghost_lane_internal(socks_addr, phys_if_index, ring_capacity, mode, apps, true)
}

fn start_ghost_lane_internal(
    socks_addr: &str,
    phys_if_index: u32,
    ring_capacity: u32,
    mode: SplitMode,
    apps: &str,
    recover_abandoned: bool,
) -> i32 {
    start_wintun(
        socks_addr,
        phys_if_index,
        ring_capacity,
        Some((mode, apps)),
        recover_abandoned,
    )
}

// Compatibility exports for DLL consumers that use the original names.
#[no_mangle]
pub extern "C" fn zeltun_mullvad_available() -> i32 {
    zeltun_ghost_lane_available()
}

#[no_mangle]
pub extern "C" fn zeltun_start_mullvad(
    socks_addr: *const c_char,
    phys_if_index: u32,
    ring_capacity: u32,
    mode: u8,
    apps: *const c_char,
    flags: u32,
) -> i32 {
    start_ghost_lane_from_ffi(socks_addr, phys_if_index, ring_capacity, mode, apps, flags, false)
}

#[no_mangle]
pub extern "C" fn zeltun_start_mullvad_exclude(
    socks_addr: *const c_char,
    phys_if_index: u32,
    ring_capacity: u32,
    excluded_paths: *const c_char,
) -> i32 {
    zeltun_start_ghost_lane_exclude(socks_addr, phys_if_index, ring_capacity, excluded_paths)
}

#[no_mangle]
pub extern "C" fn zeltun_recover_mullvad() -> i32 {
    zeltun_recover_ghost_lane()
}

pub use ghost_lane_driver_available as mullvad_driver_available;
pub use start_ghost_lane as start_mullvad;
pub use start_ghost_lane_recovering as start_mullvad_recovering;
