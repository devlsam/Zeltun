#![allow(clippy::not_unsafe_ptr_arg_deref)]

use std::ffi::{c_char, CStr};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use tokio::runtime::Runtime;

use crate::driver::TunnelEngine;
use crate::ghost_lane::GhostLaneDriver;
use crate::router::{SplitMode, SplitRouter};
use crate::wfp::{Stats as WfpStats, WfpTcpEngine};

#[cfg(test)]
mod tests;
pub mod diag_hooks;
mod ghost_lane;
pub mod hooks;
mod split_rules;
pub use diag_hooks::*;
pub use ghost_lane::*;
pub use hooks::*;
pub use split_rules::*;

pub static RUNNING: AtomicBool = AtomicBool::new(false);
pub static RX_BYTES: AtomicU64 = AtomicU64::new(0);
pub static TX_BYTES: AtomicU64 = AtomicU64::new(0);
pub static PROXY_BYTES: AtomicU64 = AtomicU64::new(0);
pub static DIRECT_BYTES: AtomicU64 = AtomicU64::new(0);
pub static DROPPED_PKTS: AtomicU64 = AtomicU64::new(0);
pub static ACTIVE_CONNS: AtomicU32 = AtomicU32::new(0);
pub static ACTIVE_UDP: AtomicU32 = AtomicU32::new(0);

pub static ROUTER: OnceLock<Arc<SplitRouter>> = OnceLock::new();
pub static RUNTIME: OnceLock<Runtime> = OnceLock::new();
pub static ENGINE: Mutex<Option<TunnelEngine>> = Mutex::new(None);
static WFP_ENGINE: Mutex<Option<WfpTcpEngine>> = Mutex::new(None);
static ENGINE_TRANSITION: Mutex<Option<SplitRulesEx>> = Mutex::new(None);
const DEFAULT_SOCKS_ADDR: &str = "127.0.0.1:10808";

fn ffi_boundary(failure: i32, call: impl FnOnce() -> i32) -> i32 {
    catch_unwind(AssertUnwindSafe(call)).unwrap_or_else(|_| {
        crate::config::logbuf::set_error_quiet("Unexpected internal panic in Zeltun");
        failure
    })
}

fn runtime() -> &'static Runtime {
    RUNTIME.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .enable_all()
            .build()
            .unwrap()
    })
}

fn wfp_stats() -> Option<Arc<WfpStats>> {
    WFP_ENGINE.lock().unwrap_or_else(|e| e.into_inner()).as_ref().map(|engine| engine.stats.clone())
}

#[no_mangle]
pub extern "C" fn zeltun_start(
    socks_addr: *const c_char,
    phys_if_index: u32,
    ring_capacity: u32,
) -> i32 {
    ffi_boundary(-1, || {
        let address = unsafe { cstr_to_opt(socks_addr) };
        start_wintun(address.as_deref().unwrap_or(DEFAULT_SOCKS_ADDR), phys_if_index, ring_capacity, None, false)
    })
}

fn start_wintun(
    socks_addr: &str,
    phys_if_index: u32,
    ring_capacity: u32,
    ghost_lane_rules: Option<(SplitMode, &str)>,
    recover_abandoned: bool,
) -> i32 {
    let Ok(mut transition) = ENGINE_TRANSITION.try_lock() else {
        crate::config::logbuf::set_transition_error();
        return -1;
    };
    if wfp_stats().is_some() {
        crate::config::set_last_error("Stop WFP TCP before starting Wintun");
        return -1;
    }
    if RUNNING.load(Ordering::Acquire) {
        if ghost_lane_rules.is_some() {
            crate::config::set_last_error("Stop the active Zeltun engine before starting with Ghost Lane");
            return -1;
        }
        return 0;
    }

    let has_explicit_ghost_apps = ghost_lane_rules
        .is_some_and(|(_, apps)| !apps.split([';', '\n', '\r']).all(|p| p.trim().is_empty()));
    let staged = if has_explicit_ghost_apps {
        None
    } else {
        transition.as_ref()
    };
    if ghost_lane_rules.is_none() && staged.is_some_and(|rules| !rules.ghost_paths.is_empty()) {
        crate::config::set_last_error("Staged Ghost Lane paths require zeltun_start_ghost_lane");
        return -1;
    }
    let split = ghost_lane_rules.map(|(mode, apps)| {
        if let Some(rules) = staged {
            GhostLaneDriver::prepare_paths(rules.ghost_paths.clone(), recover_abandoned)
        } else {
            let paths = if mode == SplitMode::Exclude { apps } else { "" };
            GhostLaneDriver::prepare(paths, recover_abandoned)
        }
    }).transpose();
    let split = match split {
        Ok(split) => split,
        Err(error) => {
            crate::config::set_last_error(error);
            return -1;
        }
    };

    let _ = ROUTER.get_or_init(|| Arc::new(SplitRouter::new(SplitMode::Global, &[])));

    crate::config::clear_last_error();
    RX_BYTES.store(0, Ordering::Release);
    TX_BYTES.store(0, Ordering::Release);
    PROXY_BYTES.store(0, Ordering::Release);
    DIRECT_BYTES.store(0, Ordering::Release);
    DROPPED_PKTS.store(0, Ordering::Release);
    ACTIVE_CONNS.store(0, Ordering::Release);
    ACTIVE_UDP.store(0, Ordering::Release);

    let mut engine = TunnelEngine::new(socks_addr, phys_if_index, ring_capacity).with_ghost_lane(split);
    let initial_hybrid = staged.map(|rules| {
        let mut userspace = rules.userspace.clone();
        if ghost_lane_rules.is_none() {
            userspace.use_legacy_path_matching();
        }
        (userspace, !rules.ghost_paths.is_empty())
    });
    if let Err(e) = engine.start_with_rules(ghost_lane_rules, initial_hybrid) {
        if cfg!(test) && ghost_lane_rules.is_none() {
            eprintln!("[RUST FFI TEST] Non-admin environment in test: {}", e);
        } else {
            crate::config::set_last_error(format!("TunnelEngine start failed: {}", e));
            RUNNING.store(false, Ordering::SeqCst);
            return -1;
        }
    }

    let mut lock = ENGINE.lock().unwrap_or_else(|e| e.into_inner());
    *lock = Some(engine);
    RUNNING.store(true, Ordering::Release);
    let applied = transition.take();
    drop(lock);
    drop(transition);
    if let Some(rules) = applied {
        rules.log("applied at startup");
    }
    0
}

#[no_mangle]
pub extern "C" fn zeltun_start_wfp_tcp(socks_addr: *const c_char, app_paths: *const c_char) -> i32 {
    ffi_boundary(-1, || {
        let Ok(_transition) = ENGINE_TRANSITION.try_lock() else {
            crate::config::logbuf::set_transition_error();
            return -1;
        };
        let result = (|| {
            if RUNNING.load(Ordering::Acquire) {
                return Err("Stop the active Zeltun engine before starting WFP TCP".into());
            }
            if crate::config::OPTIONS.is_enabled(crate::config::OPT_STRICT_ANTI_LEAK) {
                return Err("WFP TCP does not implement strict DNS protection. Use Wintun with this option.".into());
            }
            let socks = unsafe { cstr_to_opt(socks_addr) }
                .and_then(|address| address.parse().ok())
                .ok_or("WFP TCP requires a SOCKS5 IP address and port")?;
            let apps = unsafe { cstr_to_opt(app_paths) }.ok_or("WFP TCP requires executable paths")?;
            WfpTcpEngine::start(runtime(), socks, &apps)
        })();
        match result {
            Ok(engine) => {
                *WFP_ENGINE.lock().unwrap_or_else(|e| e.into_inner()) = Some(engine);
                RUNNING.store(true, Ordering::Release);
                crate::config::clear_last_error();
                crate::config::push_log(crate::config::LOG_INFO, "Zeltun WFP TCP active in Include mode");
                0
            }
            Err(error) => {
                crate::config::set_last_error(error);
                -1
            }
        }
    })
}

#[no_mangle]
pub extern "C" fn zeltun_set_rules(mode: u8, apps_csv: *const c_char) -> i32 {
    ffi_boundary(-1, || {
        let Ok(mut transition) = ENGINE_TRANSITION.try_lock() else {
            crate::config::logbuf::set_transition_error();
            return -1;
        };
        if wfp_stats().is_some() {
            crate::config::set_last_error("Restart WFP TCP to change routing rules");
            return -1;
        }
        let router = ROUTER.get_or_init(|| Arc::new(SplitRouter::new(SplitMode::Global, &[])));

        let csv_str = if apps_csv.is_null() {
            ""
        } else if let Ok(apps) = unsafe { CStr::from_ptr(apps_csv).to_str() } {
            apps
        } else {
            crate::config::set_last_error("Executable paths must be valid UTF-8");
            return -1;
        };

        let mode = SplitMode::from(mode);
        let result = if let Ok(mut lock) = ENGINE.try_lock() {
            match lock.as_mut() {
                Some(engine) => engine.set_split_rules(router, mode, csv_str),
                None => {
                    router.set_rules(mode, csv_str);
                    Ok(())
                }
            }
        } else {
            crate::config::logbuf::set_transition_error();
            return -1;
        };
        match result {
            Ok(()) => {
                transition.take();
                0
            }
            Err(error) => {
                crate::config::set_last_error(error);
                -1
            }
        }
    })
}

#[no_mangle]
pub extern "C" fn zeltun_set_options(opt_flags: u32, tcp_mss: u16) -> i32 {
    ffi_boundary(-1, || {
        if opt_flags & crate::config::OPT_STRICT_ANTI_LEAK != 0 && wfp_stats().is_some() {
            crate::config::set_last_error("Strict anti-leak mode requires Wintun");
            return -1;
        }
        crate::config::OPTIONS.set_options(opt_flags, tcp_mss);
        0
    })
}

#[no_mangle]
pub extern "C" fn zeltun_get_stats(
    out_rx_bytes: *mut u64,
    out_tx_bytes: *mut u64,
    out_active_conns: *mut u32,
) -> i32 {
    ffi_boundary(-1, || {
        let (rx, tx, active) = match wfp_stats() {
            Some(stats) => (stats.outbound.load(Ordering::Relaxed), stats.inbound.load(Ordering::Relaxed), stats.active.load(Ordering::Relaxed)),
            None => (RX_BYTES.load(Ordering::Acquire), TX_BYTES.load(Ordering::Acquire), ACTIVE_CONNS.load(Ordering::Acquire)),
        };
        if !out_rx_bytes.is_null() {
            unsafe { *out_rx_bytes = rx };
        }
        if !out_tx_bytes.is_null() {
            unsafe { *out_tx_bytes = tx };
        }
        if !out_active_conns.is_null() {
            unsafe { *out_active_conns = active };
        }
        0
    })
}

#[no_mangle]
pub extern "C" fn zeltun_stop() -> i32 {
    ffi_boundary(-1, || {
        let Ok(_transition) = ENGINE_TRANSITION.try_lock() else {
            crate::config::logbuf::set_transition_error();
            return -1;
        };
        let native = WFP_ENGINE.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(engine) = native {
            drop(engine);
            RUNNING.store(false, Ordering::Release);
            crate::config::push_log(crate::config::LOG_INFO, "Zeltun WFP TCP stopped");
            return 0;
        }
        let engine = ENGINE.lock().unwrap_or_else(|e| e.into_inner()).take();
        let result = engine.map_or(Ok(()), |mut engine| engine.try_stop());
        RUNNING.store(false, Ordering::SeqCst);
        if let Err(error) = result {
            crate::config::set_last_error(error);
            -1
        } else {
            0
        }
    })
}

// Legacy C-ABI aliases kept for backward compatibility.
#[no_mangle]
pub extern "C" fn byptun_start(
    socks_addr: *const c_char,
    phys_if_index: u32,
    ring_capacity: u32,
) -> i32 {
    zeltun_start(socks_addr, phys_if_index, ring_capacity)
}

#[no_mangle]
pub extern "C" fn byptun_set_rules(mode: u8, apps_csv: *const c_char) -> i32 {
    zeltun_set_rules(mode, apps_csv)
}

#[no_mangle]
pub extern "C" fn byptun_set_options(opt_flags: u32, tcp_mss: u16) -> i32 {
    zeltun_set_options(opt_flags, tcp_mss)
}

#[no_mangle]
pub extern "C" fn byptun_get_stats(
    out_rx_bytes: *mut u64,
    out_tx_bytes: *mut u64,
    out_active_conns: *mut u32,
) -> i32 {
    zeltun_get_stats(out_rx_bytes, out_tx_bytes, out_active_conns)
}

#[no_mangle]
pub extern "C" fn byptun_stop() -> i32 {
    zeltun_stop()
}
