pub mod direct;
pub mod session;
pub mod socks5;

#[cfg(test)]
mod tests;

pub use direct::*;
pub use session::*;
pub use socks5::*;

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU32, AtomicU64, AtomicU8, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock, RwLock};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, Notify};

use crate::config::live_config;
use crate::driver::WintunSession;
use crate::ffi::{ACTIVE_UDP, DROPPED_PKTS, ROUTER};
use crate::proc::RESOLVER;
use crate::router::RouteAction;

pub struct UdpManager {
    sessions: Arc<RwLock<HashMap<u16, Arc<UdpNatEntry>>>>,
    handle: tokio::runtime::Handle,
    start_time: Instant,
}

impl UdpManager {
    pub fn new_live(handle: tokio::runtime::Handle) -> Self {
        let mgr = Self {
            sessions: Arc::new(RwLock::new(HashMap::new())),
            handle,
            start_time: Instant::now(),
        };
        let sessions_clean = mgr.sessions.clone();
        let start_time = mgr.start_time;
        mgr.handle.spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(5));
            loop {
                interval.tick().await;
                let now_ms = elapsed_ms(start_time);
                let idle_ms = live_config().udp_timeout_ms() as i64;
                let mut to_remove = Vec::new();
                if let Ok(g) = sessions_clean.read() {
                    for (&port, entry) in g.iter() {
                        let timeout = if entry.is_dns { 5_000 } else { idle_ms };
                        if now_ms.saturating_sub(entry.last_active.load(Ordering::Relaxed)) > timeout || entry.closed.load(Ordering::Acquire) {
                            entry.close();
                            to_remove.push(port);
                        }
                    }
                }
                if !to_remove.is_empty() {
                    if let Ok(mut g) = sessions_clean.write() {
                        for p in to_remove {
                            if g.get(&p).is_some_and(|entry| entry.closed.load(Ordering::Acquire)) {
                                g.remove(&p);
                            }
                        }
                        ACTIVE_UDP.store(g.len() as u32, Ordering::Release);
                    }
                }
            }
        });
        mgr
    }

    fn resolve_action(src_port: u16, dst_ip: [u8; 4], force_retry: bool) -> (u32, RouteAction) {
        let non_global = ROUTER
            .get()
            .is_some_and(|r| r.get_mode() != crate::router::SplitMode::Global);
        let owner = if force_retry {
            RESOLVER.retry_udp_owner(src_port)
        } else {
            match RESOLVER.resolve_udp_process_by_port(src_port) {
                Some(hit) => Some(hit),
                None if non_global => RESOLVER.retry_udp_owner(src_port),
                None => None,
            }
        };
        let (pid, name_bytes, name_len) = owner.unwrap_or((0, [0u8; 64], 0));
        let action = ROUTER
            .get()
            .map_or(RouteAction::Proxy, |r| r.decide(pid, &name_bytes[..name_len], dst_ip));
        (pid, action)
    }

    /// Closes all active UDP sessions so subsequent datagrams reopen sockets on the new network/SOCKS endpoint.
    pub fn reset_all_sessions(&self) {
        let mut g = self.sessions.write().unwrap_or_else(|e| e.into_inner());
        for (_, entry) in g.drain() {
            entry.close();
        }
        ACTIVE_UDP.store(0, Ordering::Release);
    }

    /// Handles an outbound UDP datagram. Returns `false` only when `is_quic_long` is true and the flow is not Direct.
    pub fn handle_outbound(
        &self,
        session_pkt: &Arc<WintunSession>,
        src_port: u16,
        dst_ip: [u8; 4],
        dst_port: u16,
        payload: &[u8],
        is_quic_long: bool,
    ) -> bool {
        if is_quic_long
            && ROUTER
                .get()
                .is_none_or(|r| r.get_mode() == crate::router::SplitMode::Global)
        {
            return false;
        }
        let now_ms = elapsed_ms(self.start_time);
        let is_dns = dst_port == 53;
        let cur_ver = ROUTER.get().map_or(0, |r| r.rule_version());

        let existing = self
            .sessions
            .read()
            .ok()
            .and_then(|g| g.get(&src_port).cloned())
            .filter(|e| !e.closed.load(Ordering::Acquire));

        let mut resolved = None;
        if let Some(entry) = existing {
            let ev = entry.rule_ver.load(Ordering::Acquire);
            if (ev == cur_ver && ev != 0) || cur_ver == 0 {
                let retries_left = entry.owner_retries.load(Ordering::Acquire);
                if retries_left > 0
                    && now_ms.saturating_sub(entry.last_owner_check_ms.load(Ordering::Relaxed)) >= 50
                {
                    entry.last_owner_check_ms.store(now_ms, Ordering::Relaxed);
                    entry.owner_retries.store(retries_left.saturating_sub(1), Ordering::Release);
                    let (pid, new_action) = Self::resolve_action(src_port, dst_ip, true);
                    if pid > 0 {
                        entry.owner_retries.store(0, Ordering::Release);
                    }
                    if new_action == entry.action {
                        if is_quic_long && entry.action != RouteAction::Direct {
                            return false;
                        }
                        entry.touch_and_send(now_ms, dst_ip, dst_port, payload);
                        return true;
                    }
                    entry.close();
                    resolved = Some((pid, new_action));
                } else {
                    if is_quic_long && entry.action != RouteAction::Direct {
                        return false;
                    }
                    entry.touch_and_send(now_ms, dst_ip, dst_port, payload);
                    return true;
                }
            } else {
                let (pid, new_action) = Self::resolve_action(src_port, dst_ip, false);
                if new_action == entry.action {
                    entry.rule_ver.store(cur_ver, Ordering::Release);
                    if pid > 0 {
                        entry.owner_retries.store(0, Ordering::Release);
                    }
                    if is_quic_long && entry.action != RouteAction::Direct {
                        return false;
                    }
                    entry.touch_and_send(now_ms, dst_ip, dst_port, payload);
                    return true;
                }
                entry.close();
                resolved = Some((pid, new_action));
            }
        }

        let (pid, action) = resolved.unwrap_or_else(|| Self::resolve_action(src_port, dst_ip, false));
        if action == RouteAction::Drop {
            DROPPED_PKTS.fetch_add(1, Ordering::Relaxed);
            return true;
        }
        if is_quic_long && action != RouteAction::Direct {
            return false;
        }

        let non_global = ROUTER
            .get()
            .is_some_and(|r| r.get_mode() != crate::router::SplitMode::Global);
        let initial_retries = if pid == 0 && non_global { 3 } else { 0 };

        let cfg = live_config();
        let (socks_addr, phys_if, lan_ip, tun_ip) = (
            cfg.socks_addr(),
            cfg.phys_if_index(),
            cfg.phys_lan_ip(),
            cfg.tun_ip(),
        );

        let direct = if action == RouteAction::Direct {
            let _guard = self.handle.enter();
            DirectUdpSession::new(phys_if, lan_ip).ok().map(Arc::new)
        } else {
            None
        };

        let (tx, rx) = mpsc::channel::<([u8; 4], u16, Vec<u8>)>(1024);
        let entry = Arc::new(UdpNatEntry {
            sender: tx,
            direct,
            proxy: OnceLock::new(),
            last_dst: AtomicU64::new(pack_udp_dst(dst_ip, dst_port)),
            last_active: AtomicI64::new(now_ms),
            closed: Arc::new(AtomicBool::new(false)),
            closed_event: Notify::new(),
            direct_pending: AtomicUsize::new(0),
            is_dns,
            action,
            rule_ver: AtomicU32::new(cur_ver),
            owner_retries: AtomicU8::new(initial_retries),
            last_owner_check_ms: AtomicI64::new(now_ms),
        });

        if let Ok(mut g) = self.sessions.write() {
            if g.len() >= 512 {
                if let Some(p) = g.iter().min_by_key(|(_, e)| e.last_active.load(Ordering::Relaxed)).map(|(&p, _)| p) {
                    if let Some(old) = g.remove(&p) {
                        old.close();
                    }
                }
            }
            g.insert(src_port, entry.clone());
            ACTIVE_UDP.store(g.len() as u32, Ordering::Release);
        }

        entry.send_outbound(dst_ip, dst_port, payload);
        spawn_udp_session_worker(
            &self.handle,
            entry,
            rx,
            UdpWorkerCtx {
                socks_addr,
                phys_if,
                lan_ip,
                tun_ip,
                src_port,
                session_pkt: session_pkt.clone(),
                start_time: self.start_time,
            },
        );
        true
    }
}
