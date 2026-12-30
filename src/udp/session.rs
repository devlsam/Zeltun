use std::io::ErrorKind;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU32, AtomicU64, AtomicU8, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock, Weak};
use std::time::Instant;
use tokio::sync::{mpsc, Notify};

use crate::config::{OPTIONS, OPT_STRICT_ANTI_LEAK};
use crate::driver::WintunSession;
use crate::ffi::{DIRECT_BYTES, DROPPED_PKTS, PROXY_BYTES, TX_BYTES};
use crate::packet::{build_udp_packet, build_udp_packet_into};
use crate::router::RouteAction;
use super::direct::DirectUdpSession;
use super::socks5::Socks5UdpClient;

#[inline(always)]
pub(super) fn elapsed_ms(start: Instant) -> i64 {
    (start.elapsed().as_millis() & 0x7fffffffffffffff) as i64
}

pub struct UdpNatEntry {
    pub sender: mpsc::Sender<([u8; 4], u16, Vec<u8>)>,
    pub direct: Option<Arc<DirectUdpSession>>,
    // The worker owns the sockets; the fast send path borrows them as needed.
    pub proxy: OnceLock<Weak<Socks5UdpClient>>,
    pub last_dst: AtomicU64,
    pub last_active: AtomicI64,
    pub closed: Arc<AtomicBool>,
    pub(super) closed_event: Notify,
    pub(super) direct_pending: AtomicUsize,
    pub is_dns: bool,
    pub action: RouteAction,
    pub rule_ver: AtomicU32,
    pub(crate) owner_retries: AtomicU8,
    pub(crate) last_owner_check_ms: AtomicI64,
}

#[inline(always)]
fn record_udp_bytes(action: RouteAction, bytes: usize) {
    let n = bytes as u64;
    if action == RouteAction::Direct { DIRECT_BYTES.fetch_add(n, Ordering::Relaxed); } else { PROXY_BYTES.fetch_add(n, Ordering::Relaxed); }
}

impl UdpNatEntry {
    pub(super) fn close(&self) {
        if !self.closed.swap(true, Ordering::AcqRel) {
            self.closed_event.notify_one();
        }
    }

    #[inline]
    pub fn touch_and_send(&self, now_ms: i64, dst_ip: [u8; 4], dst_port: u16, payload: &[u8]) {
        self.last_active.store(now_ms, Ordering::Relaxed);
        self.send_outbound(dst_ip, dst_port, payload);
    }

    #[inline]
    pub fn send_outbound(&self, dst_ip: [u8; 4], dst_port: u16, payload: &[u8]) {
        if self.closed.load(Ordering::Acquire) {
            DROPPED_PKTS.fetch_add(1, Ordering::Relaxed);
            return;
        }
        self.last_dst.store(pack_udp_dst(dst_ip, dst_port), Ordering::Relaxed);
        if self.action == RouteAction::Direct {
            self.send_direct(dst_ip, dst_port, payload);
        } else if self.proxy.get().and_then(Weak::upgrade)
            .is_some_and(|p| p.try_send_packet(dst_ip, dst_port, payload).is_ok())
        {
            record_udp_bytes(self.action, payload.len());
        } else {
            match self.sender.try_reserve() {
                Ok(permit) => permit.send((dst_ip, dst_port, payload.to_vec())),
                Err(_) => {
                    DROPPED_PKTS.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    }

    fn send_direct(&self, dst_ip: [u8; 4], dst_port: u16, payload: &[u8]) {
        // The Wintun worker is the producer. Keep the queue in control until
        // its consumer has finished sending every earlier datagram.
        if self.direct_pending.load(Ordering::Acquire) == 0 {
            if let Some(socket) = self.direct.as_ref() {
                match socket.try_send_packet(dst_ip, dst_port, payload) {
                    Ok(_) => {
                        record_udp_bytes(RouteAction::Direct, payload.len());
                        return;
                    }
                    Err(error) if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => {}
                    Err(_) => {
                        DROPPED_PKTS.fetch_add(1, Ordering::Relaxed);
                        return;
                    }
                }
            }
        }

        match self.sender.try_reserve() {
            Ok(permit) => {
                self.direct_pending.fetch_add(1, Ordering::AcqRel);
                permit.send((dst_ip, dst_port, payload.to_vec()));
            }
            Err(_) => {
                DROPPED_PKTS.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

#[inline(always)]
pub(crate) fn pack_udp_dst(ip: [u8; 4], port: u16) -> u64 {
    (u32::from_le_bytes(ip) as u64) | ((port as u64) << 32)
}

#[inline(always)]
pub(crate) fn unpack_udp_dst(val: u64) -> ([u8; 4], u16) {
    ((val as u32).to_le_bytes(), (val >> 32) as u16)
}

pub struct UdpWorkerCtx {
    pub socks_addr: SocketAddr,
    pub phys_if: u32,
    pub lan_ip: [u8; 4],
    pub tun_ip: [u8; 4],
    pub src_port: u16,
    pub session_pkt: Arc<WintunSession>,
    pub start_time: Instant,
}

#[inline]
fn inject_udp_reply(
    ctx: &UdpWorkerCtx,
    entry: &UdpNatEntry,
    mut r_ip: [u8; 4],
    mut r_port: u16,
    payload: &[u8],
) {
    entry.last_active.store(elapsed_ms(ctx.start_time), Ordering::Relaxed);
    if r_ip == [0, 0, 0, 0] || r_port == 0 {
        let (fb_ip, fb_port) = unpack_udp_dst(entry.last_dst.load(Ordering::Relaxed));
        if r_ip == [0, 0, 0, 0] { r_ip = fb_ip; }
        if r_port == 0 { r_port = fb_port; }
    }
    let mut pkt_buf = [0u8; 4096];
    let pkt_len = build_udp_packet_into(r_ip, ctx.tun_ip, r_port, ctx.src_port, payload, &mut pkt_buf);
    let ok = if pkt_len > 0 {
        ctx.session_pkt.inject_packet(&pkt_buf[..pkt_len]).then(|| TX_BYTES.fetch_add(pkt_len as u64, Ordering::Relaxed)).is_some()
    } else {
        let resp = build_udp_packet(r_ip, ctx.tun_ip, r_port, ctx.src_port, payload);
        ctx.session_pkt.inject_packet(&resp).then(|| TX_BYTES.fetch_add(resp.len() as u64, Ordering::Relaxed)).is_some()
    };
    if ok {
        record_udp_bytes(entry.action, payload.len());
    } else {
        DROPPED_PKTS.fetch_add(1, Ordering::Relaxed);
    }
}

pub fn spawn_udp_session_worker(
    handle: &tokio::runtime::Handle,
    entry: Arc<UdpNatEntry>,
    mut rx: mpsc::Receiver<([u8; 4], u16, Vec<u8>)>,
    ctx: UdpWorkerCtx,
) {
    handle.spawn(async move {
        let run = async {
            match entry.action {
                RouteAction::Direct => {
                    run_direct_udp_worker(&entry, rx, &ctx).await;
                }
                RouteAction::Proxy => match Socks5UdpClient::connect(ctx.socks_addr, ctx.phys_if, ctx.lan_ip).await {
                    Ok(proxy) => {
                        let proxy = Arc::new(proxy);
                        while let Ok((d_ip, d_port, data)) = rx.try_recv() {
                            if entry.closed.load(Ordering::Acquire) { break; }
                            match proxy.send_packet(d_ip, d_port, &data).await {
                                Ok(()) => record_udp_bytes(entry.action, data.len()),
                                Err(_) => { DROPPED_PKTS.fetch_add(1, Ordering::Relaxed); }
                            }
                        }
                        let _ = entry.proxy.set(Arc::downgrade(&proxy));

                        let sending = async {
                            while let Some((d_ip, d_port, data)) = rx.recv().await {
                                if entry.closed.load(Ordering::Acquire) { break; }
                                match proxy.send_packet(d_ip, d_port, &data).await {
                                    Ok(()) => record_udp_bytes(entry.action, data.len()),
                                    Err(_) => { DROPPED_PKTS.fetch_add(1, Ordering::Relaxed); }
                                }
                            }
                        };

                        let receiving = async {
                            let mut buf = [0u8; 4096];
                            while !entry.closed.load(Ordering::Acquire) {
                                match proxy.recv_packet(&mut buf).await {
                                    Ok((n, r_ip, r_port)) => {
                                        inject_udp_reply(&ctx, &entry, r_ip, r_port, &buf[..n]);
                                    }
                                    Err(_) => break,
                                }
                            }
                        };
                        tokio::select! {
                            _ = sending => {}
                            _ = receiving => {}
                            _ = proxy.wait_tcp_closed() => {}
                        }
                    }
                    Err(e) => {
                        crate::config::push_log(crate::config::LOG_WARN, format!("SOCKS5 UDP Associate failed: {}", e));
                        if entry.is_dns && !OPTIONS.is_enabled(OPT_STRICT_ANTI_LEAK) {
                            run_direct_udp_worker(&entry, rx, &ctx).await;
                        } else {
                            DROPPED_PKTS.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                },
                RouteAction::Drop => {}
            }
        };
        tokio::select! {
            biased;
            _ = entry.closed_event.notified() => {}
            _ = run => {}
        }

        entry.close();
    });
}

async fn run_direct_udp_worker(
    entry: &UdpNatEntry,
    mut rx: mpsc::Receiver<([u8; 4], u16, Vec<u8>)>,
    ctx: &UdpWorkerCtx,
) {
    let direct = match entry.direct {
        Some(ref d) => d.clone(),
        None => match DirectUdpSession::new(ctx.phys_if, ctx.lan_ip) {
            Ok(d) => Arc::new(d),
            Err(error) => {
                DROPPED_PKTS.fetch_add(1, Ordering::Relaxed);
                crate::config::push_log(
                    crate::config::LOG_WARN,
                    format!("UDP src_port={} direct socket failed on if_index={}: {error}", ctx.src_port, ctx.phys_if),
                );
                entry.close();
                return;
            }
        },
    };

    let sending = async {
        while let Some((d_ip, d_port, data)) = rx.recv().await {
            if entry.closed.load(Ordering::Acquire) { break; }
            let result = direct.send_packet(d_ip, d_port, &data).await;
            if entry.action == RouteAction::Direct {
                entry.direct_pending.fetch_sub(1, Ordering::AcqRel);
            }
            match result {
                Ok(()) => record_udp_bytes(entry.action, data.len()),
                Err(_) => { DROPPED_PKTS.fetch_add(1, Ordering::Relaxed); }
            }
        }
    };

    let receiving = async {
        let mut buf = [0u8; 4096];
        while !entry.closed.load(Ordering::Acquire) {
            match direct.recv_packet(&mut buf).await {
                Ok((n, r_ip, r_port)) if !entry.closed.load(Ordering::Acquire) => {
                    inject_udp_reply(ctx, entry, r_ip, r_port, &buf[..n]);
                }
                _ => break,
            }
        }
    };
    tokio::select! {
        _ = sending => {}
        _ = receiving => {}
    }
}
