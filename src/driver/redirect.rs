use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};

use crate::config::{live_config, push_log, LOG_INFO, LOG_WARN, OPTIONS, OPT_SNI_SNIFF, OPT_TRACE_TCP_ROUTES};
use crate::ffi::{ACTIVE_CONNS, DIRECT_BYTES, DROPPED_PKTS, PROXY_BYTES, ROUTER};
use crate::packet::SESSIONS;
use crate::proc::{NAME_MAX_LEN, RESOLVER, TCP_OWNER_RETRY_DELAY};
use crate::relay::{dial_direct_tcp, dial_socks5_tcp, dial_socks5_tcp_domain, parse_tls_sni, relay_tcp_counted};
use crate::router::{RouteAction, SplitMode};

struct TcpRoute {
    action: RouteAction,
    reason: &'static str,
    effective_mode: SplitMode,
    native_exclude: bool,
    owner: Option<(u32, [u8; NAME_MAX_LEN], usize)>,
}

impl std::fmt::Display for TcpRoute {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (pid, name) = self.owner.as_ref().map_or((0, &[][..]), |(pid, name, len)| {
            (*pid, &name[..*len])
        });
        let process = if name.is_empty() { "unknown".into() } else { String::from_utf8_lossy(name) };
        write!(
            out, "route={:?} reason={} effective_mode={:?} native_exclude={} pid={pid} process={process}",
            self.action, self.reason, self.effective_mode, self.native_exclude,
        )
    }
}

async fn resolve_tcp_action(src_port: u16, dest: SocketAddrV4) -> TcpRoute {
    let Some(router) = ROUTER.get() else {
        return TcpRoute {
            action: RouteAction::Proxy,
            reason: "router-uninitialized",
            effective_mode: SplitMode::Global,
            native_exclude: false,
            owner: None,
        };
    };
    let dst_ip = dest.ip().octets();
    let mode = router.get_mode();
    let bypassed = router.is_bypassed_ip(dst_ip);
    let owner = if bypassed {
        None
    } else {
        match RESOLVER.resolve_process_by_port_once(src_port) {
            Some(hit) => Some(hit),
            None if mode != SplitMode::Global => {
                tokio::time::sleep(TCP_OWNER_RETRY_DELAY).await;
                RESOLVER.retry_tcp_owner(src_port)
            }
            None => None,
        }
    };
    let (action, reason) = if bypassed {
        (RouteAction::Direct, "bypass-ip")
    } else {
        let (pid, name) = owner.as_ref().map_or((0, &[][..]), |(pid, name, len)| {
            (*pid, &name[..*len])
        });
        router.decide_with_reason(pid, name, dst_ip)
    };
    TcpRoute {
        action, reason, owner,
        effective_mode: router.get_mode(),
        native_exclude: router.native_exclusions(),
    }
}

#[inline(never)]
async fn peek_sni_domain(client_conn: &TcpStream) -> Option<String> {
    let mut peek_buf = Box::new([0u8; 2048]);
    let peek_res = tokio::time::timeout(
        Duration::from_millis(15),
        client_conn.peek(&mut peek_buf[..]),
    )
    .await;
    if let Ok(Ok(n)) = peek_res {
        if let Some(domain) = parse_tls_sni(&peek_buf[..n]) {
            return Some(domain.to_string());
        }
    }
    None
}

pub fn start_tcp_redirect_router_live(listener: TcpListener, running: Arc<AtomicBool>) {
    start_tcp_redirect_router_inner(listener, running, true, "127.0.0.1:10808".to_string(), 0, [0; 4]);
}

#[cfg(test)]
pub fn start_tcp_redirect_router(
    listener: TcpListener,
    running: Arc<AtomicBool>,
    socks_target: String,
    phys_idx: u32,
    phys_lan_ip: [u8; 4],
) {
    start_tcp_redirect_router_inner(listener, running, false, socks_target, phys_idx, phys_lan_ip);
}

const MAX_ACTIVE_TCP_CONNS: usize = 2048;

fn start_tcp_redirect_router_inner(
    listener: TcpListener,
    running: Arc<AtomicBool>,
    use_live: bool,
    socks_target: String,
    fixed_idx: u32,
    fixed_lan_ip: [u8; 4],
) {
    let fixed_socks: SocketAddr = socks_target.parse().unwrap_or_else(|_| "127.0.0.1:10808".parse().unwrap());
    let limiter = Arc::new(tokio::sync::Semaphore::new(MAX_ACTIVE_TCP_CONNS));
    tokio::spawn(async move {
        while running.load(Ordering::Acquire) {
            let (client_conn, client_addr) = match listener.accept().await {
                Ok(accepted) => accepted,
                Err(error) => {
                    if !running.load(Ordering::Acquire) {
                        break;
                    }
                    push_log(LOG_WARN, format!("TCP redirect accept error: {error}"));
                    tokio::time::sleep(Duration::from_millis(25)).await;
                    continue;
                }
            };
            let Ok(permit) = limiter.clone().try_acquire_owned() else {
                DROPPED_PKTS.fetch_add(1, Ordering::Relaxed);
                if OPTIONS.is_enabled(OPT_TRACE_TCP_ROUTES) {
                    push_log(LOG_WARN, "TCP redirect concurrency limit reached; dropping connection");
                }
                continue;
            };
            let src_port = client_addr.port();
            tokio::spawn(async move {
                let _permit = permit;
                ACTIVE_CONNS.fetch_add(1, Ordering::Relaxed);
                let (session_info, expected_raw) = SESSIONS.load_raw(src_port);
                if let Some((dst_ip, dst_port)) = session_info {
                    let dest = SocketAddrV4::new(Ipv4Addr::from(dst_ip), dst_port);
                    let mut route = resolve_tcp_action(src_port, dest).await;
                    let action = route.action;
                    if OPTIONS.is_enabled(OPT_TRACE_TCP_ROUTES) {
                        push_log(LOG_INFO, format!("TCP src_port={src_port} dst={dest} {route}"));
                    }

                    let (parsed_socks, phys_idx, phys_lan_ip) = if use_live {
                        let cfg = live_config();
                        (cfg.socks_addr(), cfg.phys_if_index(), cfg.phys_lan_ip())
                    } else {
                        (fixed_socks, fixed_idx, fixed_lan_ip)
                    };

                    let dial = match action {
                        RouteAction::Proxy => {
                            let detected_domain = if dst_port == 443 && OPTIONS.is_enabled(OPT_SNI_SNIFF) {
                                peek_sni_domain(&client_conn).await
                            } else {
                                None
                            };

                            let upstream = if let Some(domain) = detected_domain {
                                dial_socks5_tcp_domain(parsed_socks, &domain, dst_port, phys_idx, phys_lan_ip).await
                            } else {
                                dial_socks5_tcp(parsed_socks, dst_ip, dst_port, phys_idx, phys_lan_ip).await
                            };
                            Some((upstream, &PROXY_BYTES))
                        }
                        RouteAction::Direct => {
                            Some((dial_direct_tcp(dest.into(), phys_idx, phys_lan_ip).await, &DIRECT_BYTES))
                        }
                        RouteAction::Drop => {
                            DROPPED_PKTS.fetch_add(1, Ordering::Relaxed);
                            None
                        }
                    };
                    if let Some((upstream, counter)) = dial {
                        match upstream {
                            Ok(upstream) => {
                                let trace = OPTIONS.is_enabled(OPT_TRACE_TCP_ROUTES);
                                if trace && action == RouteAction::Direct {
                                    if let Ok(local) = upstream.local_addr() {
                                        push_log(LOG_INFO, format!("TCP src_port={src_port} route=Direct connected if_index={phys_idx} local={local}"));
                                    }
                                }
                                if let Err(error) = relay_tcp_counted(client_conn, upstream, counter).await {
                                    if trace {
                                        push_log(LOG_WARN, format!("TCP src_port={src_port} route={action:?} relay failed: {error}"));
                                    }
                                }
                            }
                            Err(error) => {
                                DROPPED_PKTS.fetch_add(1, Ordering::Relaxed);
                                let trace = OPTIONS.is_enabled(OPT_TRACE_TCP_ROUTES);
                                let is_expected_direct_remote_err = action == RouteAction::Direct
                                    && matches!(
                                        error.kind(),
                                        std::io::ErrorKind::TimedOut | std::io::ErrorKind::ConnectionRefused
                                    );
                                if trace || !is_expected_direct_remote_err {
                                    if route.reason == "bypass-ip" && route.owner.is_none() {
                                        route.owner = RESOLVER.resolve_process_by_port_once(src_port);
                                    }
                                    push_log(LOG_WARN, format!("TCP src_port={src_port} dst={dest} {route} dial failed on if_index={phys_idx}: {error}"));
                                }
                            }
                        }
                    }
                } else {
                    DROPPED_PKTS.fetch_add(1, Ordering::Relaxed);
                    if OPTIONS.is_enabled(OPT_TRACE_TCP_ROUTES) {
                        push_log(LOG_WARN, format!("TCP src_port={src_port} has no redirect mapping"));
                    }
                }
                ACTIVE_CONNS.fetch_sub(1, Ordering::Relaxed);
                if expected_raw != 0 {
                    tokio::spawn(async move {
                        tokio::time::sleep(Duration::from_millis(200)).await;
                        SESSIONS.compare_and_clear(src_port, expected_raw);
                    });
                }
            });
        }
    });
}

