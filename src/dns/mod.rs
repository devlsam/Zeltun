mod cache;
pub mod format;
mod upstream;

#[cfg(test)]
mod tests;

pub use format::*;

use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;

use cache::{patch_txid, DnsCacheStore, InflightSlot};
#[cfg(test)]
use upstream::query_dns_direct_udp_ep;
use upstream::{resolve_direct_udp, resolve_upstream};

use crate::config::live_config;
use crate::driver::WintunSession;
use crate::ffi::TX_BYTES;
use crate::packet::build_udp_packet;

#[derive(Clone)]
pub struct DnsResolver {
    pub socks_addr: SocketAddr,
    pub phys_if_index: u32,
    pub lan_ip: [u8; 4],
    pub use_live: bool,
    handle: tokio::runtime::Handle,
    store: DnsCacheStore,
}

impl DnsResolver {
    #[cfg(test)]
    pub fn new(
        socks_addr: SocketAddr,
        phys_if_index: u32,
        lan_ip: [u8; 4],
        handle: tokio::runtime::Handle,
    ) -> Self {
        Self {
            socks_addr,
            phys_if_index,
            lan_ip,
            use_live: false,
            handle,
            store: DnsCacheStore::new(0),
        }
    }

    pub fn new_live(handle: tokio::runtime::Handle) -> Self {
        let cfg = live_config();
        Self {
            socks_addr: cfg.socks_addr(),
            phys_if_index: cfg.phys_if_index(),
            lan_ip: cfg.phys_lan_ip(),
            use_live: true,
            handle,
            store: DnsCacheStore::new(cfg.dns_epoch()),
        }
    }

    fn effective_endpoints(&self) -> DnsEndpoints {
        if self.use_live {
            let cfg = live_config();
            DnsEndpoints {
                socks_addr: cfg.socks_addr(),
                phys_if: cfg.phys_if_index(),
                lan_ip: cfg.phys_lan_ip(),
                primary_dns: cfg.primary_dns(),
                secondary_dns: cfg.secondary_dns(),
                epoch: cfg.dns_epoch(),
            }
        } else {
            DnsEndpoints {
                socks_addr: self.socks_addr,
                phys_if: self.phys_if_index,
                lan_ip: self.lan_ip,
                primary_dns: [1, 1, 1, 1],
                secondary_dns: Some([8, 8, 8, 8]),
                epoch: 0,
            }
        }
    }

    /// Resolves a DNS query with AAAA suppression, caching, in-flight deduplication, and upstream fallback.
    #[cfg(test)]
    pub async fn resolve(&self, query: &[u8]) -> Option<Vec<u8>> {
        self.resolve_routed(query, false).await
    }

    /// Resolves a DNS query isolated by route tag (`force_direct` skips SOCKS5 and uses physical UDP DNS).
    pub async fn resolve_routed(&self, query: &[u8], force_direct: bool) -> Option<Vec<u8>> {
        if query.len() < 12 { return None; }
        if (!self.use_live || live_config().ipv6_block()) && is_aaaa_query(query) {
            if let Some(nodata) = make_dns_nodata_response(query) {
                return Some(nodata);
            }
        }

        let ep = self.effective_endpoints();
        let (socks_addr, phys_if, lan_ip, p_dns, s_dns_opt, cur_epoch) = (
            ep.socks_addr,
            ep.phys_if,
            ep.lan_ip,
            ep.primary_dns,
            ep.secondary_dns,
            ep.epoch,
        );
        let mut q_key = Vec::with_capacity(query.len().saturating_sub(1));
        q_key.push(u8::from(force_direct));
        q_key.extend_from_slice(&query[2..]);
        if let Some(hit) = self.store.lookup(&q_key, cur_epoch, query) {
            return Some(hit);
        }

        let guard = match self.store.acquire_inflight(cur_epoch, &q_key) {
            InflightSlot::Waiter(mut rx) => {
                if let Ok(shared) = rx.wait_for(|v| v.is_some()).await {
                    if let Some(pkt) = shared.clone() {
                        return Some(patch_txid(pkt, query));
                    }
                }
                if let Some(hit) = self.store.lookup(&q_key, cur_epoch, query) {
                    return Some(hit);
                }
                None
            }
            InflightSlot::Leader(g) => Some(g),
        };

        let upstream = if force_direct {
            match resolve_direct_udp(phys_if, lan_ip, p_dns, s_dns_opt, query).await {
                Some(resp) if !has_poisoned_dns_a_record_for_resolver(&resp, p_dns) => Some(resp),
                _ => resolve_upstream(socks_addr, phys_if, lan_ip, p_dns, s_dns_opt, query).await,
            }
        } else {
            resolve_upstream(socks_addr, phys_if, lan_ip, p_dns, s_dns_opt, query).await
        };
        let resp = upstream.or_else(|| make_dns_servfail_response(query));
        if let Some(r) = &resp {
            self.store.store(q_key, cur_epoch, r);
        }
        if let Some(g) = guard {
            let _ = g.tx.send(resp.clone());
        }
        resp
    }

    #[cfg(test)]
    pub async fn query_dns_direct_udp_port(&self, dns_server: [u8; 4], port: u16, query: &[u8]) -> Option<Vec<u8>> {
        query_dns_direct_udp_ep(self.phys_if_index, self.lan_ip, dns_server, port, query).await
    }

    pub fn handle_and_respond_routed(
        &self,
        session_pkt: &Arc<WintunSession>,
        src: ([u8; 4], u16),
        dst: ([u8; 4], u16),
        query: &[u8],
        force_direct: bool,
    ) {
        self.handle_and_respond_auto(session_pkt, src, dst, query, move || force_direct);
    }

    pub fn handle_and_respond_auto<F>(
        &self,
        session_pkt: &Arc<WintunSession>,
        src: ([u8; 4], u16),
        dst: ([u8; 4], u16),
        query: &[u8],
        resolve_direct: F,
    ) where
        F: FnOnce() -> bool + Send + 'static,
    {
        let resolver = self.clone();
        let session = session_pkt.clone();
        let query_owned = query.to_vec();
        let (src_ip, src_port) = src;
        let (dst_ip, dst_port) = dst;

        self.handle.spawn(async move {
            let force_direct = resolve_direct();
            if let Some(resp) = resolver.resolve_routed(&query_owned, force_direct).await {
                // Restore src_ip to orig_dst_ip so Windows accepts the DNS response
                let raw_pkt = build_udp_packet(dst_ip, src_ip, dst_port, src_port, &resp);
                if session.inject_packet(&raw_pkt) {
                    TX_BYTES.fetch_add(raw_pkt.len() as u64, Ordering::Relaxed);
                }
            }
        });
    }
}

struct DnsEndpoints {
    socks_addr: SocketAddr,
    phys_if: u32,
    lan_ip: [u8; 4],
    primary_dns: [u8; 4],
    secondary_dns: Option<[u8; 4]>,
    epoch: u64,
}
