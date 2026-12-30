use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::runtime::{Handle, Runtime};

use super::adapter::*;
use super::lifecycle::*;
use super::redirect::start_tcp_redirect_router_live;
use super::routes::*;
use super::session::{WintunAdapter, WintunSession};
use super::worker::start_packet_worker;
use crate::config::{fmt_ipv4, live_config, push_log, set_last_error, LOG_INFO, LOG_WARN};
use crate::dns::DnsResolver;
use crate::ffi::{ENGINE, ROUTER, RUNNING};
use crate::ghost_lane::{ExecutablePaths, GhostLaneDriver};
use crate::router::{SplitMode, SplitRouter, UserspaceRules};
use crate::udp::UdpManager;

pub struct TunnelEngine {
    pub adapter_name: String,
    pub tun_ip: [u8; 4],
    pub tun_gw: [u8; 4],
    pub socks_addr: String,
    pub phys_if_index: u32,
    pub phys_gateway: String,
    pub phys_lan_ip: [u8; 4],
    pub ring_capacity: u32,
    pub running: Arc<AtomicBool>,
    adapter: Option<WintunAdapter>,
    session: Option<Arc<WintunSession>>,
    packet_worker: Option<std::thread::JoinHandle<()>>,
    worker_runtime: Option<Runtime>,
    bypassed_routes: Arc<Mutex<Vec<[u8; 4]>>>,
    udp_manager: Option<Arc<UdpManager>>,
    ghost_lane: Option<GhostLaneDriver>,
}

impl TunnelEngine {
    pub fn new(socks_addr: &str, phys_if_index: u32, ring_capacity: u32) -> Self {
        let cfg = live_config();
        if let Ok(parsed) = socks_addr.parse() {
            cfg.set_socks_addr(parsed);
        }
        Self {
            adapter_name: cfg.adapter_name(),
            tun_ip: cfg.tun_ip(),
            tun_gw: cfg.tun_gw(),
            socks_addr: cfg.socks_addr().to_string(),
            phys_if_index: if phys_if_index > 0 { phys_if_index } else { cfg.phys_if_index() },
            phys_gateway: cfg.phys_gateway(),
            phys_lan_ip: cfg.phys_lan_ip(),
            ring_capacity: if ring_capacity == 0 { 0x400000 } else { ring_capacity.clamp(0x100000, 0x2000000) },
            running: Arc::new(AtomicBool::new(false)),
            adapter: None,
            session: None,
            packet_worker: None,
            worker_runtime: None,
            bypassed_routes: Arc::new(Mutex::new(Vec::new())),
            udp_manager: None,
            ghost_lane: None,
        }
    }

    pub(crate) fn with_ghost_lane(mut self, split: Option<GhostLaneDriver>) -> Self {
        self.ghost_lane = split;
        self
    }

    pub(crate) fn start_with_rules(
        &mut self,
        initial_rules: Option<(SplitMode, &str)>,
        hybrid_rules: Option<(UserspaceRules, bool)>,
    ) -> Result<(), String> {
        if self.running.swap(true, Ordering::SeqCst) {
            return Ok(());
        }

        let cfg = live_config();
        self.udp_manager.take();
        let gw_str = fmt_ipv4(self.tun_gw);
        cleanup_stale_tun_state_fast(&gw_str);
        flush_dns_cache();

        if let Some(r) = ROUTER.get() {
            r.set_tun_endpoints(self.tun_ip, self.tun_gw);
            r.clear_bypassed_ips();
            r.set_proxy_pid(0);
        }

        let fw_adapter = self.adapter_name.clone();
        let fw_ip = self.tun_ip;
        let mut fw_task = ThreadJoinGuard::spawn(move || ensure_adapter_firewall_rule(&fw_adapter, fw_ip));

        push_log(LOG_INFO, format!("Opening Wintun adapter '{}' ({})", self.adapter_name, fmt_ipv4(self.tun_ip)));
        let adapter = WintunAdapter::create_or_open(&self.adapter_name, "Byp").map_err(|e| {
            self.running.store(false, Ordering::Release);
            set_last_error(e)
        })?;
        let tun_if_index = adapter.if_index();
        let session = Arc::new(adapter.start_session(self.ring_capacity).map_err(|error| {
            self.running.store(false, Ordering::Release);
            set_last_error(error)
        })?);

        if self.phys_if_index == 0 || is_virtual_adapter(self.phys_if_index) || self.phys_lan_ip == [0, 0, 0, 0] || self.phys_gateway.is_empty() {
            let phy = detect_physical_adapter();
            if self.phys_if_index == 0 || is_virtual_adapter(self.phys_if_index) {
                self.phys_if_index = phy.if_index;
                self.phys_gateway = phy.gateway.clone();
            } else if self.phys_gateway.is_empty() {
                self.phys_gateway = find_gateway_by_interface(self.phys_if_index)
                    .or_else(|| (self.phys_if_index == phy.if_index).then(|| phy.gateway.clone()))
                    .unwrap_or_default();
            }
            if self.phys_lan_ip == [0, 0, 0, 0] {
                self.phys_lan_ip = if self.phys_if_index == phy.if_index { phy.lan_ip } else { find_ip_by_interface(self.phys_if_index).unwrap_or(phy.lan_ip) };
            }
        }
        cfg.set_physical_if(self.phys_if_index, Some(&self.phys_gateway), Some(self.phys_lan_ip));
        if self.phys_if_index == 0 {
            push_log(LOG_WARN, "No physical IPv4 adapter detected; direct outbound traffic may fail");
        }

        setup_adapter_interface(&self.adapter_name, tun_if_index, self.tun_ip, cfg.mtu());

        let tun_bind = format!("{}:0", fmt_ipv4(self.tun_ip));
        let mut std_listener = None;
        for _ in 0..20 {
            if let Ok(l) = std::net::TcpListener::bind(&tun_bind) { std_listener = Some(l); break; }
            std::thread::sleep(Duration::from_millis(25));
        }
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4).enable_all().build()
            .map_err(|error| {
                cleanup_stale_tun_state(&self.adapter_name, &gw_str);
                self.running.store(false, Ordering::Release);
                format!("Start tunnel workers: {error}")
            })?;
        let listener = (|| {
            let _guard = rt.enter();
            let listener = match std_listener {
                Some(listener) => listener,
                None => std::net::TcpListener::bind("0.0.0.0:0")?,
            };
            listener.set_nonblocking(true)?;
            let port = listener.local_addr()?.port();
            Ok::<_, std::io::Error>((TcpListener::from_std(listener)?, port))
        })();
        let (listener, listen_port) = match listener {
            Ok(listener) => listener,
            Err(error) => {
                shutdown_workers(rt);
                cleanup_stale_tun_state(&self.adapter_name, &gw_str);
                self.running.store(false, Ordering::Release);
                return Err(format!("Redirect listener setup failed: {error}"));
            }
        };

        if let Some(split) = self.ghost_lane.as_mut() {
            let result = if find_interface_by_ip(self.phys_lan_ip) != Some(self.phys_if_index)
                || self.phys_if_index == 0 || self.phys_if_index == tun_if_index
                || is_virtual_adapter(self.phys_if_index)
                || find_interface_by_ip(self.tun_ip) != Some(tun_if_index)
            {
                Err("Ghost Lane Exclude needs IPv4 addresses assigned to the physical and Wintun adapters".into())
            } else {
                split.engage(self.tun_ip, self.phys_lan_ip)
            };
            if let Err(error) = result {
                drop(listener);
                shutdown_workers(rt);
                self.ghost_lane.take();
                cleanup_stale_tun_state(&self.adapter_name, &gw_str);
                self.running.store(false, Ordering::Release);
                return Err(error);
            }
        }
        if let Some((userspace, native)) = hybrid_rules {
            if let Some(router) = ROUTER.get() {
                router.replace_app_policy(userspace, native, false, || Ok(()))?;
            }
        } else if let Some((mode, apps)) = initial_rules {
            if let Some(router) = ROUTER.get() {
                let native_exclude = self.ghost_lane.is_some() && mode == SplitMode::Exclude;
                let rules = UserspaceRules::from_csv(mode, if native_exclude { "" } else { apps });
                router.replace_app_policy(rules, native_exclude, native_exclude, || Ok(()))?;
                if native_exclude {
                    push_log(LOG_INFO, "Ghost Lane native Exclude active for IPv4");
                }
            }
        }
        if self.ghost_lane.is_some() {
            push_log(LOG_INFO, "Ghost Lane controller ready for live mode changes");
        }

        cfg.set_tun_if_index(tun_if_index);
        let init_socks_port = cfg.socks_addr().port();
        sync_bypass_routes(init_socks_port, &self.phys_gateway, self.phys_if_index, &self.bypassed_routes);

        let dns_resolver = Arc::new(DnsResolver::new_live(rt.handle().clone()));
        let udp_manager = Arc::new(UdpManager::new_live(rt.handle().clone()));
        self.udp_manager = Some(udp_manager.clone());
        crate::packet::SESSIONS.clear();

        self.packet_worker = Some(start_packet_worker(
            session.clone(), self.running.clone(), self.tun_ip, self.tun_gw,
            listen_port, dns_resolver, udp_manager,
        ));
        {
            let _guard = rt.enter();
            start_tcp_redirect_router_live(listener, self.running.clone());
        }

        self.session = Some(session);
        self.adapter = Some(adapter);
        self.worker_runtime = Some(rt);
        fw_task.join();
        if let Err(route_error) = try_install_two_halves_routes(tun_if_index, &gw_str) {
            return match self.try_stop() {
                Ok(()) => Err(route_error),
                Err(cleanup_error) => Err(format!("{route_error}. Cleanup failed: {cleanup_error}")),
            };
        }
        flush_dns_cache();

        let running_watcher = self.running.clone();
        let bypassed_routes_arc = self.bypassed_routes.clone();
        self.worker_runtime.as_ref().unwrap().spawn(async move {
            while running_watcher.load(Ordering::Acquire) {
                tokio::time::sleep(Duration::from_millis(2000)).await;
                if !running_watcher.load(Ordering::Acquire) {
                    break;
                }
                if let Ok(mut lock) = ENGINE.try_lock() {
                    if let Some(engine) = lock.as_mut().filter(|e| Arc::ptr_eq(&e.running, &running_watcher)) {
                        engine.poll_physical_interface();
                    }
                }
                let c = live_config();
                sync_bypass_routes_if_running(
                    c.socks_addr().port(), &c.phys_gateway(), c.phys_if_index(),
                    &bypassed_routes_arc, Some(&running_watcher),
                );
            }
        });

        push_log(LOG_INFO, format!("Zeltun active on '{}' (MTU={}, Ring={}MB)", self.adapter_name, cfg.mtu(), self.ring_capacity / (1024 * 1024)));
        Ok(())
    }

    pub(crate) fn try_update_physical_if(&mut self, if_idx: u32, gw: &str, lan_ip: [u8; 4]) -> Result<(), String> {
        let old_gw = self.phys_gateway.clone();
        let target_gw = if gw.is_empty() { old_gw.clone() } else { gw.to_string() };
        let target_idx = if if_idx > 0 { if_idx } else { self.phys_if_index };
        let target_ip = if lan_ip != [0; 4] {
            lan_ip
        } else if let Some(ip) = (target_idx > 0).then(|| find_ip_by_interface(target_idx)).flatten() {
            ip
        } else if self.ghost_lane.is_some() {
            return Err("The new physical adapter has no usable IPv4 address".into());
        } else {
            self.phys_lan_ip
        };
        if let Some(split) = self.ghost_lane.as_ref() {
            if target_idx == 0 || target_idx == live_config().tun_if_index() || is_virtual_adapter(target_idx)
                || find_interface_by_ip(target_ip) != Some(target_idx)
            {
                return Err("The requested IPv4 address does not belong to a physical adapter".into());
            }
            split.update_addresses(self.tun_ip, target_ip)?;
        }
        live_config().set_physical_if(target_idx, Some(&target_gw), Some(target_ip));
        self.phys_if_index = target_idx;
        self.phys_gateway = target_gw.clone();
        self.phys_lan_ip = target_ip;
        migrate_bypass_routes(&old_gw, &target_gw, target_idx, &self.bypassed_routes);
        if let Some(udp) = self.udp_manager.as_ref() {
            udp.reset_all_sessions();
        }
        Ok(())
    }

    fn poll_physical_interface(&mut self) {
        if self.phys_if_index > 0
            && !is_virtual_adapter(self.phys_if_index)
            && find_interface_by_ip(self.phys_lan_ip) == Some(self.phys_if_index)
        {
            return;
        }
        let result = match (self.phys_if_index > 0 && !is_virtual_adapter(self.phys_if_index))
            .then(|| find_ip_by_interface(self.phys_if_index))
            .flatten()
        {
            Some(ip) => self.try_update_physical_if(self.phys_if_index, "", ip),
            None => {
                let physical = detect_physical_adapter();
                if physical.if_index == 0 {
                    return;
                }
                self.try_update_physical_if(physical.if_index, &physical.gateway, physical.lan_ip)
            }
        };
        if let Err(error) = result {
            push_log(LOG_WARN, format!("Physical adapter refresh failed: {error}"));
        }
    }

    pub(crate) fn set_split_rules(&mut self, router: &SplitRouter, mode: SplitMode, apps: &str) -> Result<(), String> {
        if let Some(split) = self.ghost_lane.as_mut() {
            let native_only = mode == SplitMode::Exclude;
            let paths = if native_only {
                GhostLaneDriver::resolve_paths(apps)?
            } else {
                ExecutablePaths::default()
            };
            let rules = UserspaceRules::from_csv(mode, if native_only { "" } else { apps });
            return router.replace_app_policy(rules, native_only, native_only, || split.replace_paths(paths));
        }
        router.set_rules(mode, apps);
        Ok(())
    }

    pub(crate) fn has_ghost_lane(&self) -> bool {
        self.ghost_lane.is_some()
    }

    pub(crate) fn set_hybrid_rules(
        &mut self,
        router: &SplitRouter,
        userspace: UserspaceRules,
        paths: ExecutablePaths,
    ) -> Result<(), String> {
        router.replace_app_policy(userspace, !paths.is_empty(), false, || {
            if let Some(split) = self.ghost_lane.as_mut() {
                split.replace_paths(paths)?;
            }
            Ok(())
        })
    }

    pub fn add_bypass_ip_runtime(&self, ip: [u8; 4]) {
        if let Some(r) = ROUTER.get() {
            if r.add_bypassed_ip(ip) {
                let ip_s = fmt_ipv4(ip);
                let cfg = live_config();
                install_bypass_route(&ip_s, &cfg.phys_gateway(), cfg.phys_if_index());
                if let Ok(mut g) = self.bypassed_routes.lock() {
                    if !g.contains(&ip) { g.push(ip); }
                }
            }
        }
    }

    pub(crate) fn clear_bypass_routes(&self) {
        if let Ok(mut g) = self.bypassed_routes.lock() {
            for b_ip in g.drain(..) {
                remove_bypass_route(&fmt_ipv4(b_ip), &self.phys_gateway);
            }
        }
    }

    pub(crate) fn on_socks_changed(&self) {
        self.sync_bypass_routes_now();
        if let Some(udp) = self.udp_manager.as_ref() {
            udp.reset_all_sessions();
        }
    }

    pub(crate) fn sync_bypass_routes_now(&self) {
        let c = live_config();
        sync_bypass_routes_if_running(
            c.socks_addr().port(),
            &c.phys_gateway(),
            c.phys_if_index(),
            &self.bypassed_routes,
            Some(&self.running),
        );
    }

    pub fn refresh_dns(&self) { apply_adapter_dns_and_nrpt(&self.adapter_name); }

    pub fn refresh_ipv6(&self) {
        if live_config().ipv6_block() { install_ipv6_blackhole(); } else { remove_ipv6_blackhole(); }
    }

    pub(crate) fn try_stop(&mut self) -> Result<(), String> {
        if !self.running.swap(false, Ordering::SeqCst) { return Ok(()); }
        if let Some(worker) = self.packet_worker.take() {
            let _ = worker.join();
        }
        if let Some(runtime) = self.worker_runtime.take() {
            shutdown_workers(runtime);
        }
        crate::ffi::ACTIVE_CONNS.store(0, Ordering::Release);
        crate::ffi::ACTIVE_UDP.store(0, Ordering::Release);
        self.udp_manager.take();
        let gw_str = fmt_ipv4(self.tun_gw);
        cleanup_stale_tun_state_fast(&gw_str);
        flush_dns_cache();
        let fw_adapter = self.adapter_name.clone();
        let mut fw_cleanup = ThreadJoinGuard::spawn(move || {
            if !fw_adapter.is_empty() {
                run_quiet("netsh", &["advfirewall", "firewall", "delete", "rule", &format!("name={}-IN", fw_adapter)]);
            }
            if !fw_adapter.eq_ignore_ascii_case("BYPTUN-CORE") {
                run_quiet("netsh", &["advfirewall", "firewall", "delete", "rule", "name=BYPTUN-CORE-IN"]);
            }
        });
        let native_result = self.ghost_lane.take().map_or(Ok(()), |mut split| {
            let result = split.shutdown();
            if let Some(router) = ROUTER.get() {
                router.set_native_exclusions(false);
            }
            result
        });
        if let Ok(mut g) = self.bypassed_routes.lock() {
            for b_ip in g.drain(..) { remove_bypass_route(&fmt_ipv4(b_ip), &self.phys_gateway); }
        }
        if let Some(router) = ROUTER.get() {
            router.clear_bypassed_ips();
            router.set_proxy_pid(0);
        }
        live_config().set_tun_if_index(0);
        if let Some(session) = self.session.take() {
            session.end_shared();
        }
        if let Some(mut ad) = self.adapter.take() { ad.close(); }
        fw_cleanup.join();
        RUNNING.store(false, Ordering::Release);
        push_log(LOG_INFO, "Zeltun tunnel engine stopped.");
        native_result
    }
}

impl Drop for TunnelEngine {
    fn drop(&mut self) {
        if let Err(error) = self.try_stop() {
            push_log(LOG_WARN, format!("Closing the tunnel failed: {error}"));
        }
    }
}

struct ThreadJoinGuard(Option<std::thread::JoinHandle<()>>);

impl ThreadJoinGuard {
    fn spawn(task: impl FnOnce() + Send + 'static) -> Self {
        Self(std::thread::spawn(task).into())
    }

    fn join(&mut self) {
        if let Some(handle) = self.0.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for ThreadJoinGuard {
    fn drop(&mut self) {
        self.join();
    }
}

fn shutdown_workers(runtime: Runtime) {
    let shutdown = move || runtime.shutdown_timeout(Duration::from_secs(3));
    if Handle::try_current().is_ok() {
        // Tokio cannot shut down a runtime from an async execution context.
        let _ = std::thread::spawn(shutdown).join();
    } else {
        shutdown();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::router::RouteAction;

    #[test]
    fn stopping_tunnel_runtime_releases_its_listener() {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1).enable_all().build().unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let listener = {
            let _guard = runtime.enter();
            TcpListener::from_std(listener).unwrap()
        };
        runtime.spawn(async move { let _ = listener.accept().await; });
        shutdown_workers(runtime);
        assert!(std::net::TcpListener::bind(address).is_ok());
    }

    #[test]
    fn ghost_lane_switches_between_native_exclude_and_userspace_modes() {
        let router = SplitRouter::new(SplitMode::Global, &[]);
        let dst = [8, 8, 8, 8];
        let paths = r"C:\Program Files\Discord\discord.exe";
        assert_eq!(router.decide(0, b"other.exe", dst), RouteAction::Proxy);

        router.replace_app_policy(UserspaceRules::from_csv(SplitMode::Exclude, ""), true, true, || Ok(())).unwrap();
        assert!(router.native_exclusions());
        assert_eq!(router.decide(0, b"discord.exe", dst), RouteAction::Proxy);

        let include = UserspaceRules::from_csv(SplitMode::Include, paths);
        let error = router.replace_app_policy(include.clone(), false, false, || {
            Err("clear rejected".into())
        });
        assert_eq!(error.unwrap_err(), "clear rejected");
        assert!(router.native_exclusions());
        assert_eq!(router.decide(0, b"other.exe", dst), RouteAction::Proxy);

        router.replace_app_policy(include, false, false, || Ok(())).unwrap();
        assert!(!router.native_exclusions());
        assert_eq!(router.decide(0, b"discord.exe", dst), RouteAction::Proxy);
        assert_eq!(router.decide(0, b"other.exe", dst), RouteAction::Direct);

        let error = router.replace_app_policy(UserspaceRules::from_csv(SplitMode::Exclude, ""), true, true, || {
            Err("exclusions rejected".into())
        });
        assert!(error.is_err());
        assert!(!router.native_exclusions());
        assert_eq!(router.decide(0, b"other.exe", dst), RouteAction::Direct);

        router.replace_app_policy(UserspaceRules::from_csv(SplitMode::Global, ""), false, false, || Ok(())).unwrap();
        assert_eq!(router.decide(0, b"other.exe", dst), RouteAction::Proxy);
    }
}
