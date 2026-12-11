pub mod rules;

#[cfg(test)]
mod tests;

pub use rules::*;

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::RwLock;

use crate::config::{pack_ip, unpack_ip};

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct UserspaceRules {
    mode: SplitMode,
    app_hashes: HashSet<u64>,
    paths_by_name: HashMap<u64, HashSet<String>>,
}

impl UserspaceRules {
    fn new(mode: SplitMode, apps: impl Iterator<Item = impl AsRef<str>>) -> Self {
        let app_hashes = apps
            .map(|app| normalize_and_hash_app(app.as_ref()))
            .filter(|&hash| hash != 0)
            .collect();
        Self { mode, app_hashes, paths_by_name: HashMap::new() }
    }

    pub(crate) fn from_csv(mode: SplitMode, apps: &str) -> Self {
        let apps = if mode == SplitMode::Global { "" } else { apps };
        Self::new(mode, apps.split([',', ';', '\n', '\r']))
    }

    pub(crate) fn len(&self) -> usize {
        self.app_hashes.len() + self.paths_by_name.values().map(HashSet::len).sum::<usize>()
    }

    pub(crate) fn from_hybrid_csv(mode: SplitMode, apps: &str) -> Self {
        let mut rules = Self::new(mode, std::iter::empty::<&str>());
        if mode == SplitMode::Global {
            return rules;
        }
        for app in apps.split(',').map(|app| app.trim().trim_matches('"').trim()) {
            let hash = normalize_and_hash_app(app);
            if hash == 0 {
                continue;
            }
            if Path::new(app).is_absolute() {
                let path = normalise_image_path(app);
                rules.paths_by_name.entry(hash).or_default().insert(path);
            } else {
                rules.app_hashes.insert(hash);
            }
        }
        rules
    }

    pub(crate) fn use_legacy_path_matching(&mut self) {
        self.app_hashes.extend(self.paths_by_name.drain().map(|(name, _)| name));
    }

    fn matches_app(&self, name: &[u8], image_path: impl FnOnce() -> Option<String>) -> bool {
        let hash = fnv1a_hash(name);
        self.app_hashes.contains(&hash) || self.paths_by_name.get(&hash).is_some_and(|paths| {
            image_path().is_some_and(|path| paths.contains(&normalise_image_path(&path)))
        })
    }
}

fn normalise_image_path(path: &str) -> String {
    let path = path.replace('/', "\\").to_lowercase();
    if let Some(unc) = path.strip_prefix(r"\\?\unc\") {
        format!(r"\\{unc}")
    } else {
        path.strip_prefix(r"\\?\").unwrap_or(&path).to_owned()
    }
}

struct AppPolicy {
    userspace: UserspaceRules,
    native_exclusions: bool,
    legacy_native_only: bool,
}

impl AppPolicy {
    fn effective_mode(&self) -> SplitMode {
        if self.legacy_native_only { SplitMode::Global } else { self.userspace.mode }
    }
}

pub struct SplitRouter {
    app_policy: RwLock<AppPolicy>,
    rule_version: AtomicU32,
    self_pid: AtomicU32,
    proxy_pid: AtomicU32,
    bypassed_ips: RwLock<HashSet<[u8; 4]>>,
    fast_bypass_ips: [AtomicU32; 16],
    fast_bypass_len: AtomicU32,
    tun_ip: AtomicU32,
    tun_gw: AtomicU32,
}

impl SplitRouter {
    pub fn new(mode: SplitMode, apps: &[&str]) -> Self {
        Self::new_with_tun(mode, apps, [198, 19, 0, 2], [198, 19, 0, 1])
    }

    pub fn new_with_tun(mode: SplitMode, apps: &[&str], tun_ip: [u8; 4], tun_gw: [u8; 4]) -> Self {
        Self {
            app_policy: RwLock::new(AppPolicy {
                userspace: UserspaceRules::new(mode, apps.iter().copied()),
                native_exclusions: false,
                legacy_native_only: false,
            }),
            rule_version: AtomicU32::new(1),
            self_pid: AtomicU32::new(std::process::id()),
            proxy_pid: AtomicU32::new(0),
            bypassed_ips: RwLock::new(HashSet::new()),
            fast_bypass_ips: std::array::from_fn(|_| AtomicU32::new(0)),
            fast_bypass_len: AtomicU32::new(0),
            tun_ip: AtomicU32::new(pack_ip(tun_ip)),
            tun_gw: AtomicU32::new(pack_ip(tun_gw)),
        }
    }

    pub fn set_tun_endpoints(&self, tun_ip: [u8; 4], tun_gw: [u8; 4]) {
        self.tun_ip.store(pack_ip(tun_ip), Ordering::Release);
        self.tun_gw.store(pack_ip(tun_gw), Ordering::Release);
    }

    #[inline(always)]
    pub fn rule_version(&self) -> u32 { self.rule_version.load(Ordering::Acquire) }
    pub fn set_self_pid_for_test(&self, pid: u32) { self.self_pid.store(pid, Ordering::Release); }
    pub fn set_proxy_pid(&self, pid: u32) {
        if self.proxy_pid.swap(pid, Ordering::AcqRel) != pid { self.rule_version.fetch_add(1, Ordering::AcqRel); }
    }
    pub fn get_mode(&self) -> SplitMode {
        self.app_policy.read().unwrap().effective_mode()
    }

    pub(crate) fn native_exclusions(&self) -> bool {
        self.app_policy.read().unwrap().native_exclusions
    }

    pub(crate) fn set_native_exclusions(&self, enabled: bool) {
        let mut policy = self.app_policy.write().unwrap();
        if policy.native_exclusions != enabled || policy.legacy_native_only != enabled {
            policy.native_exclusions = enabled;
            policy.legacy_native_only = enabled;
            self.rule_version.fetch_add(1, Ordering::AcqRel);
        }
    }

    fn sync_fast_bypass(&self, guard: &HashSet<[u8; 4]>) {
        self.fast_bypass_len.store(17, Ordering::Release);
        if guard.len() <= 16 {
            for (slot, ip) in self.fast_bypass_ips.iter().zip(guard.iter()) {
                slot.store(u32::from_ne_bytes(*ip), Ordering::Relaxed);
            }
            self.fast_bypass_len.store(guard.len() as u32, Ordering::Release);
        }
    }

    pub fn add_bypassed_ip(&self, ip: [u8; 4]) -> bool {
        let mut guard = self.bypassed_ips.write().unwrap();
        let inserted = guard.insert(ip);
        if inserted {
            self.sync_fast_bypass(&guard);
            self.rule_version.fetch_add(1, Ordering::AcqRel);
        }
        inserted
    }

    pub fn remove_bypassed_ip(&self, ip: [u8; 4]) -> bool {
        let mut guard = self.bypassed_ips.write().unwrap();
        let removed = guard.remove(&ip);
        if removed {
            self.sync_fast_bypass(&guard);
            self.rule_version.fetch_add(1, Ordering::AcqRel);
        }
        removed
    }

    pub fn clear_bypassed_ips(&self) {
        let mut guard = self.bypassed_ips.write().unwrap();
        if !guard.is_empty() {
            guard.clear();
            self.sync_fast_bypass(&guard);
            self.rule_version.fetch_add(1, Ordering::AcqRel);
        }
    }

    #[inline(always)]
    pub fn is_bypassed_ip(&self, ip: [u8; 4]) -> bool {
        let len = self.fast_bypass_len.load(Ordering::Acquire) as usize;
        if len == 0 { return false; }
        if len <= 16 {
            let target = u32::from_ne_bytes(ip);
            return self.fast_bypass_ips[..len].iter().any(|s| s.load(Ordering::Relaxed) == target);
        }
        self.bypassed_ips.read().unwrap().contains(&ip)
    }

    pub fn get_bypassed_ips(&self) -> Vec<[u8; 4]> { self.bypassed_ips.read().unwrap().iter().copied().collect() }

    pub fn set_rules(&self, mode: SplitMode, apps_csv: &str) {
        let rules = UserspaceRules::from_csv(mode, apps_csv);
        let mut policy = self.app_policy.write().unwrap();
        policy.userspace = rules;
        self.rule_version.fetch_add(1, Ordering::AcqRel);
    }

    pub(crate) fn replace_app_policy(
        &self,
        userspace: UserspaceRules,
        native_exclusions: bool,
        legacy_native_only: bool,
        update_driver: impl FnOnce() -> Result<(), String>,
    ) -> Result<(), String> {
        // Classifiers that need a new decision wait through the device update.
        // Cached UDP routes and established TCP relays do not take this lock.
        let mut policy = self.app_policy.write().map_err(|_| "Split routing policy is unavailable")?;
        update_driver()?;
        let userspace_changed = policy.userspace != userspace
            || policy.legacy_native_only != legacy_native_only;
        *policy = AppPolicy { userspace, native_exclusions, legacy_native_only };
        if userspace_changed {
            self.rule_version.fetch_add(1, Ordering::AcqRel);
        }
        Ok(())
    }

    pub fn decide(&self, pid: u32, app_name_bytes: &[u8], dst_ip: [u8; 4]) -> RouteAction {
        self.decide_with_reason(pid, app_name_bytes, dst_ip).0
    }

    pub(crate) fn decide_with_reason(
        &self,
        pid: u32,
        app_name_bytes: &[u8],
        dst_ip: [u8; 4],
    ) -> (RouteAction, &'static str) {
        if self.is_bypassed_ip(dst_ip) {
            return (RouteAction::Direct, "bypass-ip");
        }
        let self_p = self.self_pid.load(Ordering::Acquire);
        if pid > 0 && pid == self_p {
            return (RouteAction::Direct, "engine-pid");
        }
        let proxy_p = self.proxy_pid.load(Ordering::Acquire);
        if proxy_p > 0 && pid == proxy_p {
            return (RouteAction::Direct, "proxy-pid");
        }
        if is_known_proxy_bytes(app_name_bytes) {
            return (RouteAction::Direct, "proxy-executable");
        }
        let tun_ip = unpack_ip(self.tun_ip.load(Ordering::Relaxed));
        let tun_gw = unpack_ip(self.tun_gw.load(Ordering::Relaxed));
        if crate::config::OPTIONS.is_enabled(crate::config::OPT_BYPASS_LAN)
            && is_lan_ip(dst_ip)
            && dst_ip != tun_ip
            && dst_ip != tun_gw
        {
            return (RouteAction::Direct, "lan-bypass");
        }

        let (mode, in_list) = {
            let policy = self.app_policy.read().unwrap();
            let mode = policy.effective_mode();
            let in_list = mode != SplitMode::Global
                && policy.userspace.matches_app(app_name_bytes, || crate::proc::image::process_path(pid));
            (mode, in_list)
        };

        match (mode, in_list) {
            (SplitMode::Global, _) => (RouteAction::Proxy, "global-policy"),
            (SplitMode::Include, true) => (RouteAction::Proxy, "included-app"),
            (SplitMode::Include, false) => (RouteAction::Direct, "outside-include"),
            (SplitMode::Exclude, true) => (RouteAction::Direct, "excluded-app"),
            (SplitMode::Exclude, false) => (RouteAction::Proxy, "outside-exclude"),
        }
    }
}
