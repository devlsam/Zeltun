use std::collections::HashMap;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{
    ERROR_NO_MORE_FILES, FILETIME, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Threading::{
    GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
};

const SNAPSHOT_TTL: Duration = Duration::from_millis(500);
const MAX_ANCESTOR_DEPTH: usize = 8;

struct ParentSnapshot {
    updated_at: Option<Instant>,
    parents: HashMap<u32, u32>,
    creation_times: HashMap<u32, Option<u64>>,
}

impl ParentSnapshot {
    fn new() -> Self {
        Self {
            updated_at: None,
            parents: HashMap::new(),
            creation_times: HashMap::new(),
        }
    }

    fn refresh_if_stale(&mut self) {
        if self
            .updated_at
            .is_some_and(|t| t.elapsed() < SNAPSHOT_TTL)
        {
            return;
        }
        let mut parents = HashMap::new();
        if let Ok(map) = snapshot_parent_map() {
            parents = map;
        }
        self.parents = parents;
        self.creation_times.clear();
        self.updated_at = Some(Instant::now());
    }
}

fn lookup_creation_time(cache: &mut HashMap<u32, Option<u64>>, pid: u32) -> Option<u64> {
    if let Some(&cached) = cache.get(&pid) {
        return cached;
    }
    let fetched = query_process_creation_time(pid);
    cache.insert(pid, fetched);
    fetched
}

static SNAPSHOT: LazyLock<Mutex<ParentSnapshot>> =
    LazyLock::new(|| Mutex::new(ParentSnapshot::new()));

fn snapshot_parent_map() -> std::io::Result<HashMap<u32, u32>> {
    let raw = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if raw.is_null() || raw == INVALID_HANDLE_VALUE {
        return Err(std::io::Error::last_os_error());
    }
    let snapshot = unsafe { OwnedHandle::from_raw_handle(raw) };
    let mut entry = PROCESSENTRY32W {
        dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
        ..unsafe { std::mem::zeroed() }
    };
    if unsafe { Process32FirstW(snapshot.as_raw_handle(), &mut entry) } == 0 {
        return Err(std::io::Error::last_os_error());
    }

    let mut parents = HashMap::new();
    loop {
        let pid = entry.th32ProcessID;
        if pid != 0 && pid != 4 {
            parents.insert(pid, entry.th32ParentProcessID);
        }
        if unsafe { Process32NextW(snapshot.as_raw_handle(), &mut entry) } == 0 {
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() == Some(ERROR_NO_MORE_FILES as i32) {
                break;
            }
            return Err(error);
        }
    }
    Ok(parents)
}

fn query_process_creation_time(pid: u32) -> Option<u64> {
    if pid == 0 || pid == 4 {
        return None;
    }
    let raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if raw.is_null() {
        return None;
    }
    let handle = unsafe { OwnedHandle::from_raw_handle(raw) };
    let mut times: [FILETIME; 4] = unsafe { std::mem::zeroed() };
    let ok = unsafe {
        GetProcessTimes(
            handle.as_raw_handle(),
            times.as_mut_ptr(),
            times.as_mut_ptr().add(1),
            times.as_mut_ptr().add(2),
            times.as_mut_ptr().add(3),
        )
    };
    if ok == 0 {
        return None;
    }
    Some((u64::from(times[0].dwHighDateTime) << 32) | u64::from(times[0].dwLowDateTime))
}

pub(crate) fn validate_ancestor_chain(
    start_pid: u32,
    parents: &HashMap<u32, u32>,
    mut created: impl FnMut(u32) -> Option<u64>,
) -> Vec<u32> {
    if start_pid == 0 || start_pid == 4 {
        return Vec::new();
    }
    let mut result = Vec::new();
    let mut child = start_pid;
    let mut child_created = match created(child) {
        Some(ts) => ts,
        None => return Vec::new(),
    };

    for _ in 0..MAX_ANCESTOR_DEPTH {
        let Some(&parent) = parents.get(&child) else {
            break;
        };
        if parent == 0 || parent == 4 || parent == start_pid || result.contains(&parent) {
            break;
        }
        let Some(parent_created) = created(parent) else {
            break;
        };
        if parent_created >= child_created {
            break;
        }
        result.push(parent);
        child = parent;
        child_created = parent_created;
    }
    result
}

pub fn ancestor_pids(pid: u32) -> Vec<u32> {
    if pid == 0 || pid == 4 {
        return Vec::new();
    }
    let Ok(mut snap) = SNAPSHOT.lock() else {
        return Vec::new();
    };
    snap.refresh_if_stale();
    let ParentSnapshot {
        parents,
        creation_times,
        ..
    } = &mut *snap;
    validate_ancestor_chain(pid, parents, |p| lookup_creation_time(creation_times, p))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ancestor_chain_validates_ordering_cycles_and_depth() {
        let mut parents = HashMap::new();
        let mut times = HashMap::new();
        // Valid chain: 1 -> 2 -> ... -> 10 (9 ancestors, capped at 8)
        for p in 10u32..=19 {
            parents.insert(p, p + 1);
            times.insert(p, (200 - p) as u64);
        }
        times.insert(20, 1);
        let chain = validate_ancestor_chain(10, &parents, |p| times.get(&p).copied());
        assert_eq!(chain.len(), MAX_ANCESTOR_DEPTH);
        assert_eq!(chain[0], 11);
        assert_eq!(chain[7], 18);

        // PID reuse: parent created AFTER child stops the walk.
        let mut reuse_parents = HashMap::new();
        let mut reuse_times = HashMap::new();
        reuse_parents.insert(100, 200);
        reuse_parents.insert(200, 300);
        reuse_times.insert(100, 50);
        reuse_times.insert(200, 60);
        reuse_times.insert(300, 10);
        assert!(validate_ancestor_chain(100, &reuse_parents, |p| reuse_times.get(&p).copied()).is_empty());

        // Cycle guard stops cleanly.
        let mut cycle_parents = HashMap::new();
        let mut cycle_times = HashMap::new();
        cycle_parents.insert(10, 20);
        cycle_parents.insert(20, 10);
        cycle_times.insert(10, 200);
        cycle_times.insert(20, 100);
        assert_eq!(
            validate_ancestor_chain(10, &cycle_parents, |p| cycle_times.get(&p).copied()),
            vec![20]
        );
    }
}

