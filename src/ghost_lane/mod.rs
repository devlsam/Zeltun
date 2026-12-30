mod protocol;
mod windows;

use std::collections::BTreeMap;
use std::io;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};

use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::{ERROR_SHARING_VIOLATION, FWP_E_SUBLAYER_NOT_FOUND, HANDLE};
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FwpmEngineClose0, FwpmEngineOpen0, FwpmFreeMemory0, FwpmSubLayerAdd0, FwpmSubLayerDeleteByKey0,
    FwpmSubLayerGetByKey0, FwpmTransactionAbort0, FwpmTransactionBegin0, FwpmTransactionCommit0,
    FWPM_DISPLAY_DATA0, FWPM_SESSION0, FWPM_SUBLAYER0,
};
use windows_sys::Win32::System::Rpc::RPC_C_AUTHN_WINNT;

use protocol::*;
use windows::{Device, StopSignal};

const CONTROL_TIMEOUT_MS: u32 = 5_000;
const SUBLAYERS: [GUID; 2] = [
    GUID::from_u128(0x301c6ab7_1abf_4864_adb2_2bb3ce752357),
    GUID::from_u128(0xf0263b33_b87b_4b1d_b92d_8a864659b87f),
];

#[derive(Clone, Debug, Default)]
pub(crate) struct ExecutablePaths(BTreeMap<String, Vec<u16>>);

impl ExecutablePaths {
    pub(crate) fn len(&self) -> usize {
        self.0.len()
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    fn configuration(&self) -> Result<(u32, Vec<u8>, &'static str), String> {
        if self.is_empty() {
            Ok((CLEAR_CONFIGURATION, Vec::new(), "clear exclusions"))
        } else {
            Ok((SET_CONFIGURATION, apps(self.0.values())?, "set exclusions"))
        }
    }
}

pub(crate) struct GhostLaneDriver {
    device: Arc<Device>,
    paths: ExecutablePaths,
    configuration_known: bool,
    sublayers: Option<Sublayers>,
    must_reset: bool,
    stop_events: Arc<AtomicBool>,
    stop_signal: Option<Arc<StopSignal>>,
    events: Option<JoinHandle<()>>,
}

impl GhostLaneDriver {
    pub(crate) fn available() -> Result<bool, String> {
        match Device::open() {
            Ok(_) => Ok(true),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(device_open_error(error)),
        }
    }

    pub(crate) fn resolve_paths(list: &str) -> Result<ExecutablePaths, String> {
        windows::device_paths(list)
    }

    pub(crate) fn prepare(paths: &str, recover_abandoned: bool) -> Result<Self, String> {
        Self::prepare_paths(Self::resolve_paths(paths)?, recover_abandoned)
    }

    pub(crate) fn prepare_paths(paths: ExecutablePaths, recover_abandoned: bool) -> Result<Self, String> {
        let device = Device::open().map_err(device_open_error)?;
        let session = Self {
            device: Arc::new(device),
            paths,
            configuration_known: true,
            sublayers: None,
            must_reset: false,
            stop_events: Arc::new(AtomicBool::new(false)),
            stop_signal: None,
            events: None,
        };
        let state = session.state()?;
        if recover_abandoned {
            session.recover(state)?;
        } else if state != STARTED {
            return Err(format!("Ghost Lane driver is still configured (state {state}). If an earlier Zeltun session was closed without 'stop', launch with --recover-ghost-lane."));
        }
        Ok(session)
    }

    fn recover(&self, state: u64) -> Result<(), String> {
        // Keep the exclusive device handle through recovery and startup.
        // Only recover state with Zeltun's WFP sublayers as ownership evidence.
        let layers = Sublayers::open()?;
        let count = layers.existing_count()?;
        if recovery_needs_reset(state, count)? {
            self.send(RESET, &[], "reset the previous Zeltun session")?;
            self.expect_state(STARTED)?;
        }
        if count != 0 {
            layers.delete()?;
            crate::config::push_log(
                crate::config::LOG_INFO,
                "Recovered previous Zeltun Ghost Lane session",
            );
        }
        Ok(())
    }

    pub(crate) fn engage(&mut self, tunnel: [u8; 4], internet: [u8; 4]) -> Result<(), String> {
        check_addresses(tunnel, internet)?;
        self.sublayers = Some(Sublayers::create()?);
        self.must_reset = true;
        self.send(INITIALIZE, &sublayers(SUBLAYERS), "initialize")?;
        let snapshot =
            windows::processes().map_err(|error| format!("Read Windows process list: {error}"))?;
        self.send(
            REGISTER_PROCESSES,
            &processes(&snapshot)?,
            "register processes",
        )?;
        self.expect_state(READY)?;
        self.update_addresses(tunnel, internet)?;
        if !self.paths.is_empty() {
            let (code, payload, operation) = self.paths.configuration()?;
            self.send(code, &payload, operation)?;
            self.expect_state(ENGAGED)?;
        }
        self.start_events()
    }

    pub(crate) fn update_addresses(
        &self,
        tunnel: [u8; 4],
        internet: [u8; 4],
    ) -> Result<(), String> {
        check_addresses(tunnel, internet)?;
        self.send(
            REGISTER_ADDRESSES,
            &addresses(tunnel, internet),
            "update addresses",
        )
    }

    pub(crate) fn replace_paths(&mut self, paths: ExecutablePaths) -> Result<(), String> {
        if !self.configuration_known {
            self.restore_configuration(&self.paths)?;
            self.configuration_known = true;
        }
        let changed = update_configuration(&self.paths, &paths, |code, bytes, operation| {
            self.send(code, bytes, operation)
        }, |previous| self.restore_configuration(previous));
        match changed {
            Ok(changed) => {
                if changed {
                    self.paths = paths;
                }
                Ok(())
            }
            Err(error) => {
                self.configuration_known = error.rollback_confirmed;
                Err(error.message)
            }
        }
    }

    fn restore_configuration(&self, previous: &ExecutablePaths) -> Result<(), String> {
        if previous.is_empty() && self.state().ok() == Some(READY) {
            return Ok(());
        }
        let (code, payload, _) = previous.configuration()?;
        self.send(code, &payload, "restore previous exclusions")
    }

    fn send(&self, code: u32, bytes: &[u8], operation: &str) -> Result<(), String> {
        self.device
            .control(code, bytes, &mut [], CONTROL_TIMEOUT_MS)
            .map(|_| ())
            .map_err(|error| format!("Ghost Lane driver could not {operation}: {error}"))
    }

    fn state(&self) -> Result<u64, String> {
        let mut bytes = [0; 8];
        let size = self
            .device
            .control(GET_STATE, &[], &mut bytes, CONTROL_TIMEOUT_MS)
            .map_err(|error| format!("Read Ghost Lane driver state: {error}"))?;
        if size != bytes.len() {
            return Err("Ghost Lane driver returned an incompatible state response".into());
        }
        Ok(u64::from_le_bytes(bytes))
    }

    fn expect_state(&self, expected: u64) -> Result<(), String> {
        let actual = self.state()?;
        if actual == expected {
            Ok(())
        } else {
            Err(format!("Ghost Lane driver state is {actual}, expected {expected}. Release any other controller before using Zeltun."))
        }
    }

    fn start_events(&mut self) -> Result<(), String> {
        let device = self.device.clone();
        let stopped = self.stop_events.clone();
        let signal = Arc::new(
            StopSignal::new().map_err(|error| format!("Create Ghost Lane stop event: {error}"))?,
        );
        self.stop_signal = Some(signal.clone());
        let reader = thread::Builder::new().name("zeltun-ghost-lane-events".to_owned()).spawn(move || {
            let mut buffer = vec![0; 128 * 1024];
            while !stopped.load(Ordering::Acquire) {
                match device.control_interruptible(DEQUEUE_EVENT, &[], &mut buffer, 500, Some(signal.raw())) {
                    Ok(size) if size >= 16 => {
                        let event = u32::from_le_bytes(buffer[..4].try_into().unwrap());
                        if event & 0x8000_0000 != 0 {
                            crate::config::push_log(
                                crate::config::LOG_WARN,
                                format!("Ghost Lane split-tunnel driver reported an error event (0x{event:08x})"),
                            );
                        }
                    }
                    Err(error) if error.kind() == io::ErrorKind::TimedOut => {}
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => break,
                    result => {
                        crate::config::push_log(
                            crate::config::LOG_WARN,
                            format!("Ghost Lane event reader stopped: {result:?}"),
                        );
                        break;
                    }
                }
            }
        }).map_err(|error| format!("Start Ghost Lane event reader: {error}"))?;
        self.events = Some(reader);
        Ok(())
    }

    pub(crate) fn shutdown(&mut self) -> Result<(), String> {
        self.stop_events.store(true, Ordering::Release);
        if let Some(signal) = &self.stop_signal {
            signal.signal();
        }
        if let Some(reader) = self.events.take() {
            let _ = reader.join();
        }
        self.stop_signal.take();
        if !self.must_reset {
            return Ok(());
        }
        let result = if self.state().ok() == Some(STARTED) {
            Ok(())
        } else {
            self.send(RESET, &[], "reset")?;
            self.expect_state(STARTED)
        };
        result?;
        if let Some(layers) = self.sublayers.as_ref() {
            layers.delete()?;
        }
        self.sublayers.take();
        self.must_reset = false;
        Ok(())
    }
}

#[derive(Debug)]
struct ConfigurationError {
    message: String,
    rollback_confirmed: bool,
}

fn update_configuration(
    previous: &ExecutablePaths,
    next: &ExecutablePaths,
    send: impl FnOnce(u32, &[u8], &str) -> Result<(), String>,
    restore: impl FnOnce(&ExecutablePaths) -> Result<(), String>,
) -> Result<bool, ConfigurationError> {
    if previous.0.keys().eq(next.0.keys()) {
        return Ok(false);
    }
    let (code, payload, operation) = next.configuration().map_err(|message| ConfigurationError {
        message, rollback_confirmed: true,
    })?;
    if let Err(error) = send(code, &payload, operation) {
        // A failed transactional update normally leaves the old configuration
        // in place. Reassert it for ambiguous failures such as cancellation.
        if let Err(rollback) = restore(previous) {
            return Err(ConfigurationError {
                message: format!("{error}. Ghost Lane rollback could not be confirmed: {rollback}"),
                rollback_confirmed: false,
            });
        }
        return Err(ConfigurationError { message: error, rollback_confirmed: true });
    }
    Ok(true)
}

impl Drop for GhostLaneDriver {
    fn drop(&mut self) {
        if let Err(error) = self.shutdown() {
            crate::config::push_log(
                crate::config::LOG_WARN,
                format!("Ghost Lane shutdown needs recovery: {error}"),
            );
        }
    }
}

fn check_addresses(tunnel: [u8; 4], internet: [u8; 4]) -> Result<(), String> {
    if tunnel == internet
        || [tunnel, internet]
            .iter()
            .any(|ip| ip[0] == 0 || ip[0] == 127 || ip[0] >= 224 || ip[..2] == [169, 254])
    {
        return Err(
            "Ghost Lane Exclude needs distinct, assigned Wintun and physical IPv4 addresses".into(),
        );
    }
    Ok(())
}

fn device_open_error(error: io::Error) -> String {
    if error.raw_os_error() == Some(ERROR_SHARING_VIOLATION as i32) {
        return "Ghost Lane is in use. Stop the active Zeltun session or release the other controller first.".into();
    }
    format!("Open Ghost Lane split-tunnel device. The signed 1.3.0.0 driver must be running: {error}")
}

fn recovery_needs_reset(state: u64, layer_count: usize) -> Result<bool, String> {
    match state {
        STARTED => Ok(false),
        INITIALIZED | READY | ENGAGED if layer_count == SUBLAYERS.len() => Ok(true),
        INITIALIZED | READY | ENGAGED => {
            Err("Cannot verify that the previous Ghost Lane configuration belongs to Zeltun. Release the previous controller.".into())
        }
        _ => Err(format!("Ghost Lane state {state} cannot be recovered. Reload the driver before starting Zeltun.")),
    }
}

struct Sublayers {
    handle: HANDLE,
}

// The management handle is used sequentially by the controller owner.
unsafe impl Send for Sublayers {}

impl Sublayers {
    fn open() -> Result<Self, String> {
        let mut handle = null_mut();
        let settings = FWPM_SESSION0 {
            txnWaitTimeoutInMSec: 2_000,
            ..unsafe { std::mem::zeroed() }
        };
        check_wfp("open session", unsafe {
            FwpmEngineOpen0(null(), RPC_C_AUTHN_WINNT, null(), &settings, &mut handle)
        })?;
        Ok(Self { handle })
    }

    fn create() -> Result<Self, String> {
        let layers = Self::open()?;
        layers.transaction(|handle| {
            for (index, key) in SUBLAYERS.into_iter().enumerate() {
                let mut name: Vec<u16> = ["Zeltun Ghost Lane", "Zeltun Ghost Lane DNS"][index]
                    .encode_utf16()
                    .chain([0])
                    .collect();
                let layer = FWPM_SUBLAYER0 {
                    subLayerKey: key,
                    displayData: FWPM_DISPLAY_DATA0 {
                        name: name.as_mut_ptr(),
                        description: null_mut(),
                    },
                    weight: 0x100 + index as u16,
                    ..unsafe { std::mem::zeroed() }
                };
                check_wfp("add split-tunnel sublayers", unsafe {
                    FwpmSubLayerAdd0(handle, &layer, null_mut())
                })?;
            }
            Ok(())
        })?;
        Ok(layers)
    }

    fn existing_count(&self) -> Result<usize, String> {
        let mut count = 0;
        for key in SUBLAYERS {
            let mut layer = null_mut();
            let status = unsafe { FwpmSubLayerGetByKey0(self.handle, &key, &mut layer) };
            if status == FWP_E_SUBLAYER_NOT_FOUND as u32 {
                continue;
            }
            check_wfp("identify Zeltun sublayers", status)?;
            let mut memory = layer.cast();
            unsafe { FwpmFreeMemory0(&mut memory) };
            count += 1;
        }
        Ok(count)
    }

    fn delete(&self) -> Result<(), String> {
        self.transaction(|handle| {
            for key in SUBLAYERS {
                let status = unsafe { FwpmSubLayerDeleteByKey0(handle, &key) };
                if status != FWP_E_SUBLAYER_NOT_FOUND as u32 {
                    check_wfp("remove Zeltun sublayers", status)?;
                }
            }
            Ok(())
        })
    }

    fn transaction(&self, update: impl FnOnce(HANDLE) -> Result<(), String>) -> Result<(), String> {
        check_wfp("begin transaction", unsafe {
            FwpmTransactionBegin0(self.handle, 0)
        })?;
        let result = update(self.handle).and_then(|()| {
            check_wfp("commit transaction", unsafe {
                FwpmTransactionCommit0(self.handle)
            })
        });
        if result.is_err() {
            unsafe { FwpmTransactionAbort0(self.handle) };
        }
        result
    }
}

impl Drop for Sublayers {
    fn drop(&mut self) {
        unsafe { FwpmEngineClose0(self.handle) };
    }
}

fn check_wfp(operation: &str, status: u32) -> Result<(), String> {
    if status == 0 {
        Ok(())
    } else {
        Err(format!("Ghost Lane WFP {operation} failed (0x{status:08x})"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovery_resets_only_recognized_states_with_zeltun_sublayers() {
        assert!(!recovery_needs_reset(STARTED, 1).unwrap());
        for state in [INITIALIZED, READY, ENGAGED] {
            assert!(recovery_needs_reset(state, 2).unwrap());
            assert!(recovery_needs_reset(state, 1).is_err());
            assert!(recovery_needs_reset(state, 0).is_err());
        }
        assert!(recovery_needs_reset(u64::MAX, 2).is_err());
    }

    #[test]
    fn resolves_and_deduplicates_unicode_executable_paths() {
        use std::fs;
        let directory = std::env::temp_dir().join(format!("Zeltun Ghost Lane rules {}", std::process::id()));
        fs::create_dir_all(&directory).unwrap();
        let executable = directory.join("شبکه App.exe");
        fs::write(&executable, []).unwrap();
        let list = format!(" ; \"{}\" ; {}; ", executable.display(), executable.display().to_string().to_uppercase());
        let resolved = GhostLaneDriver::resolve_paths(&list);
        fs::remove_file(executable).unwrap();
        fs::remove_dir(directory).unwrap();
        assert_eq!(resolved.unwrap().len(), 1);
        assert!(GhostLaneDriver::resolve_paths(" ;; ").unwrap().is_empty());
        assert!(GhostLaneDriver::resolve_paths("relative.exe").unwrap_err().contains("absolute executable path"));
        assert!(GhostLaneDriver::resolve_paths(r"C:\a.txt").unwrap_err().contains("absolute executable path"));
        assert!(GhostLaneDriver::resolve_paths(&list).unwrap_err().contains("Open excluded application"));
    }

    #[test]
    fn live_configuration_sets_replaces_clears_and_skips_identical_lists() {
        let empty = ExecutablePaths::default();
        let a = ExecutablePaths([("app.exe".into(), vec![65])].into());
        let same_a = ExecutablePaths([("app.exe".into(), vec![97])].into());
        let both = ExecutablePaths([("app.exe".into(), vec![65]), ("tool.exe".into(), vec![66])].into());
        let reject_restore = |_: &ExecutablePaths| panic!("A successful or unchanged update does not roll back");

        assert!(!update_configuration(&empty, &empty, |_, _, _| panic!("Armed session is already empty"), reject_restore).unwrap());
        assert!(!update_configuration(&a, &same_a, |_, _, _| panic!("Equivalent paths require no IOCTL"), reject_restore).unwrap());
        for (old, new, expected) in [(&empty, &a, SET_CONFIGURATION), (&a, &both, SET_CONFIGURATION),
            (&both, &a, SET_CONFIGURATION), (&a, &empty, CLEAR_CONFIGURATION), (&empty, &both, SET_CONFIGURATION)] {
            let changed = update_configuration(old, new, |code, bytes, _| {
                assert_eq!(code, expected);
                assert_eq!(bytes.is_empty(), new.is_empty());
                if !bytes.is_empty() {
                    assert_eq!(u64::from_le_bytes(bytes[..8].try_into().unwrap()), new.len() as u64);
                }
                Ok(())
            }, reject_restore).unwrap();
            assert!(changed);
        }

        let error = update_configuration(&both, &empty, |_, _, _| Err("clear rejected".into()), |paths| {
            assert_eq!(paths.len(), 2);
            Ok(())
        }).unwrap_err();
        assert!(error.rollback_confirmed);
        assert_eq!(error.message, "clear rejected");
        let error = update_configuration(&a, &both, |_, _, _| Err("set rejected".into()), |_| {
            Err("device closed".into())
        }).unwrap_err();
        assert!(!error.rollback_confirmed);
        assert!(error.message.contains("rollback could not be confirmed"));
    }
}
