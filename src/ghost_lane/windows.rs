use std::collections::HashMap;
use std::fs::OpenOptions;
use std::io;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::Path;
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{
    ERROR_IO_PENDING, ERROR_NO_MORE_FILES, FILETIME, GENERIC_READ, GENERIC_WRITE, HANDLE,
    INVALID_HANDLE_VALUE, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, GetFinalPathNameByHandleW, FILE_FLAG_OVERLAPPED, OPEN_EXISTING, VOLUME_NAME_NT,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Threading::{
    CreateEventW, GetProcessTimes, OpenProcess, QueryFullProcessImageNameW, SetEvent,
    WaitForMultipleObjects, WaitForSingleObject, PROCESS_NAME_NATIVE,
    PROCESS_QUERY_LIMITED_INFORMATION,
};
use windows_sys::Win32::System::IO::{
    CancelIoEx, DeviceIoControl, GetOverlappedResult, OVERLAPPED,
};

use super::protocol::Process;
use super::ExecutablePaths;

pub(super) struct StopSignal(OwnedHandle);

impl StopSignal {
    pub(super) fn new() -> io::Result<Self> {
        owned(unsafe { CreateEventW(null(), 1, 0, null()) }).map(Self)
    }

    pub(super) fn signal(&self) {
        unsafe {
            let _ = SetEvent(self.0.as_raw_handle());
        }
    }

    pub(super) fn raw(&self) -> HANDLE {
        self.0.as_raw_handle()
    }
}

pub(super) struct Device(OwnedHandle);

impl Device {
    pub(super) fn open() -> io::Result<Self> {
        let name: Vec<_> = r"\\.\MULLVADSPLITTUNNEL"
            .encode_utf16()
            .chain([0])
            .collect();
        let handle = unsafe {
            CreateFileW(
                name.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                0,
                null(),
                OPEN_EXISTING,
                FILE_FLAG_OVERLAPPED,
                null_mut(),
            )
        };
        owned(handle).map(Self)
    }

    pub(super) fn control(
        &self,
        code: u32,
        input: &[u8],
        output: &mut [u8],
        wait_ms: u32,
    ) -> io::Result<usize> {
        self.control_interruptible(code, input, output, wait_ms, None)
    }

    pub(super) fn control_interruptible(
        &self,
        code: u32,
        input: &[u8],
        output: &mut [u8],
        wait_ms: u32,
        cancel_event: Option<HANDLE>,
    ) -> io::Result<usize> {
        let input_len = u32::try_from(input.len()).map_err(|_| io::ErrorKind::InvalidInput)?;
        let output_len = u32::try_from(output.len()).map_err(|_| io::ErrorKind::InvalidInput)?;
        let device = self.0.as_raw_handle();
        let event = owned(unsafe { CreateEventW(null(), 1, 0, null()) })?;
        let mut operation: OVERLAPPED = unsafe { std::mem::zeroed() };
        operation.hEvent = event.as_raw_handle();
        let mut transferred = 0;
        let started = unsafe {
            DeviceIoControl(
                device,
                code,
                if input.is_empty() {
                    null()
                } else {
                    input.as_ptr().cast()
                },
                input_len,
                if output.is_empty() {
                    null_mut()
                } else {
                    output.as_mut_ptr().cast()
                },
                output_len,
                &mut transferred,
                &mut operation,
            )
        };
        if started == 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(ERROR_IO_PENDING as i32) {
                return Err(error);
            }
            let wait = match cancel_event {
                Some(cancel) => {
                    let handles = [event.as_raw_handle(), cancel];
                    unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, wait_ms) }
                }
                None => unsafe { WaitForSingleObject(event.as_raw_handle(), wait_ms) },
            };
            if wait != WAIT_OBJECT_0 {
                unsafe { CancelIoEx(device, &operation) };
            }
            // Cancellation is asynchronous. Keep the buffers, event and
            // OVERLAPPED alive until Windows completes or cancels the IOCTL.
            if unsafe { GetOverlappedResult(device, &operation, &mut transferred, 1) } == 0 {
                if wait == WAIT_OBJECT_0 + 1 {
                    return Err(io::Error::from(io::ErrorKind::Interrupted));
                }
                if wait == WAIT_TIMEOUT {
                    return Err(io::Error::from(io::ErrorKind::TimedOut));
                }
                return Err(io::Error::last_os_error());
            }
        }
        if transferred > output_len {
            return Err(io::Error::from(io::ErrorKind::InvalidData));
        }
        Ok(transferred as usize)
    }
}

fn owned(handle: HANDLE) -> io::Result<OwnedHandle> {
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        Err(io::Error::last_os_error())
    } else {
        Ok(unsafe { OwnedHandle::from_raw_handle(handle) })
    }
}

pub(super) fn device_paths(apps: &str) -> Result<ExecutablePaths, String> {
    let mut paths = ExecutablePaths::default();
    for app in apps
        .split([';', '\n', '\r'])
        .map(str::trim)
        .filter(|app| !app.is_empty())
    {
        let path = Path::new(app.trim_matches('"').trim());
        if !path.is_absolute()
            || !path
                .extension()
                .and_then(|part| part.to_str())
                .is_some_and(|ext| ext.eq_ignore_ascii_case("exe"))
        {
            return Err(format!(
                "Ghost Lane Exclude needs an absolute executable path: {app}"
            ));
        }
        let file = OpenOptions::new()
            .access_mode(0)
            .open(path)
            .map_err(|error| format!("Open excluded application {app}: {error}"))?;
        if !file
            .metadata()
            .map_err(|error| error.to_string())?
            .is_file()
        {
            return Err(format!("Excluded application is not a file: {app}"));
        }
        let mut native = vec![0; 32_768];
        let extent = unsafe {
            GetFinalPathNameByHandleW(
                file.as_raw_handle(),
                native.as_mut_ptr(),
                native.len() as u32,
                VOLUME_NAME_NT,
            )
        } as usize;
        if extent == 0 {
            return Err(format!(
                "Resolve NT device path for {app}: {}",
                io::Error::last_os_error()
            ));
        }
        if extent >= native.len() || extent > usize::from(u16::MAX) / 2 {
            return Err(format!("Ghost Lane executable path is too long: {app}"));
        }
        native.truncate(extent);
        let compared = String::from_utf16_lossy(&native).to_lowercase();
        if !compared.starts_with(r"\device\") {
            return Err(format!(
                "Ghost Lane Exclude requires a device-backed executable: {app}"
            ));
        }
        paths.0.entry(compared).or_insert(native);
    }
    Ok(paths)
}

pub(super) fn processes() -> io::Result<Vec<Process>> {
    let snapshot = owned(unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) })?;
    let mut current = PROCESSENTRY32W {
        dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
        ..unsafe { std::mem::zeroed() }
    };
    if unsafe { Process32FirstW(snapshot.as_raw_handle(), &mut current) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut processes = Vec::new();
    let mut creation_times = HashMap::new();
    let mut image = vec![0; 32_768];
    loop {
        let pid = current.th32ProcessID;
        if pid != 0 {
            let mut process = Process {
                pid,
                parent: current.th32ParentProcessID,
                image: Vec::new(),
            };
            if let Ok(handle) =
                owned(unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) })
            {
                let mut len = image.len() as u32;
                if unsafe {
                    QueryFullProcessImageNameW(
                        handle.as_raw_handle(),
                        PROCESS_NAME_NATIVE,
                        image.as_mut_ptr(),
                        &mut len,
                    )
                } != 0
                {
                    process.image.extend_from_slice(&image[..len as usize]);
                }
                let mut times: [FILETIME; 4] = unsafe { std::mem::zeroed() };
                let creation = times.as_mut_ptr();
                if unsafe {
                    GetProcessTimes(
                        handle.as_raw_handle(),
                        creation,
                        creation.add(1),
                        creation.add(2),
                        creation.add(3),
                    )
                } != 0
                {
                    let created = (u64::from(times[0].dwHighDateTime) << 32)
                        | u64::from(times[0].dwLowDateTime);
                    creation_times.insert(pid, created);
                }
            }
            processes.push(process);
        }
        if unsafe { Process32NextW(snapshot.as_raw_handle(), &mut current) } == 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() == Some(ERROR_NO_MORE_FILES as i32) {
                break;
            }
            return Err(error);
        }
    }
    // Drop unresolved parent links to avoid inheriting exclusions through a reused PID.
    for process in &mut processes {
        match (
            creation_times.get(&process.parent),
            creation_times.get(&process.pid),
        ) {
            (Some(parent), Some(child)) if parent < child => {}
            _ => process.parent = 0,
        }
    }
    Ok(processes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    #[test]
    fn stop_signal_wakes_wait_immediately() {
        let dummy = owned(unsafe { CreateEventW(null(), 1, 0, null()) }).unwrap();
        let stop = Arc::new(StopSignal::new().unwrap());
        let trigger = stop.clone();
        let start = Instant::now();
        let handle = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(15));
            trigger.signal();
        });
        let handles = [dummy.as_raw_handle(), stop.raw()];
        let wait = unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, 2_000) };
        handle.join().unwrap();
        assert_eq!(wait, WAIT_OBJECT_0 + 1);
        assert!(start.elapsed() < Duration::from_millis(250));
    }
}
