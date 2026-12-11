use std::io;
use std::os::windows::ffi::OsStrExt;
use std::ptr::NonNull;
use std::sync::{Arc, Mutex, RwLock, RwLockReadGuard};
use std::time::Duration;
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::NetworkManagement::IpHelper::ConvertInterfaceLuidToIndex;
use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows_sys::Win32::System::Threading::WaitForSingleObject;

use super::sys::{WintunAdapterHandle, WintunLib, WintunSessionHandle};

struct AdapterHandle {
    raw: WintunAdapterHandle,
    lib: &'static WintunLib,
}

// Wintun supports concurrent session creation. The Arc closes the adapter after its sessions end.
unsafe impl Send for AdapterHandle {}
unsafe impl Sync for AdapterHandle {}

impl Drop for AdapterHandle {
    fn drop(&mut self) {
        unsafe { (self.lib.close_adapter)(self.raw) };
    }
}

pub struct WintunAdapter {
    handle: Option<Arc<AdapterHandle>>,
    name: String,
    if_index: u32,
}

impl WintunAdapter {
    pub fn create_or_open(name: &str, tunnel_type: &str) -> Result<Self, String> {
        let lib = WintunLib::get()?;
        let name_wide: Vec<u16> = std::ffi::OsStr::new(name)
            .encode_wide()
            .chain([0])
            .collect();
        let type_wide: Vec<u16> = std::ffi::OsStr::new(tunnel_type)
            .encode_wide()
            .chain([0])
            .collect();

        let mut raw = unsafe { (lib.open_adapter)(name_wide.as_ptr()) };
        if raw.is_null() {
            raw = unsafe {
                (lib.create_adapter)(name_wide.as_ptr(), type_wide.as_ptr(), std::ptr::null())
            };
        }
        if raw.is_null() {
            let error = io::Error::last_os_error();
            return Err(format!(
                "Failed to create or open Wintun adapter '{name}': {error}"
            ));
        }
        let handle = Arc::new(AdapterHandle { raw, lib });

        let mut luid = NET_LUID_LH { Value: 0 };
        let mut if_index = 0;
        unsafe { (lib.get_adapter_luid)(raw, &mut luid) };
        let status = unsafe { ConvertInterfaceLuidToIndex(&luid, &mut if_index) };
        if status != 0 {
            let error = io::Error::from_raw_os_error(status as i32);
            return Err(format!(
                "Failed to resolve Wintun interface index for '{name}': {error}"
            ));
        }
        if if_index == 0 {
            return Err(format!(
                "Wintun adapter '{name}' returned interface index 0"
            ));
        }

        Ok(Self {
            handle: Some(handle),
            name: name.to_string(),
            if_index,
        })
    }

    pub fn if_index(&self) -> u32 {
        self.if_index
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn start_session(&self, capacity: u32) -> Result<WintunSession, String> {
        let adapter = self.handle.as_ref().ok_or("Wintun adapter is closed")?;
        let raw = unsafe { (adapter.lib.start_session)(adapter.raw, capacity) };
        if raw.is_null() {
            let error = io::Error::last_os_error();
            return Err(format!("WintunStartSession failed: {error}"));
        }
        let read_event = unsafe { (adapter.lib.get_read_wait_event)(raw) };
        Ok(WintunSession {
            native: RwLock::new(Some(NativeSession {
                raw,
                read_event,
                adapter: adapter.clone(),
            })),
            send_mu: Mutex::new(()),
        })
    }

    pub fn close(&mut self) {
        self.handle.take();
    }
}

struct NativeSession {
    raw: WintunSessionHandle,
    read_event: HANDLE,
    adapter: Arc<AdapterHandle>,
}

// Wintun's packet functions are thread-safe. The enclosing lock excludes session teardown.
unsafe impl Send for NativeSession {}
unsafe impl Sync for NativeSession {}

impl Drop for NativeSession {
    fn drop(&mut self) {
        unsafe { (self.adapter.lib.end_session)(self.raw) };
    }
}

pub struct WintunSession {
    native: RwLock<Option<NativeSession>>,
    send_mu: Mutex<()>,
}

pub struct ReceivedPacket<'a> {
    native: RwLockReadGuard<'a, Option<NativeSession>>,
    send_mu: &'a Mutex<()>,
    data: NonNull<u8>,
    len: usize,
}

impl ReceivedPacket<'_> {
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        // The receive buffer is owned by this guard until release.
        unsafe { std::slice::from_raw_parts_mut(self.data.as_ptr(), self.len) }
    }

    pub(crate) fn reinject(&self) -> bool {
        let data = unsafe { std::slice::from_raw_parts(self.data.as_ptr(), self.len) };
        self.inject_packet(data)
    }

    pub(crate) fn inject_packet(&self, packet: &[u8]) -> bool {
        // Reuse the read guard so a queued session close cannot block a nested read.
        send_packet(self.native.as_ref().unwrap(), self.send_mu, packet)
    }
}

impl Drop for ReceivedPacket<'_> {
    fn drop(&mut self) {
        let native = self.native.as_ref().unwrap();
        unsafe { (native.adapter.lib.release_receive_packet)(native.raw, self.data.as_ptr()) };
    }
}

impl WintunSession {
    #[cfg(test)]
    pub(crate) fn closed_for_test() -> Self {
        Self {
            native: RwLock::new(None),
            send_mu: Mutex::new(()),
        }
    }

    pub fn receive_packet(&self) -> Option<ReceivedPacket<'_>> {
        let native = self
            .native
            .read()
            .unwrap_or_else(|error| error.into_inner());
        let session = native.as_ref()?;
        let mut size = 0;
        let data =
            NonNull::new(unsafe { (session.adapter.lib.receive_packet)(session.raw, &mut size) })?;
        Some(ReceivedPacket {
            native,
            send_mu: &self.send_mu,
            data,
            len: size as usize,
        })
    }

    pub(crate) fn wait_for_packets(&self) {
        let native = self
            .native
            .read()
            .unwrap_or_else(|error| error.into_inner());
        if let Some(session) = native.as_ref() {
            if session.read_event.is_null() {
                std::thread::sleep(Duration::from_millis(1));
            } else {
                unsafe { WaitForSingleObject(session.read_event, 25) };
            }
        }
    }

    pub fn inject_packet(&self, packet: &[u8]) -> bool {
        let native = self
            .native
            .read()
            .unwrap_or_else(|error| error.into_inner());
        native
            .as_ref()
            .is_some_and(|session| send_packet(session, &self.send_mu, packet))
    }

    pub fn end(&mut self) {
        self.end_shared();
    }

    pub(crate) fn end_shared(&self) {
        let native = self
            .native
            .write()
            .unwrap_or_else(|error| error.into_inner())
            .take();
        drop(native);
    }
}

fn send_packet(native: &NativeSession, send_mu: &Mutex<()>, packet: &[u8]) -> bool {
    if packet.is_empty() || packet.len() > u16::MAX as usize {
        return false;
    }

    let _send = send_mu.lock().unwrap_or_else(|error| error.into_inner());
    let lib = native.adapter.lib;
    let buffer = unsafe { (lib.allocate_send_packet)(native.raw, packet.len() as u32) };
    if buffer.is_null() {
        return false;
    }

    // Only the call to WintunSendPacket transfers this ring allocation back to Wintun.
    unsafe {
        std::ptr::copy_nonoverlapping(packet.as_ptr(), buffer, packet.len());
        (lib.send_packet)(native.raw, buffer);
    }
    true
}
