use std::ffi::c_void;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::PathBuf;
use std::sync::atomic::{AtomicPtr, Ordering};
use windows_sys::Win32::Foundation::{FreeLibrary, HANDLE, HMODULE};
use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows_sys::Win32::System::LibraryLoader::{
    GetModuleFileNameW, GetModuleHandleExW, GetProcAddress, LoadLibraryExW,
    GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
    LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR, LOAD_LIBRARY_SEARCH_SYSTEM32,
};

pub type WintunAdapterHandle = *mut c_void;
pub type WintunSessionHandle = *mut c_void;

pub type FnWintunCreateAdapter = unsafe extern "system" fn(
    name: *const u16,
    tunnel_type: *const u16,
    requested_guid: *const c_void,
) -> WintunAdapterHandle;
pub type FnWintunOpenAdapter = unsafe extern "system" fn(name: *const u16) -> WintunAdapterHandle;
pub type FnWintunCloseAdapter = unsafe extern "system" fn(adapter: WintunAdapterHandle);
pub type FnWintunGetAdapterLUID =
    unsafe extern "system" fn(adapter: WintunAdapterHandle, luid: *mut NET_LUID_LH);
pub type FnWintunStartSession = unsafe extern "system" fn(adapter: WintunAdapterHandle, capacity: u32) -> WintunSessionHandle;
pub type FnWintunEndSession = unsafe extern "system" fn(session: WintunSessionHandle);
pub type FnWintunGetReadWaitEvent = unsafe extern "system" fn(session: WintunSessionHandle) -> HANDLE;
pub type FnWintunReceivePacket =
    unsafe extern "system" fn(session: WintunSessionHandle, packet_size: *mut u32) -> *mut u8;
pub type FnWintunReleaseReceivePacket = unsafe extern "system" fn(session: WintunSessionHandle, packet: *const u8);
pub type FnWintunAllocateSendPacket =
    unsafe extern "system" fn(session: WintunSessionHandle, packet_size: u32) -> *mut u8;
pub type FnWintunSendPacket = unsafe extern "system" fn(session: WintunSessionHandle, packet: *const u8);

pub struct WintunLib {
    pub create_adapter: FnWintunCreateAdapter,
    pub open_adapter: FnWintunOpenAdapter,
    pub close_adapter: FnWintunCloseAdapter,
    pub get_adapter_luid: FnWintunGetAdapterLUID,
    pub start_session: FnWintunStartSession,
    pub end_session: FnWintunEndSession,
    pub get_read_wait_event: FnWintunGetReadWaitEvent,
    pub receive_packet: FnWintunReceivePacket,
    pub release_receive_packet: FnWintunReleaseReceivePacket,
    pub allocate_send_packet: FnWintunAllocateSendPacket,
    pub send_packet: FnWintunSendPacket,
}

static WINTUN_LIB: AtomicPtr<WintunLib> = AtomicPtr::new(std::ptr::null_mut());

fn own_module_dir() -> Option<PathBuf> {
    let mut h_mod: HMODULE = std::ptr::null_mut();
    let ok = unsafe {
        GetModuleHandleExW(
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            own_module_dir as *const u16,
            &mut h_mod,
        )
    };
    if ok == 0 || h_mod.is_null() {
        return None;
    }
    let mut buf = [0u16; 512];
    let len = unsafe { GetModuleFileNameW(h_mod, buf.as_mut_ptr(), buf.len() as u32) } as usize;
    if len == 0 || len >= buf.len() {
        return None;
    }
    let path = PathBuf::from(std::ffi::OsString::from_wide(&buf[..len]));
    path.parent().map(|p| p.to_path_buf())
}

fn find_wintun_dll() -> Option<PathBuf> {
    if let Some(dir) = own_module_dir() {
        let sibling = dir.join("wintun.dll");
        if sibling.is_absolute() && sibling.is_file() {
            return Some(sibling);
        }
    }

    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let next_to_exe = dir.join("wintun.dll");
            if next_to_exe.is_absolute() && next_to_exe.is_file() {
                return Some(next_to_exe);
            }
        }
    }

    #[cfg(any(test, debug_assertions))]
    {
        let dev_asset = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("assets")
            .join("wintun.dll");
        if dev_asset.is_absolute() && dev_asset.is_file() {
            return Some(dev_asset);
        }
    }

    None
}

struct ModuleGuard(HMODULE);

impl Drop for ModuleGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                let _ = FreeLibrary(self.0);
            }
        }
    }
}

impl WintunLib {
    pub fn get() -> Result<&'static WintunLib, String> {
        let ptr = WINTUN_LIB.load(Ordering::Acquire);
        if !ptr.is_null() {
            return Ok(unsafe { &*ptr });
        }

        let path = find_wintun_dll().ok_or_else(|| {
            "wintun.dll not found beside zeltun.dll or the host executable".to_string()
        })?;

        let mut wide_path: Vec<u16> = path.as_os_str().encode_wide().collect();
        wide_path.push(0);

        let h_mod = unsafe {
            LoadLibraryExW(
                wide_path.as_ptr(),
                std::ptr::null_mut(),
                LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32,
            )
        };
        if h_mod.is_null() {
            return Err(format!(
                "Failed to load wintun.dll from {:?}: {}",
                path,
                std::io::Error::last_os_error()
            ));
        }
        let guard = ModuleGuard(h_mod);

        macro_rules! get_proc {
            ($h:expr, $fn_type:ty, $name:expr) => {{
                let p = unsafe { GetProcAddress($h, concat!($name, "\0").as_ptr()) };
                if p.is_none() {
                    return Err(format!("Missing symbol in wintun.dll: {}", $name));
                }
                unsafe { std::mem::transmute::<unsafe extern "system" fn() -> isize, $fn_type>(p.unwrap()) }
            }};
        }

        let lib = Box::new(WintunLib {
            create_adapter: get_proc!(h_mod, FnWintunCreateAdapter, "WintunCreateAdapter"),
            open_adapter: get_proc!(h_mod, FnWintunOpenAdapter, "WintunOpenAdapter"),
            close_adapter: get_proc!(h_mod, FnWintunCloseAdapter, "WintunCloseAdapter"),
            get_adapter_luid: get_proc!(h_mod, FnWintunGetAdapterLUID, "WintunGetAdapterLUID"),
            start_session: get_proc!(h_mod, FnWintunStartSession, "WintunStartSession"),
            end_session: get_proc!(h_mod, FnWintunEndSession, "WintunEndSession"),
            get_read_wait_event: get_proc!(h_mod, FnWintunGetReadWaitEvent, "WintunGetReadWaitEvent"),
            receive_packet: get_proc!(h_mod, FnWintunReceivePacket, "WintunReceivePacket"),
            release_receive_packet: get_proc!(
                h_mod,
                FnWintunReleaseReceivePacket,
                "WintunReleaseReceivePacket"
            ),
            allocate_send_packet: get_proc!(h_mod, FnWintunAllocateSendPacket, "WintunAllocateSendPacket"),
            send_packet: get_proc!(h_mod, FnWintunSendPacket, "WintunSendPacket"),
        });

        let raw = Box::into_raw(lib);
        if WINTUN_LIB
            .compare_exchange(
                std::ptr::null_mut(),
                raw,
                Ordering::Release,
                Ordering::Acquire,
            )
            .is_ok()
        {
            // Keep the winning module loaded for the life of the host process.
            std::mem::forget(guard);
        } else {
            unsafe { drop(Box::from_raw(raw)) };
            // `guard` drops here and calls FreeLibrary on the duplicate handle.
        }

        Ok(unsafe { &*WINTUN_LIB.load(Ordering::Acquire) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn find_wintun_dll_returns_existing_absolute_path() {
        let path = find_wintun_dll().expect("wintun.dll should be found during tests");
        assert!(path.is_absolute(), "path must be absolute: {path:?}");
        assert!(path.is_file(), "path must be an existing file: {path:?}");
        assert!(
            path.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.eq_ignore_ascii_case("wintun.dll")),
            "unexpected filename: {path:?}"
        );
    }
}
