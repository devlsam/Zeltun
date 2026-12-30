use std::fs::OpenOptions;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::sync::Mutex;
use windows_sys::Win32::Foundation::{CloseHandle, ERROR_INSUFFICIENT_BUFFER, HANDLE};
use windows_sys::Win32::Storage::FileSystem::{GetFinalPathNameByHandleW, VOLUME_NAME_DOS};
use windows_sys::Win32::System::Threading::{
    OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_INFORMATION,
    PROCESS_QUERY_LIMITED_INFORMATION,
};

use super::cache::{NAME_MAX_LEN, PROC_CACHE_SETS, PROC_CACHE_WAYS, ProcCacheSlot};

pub(crate) fn final_dos_path(path: &str) -> Option<String> {
    let file = OpenOptions::new().access_mode(0).open(path).ok()?;
    let mut buffer = vec![0u16; 32_768];
    let len = unsafe {
        GetFinalPathNameByHandleW(
            file.as_raw_handle(),
            buffer.as_mut_ptr(),
            buffer.len() as u32,
            VOLUME_NAME_DOS,
        )
    } as usize;
    if len == 0 || len >= buffer.len() {
        return None;
    }
    Some(String::from_utf16_lossy(&buffer[..len]))
}

pub(crate) fn process_path(pid: u32) -> Option<String> {
    if pid == 0 {
        return None;
    }
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if handle.is_null() {
        return None;
    }
    let handle = unsafe { OwnedHandle::from_raw_handle(handle) };
    let mut buffer = [0u16; 520];
    match query_process_path(handle.as_raw_handle(), &mut buffer) {
        Err(error) if error.raw_os_error() == Some(ERROR_INSUFFICIENT_BUFFER as i32) => {
            query_process_path(handle.as_raw_handle(), &mut vec![0u16; 32_768]).ok()
        }
        result => result.ok(),
    }
}

fn query_process_path(handle: HANDLE, buffer: &mut [u16]) -> std::io::Result<String> {
    let mut size = buffer.len() as u32;
    let found = unsafe { QueryFullProcessImageNameW(handle, 0, buffer.as_mut_ptr(), &mut size) };
    if found == 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(String::from_utf16_lossy(&buffer[..size as usize]))
}

pub fn get_process_image_internal(
    proc_cache: &Mutex<[[ProcCacheSlot; PROC_CACHE_WAYS]; PROC_CACHE_SETS]>,
    pid: u32,
    now_sec: u32,
) -> Option<([u8; NAME_MAX_LEN], usize)> {
    if pid == 0 || pid == 4 {
        let mut name = [0u8; NAME_MAX_LEN];
        let s = b"system";
        name[..s.len()].copy_from_slice(s);
        return Some((name, s.len()));
    }

    let set_idx = ((pid >> 2) & ((PROC_CACHE_SETS - 1) as u32)) as usize;

    // 1. Fast read from 4-Way associative cache
    {
        let cache = proc_cache.lock().unwrap_or_else(|e| e.into_inner());
        for i in 0..PROC_CACHE_WAYS {
            let slot = &cache[set_idx][i];
            if slot.pid == pid && (now_sec.saturating_sub(slot.cached_secs)) < 30 {
                return Some((slot.name, slot.name_len as usize));
            }
        }
    }

    // 2. Query Windows Kernel
    let mut h_proc = unsafe {
        OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid)
    };
    if h_proc.is_null() {
        h_proc = unsafe {
            OpenProcess(PROCESS_QUERY_INFORMATION, 0, pid)
        };
        if h_proc.is_null() {
            return None;
        }
    }

    let mut path_buf = [0u16; 520];
    let mut path_size = path_buf.len() as u32;
    let mut long_buf: Vec<u16>;

    let ret = unsafe {
        QueryFullProcessImageNameW(h_proc, 0, path_buf.as_mut_ptr(), &mut path_size)
    };
    let full_path = if ret != 0 && path_size > 0 {
        unsafe { CloseHandle(h_proc) };
        &path_buf[..path_size as usize]
    } else if unsafe { windows_sys::Win32::Foundation::GetLastError() } == ERROR_INSUFFICIENT_BUFFER {
        long_buf = vec![0u16; 32_768];
        let mut long_size = long_buf.len() as u32;
        let ret_long = unsafe {
            QueryFullProcessImageNameW(h_proc, 0, long_buf.as_mut_ptr(), &mut long_size)
        };
        unsafe { CloseHandle(h_proc) };
        if ret_long == 0 || long_size == 0 {
            return None;
        }
        &long_buf[..long_size as usize]
    } else {
        unsafe { CloseHandle(h_proc) };
        return None;
    };

    // Match the same lowercase UTF-8 executable name used by split rules.
    let last_slash = full_path
        .iter()
        .rposition(|&c| c == b'\\' as u16 || c == b'/' as u16)
        .map(|idx| idx + 1)
        .unwrap_or(0);
    let filename_u16 = &full_path[last_slash..];

    let mut name = [0u8; NAME_MAX_LEN];
    let len = if filename_u16.iter().all(|&ch| ch < 128) {
        let len = filename_u16.len().min(NAME_MAX_LEN);
        for (out, &ch) in name.iter_mut().zip(filename_u16) {
            *out = (ch as u8).to_ascii_lowercase();
        }
        len
    } else {
        let chars = char::decode_utf16(filename_u16.iter().copied())
            .map(|ch| ch.unwrap_or(char::REPLACEMENT_CHARACTER));
        crate::router::lowercase_name(chars, &mut name).0
    };

    // 3. Write into 4-Way associative cache
    {
        let mut cache = proc_cache.lock().unwrap_or_else(|e| e.into_inner());
        let mut target_way = None;
        let mut oldest_way = 0;
        let mut oldest_secs = u32::MAX;

        for i in 0..PROC_CACHE_WAYS {
            let slot = &cache[set_idx][i];
            if slot.pid == pid || slot.pid == 0 || now_sec.saturating_sub(slot.cached_secs) >= 30 {
                target_way = Some(i);
                break;
            }
            if slot.cached_secs < oldest_secs {
                oldest_secs = slot.cached_secs;
                oldest_way = i;
            }
        }

        let way = target_way.unwrap_or(oldest_way);
        cache[set_idx][way] = ProcCacheSlot {
            pid,
            name_len: len as u8,
            name,
            cached_secs: now_sec,
        };
    }

    Some((name, len))
}
