use windows_sys::core::GUID;

// 64-bit user/kernel ABI for Mullvad's signed split-tunnel driver 1.3.0.0.
// The variable-length structures store path offsets relative to their string table.
pub(super) const INITIALIZE: u32 = 0x8000_0004;
pub(super) const DEQUEUE_EVENT: u32 = 0x8000_0008;
pub(super) const REGISTER_PROCESSES: u32 = 0x8000_000c;
pub(super) const REGISTER_ADDRESSES: u32 = 0x8000_0010;
pub(super) const SET_CONFIGURATION: u32 = 0x8000_0018;
pub(super) const CLEAR_CONFIGURATION: u32 = 0x8000_0023;
pub(super) const GET_STATE: u32 = 0x8000_0024;
pub(super) const RESET: u32 = 0x8000_002f;

pub(super) const STARTED: u64 = 1;
pub(super) const INITIALIZED: u64 = 2;
pub(super) const READY: u64 = 3;
pub(super) const ENGAGED: u64 = 4;

const HEADER_SIZE: usize = 16;
const PATH_ENTRY_SIZE: usize = 16;
const PROCESS_ENTRY_SIZE: usize = 32;

pub(super) struct Process {
    pub(super) pid: u32,
    pub(super) parent: u32,
    pub(super) image: Vec<u16>,
}

fn write_u64(destination: &mut [u8], value: u64) {
    destination[..8].copy_from_slice(&value.to_le_bytes());
}

fn add_path(table: &mut Vec<u8>, entry: &mut [u8], path: &[u16]) -> Result<(), String> {
    let bytes = u16::try_from(path.len().saturating_mul(2))
        .map_err(|_| "Ghost Lane device path is too long")?;
    if bytes != 0 {
        write_u64(entry, table.len() as u64);
        entry[8..10].copy_from_slice(&bytes.to_le_bytes());
        table.extend(path.iter().flat_map(|unit| unit.to_le_bytes()));
    }
    Ok(())
}

fn finish(mut entries: Vec<u8>, count: usize, mut strings: Vec<u8>) -> Vec<u8> {
    // The pinned driver expects a nonempty string area even for a process
    // snapshot containing only processes whose image names were unavailable.
    if strings.is_empty() {
        strings.extend([0, 0]);
    }
    let total = entries.len() + strings.len();
    write_u64(&mut entries, count as u64);
    write_u64(&mut entries[8..], total as u64);
    entries.append(&mut strings);
    entries
}

pub(super) fn apps<'a>(paths: impl ExactSizeIterator<Item = &'a Vec<u16>>) -> Result<Vec<u8>, String> {
    let count = paths.len();
    let offset = count.checked_mul(PATH_ENTRY_SIZE).and_then(|bytes| bytes.checked_add(HEADER_SIZE))
        .filter(|&bytes| u32::try_from(bytes).is_ok())
        .ok_or("Ghost Lane configuration exceeds the IOCTL buffer size")?;
    let mut buffer = vec![0; offset];
    let mut strings = Vec::new();
    for (entry, path) in buffer[HEADER_SIZE..]
        .as_chunks_mut::<PATH_ENTRY_SIZE>()
        .0
        .iter_mut()
        .zip(paths)
    {
        add_path(&mut strings, entry, path)?;
    }
    if offset.checked_add(strings.len()).and_then(|bytes| u32::try_from(bytes).ok()).is_none() {
        return Err("Ghost Lane configuration exceeds the IOCTL buffer size".into());
    }
    Ok(finish(buffer, count, strings))
}

pub(super) fn processes(processes: &[Process]) -> Result<Vec<u8>, String> {
    let mut buffer = vec![0; HEADER_SIZE + processes.len() * PROCESS_ENTRY_SIZE];
    let mut strings = Vec::new();
    for (entry, process) in buffer[HEADER_SIZE..]
        .as_chunks_mut::<PROCESS_ENTRY_SIZE>()
        .0
        .iter_mut()
        .zip(processes)
    {
        write_u64(entry, u64::from(process.pid));
        write_u64(&mut entry[8..], u64::from(process.parent));
        add_path(&mut strings, &mut entry[16..], &process.image)?;
    }
    Ok(finish(buffer, processes.len(), strings))
}

pub(super) fn addresses(tunnel: [u8; 4], internet: [u8; 4]) -> [u8; 40] {
    // Zeltun's Wintun transport is IPv4. Zero the two unused IPv6 roles.
    let mut buffer = [0; 40];
    buffer[..4].copy_from_slice(&tunnel);
    buffer[4..8].copy_from_slice(&internet);
    buffer
}

pub(super) fn sublayers(guids: [GUID; 2]) -> [u8; 32] {
    let mut buffer = [0; 32];
    for (bytes, guid) in buffer.as_chunks_mut::<16>().0.iter_mut().zip(guids) {
        bytes[..4].copy_from_slice(&guid.data1.to_le_bytes());
        bytes[4..6].copy_from_slice(&guid.data2.to_le_bytes());
        bytes[6..8].copy_from_slice(&guid.data3.to_le_bytes());
        bytes[8..].copy_from_slice(&guid.data4);
    }
    buffer
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(bytes: &[u8]) -> u64 {
        u64::from_le_bytes(bytes[..8].try_into().unwrap())
    }

    #[test]
    fn path_entries_point_into_the_trailing_utf16_table() {
        let output = apps([vec![0x41], vec![0x42, 0x43]].iter()).unwrap();
        assert_eq!(read(&output), 2);
        assert_eq!(read(&output[8..]), output.len() as u64);
        assert_eq!(read(&output[16..]), 0);
        assert_eq!(read(&output[32..]), 2);
        assert_eq!(&output[40..42], [4, 0]);
        assert_eq!(&output[48..], [0x41, 0, 0x42, 0, 0x43, 0]);
    }

    #[test]
    fn process_and_adapter_roles_match_the_pinned_driver_layout() {
        let output = processes(&[Process {
            pid: 18,
            parent: 4,
            image: vec![],
        }])
        .unwrap();
        assert_eq!(read(&output[16..]), 18);
        assert_eq!(read(&output[24..]), 4);
        assert_eq!(&output[40..42], [0, 0]);
        assert_eq!(output.len(), 50);
        let roles = addresses([198, 18, 0, 2], [192, 168, 1, 3]);
        assert_eq!(&roles[..8], [198, 18, 0, 2, 192, 168, 1, 3]);
        assert_eq!(&roles[8..], [0; 32]);
    }

    #[test]
    fn wfp_guids_are_encoded_in_windows_struct_order() {
        let guid = GUID::from_u128(0x01234567_89ab_cdef_0123_456789abcdef);
        assert_eq!(
            &sublayers([guid, guid])[..8],
            [0x67, 0x45, 0x23, 0x01, 0xab, 0x89, 0xef, 0xcd]
        );
    }
}
