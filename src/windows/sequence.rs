//! Windows 11 build 26100.4770 and newer. Resolve at runtime per winternl.h.
use super::{BTreeMap, Process, io};
use std::{ffi::c_void, mem::size_of};
use windows_sys::{
    Win32::{Foundation::*, System::LibraryLoader::*},
    core::w,
};

type Query = unsafe extern "system" fn(i32, *mut c_void, u32, *mut u32) -> NTSTATUS;
const SYSTEM_BASIC_PROCESS_INFORMATION: i32 = 252;

#[repr(C)]
struct BasicProcess {
    next: u32,
    pid: usize,
    parent: usize,
    sequence: u64,
    image: UNICODE_STRING,
}

#[derive(Clone, Copy)]
pub(super) enum Source {
    Sequence(Query),
    ToolHelp,
}
impl Source {
    pub(super) fn detect() -> Self {
        // SAFETY: ntdll is loaded for the process lifetime. Both strings are
        // terminated constants and Query follows the SDK's system ABI.
        unsafe {
            let module = GetModuleHandleW(w!("ntdll.dll"));
            if !module.is_null()
                && let Some(f) = GetProcAddress(module, c"NtQuerySystemInformation".as_ptr().cast())
            {
                let query = std::mem::transmute::<unsafe extern "system" fn() -> isize, Query>(f);
                let candidate = Self::Sequence(query);
                match candidate.read() {
                    Ok(_) => return candidate,
                    Err(e) => eprintln!(
                        "sequence IDs unavailable ({e}); using ToolHelp and creation times"
                    ),
                }
            }
        }
        Self::ToolHelp
    }

    pub(super) fn read(self) -> io::Result<BTreeMap<u32, Process>> {
        let Self::Sequence(query) = self else {
            return super::processes().map_err(|e| io::Error::other(format!("ToolHelp: {e}")));
        };
        let mut words = vec![0u64; 16384];
        for _ in 0..6 {
            let mut returned = 0;
            let capacity = (words.len() * 8) as u32;
            // SAFETY: 8-byte aligned, initialized output buffer and exact byte capacity.
            let status = unsafe {
                query(
                    SYSTEM_BASIC_PROCESS_INFORMATION,
                    words.as_mut_ptr().cast(),
                    capacity,
                    &mut returned,
                )
            };
            match status {
                STATUS_SUCCESS if returned <= capacity => {
                    // SAFETY: u64 storage is initialized and returned is bounded.
                    let bytes = unsafe {
                        std::slice::from_raw_parts(words.as_ptr().cast::<u8>(), returned as usize)
                    };
                    return parse(bytes);
                }
                STATUS_INFO_LENGTH_MISMATCH | STATUS_BUFFER_TOO_SMALL
                    if returned <= 32 * 1024 * 1024 =>
                {
                    words.resize((returned as usize / 8) + 8192, 0);
                }
                _ => {
                    return Err(io::Error::other(format!(
                        "SystemBasicProcessInformation NTSTATUS 0x{status:08X}"
                    )));
                }
            }
        }
        Err(io::Error::other("unstable process table"))
    }
}

fn malformed() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid SYSTEM_BASICPROCESS_INFORMATION",
    )
}

fn parse(mut bytes: &[u8]) -> io::Result<BTreeMap<u32, Process>> {
    let mut processes = BTreeMap::new();
    loop {
        if bytes.len() < size_of::<BasicProcess>() {
            return Err(malformed());
        }
        // SAFETY: fixed fields fit, no references are formed to OS pointers.
        let entry = unsafe { bytes.as_ptr().cast::<BasicProcess>().read_unaligned() };
        let next = entry.next as usize;
        let size = if next == 0 { bytes.len() } else { next };
        if size < size_of::<BasicProcess>() || size > bytes.len() {
            return Err(malformed());
        }
        let pid = u32::try_from(entry.pid).map_err(|_| malformed())?;
        let parent_pid = u32::try_from(entry.parent).map_err(|_| malformed())?;
        let len = entry.image.Length as usize;
        let name = if len == 0 {
            if pid == 0 { "[idle]" } else { "[unknown]" }.to_owned()
        } else {
            let offset = (entry.image.Buffer as usize)
                .checked_sub(bytes.as_ptr() as usize)
                .ok_or_else(malformed)?;
            if len % 2 != 0
                || offset < size_of::<BasicProcess>()
                || offset > size
                || len > size - offset
            {
                return Err(malformed());
            }
            let utf16 = bytes[offset..offset + len]
                .as_chunks::<2>()
                .0
                .iter()
                .map(|v| u16::from_ne_bytes([v[0], v[1]]));
            String::from_utf16_lossy(&utf16.collect::<Vec<_>>())
        };
        let birth = (pid != 0).then(|| format!("seq:{}", entry.sequence));
        if processes
            .insert(
                pid,
                Process {
                    pid,
                    parent_pid,
                    name,
                    birth,
                },
            )
            .is_some()
        {
            return Err(malformed());
        }
        if next == 0 {
            return Ok(processes);
        }
        bytes = &bytes[next..];
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_truncated_and_out_of_range_records() {
        assert!(parse(&[0; 8]).is_err());
        let mut b = [0u8; size_of::<BasicProcess>()];
        b[..4].copy_from_slice(&u32::MAX.to_ne_bytes());
        assert!(parse(&b).is_err());
        b[..4].fill(0);
        b[std::mem::offset_of!(BasicProcess, image)] = 2;
        assert!(parse(&b).is_err());
    }

    #[test]
    fn both_collectors_identify_the_test_process() {
        let pid = std::process::id();
        let expected = std::env::current_exe().unwrap();
        for source in [Source::ToolHelp, Source::detect()] {
            let list = source.read().unwrap();
            let p = &list[&pid];
            assert_eq!(p.name, expected.file_name().unwrap().to_str().unwrap());
            assert!(p.birth.is_some());
            assert_eq!(p, &source.read().unwrap()[&pid]);
        }
    }
}
