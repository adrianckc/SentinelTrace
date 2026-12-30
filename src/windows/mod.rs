pub mod capture;
pub mod etw;
mod network;
pub use network::local_ipv4;
mod sequence;
use crate::model::*;
use std::{
    collections::BTreeMap,
    io,
    time::{SystemTime, UNIX_EPOCH},
};
use windows_sys::Win32::{
    Foundation::*,
    System::{Diagnostics::ToolHelp::*, Threading::*},
};

#[derive(Default)]
pub struct WindowsCollector {
    source: Option<sequence::Source>,
}

pub fn process_tree(root: Option<u32>) -> io::Result<Vec<crate::tree::Node>> {
    crate::tree::build(&sequence::Source::detect().read()?, root)
}

struct OwnedHandle(HANDLE);
impl Drop for OwnedHandle {
    fn drop(&mut self) {
        // SAFETY: only valid owned handles are wrapped, exactly once.
        unsafe {
            CloseHandle(self.0);
        }
    }
}

fn birth(pid: u32) -> Option<u64> {
    if pid == 0 {
        return None;
    }
    // SAFETY: read-only access, no handle inheritance.
    let raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if raw.is_null() {
        return None;
    }
    let handle = OwnedHandle(raw);
    let [mut created, mut exit, mut kernel, mut user] = [FILETIME::default(); 4];
    // SAFETY: handle remains open, output pointers refer to distinct FILETIMEs.
    let ok = unsafe { GetProcessTimes(handle.0, &mut created, &mut exit, &mut kernel, &mut user) };
    (ok != 0)
        .then_some((u64::from(created.dwHighDateTime) << 32) | u64::from(created.dwLowDateTime))
}

fn processes() -> io::Result<BTreeMap<u32, Process>> {
    // Avoid attaching a recycled process born after the ToolHelp snapshot to
    // the previous executable's name. FILETIME is in 100 ns ticks since 1601.
    let cutoff = 116444736000000000
        + (SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(io::Error::other)?
            .as_nanos()
            / 100) as u64;
    // SAFETY: the process snapshot flag ignores the pid argument.
    let raw = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if raw == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    let snapshot = OwnedHandle(raw);
    let mut entry = PROCESSENTRY32W {
        dwSize: size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };
    let mut result = BTreeMap::new();
    // SAFETY: entry has the required size and lives through each synchronous call.
    if unsafe { Process32FirstW(snapshot.0, &mut entry) } == 0 {
        return Err(io::Error::last_os_error());
    }
    loop {
        let pid = entry.th32ProcessID;
        let end = entry
            .szExeFile
            .iter()
            .position(|c| *c == 0)
            .unwrap_or(entry.szExeFile.len());
        let name = String::from_utf16_lossy(&entry.szExeFile[..end]);
        let birth = birth(pid).filter(|v| *v <= cutoff).map(|v| v.to_string());
        result.insert(
            pid,
            Process {
                pid,
                parent_pid: entry.th32ParentProcessID,
                name,
                birth,
            },
        );
        // SAFETY: same initialized entry and live snapshot as above.
        if unsafe { Process32NextW(snapshot.0, &mut entry) } == 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() != Some(ERROR_NO_MORE_FILES as i32) {
                return Err(err);
            }
            break;
        }
    }
    Ok(result)
}

impl Collector for WindowsCollector {
    fn sample(&mut self) -> io::Result<Snapshot> {
        let source = *self.source.get_or_insert_with(sequence::Source::detect);
        let processes = source.read()?;
        let rows = network::read()?;
        let after = source.read()?;
        let mut sample = Snapshot {
            processes,
            ..Default::default()
        };
        for (mut ep, state) in rows {
            // Check the same process instance brackets all four table reads.
            // TIME_WAIT is a kernel remnant, not proof of a live owner.
            if state != "TIME_WAIT"
                && state != "CLOSED"
                && ep.pid != 0
                && let Some(before) = sample.processes.get(&ep.pid)
                && after.get(&ep.pid) == Some(before)
            {
                ep.owner_birth = before.birth.clone();
            }
            let info = sample.sockets.entry(ep).or_insert_with(|| SocketInfo {
                state: state.into(),
                count: 0,
            });
            info.count += 1;
        }
        Ok(sample)
    }
}
