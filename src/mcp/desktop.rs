//! Per-installation, opt-in desktop handoff. The GUI owns the read-only
//! connection. No password, database path or raw pages cross this pipe.
use super::*;
use crate::vault::Passphrase;
use sha2::{Digest, Sha256};
use std::{
    fs::{File, OpenOptions},
    os::windows::{
        ffi::OsStringExt,
        fs::OpenOptionsExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    path::PathBuf,
    ptr,
    sync::atomic::{AtomicBool, Ordering},
    thread,
    time::{Duration, Instant},
};
use windows_sys::{
    Win32::{
        Foundation::*,
        Security::{
            Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW,
            SECURITY_ATTRIBUTES,
        },
        Storage::FileSystem::*,
        System::{Pipes::*, Threading::*},
    },
    core::w,
};

const LIMIT: usize = 128 * 1024;
const LIFETIME: Duration = Duration::from_secs(15 * 60);

fn channel() -> io::Result<String> {
    use std::os::windows::ffi::OsStrExt;
    let dir = portable::home()?.canonicalize()?;
    let mut hash = Sha256::new();
    for unit in dir.as_os_str().encode_wide() {
        hash.update(unit.to_le_bytes());
    }
    Ok(format!(r"\\.\pipe\SentinelTrace-MCP-{:x}", hash.finalize()))
}

fn listener() -> io::Result<File> {
    let name: Vec<_> = channel()?.encode_utf16().chain([0]).collect();
    let mut sd = ptr::null_mut();
    // SAFETY: Windows allocates the owner-only descriptor. CreateNamedPipeW
    // copies it synchronously. One non-inheritable server handle is retained.
    unsafe {
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            w!("D:P(A;;GA;;;OW)"),
            1,
            &mut sd,
            ptr::null_mut(),
        ) == 0
        {
            return Err(io::Error::last_os_error());
        }
        let attrs = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd,
            bInheritHandle: 0,
        };
        let h = CreateNamedPipeW(
            name.as_ptr(),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_NOWAIT | PIPE_REJECT_REMOTE_CLIENTS,
            1,
            (LIMIT + 8) as u32,
            (MAX_FRAME + 8) as u32,
            0,
            &attrs,
        );
        let error = io::Error::last_os_error();
        LocalFree(sd);
        if h == INVALID_HANDLE_VALUE {
            return Err(error);
        }
        Ok(File::from_raw_handle(h))
    }
}

fn peer(pid: u32, expected: &str) -> io::Result<()> {
    let mut path = vec![0u16; 32768];
    let mut len = path.len() as u32;
    // SAFETY: only query a non-inherited process handle and copy its image
    // name into an owned, sized UTF-16 buffer. No process memory is read.
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if h.is_null() {
            return Err(io::Error::last_os_error());
        }
        let h = OwnedHandle::from_raw_handle(h);
        if QueryFullProcessImageNameW(h.as_raw_handle(), 0, path.as_mut_ptr(), &mut len) == 0 {
            return Err(io::Error::last_os_error());
        }
    }
    let other = PathBuf::from(std::ffi::OsString::from_wide(&path[..len as usize]));
    if other.canonicalize()? != portable::home()?.join(expected).canonicalize()? {
        return Err(invalid("Unexpected desktop peer."));
    }
    Ok(())
}

fn frame(file: &mut File, data: &[u8], max: usize) -> io::Result<()> {
    if data.len() > max {
        return Err(invalid("Oversized desktop response."));
    }
    file.write_all(&(data.len() as u32).to_le_bytes())?;
    file.write_all(data)
}
fn receive(file: &mut File, until: Instant, stop: &AtomicBool, max: usize) -> io::Result<Vec<u8>> {
    fn read(file: &mut File, until: Instant, stop: &AtomicBool, buf: &mut [u8]) -> io::Result<()> {
        let mut pos = 0;
        while pos < buf.len() {
            if stop.load(Ordering::Acquire) || Instant::now() >= until {
                return Err(invalid("Desktop operation ended."));
            }
            let mut n = 0;
            // SAFETY: only the byte count is requested, with a borrowed pipe.
            if unsafe {
                PeekNamedPipe(
                    file.as_raw_handle(),
                    ptr::null_mut(),
                    0,
                    ptr::null_mut(),
                    &mut n,
                    ptr::null_mut(),
                )
            } == 0
            {
                return Err(io::Error::last_os_error());
            }
            if n == 0 {
                thread::park_timeout(Duration::from_millis(8));
                continue;
            }
            let end = buf.len().min(pos + n as usize);
            file.read_exact(&mut buf[pos..end])?;
            pos = end;
        }
        Ok(())
    }
    let mut prefix = [0; 4];
    read(file, until, stop, &mut prefix)?;
    let size = u32::from_le_bytes(prefix) as usize;
    if size > max {
        return Err(invalid("Invalid desktop frame."));
    }
    let mut body = vec![0; size];
    read(file, until, stop, &mut body)?;
    Ok(body)
}

pub(super) fn request(tool: &str, args: Value) -> Result<Value> {
    let name = channel()?;
    let wait = Instant::now() + Duration::from_secs(3);
    let mut file = loop {
        match OpenOptions::new()
            .read(true)
            .write(true)
            .security_qos_flags(SECURITY_IDENTIFICATION)
            .open(&name)
        {
            Ok(f) => break f,
            Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) && Instant::now() < wait => {
                thread::park_timeout(Duration::from_millis(25));
            }
            Err(e)
                if e.kind() == io::ErrorKind::NotFound && tool == "sentineltrace_list_sessions" =>
            {
                return Ok(
                    json!({"source":"desktop","sharing":false,"items":[],"total":0,
                    "message":"No desktop share. Unlock SentinelTrace, then share selected session IDs from Integrations > MCP. Use source=demo only for explicit sample requests."}),
                );
            }
            Err(e) => return Err(e.into()),
        }
    };
    let mut pid = 0;
    // SAFETY: the connection stays open during peer verification.
    if unsafe { GetNamedPipeServerProcessId(file.as_raw_handle(), &mut pid) } == 0 {
        return Err(invalid("Missing desktop peer.").into());
    }
    peer(pid, "sentineltrace-desktop.exe")?;
    frame(&mut file, &serde_json::to_vec(&(tool, args))?, MAX_FRAME)?;
    let response = receive(
        &mut file,
        Instant::now() + Duration::from_secs(25),
        &AtomicBool::new(false),
        LIMIT,
    )?;
    // The server disconnects only after the buffered response has been read.
    frame(&mut file, b"", 0)?;
    let data: Value = serde_json::from_slice(&response)?;
    if !data.is_object() || data["source"] != "desktop" {
        return Err(invalid("No approved result.").into());
    }
    Ok(data)
}

pub struct Share {
    interrupt: rusqlite::InterruptHandle,
    stop: Arc<AtomicBool>,
    worker: Option<thread::JoinHandle<()>>,
    until: Instant,
    scopes: Vec<i64>,
}
impl Share {
    pub fn start(
        path: &Path,
        key: &Passphrase,
        ids: &str,
        pack: Option<Arc<Pack>>,
    ) -> Result<Self> {
        let scopes = parse_sessions(ids)?;
        if scopes.is_empty() {
            return Err(invalid("請選擇已儲存的工作階段。").into());
        }
        let mut db = Database::open_keyed(path, false, Some(key))?;
        db.scoped_sessions(&scopes, 0, 1)?;
        let interrupt = db.interrupt_handle();
        let mut server = Server {
            db,
            scopes: scopes.clone(),
            pack,
            details: false,
            desktop: false,
            phase: Phase::Ready,
        };
        let mut pipe = listener()
            .map_err(|_| invalid("未能建立本機分享。請確認同一份程式沒有其他視窗正在分享。"))?;
        let stop = Arc::new(AtomicBool::new(false));
        let cancel = stop.clone();
        let until = Instant::now() + LIFETIME;
        let worker = thread::Builder::new()
            .name("sentinel-mcp-share".into())
            .spawn(move || {
                while !cancel.load(Ordering::Acquire) && Instant::now() < until {
                    let h = pipe.as_raw_handle();
                    let mut pid = 0;
                    // SAFETY: the pipe is nonblocking, owned by this one worker
                    // and never closed while one of these calls is pending.
                    let connected = unsafe {
                        ConnectNamedPipe(h, ptr::null_mut());
                        let status = io::Error::last_os_error();
                        if GetNamedPipeClientProcessId(h, &mut pid) != 0 && pid != 0 {
                            true
                        } else {
                            if status.raw_os_error() == Some(ERROR_NO_DATA as i32) {
                                DisconnectNamedPipe(h);
                            }
                            false
                        }
                    };
                    if !connected {
                        thread::park_timeout(Duration::from_millis(50));
                        continue;
                    }
                    if peer(pid, "sentineltrace.exe").is_ok() {
                        let _ = reply(&mut pipe, &mut server, &cancel, until);
                    }
                    // SAFETY: a new client always gets a new frame and identity check.
                    unsafe {
                        DisconnectNamedPipe(h);
                    }
                }
            })?;
        Ok(Self {
            interrupt,
            worker: Some(worker),
            stop,
            until,
            scopes,
        })
    }
    pub fn status(&self) -> Option<Value> {
        let seconds = self
            .until
            .saturating_duration_since(Instant::now())
            .as_secs();
        (seconds > 0 && self.worker.as_ref().is_some_and(|t| !t.is_finished()))
            .then(|| json!({"sessions":self.scopes,"seconds":seconds}))
    }
}
impl Drop for Share {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        self.interrupt.interrupt();
        if let Some(worker) = self.worker.take() {
            worker.thread().unpark();
            let _ = worker.join();
        }
    }
}

fn reply(pipe: &mut File, server: &mut Server, stop: &AtomicBool, until: Instant) -> Result<()> {
    let input = receive(
        pipe,
        until.min(Instant::now() + Duration::from_secs(2)),
        stop,
        MAX_FRAME,
    )?;
    let (name, args): (String, Value) = serde_json::from_slice(&input)?;
    let valid = server
        .catalog()
        .iter()
        .any(|t| t["name"] == name && tools::valid(&args, &t["inputSchema"]));
    let data = if valid {
        server.call(&name, args).ok()
    } else {
        None
    };
    let mut out = data.unwrap_or(Value::Null);
    if out.is_object() {
        out["source"] = "desktop".into();
        out["sharing"] = true.into();
    }
    if stop.load(Ordering::Acquire) || Instant::now() >= until {
        return Ok(());
    }
    frame(pipe, &serde_json::to_vec(&out)?, LIMIT)?;
    receive(
        pipe,
        until.min(Instant::now() + Duration::from_secs(2)),
        stop,
        0,
    )?;
    Ok(())
}
