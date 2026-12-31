//! A one-session, local-only channel to a copy of this executable. Only the
//! collection path enters the elevated process. The GUI, filters, rule policy,
//! replay and file dialogs never run in the privileged worker.
use crate::{
    source::{self, Mode, Start},
    store::{Shared, invalid},
};
use sentineltrace::{
    detection::policy::Policy,
    packet,
    pcap::Frame,
    windows::{capture, etw},
};
use std::{
    env,
    fs::{File, OpenOptions},
    io::{self, BufRead, BufReader, BufWriter, Read, Write},
    os::windows::{
        ffi::{OsStrExt, OsStringExt},
        fs::OpenOptionsExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    ptr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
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
        System::{Com::*, Pipes::*, Threading::*},
        UI::Shell::*,
    },
    core::{GUID, w},
};

fn channel(token: &str) -> String {
    format!(r"\\.\pipe\SentinelTrace-{token}")
}
fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}
fn create() -> io::Result<(File, String)> {
    let mut guid = GUID::from_u128(0);
    // SAFETY: CoCreateGuid initializes one GUID and retains no pointers.
    if unsafe { CoCreateGuid(&mut guid) } < 0 {
        return Err(io::Error::other(crate::locale::label(
            "無法建立收集工作階段。",
            "Unable to create collection session.",
        )));
    }
    let token = format!(
        "{:08x}{:04x}{:04x}{:016x}",
        guid.data1,
        guid.data2,
        guid.data3,
        u64::from_be_bytes(guid.data4)
    );
    let name = wide(&channel(&token));
    let mut sd = ptr::null_mut();
    // SAFETY: The descriptor is local-allocated by Windows and only needed
    // during CreateNamedPipeW. Deny remote connections, extra instances and
    // anonymous/Everyone access. Validate the connecting PID separately.
    let handle = unsafe {
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            w!("D:P(A;;GA;;;OW)(A;;GA;;;BA)(A;;GA;;;SY)"),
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
            4096,
            262144,
            0,
            &attrs,
        );
        let error = io::Error::last_os_error();
        LocalFree(sd);
        if h == INVALID_HANDLE_VALUE {
            return Err(error);
        }
        h
    };
    // SAFETY: this is the unique, non-inherited owner of the server handle.
    Ok((unsafe { File::from_raw_handle(handle) }, token))
}

struct Child(OwnedHandle);
impl Child {
    fn done(&self, ms: u32) -> bool {
        // SAFETY: the process handle stays alive across the wait.
        unsafe { WaitForSingleObject(self.0.as_raw_handle(), ms) == WAIT_OBJECT_0 }
    }
}

fn launch(token: &str) -> io::Result<Child> {
    let exe: Vec<u16> = env::current_exe()?
        .as_os_str()
        .encode_wide()
        .chain([0])
        .collect();
    let args = wide(&format!("--collector {} {token}", std::process::id()));
    let mut info = SHELLEXECUTEINFOW {
        cbSize: size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC | SEE_MASK_FLAG_NO_UI,
        lpVerb: w!("runas"),
        lpFile: exe.as_ptr(),
        lpParameters: args.as_ptr(),
        nShow: 0,
        ..Default::default()
    };
    // SAFETY: called on a dedicated thread, strings and output live until
    // ShellExecuteExW returns. No file or arbitrary arguments from the webview.
    unsafe {
        let status = CoInitializeEx(ptr::null(), COINIT_APARTMENTTHREADED as u32);
        if status < 0 {
            return Err(io::Error::other(crate::locale::label(
                "無法初始化 Windows Shell。",
                "Unable to initialize Windows Shell.",
            )));
        }
        let ok = ShellExecuteExW(&mut info) != 0;
        let error = io::Error::last_os_error();
        CoUninitialize();
        if !ok {
            if error.raw_os_error() == Some(ERROR_CANCELLED as i32) {
                return Err(io::Error::other(crate::locale::label(
                    "已取消 UAC，沒有開始監察。",
                    "UAC was canceled. Monitoring did not start.",
                )));
            }
            return Err(error);
        }
        if info.hProcess.is_null() {
            return Err(io::Error::other(crate::locale::label(
                "未能核對收集程序。",
                "Failed to verify the collector process.",
            )));
        }
        Ok(Child(OwnedHandle::from_raw_handle(info.hProcess)))
    }
}

fn accept(pipe: &File, child: &Child) -> io::Result<()> {
    let h = pipe.as_raw_handle();
    let until = Instant::now() + Duration::from_secs(10);
    loop {
        let mut pid = 0;
        // SAFETY: nonblocking byte pipe has no overlapping I/O. Neither
        // handle can be closed while the owning objects are borrowed.
        unsafe {
            ConnectNamedPipe(h, ptr::null_mut());
            if GetNamedPipeClientProcessId(h, &mut pid) != 0 && pid != 0 {
                if pid == GetProcessId(child.0.as_raw_handle()) {
                    return Ok(());
                }
                return Err(io::Error::other(crate::locale::label(
                    "收集程序身份不符。",
                    "Collector process identity mismatch.",
                )));
            }
        }
        if child.done(15) || Instant::now() >= until {
            return Err(io::Error::other(crate::locale::label(
                "收集程序未能連接。",
                "Collector process failed to connect.",
            )));
        }
    }
}

fn available(pipe: &File) -> io::Result<u32> {
    let mut n = 0;
    // SAFETY: no data buffer is supplied. Only n is written.
    if unsafe {
        PeekNamedPipe(
            pipe.as_raw_handle(),
            ptr::null_mut(),
            0,
            ptr::null_mut(),
            &mut n,
            ptr::null_mut(),
        )
    } == 0
    {
        Err(io::Error::last_os_error())
    } else {
        Ok(n)
    }
}

struct Receiver<'a> {
    pipe: File,
    child: &'a Child,
    stop: Arc<AtomicBool>,
    sent: bool,
    deadline: Instant,
}
impl Read for Receiver<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            if !self.sent && self.stop.load(Ordering::Relaxed) {
                self.sent = true;
                let _ = self.pipe.write_all(b"x");
            }
            match available(&self.pipe) {
                Ok(0) if self.child.done(0) => return Ok(0),
                Ok(0) => {}
                Ok(_) => return self.pipe.read(buf),
                Err(e) if e.kind() == io::ErrorKind::BrokenPipe => return Ok(0),
                Err(e) => return Err(e),
            }
            if Instant::now() > self.deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    crate::locale::label("收集程序逾時。", "Collector process timed out."),
                ));
            }
            thread::sleep(Duration::from_millis(15))
        }
    }
}

fn first_line(reader: &mut impl BufRead) -> io::Result<String> {
    let mut first = String::new();
    reader.by_ref().take(4097).read_line(&mut first)?;
    if first.len() > 4096 || !first.ends_with('\n') {
        return Err(invalid(crate::locale::label(
            "收集資料流未正常啟動。",
            "Collection stream did not start properly.",
        )));
    }
    if let Some(msg) = first.strip_prefix("ERR ") {
        return Err(io::Error::other(msg.trim().to_owned()));
    }
    Ok(first)
}

fn stream(mut rx: impl BufRead, req: &Start, store: &Shared, policy: Policy) -> io::Result<()> {
    let first = first_line(&mut rx)?;
    match req.mode {
        Mode::Timeline => {
            source::timeline(BufReader::new(first.as_bytes().chain(rx)), store, policy)
        }
        Mode::Packet if first == "PACKETS\n" => {
            store.lock().unwrap().ready();
            loop {
                let mut header = [0u8; 12];
                rx.read_exact(&mut header)?;
                let n = u32::from_le_bytes(header[..4].try_into().unwrap()) as usize;
                if n == 0 {
                    return Ok(());
                }
                if n > 65535 {
                    return Err(invalid(crate::locale::label(
                        "不支援的封包長度。",
                        "Unsupported packet length.",
                    )));
                }
                let us = u64::from_le_bytes(header[4..].try_into().unwrap());
                let mut data = vec![0; n];
                rx.read_exact(&mut data)?;
                store.lock().unwrap().packet(
                    Frame {
                        link: 101,
                        us,
                        original: n as u32,
                        data: &data,
                    },
                    req.dns_port,
                )?;
            }
        }
        _ => Err(invalid(crate::locale::label(
            "收集程序模式不符。",
            "Collector process mode mismatch.",
        ))),
    }
}

pub fn collect(
    req: Start,
    store: &Shared,
    policy: Policy,
    pair: Option<crate::observer::Target>,
) -> io::Result<()> {
    let (mut pipe, token) = create()?;
    let stop = store.lock().unwrap().cancel.clone();
    let child = launch(&token)?;
    let result = (|| {
        accept(&pipe, &child)?;
        if stop.load(Ordering::Relaxed) {
            return Err(io::Error::other(crate::locale::label(
                "已取消監察。",
                "Monitoring canceled.",
            )));
        }
        let companion = pair
            .map(|target| crate::observer::Observer::start(req.clone(), target))
            .transpose()?;
        let config = serde_json::to_string(&req)? + "\n";
        pipe.write_all(config.as_bytes())?;
        let rx = Receiver {
            pipe,
            child: &child,
            stop,
            sent: false,
            deadline: Instant::now() + Duration::from_secs(req.seconds + 15),
        };
        stream(BufReader::with_capacity(65536, rx), &req, store, policy)?;
        if let Some(observer) = companion {
            match observer.finish() {
                Ok(rec) => store.lock().unwrap().companion = Some(rec),
                Err(e) => {
                    store.lock().unwrap().note = format!(
                        "{}{e}",
                        crate::locale::label(
                            "配對觀察無法完成，已保留封包。",
                            "Pairing did not finish. Captured packets were retained. "
                        )
                    )
                }
            }
        }
        Ok(())
    })();
    // Closing the pipe is also a stop signal if a size limit or error is hit.
    if !child.done(8000) {
        return Err(io::Error::other(crate::locale::label(
            "收集程序未能按時結束，請核對 Windows 工作階段。",
            "Collector process did not exit on time. Check the Windows session.",
        )));
    }
    result
}

fn open_client(parent: u32, token: &str) -> io::Result<File> {
    if parent == 0 || token.len() != 32 || !token.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(invalid("invalid collector invocation"));
    }
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .security_qos_flags(SECURITY_IDENTIFICATION)
        .open(channel(token))?;
    let mut server = 0;
    // SAFETY: Win32 only writes to initialized buffers, and the verified process
    // handle is query-only. Never send elevated data to a different program.
    unsafe {
        if GetNamedPipeServerProcessId(file.as_raw_handle(), &mut server) == 0 || server != parent {
            return Err(invalid("unexpected server PID"));
        }
        let raw = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, parent);
        if raw.is_null() {
            return Err(io::Error::last_os_error());
        }
        let process = OwnedHandle::from_raw_handle(raw);
        let mut buf = vec![0u16; 32768];
        let mut len = buf.len() as u32;
        if QueryFullProcessImageNameW(process.as_raw_handle(), 0, buf.as_mut_ptr(), &mut len) == 0 {
            return Err(io::Error::last_os_error());
        }
        let path = std::path::PathBuf::from(std::ffi::OsString::from_wide(&buf[..len as usize]));
        if path != env::current_exe()? {
            return Err(invalid("unexpected server executable"));
        }
    }
    Ok(file)
}

fn matches_packet(req: &Start, frame: &Frame<'_>) -> bool {
    if req.port.is_none() && req.peer.is_none() {
        return true;
    }
    packet::decode(frame.link, frame.data, req.dns_port).is_some_and(|p| {
        req.port
            .is_none_or(|port| p.source.port() == port || p.destination.port() == port)
            && req
                .peer
                .is_none_or(|ip| p.source.ip() == ip || p.destination.ip() == ip)
    })
}

fn worker(pipe: &File) -> io::Result<()> {
    let mut input = BufReader::new(pipe);
    let req: Start = serde_json::from_str(&first_line(&mut input)?)?;
    req.validate()?;
    let stop = || !matches!(available(pipe), Ok(0));
    // BufReader may have consumed a stop byte together with the config.
    if !input.buffer().is_empty() || stop() {
        return Err(io::Error::other(crate::locale::label(
            "已取消監察。",
            "Monitoring canceled.",
        )));
    }
    match req.mode {
        Mode::Timeline => {
            let birth = req
                .birth
                .as_deref()
                .ok_or_else(|| invalid("missing process identity"))?;
            let mut writer = BufWriter::with_capacity(65536, pipe);
            etw::stream_subtree(req.pid.unwrap(), birth, req.seconds, &mut writer, stop)?;
            writer.flush()
        }
        Mode::Packet => {
            let mut output = pipe;
            capture::live_controlled(
                req.ip.unwrap(),
                req.seconds,
                || (&*pipe).write_all(b"PACKETS\n"),
                stop,
                |f| {
                    if matches_packet(&req, &f) {
                        let mut buf = Vec::with_capacity(f.data.len() + 12);
                        buf.extend_from_slice(&(f.data.len() as u32).to_le_bytes());
                        buf.extend_from_slice(&f.us.to_le_bytes());
                        buf.extend_from_slice(f.data);
                        output.write_all(&buf)?;
                    }
                    Ok(())
                },
            )?;
            output.write_all(&[0; 12])
        }
        Mode::Basic => Err(invalid("basic mode needs no elevated process")),
    }
}

pub fn collector(parent: u32, token: &str) -> io::Result<()> {
    let mut file = open_client(parent, token)?;
    let result = worker(&file);
    if let Err(ref err) = result {
        let _ = writeln!(file, "ERR {}", err.to_string().replace(['\r', '\n'], " "));
    }
    result
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::Store;
    use serde_json::{Value, json};
    use std::sync::Mutex;

    fn parse(v: Value) -> Start {
        serde_json::from_value(v).unwrap()
    }
    fn session() -> Shared {
        Arc::new(Mutex::new(Store::new("packet", "test".into(), true, 3)))
    }

    #[test]
    fn local_channel_checks_both_identities_and_handles_stop_and_eof() {
        let (mut pipe, token) = create().unwrap();
        assert!(open_client(1, "wrong").is_err());
        let pid = std::process::id();
        let mut client = open_client(pid, &token).unwrap();
        // SAFETY: limited query/synchronization access to the test itself.
        let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | 0x100000, 0, pid) };
        assert!(!h.is_null());
        let child = Child(unsafe { OwnedHandle::from_raw_handle(h) });
        accept(&pipe, &child).unwrap();
        pipe.write_all(b"config\n").unwrap();
        assert_eq!(
            first_line(&mut BufReader::new(&client)).unwrap(),
            "config\n"
        );
        let mut rx = Receiver {
            pipe,
            child: &child,
            stop: Arc::new(AtomicBool::new(true)),
            sent: false,
            deadline: Instant::now() + Duration::from_secs(2),
        };
        client.write_all(b"ok").unwrap();
        let mut buf = [0; 2];
        rx.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"ok");
        assert_eq!(available(&client).unwrap(), 1);
        client.read_exact(&mut buf[..1]).unwrap();
        assert_eq!(buf[0], b'x');
        drop(client);
        assert_eq!(rx.read(&mut buf).unwrap(), 0);
    }

    #[test]
    fn bad_handshakes_and_truncated_streams_fail_closed() {
        let req = parse(json!({"mode":"packet","ip":"127.0.0.1","seconds":3}));
        for input in [
            b"ERR access denied\n".as_slice(),
            b"PACKETS\n",
            b"{\"event\":\"timeline_start\"}\n",
            b"PACKETS\n\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00",
        ] {
            assert!(stream(input, &req, &session(), Policy::default()).is_err())
        }
        let data = [
            b"PACKETS\n".as_slice(),
            &3u32.to_le_bytes(),
            &17u64.to_le_bytes(),
            b"raw",
            &[0; 12],
        ]
        .concat();
        let target = session();
        stream(data.as_slice(), &req, &target, Policy::default()).unwrap();
        let store = target.lock().unwrap();
        assert_eq!(store.bytes(0, 1).unwrap()["data"], json!([97, 119]));
        assert!(store.bytes(0, 4).is_err());
    }

    #[test]
    fn packet_filter_keeps_only_matching_traffic_in_both_directions() {
        let req = parse(
            json!({"mode":"packet","ip":"127.0.0.1","peer":"127.0.0.1","port":53000,"seconds":3}),
        );
        let mut data = [
            0x45, 0, 0, 28, 0, 0, 0, 0, 60, 17, 0, 0, 127, 0, 0, 1, 127, 0, 0, 1, 207, 8, 0, 53, 0,
            8, 0, 0,
        ];
        let ok = |data: &[u8]| {
            matches_packet(
                &req,
                &Frame {
                    us: 1,
                    link: 101,
                    original: data.len() as u32,
                    data,
                },
            )
        };
        assert!(ok(&data));
        data[20..24].rotate_left(2);
        assert!(ok(&data));
        data[23] = 9;
        assert!(!ok(&data));
        data[23] = 8;
        data[15] = 2;
        data[19] = 3;
        assert!(!ok(&data));
        assert!(!ok(&data[..16]))
    }
}
