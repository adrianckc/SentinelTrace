//! Real-time ETW metadata, independent of the best-effort socket snapshots.
mod host;
mod timeline;
use crate::tree::Node;
use serde::Serialize;
use std::{
    io::{self, Write},
    net::{IpAddr, SocketAddr},
    ptr,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc::{self, Receiver, SyncSender},
    },
    thread::{self, JoinHandle},
};
pub use timeline::{run, stream_subtree};
use windows_sys::{
    Win32::{
        Foundation::*,
        System::{Console::*, Diagnostics::Etw::*},
    },
    core::GUID,
};

const NETWORK: GUID = GUID::from_u128(0x2f07e2ee_15db_40f1_90ef_9d7ba282188a);
const DNS: GUID = GUID::from_u128(0x1c95126e_7eea_49a9_a3fe_a378b03ddb4d);
static STOP: AtomicBool = AtomicBool::new(false);
unsafe extern "system" fn cancel(code: u32) -> i32 {
    if matches!(code, CTRL_C_EVENT | CTRL_BREAK_EVENT | CTRL_CLOSE_EVENT) {
        STOP.store(true, Ordering::Relaxed);
        return 1;
    }
    0
}

#[derive(Serialize, Debug)]
struct TraceEvent {
    event: &'static str,
    event_unix_us: i64,
    pid: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    actor: Option<Node>,
    #[serde(flatten)]
    detail: Detail,
}
#[derive(Serialize, Debug)]
#[serde(untagged)]
enum Detail {
    Host(host::Data),
    Transport {
        local: SocketAddr,
        remote: SocketAddr,
        status: Option<u32>,
        bytes: Option<u32>,
        process_start_key: Option<String>,
    },
    Dns {
        query: String,
        qtype: u32,
        status: Option<u32>,
    },
}

fn eq(a: &GUID, b: &GUID) -> bool {
    (a.data1, a.data2, a.data3, a.data4) == (b.data1, b.data2, b.data3, b.data4)
}
fn number(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

fn address(b: &[u8], pos: &mut usize) -> Option<SocketAddr> {
    let length = number(b, *pos)? as usize;
    *pos += 4;
    let a = b.get(*pos..pos.checked_add(length)?)?;
    *pos += length;
    let port = u16::from_be_bytes(a.get(2..4)?.try_into().ok()?);
    match u16::from_le_bytes(a.get(..2)?.try_into().ok()?) {
        2 => Some(SocketAddr::new(
            IpAddr::from(<[u8; 4]>::try_from(a.get(4..8)?).ok()?),
            port,
        )),
        23 => Some(SocketAddr::V6(std::net::SocketAddrV6::new(
            <[u8; 16]>::try_from(a.get(8..24)?).ok()?.into(),
            port,
            0,
            number(a, 24)?,
        ))),
        _ => None,
    }
}

fn decode(header: &EVENT_HEADER, b: &[u8], filter: Option<u32>) -> Option<TraceEvent> {
    let version = header.EventDescriptor.Version;
    let id = header.EventDescriptor.Id;
    let time = header.TimeStamp.checked_sub(116444736000000000)? / 10;
    if eq(&header.ProviderId, &NETWORK) {
        if version > 1 && !(id == 1043 && version == 2) {
            return None;
        }
        let event = match id {
            1033 => "etw_tcp_connect",
            1043 => "etw_tcp_disconnect",
            1017 => "etw_tcp_accept",
            1169 => "etw_udp_send",
            1170 => "etw_udp_receive",
            _ => return None,
        };
        let udp = matches!(id, 1169 | 1170);
        let ptr_len = if header.Flags & EVENT_HEADER_FLAG_32_BIT_HEADER as u16 != 0 {
            4
        } else {
            8
        };
        let mut pos = if udp { ptr_len + 8 } else { 0 };
        let local = address(b, &mut pos)?;
        let remote = address(b, &mut pos)?;
        let pid = number(b, if udp { pos } else { pos + 4 })?;
        if filter.is_some_and(|p| p != pid) {
            return None;
        }
        let key = pos + if udp { 4 } else { 12 + ptr_len };
        let process_start_key = if version >= 1 {
            let start_key = u64::from_le_bytes(b.get(key..key + 8)?.try_into().ok()?);
            (start_key != 0).then(|| start_key.to_string())
        } else {
            None
        };
        let (status, bytes) = if udp {
            (None, Some(number(b, ptr_len + 4)?))
        } else {
            (Some(number(b, pos)?), None)
        };
        return Some(TraceEvent {
            event,
            actor: None,
            event_unix_us: time,
            pid,
            detail: Detail::Transport {
                local,
                remote,
                status,
                bytes,
                process_start_key,
            },
        });
    }
    if version == 0 && eq(&header.ProviderId, &DNS) && matches!(id, 3006 | 3008) {
        let pid = header.ProcessId;
        if filter.is_some_and(|p| p != pid) {
            return None;
        }
        let len = b
            .as_chunks::<2>()
            .0
            .iter()
            .take(1024)
            .position(|s| *s == [0, 0])?;
        let name = b[..len * 2]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|s| u16::from_le_bytes([s[0], s[1]]))
            .collect::<Vec<_>>();
        let offset = (len + 1) * 2;
        return Some(TraceEvent {
            event: if id == 3006 {
                "etw_dns_query"
            } else {
                "etw_dns_result"
            },
            actor: None,
            event_unix_us: time,
            pid,
            detail: Detail::Dns {
                query: String::from_utf16_lossy(&name),
                qtype: number(b, offset)?,
                status: if id == 3008 {
                    Some(number(b, offset + 12)?)
                } else {
                    None
                },
            },
        });
    }
    None
}

struct Context {
    tracker: Option<host::Tracker>,
    tx: SyncSender<TraceEvent>,
    filter: Option<u32>,
    dropped: Arc<AtomicU64>,
}
unsafe extern "system" fn callback(raw: *mut EVENT_RECORD) {
    // SAFETY: ETW retains the record and payload for this callback. The worker
    // owns Context for the entire ProcessTrace call. No borrowed data escapes.
    let record = unsafe { &*raw };
    if record.UserData.is_null() || record.UserContext.is_null() {
        return;
    }
    // ProcessTrace invokes callbacks serially on its single consumer thread.
    let ctx = unsafe { &mut *record.UserContext.cast::<Context>() };
    let data = unsafe {
        std::slice::from_raw_parts(record.UserData.cast::<u8>(), record.UserDataLength.into())
    };
    let decoded = match ctx.tracker.as_mut() {
        Some(t) => t.decode(record, data),
        None => decode(&record.EventHeader, data, ctx.filter),
    };
    if let Some(event) = decoded
        && ctx.tx.try_send(event).is_err()
    {
        ctx.dropped.fetch_add(1, Ordering::Relaxed);
    }
}

#[repr(C)]
struct Properties {
    value: EVENT_TRACE_PROPERTIES,
    names: [u16; 1024],
}
impl Properties {
    fn new() -> Self {
        Self {
            value: EVENT_TRACE_PROPERTIES {
                Wnode: WNODE_HEADER {
                    BufferSize: size_of::<Self>() as u32,
                    Flags: WNODE_FLAG_TRACED_GUID,
                    ClientContext: 1,
                    ..Default::default()
                },
                LogFileMode: EVENT_TRACE_REAL_TIME_MODE,
                FlushTimer: 1,
                BufferSize: 64,
                LoggerNameOffset: size_of::<EVENT_TRACE_PROPERTIES>() as u32,
                ..Default::default()
            },
            names: [0; 1024],
        }
    }
}

fn check(code: u32, step: &str) -> io::Result<()> {
    if code == 0 {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "{step}: {}",
            io::Error::from_raw_os_error(code as i32)
        )))
    }
}

pub struct Session {
    console: bool,
    controller: Option<CONTROLTRACE_HANDLE>,
    worker: Option<JoinHandle<u32>>,
    rx: Receiver<TraceEvent>,
    consumer: Option<PROCESSTRACE_HANDLE>,
    dropped: Arc<AtomicU64>,
}
impl Session {
    pub fn start(filter: Option<u32>) -> io::Result<Self> {
        Self::open(filter, None, true)
    }
    /// Network-only ETW for the GUI, with cancellation owned by the window.
    pub fn network_stream(filter: Option<u32>) -> io::Result<Self> {
        Self::open(filter, None, false)
    }
    fn open(
        filter: Option<u32>,
        tracker: Option<host::Tracker>,
        console: bool,
    ) -> io::Result<Self> {
        let full = tracker.is_some();
        let mut props = Properties::new();
        if full {
            props.value.MaximumBuffers = 256;
            props.value.BufferSize = 128;
        }
        let mut control = CONTROLTRACE_HANDLE::default();
        let name = format!("SentinelTrace-v09-{}\0", std::process::id())
            .encode_utf16()
            .collect::<Vec<_>>();
        let (tx, rx) = mpsc::sync_channel(if full { 32768 } else { 8192 });
        let dropped = Arc::new(AtomicU64::new(0));
        let mut ctx = Context {
            tracker,
            tx,
            filter,
            dropped: dropped.clone(),
        };
        STOP.store(false, Ordering::Relaxed);
        // SAFETY: static callback, null-terminated session name, aligned output.
        if console && unsafe { SetConsoleCtrlHandler(Some(cancel), 1) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut session = Self {
            console,
            controller: None,
            worker: None,
            rx,
            consumer: None,
            dropped,
        };
        check(
            unsafe { StartTraceW(&mut control, name.as_ptr(), &mut props.value) },
            "StartTraceW",
        )?;
        session.controller = Some(control);
        let mut providers = vec![(&NETWORK, 0x17_0000_0000, "TCPIP"), (&DNS, 0, "DNS-Client")];
        if full {
            providers.insert(
                0,
                (
                    &host::PROCESS,
                    0x10,
                    "Kernel-Process (run as Administrator)",
                ),
            );
            providers.extend([
                (&host::FILE, 0x1fa0, "Kernel-File"),
                (&host::REGISTRY, 0x7701, "Kernel-Registry"),
            ]);
        }
        let params = ENABLE_TRACE_PARAMETERS {
            Version: ENABLE_TRACE_PARAMETERS_VERSION_2,
            EnableProperty: EVENT_ENABLE_PROPERTY_PROCESS_START_KEY,
            ..Default::default()
        };
        for (provider, keywords, step) in providers {
            // SAFETY: all parameters remain live throughout the synchronous call.
            check(
                unsafe {
                    EnableTraceEx2(
                        control,
                        provider,
                        EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                        5,
                        keywords,
                        0,
                        3000,
                        if full { &params } else { ptr::null() },
                    )
                },
                step,
            )?;
        }
        let (ready, wait) = mpsc::channel();
        session.worker = Some(thread::Builder::new().name("etw".into()).spawn(move || {
            let mut name = name;
            let mut log = EVENT_TRACE_LOGFILEW {
                LoggerName: name.as_mut_ptr(),
                Context: ptr::from_mut(&mut ctx).cast(),
                Anonymous1: EVENT_TRACE_LOGFILEW_0 {
                    ProcessTraceMode: PROCESS_TRACE_MODE_REAL_TIME
                        | PROCESS_TRACE_MODE_EVENT_RECORD,
                },
                Anonymous2: EVENT_TRACE_LOGFILEW_1 {
                    EventRecordCallback: Some(callback),
                },
                ..Default::default()
            };
            // SAFETY: worker keeps name, context, log and consumer alive until ProcessTrace returns.
            unsafe {
                let handle = OpenTraceW(&mut log);
                if handle.Value == u64::MAX {
                    let _ = ready.send(Err(io::Error::last_os_error()));
                    return ERROR_INVALID_HANDLE;
                }
                let _ = ready.send(Ok(handle));
                ProcessTrace(&handle, 1, ptr::null(), ptr::null())
            }
        })?);
        session.consumer = Some(wait.recv().map_err(io::Error::other)??);
        Ok(session)
    }

    pub fn stopping(&self) -> bool {
        STOP.load(Ordering::Relaxed)
    }
    pub fn drain(&self, w: &mut impl Write, json: bool) -> io::Result<()> {
        if self.controller.is_some() && self.worker.as_ref().is_some_and(|j| j.is_finished()) {
            return Err(io::Error::other("ETW consumer stopped unexpectedly"));
        }
        for e in self.rx.try_iter().take(8192) {
            if json {
                writeln!(w, "{}", serde_json::to_string(&e)?)?;
            } else {
                writeln!(
                    w,
                    "ETW {}us {} pid={} {:?}",
                    e.event_unix_us, e.event, e.pid, e.detail
                )?;
            }
        }
        w.flush()
    }
    fn stop(&mut self) -> io::Result<(u32, u32)> {
        let Some(handle) = self.controller.take() else {
            return Ok((0, 0));
        };
        let mut props = Properties::new();
        // SAFETY: stop only the handle obtained by this invocation, never by name.
        let result = unsafe {
            ControlTraceW(
                handle,
                ptr::null(),
                &mut props.value,
                EVENT_TRACE_CONTROL_STOP,
            )
        };
        if result != 0
            && let Some(c) = self.consumer.take()
        {
            unsafe {
                CloseTrace(c);
            }
        }
        let code = self
            .worker
            .take()
            .map(|w| w.join().unwrap_or(ERROR_INVALID_DATA))
            .unwrap_or(0);
        if let Some(c) = self.consumer.take() {
            unsafe {
                CloseTrace(c);
            }
        }
        check(result, "ControlTraceW(STOP)")?;
        check(code, "ProcessTrace")?;
        Ok((props.value.EventsLost, props.value.RealTimeBuffersLost))
    }
    pub fn finish(&mut self, w: &mut impl Write, json: bool) -> io::Result<()> {
        let (lost, buffers) = self.stop()?;
        self.drain(w, json)?;
        let dropped = self.dropped.load(Ordering::Relaxed);
        let report = serde_json::json!({"event":"etw_stats","events_lost":lost,"buffers_lost":buffers,"queue_dropped":dropped});
        writeln!(w, "{report}")?;
        if dropped != 0 || lost != 0 || buffers != 0 {
            return Err(io::Error::other("ETW data loss; see etw_stats"));
        }
        Ok(())
    }
}
impl Drop for Session {
    fn drop(&mut self) {
        if let Err(e) = self.stop() {
            eprintln!("ETW cleanup: {e}");
        }
        if self.console {
            // SAFETY: remove only the handler registered for this session.
            unsafe { SetConsoleCtrlHandler(Some(cancel), 0) };
        }
    }
}
