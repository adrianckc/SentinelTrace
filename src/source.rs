use crate::store::{Lines, Shared, invalid};
use crate::{
    detection::{self, policy::Policy},
    pcap,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
#[cfg(any(windows, test))]
use serde_json::json;
use std::{
    fs::File,
    io::{self, BufRead, BufReader, Read},
    net::Ipv4Addr,
    path::Path,
};

#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    Basic,
    Timeline,
    Packet,
}
impl Mode {
    pub fn label(self) -> &'static str {
        match self {
            Self::Basic => "basic",
            Self::Timeline => "timeline",
            Self::Packet => "packet",
        }
    }
}
#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(deny_unknown_fields)]
pub struct Start {
    pub mode: Mode,
    pub seconds: u64,
    pub pid: Option<u32>,
    #[serde(default)]
    pub all: bool,
    pub birth: Option<String>,
    pub ip: Option<Ipv4Addr>,
    pub peer: Option<Ipv4Addr>,
    pub port: Option<u16>,
    pub dns_port: Option<u16>,
}
impl Start {
    pub fn validate(&self) -> io::Result<()> {
        if !(1..=300).contains(&self.seconds) {
            return Err(invalid("監察時間必須為 1 至 300 秒。"));
        }
        if let Some(s) = &self.birth {
            let raw = s.strip_prefix("seq:").unwrap_or(s);
            if s.len() > 32
                || !raw.bytes().all(|b| b.is_ascii_digit())
                || !raw.parse::<u64>().is_ok_and(|n| n > 0)
            {
                return Err(invalid("無效程序識別值。"));
            }
        }
        if self.mode == Mode::Packet {
            let valid =
                |ip: Ipv4Addr| !ip.is_multicast() && !ip.is_unspecified() && !ip.is_broadcast();
            if !self.ip.is_some_and(valid)
                || self.peer.is_some_and(|p| !valid(p))
                || self.port == Some(0)
                || self.dns_port == Some(0)
                || self.all
                || self.pid.is_some()
                || self.birth.is_some()
            {
                return Err(invalid("請選擇本機 IPv4 位址，端口範圍為 1 至 65535。"));
            }
        } else {
            if self.all {
                if self.mode != Mode::Basic || self.pid.is_some() || self.birth.is_some() {
                    return Err(invalid("完整監察必須選擇單一程序樹。"));
                }
            } else if self.pid.is_none_or(|p| p == 0) {
                return Err(invalid("請指定正在執行的程序 PID。"));
            }
            if self.ip.is_some()
                || self.peer.is_some()
                || self.port.is_some()
                || self.dns_port.is_some()
            {
                return Err(invalid("介面及端口選項只適用於封包擷取。"));
            }
        }
        Ok(())
    }
    pub fn description(&self) -> String {
        match self.mode {
            Mode::Basic => self
                .pid
                .map_or("全部程序".into(), |p| format!("程序 PID {p}")),
            Mode::Timeline => format!("程序樹 PID {}", self.pid.unwrap_or_default()),
            Mode::Packet => format!(
                "IPv4 {}{}",
                self.ip.unwrap_or(Ipv4Addr::UNSPECIFIED),
                self.port.map_or(String::new(), |v| format!(" · 端口 {v}"))
            ),
        }
    }
}

pub fn timeline(reader: impl BufRead, store: &Shared, policy: Policy) -> io::Result<()> {
    let mut lines = Lines::new(|v| {
        let mut st = store.lock().unwrap();
        if st.stopped() && !st.is_live() {
            return Err(io::Error::other("已取消匯入。"));
        }
        st.row(&v)
    });
    detection::replay(reader, &mut lines, true, policy)?;
    lines.complete()
}

// A basic archive is a sequence of snapshot deltas and PID-only ETW
// observations. Never accept a supplied alert or attribute an ETW observation
// to an injected process object on a subsequent replay.
fn valid_basic(v: &Value, name: &str, scope: Option<u64>) -> bool {
    let Some(pid) = v["pid"].as_u64() else {
        return false;
    };
    if pid > u64::from(u32::MAX)
        || scope.is_some_and(|only| only != pid)
        || !v["event_unix_us"]
            .as_u64()
            .is_some_and(|t| (1..=9_007_199_254_740_991).contains(&t))
    {
        return false;
    }
    let actor = &v["actor"];
    if !actor.is_null() {
        let Ok(p) = serde_json::from_value::<crate::model::Process>(actor.clone()) else {
            return false;
        };
        if u64::from(p.pid) != pid
            || p.name.is_empty()
            || p.name.len() > 4096
            || p.birth.as_ref().is_some_and(|val| val.len() > 128)
            || !(actor["parent_birth"].is_null() || actor["parent_birth"].is_string())
        {
            return false;
        }
    }
    let addr = |k: &str| {
        v[k].as_str()
            .is_some_and(|s| s.parse::<std::net::SocketAddr>().is_ok())
    };
    match name {
        "process_present" | "process_seen" | "process_gone" => {
            v["category"] == "process" && !actor.is_null()
        }
        "socket_present" | "socket_seen" | "socket_changed" | "socket_gone" => {
            v["category"] == "network"
                && addr("local")
                && (v["remote"].is_null() || addr("remote"))
                && matches!(v["protocol"].as_str(), Some("TCP" | "UDP"))
                && v["state"].is_string()
                && (actor.is_null()
                    || v["owner_status"] == "matched" && v["owner_birth"] == actor["birth"])
        }
        "etw_tcp_connect" | "etw_tcp_disconnect" | "etw_tcp_accept" | "etw_udp_send"
        | "etw_udp_receive" => {
            actor.is_null() && v["category"] == "network" && addr("local") && addr("remote")
        }
        "etw_dns_query" | "etw_dns_result" => {
            actor.is_null()
                && v["category"] == "dns"
                && v["query"].is_string()
                && v["qtype"].is_u64()
        }
        _ => false,
    }
}

pub(crate) fn basic_file(mut reader: impl BufRead, store: &Shared) -> io::Result<()> {
    let mut scope = None;
    let mut n = 0;
    let mut ended = false;
    let mut line = String::new();
    loop {
        line.clear();
        if reader.by_ref().take(1_048_577).read_line(&mut line)? == 0 {
            break;
        }
        if line.len() > 1_048_576 {
            return Err(invalid("單行超過 1 MiB。"));
        }
        let body = line.trim_start_matches('\u{feff}').trim();
        if body.is_empty() {
            continue;
        }
        if ended {
            return Err(invalid("記錄結束後仍有資料。"));
        }
        let v: Value = serde_json::from_str(body)?;
        match v["event"].as_str() {
            Some("basic_start")
                if n == 0
                    && v["network_etw"].is_boolean()
                    && (v["pid"].is_null() || v["pid"].is_u64()) =>
            {
                scope = v["pid"].as_u64();
                n = 1
            }
            Some("basic_stats") if n > 0 && v["events"] == n - 1 => ended = true,
            Some(name) if n > 0 && v["sequence"] == n && valid_basic(&v, name, scope) => n += 1,
            _ => return Err(invalid("程序及網絡記錄格式錯誤。")),
        }
        let mut st = store.lock().unwrap();
        if st.stopped() {
            return Err(io::Error::other("已取消匯入。"));
        }
        st.row(&v)?;
    }
    if !ended {
        return Err(invalid("未收到完整的結束統計。"));
    }
    Ok(())
}

pub fn open(path: &Path, store: &Shared, policy: Policy, dns_port: Option<u16>) -> io::Result<()> {
    let f = File::open(path)?;
    let meta = f.metadata()?;
    if !meta.is_file() || meta.len() > 128 * 1024 * 1024 {
        return Err(invalid("請選擇不超過 128 MiB 的本機檔案。"));
    }
    let mut reader = BufReader::new(f);
    let head = reader.fill_buf()?;
    if head.starts_with(b"\x0a\x0d\x0d\x0a")
        || head.starts_with(b"\xd4\xc3\xb2\xa1")
        || head.starts_with(b"\x4d\x3c\xb2\xa1")
    {
        store.lock().unwrap().set_kind("packet");
        return pcap::read(reader, |frame| {
            let mut st = store.lock().unwrap();
            if st.stopped() {
                return Err(io::Error::other("已取消匯入。"));
            }
            st.packet(frame, dns_port)
        });
    }
    let mut first = String::new();
    loop {
        let bytes = reader.by_ref().take(1_048_577).read_line(&mut first)?;
        if first.len() > 1_048_576 || bytes == 0 {
            return Err(invalid("找不到有效的時間線、快照或 PCAPNG／PCAP。"));
        }
        if !first.trim_start_matches('\u{feff}').trim().is_empty() {
            break;
        }
        first.clear()
    }
    let header: Value = serde_json::from_str(first.trim_start_matches('\u{feff}').trim())
        .map_err(|_| invalid("檔案格式不符。請選擇 SentinelTrace JSONL、PCAPNG 或 PCAP。"))?;
    let reader = BufReader::new(first.as_bytes().chain(reader));
    match header["event"].as_str() {
        Some("timeline_start") => {
            let mut st = store.lock().unwrap();
            st.set_kind("timeline");
            st.note = "已按目前規則及例外重新分析".into();
            drop(st);
            timeline(reader, store, policy)
        }
        Some("basic_start") => {
            store.lock().unwrap().set_kind("basic");
            basic_file(reader, store)
        }
        _ => Err(invalid("未能識別這份檔案的來源。")),
    }
}

pub fn demo(store: &Shared, policy: Policy) -> io::Result<()> {
    timeline(
        include_bytes!("../Example.ndjson").as_slice(),
        store,
        policy,
    )
}

#[cfg(windows)]
pub fn bind(request: &mut Start) -> io::Result<()> {
    request.validate()?;
    if let Some(pid) = request.pid {
        let node = crate::windows::process_tree(Some(pid))?
            .into_iter()
            .next()
            .ok_or_else(|| invalid("找不到指定程序。"))?;
        let birth = node
            .process
            .birth
            .ok_or_else(|| invalid("未能核對程序身份，請重新選擇。"))?;
        if request.birth.as_ref().is_some_and(|b| b != &birth) {
            return Err(invalid("原有程序已經退出，PID 已被重用。"));
        }
        request.birth = Some(birth);
        request.validate()?
    }
    Ok(())
}

#[cfg(windows)]
pub fn basic(req: Start, store: &Shared) -> io::Result<()> {
    use crate::{
        engine::{self, Event},
        model::Collector,
        windows::{WindowsCollector, etw::Session},
    };
    use std::{
        thread,
        time::{Duration, Instant, SystemTime, UNIX_EPOCH},
    };
    let now = || {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_micros() as u64
    };
    let mut collector = WindowsCollector::default();
    let mut trace = match Session::network_stream(req.pid) {
        Ok(trace) => Some(trace),
        Err(e) => {
            store.lock().unwrap().note = format!("網絡 ETW 未能啟動，現只顯示快照。{e}");
            None
        }
    };
    let mut previous: Option<crate::model::Snapshot> = None;
    let start = Instant::now();
    let mut next = start;
    let seq = std::cell::Cell::new(0u64);
    let mut stats = Value::Null;
    let mut samples = 0;
    let mut ended = false;
    let mut lines = Lines::new(|mut v: Value| {
        if v["event"] == "etw_stats" {
            stats = v;
            return Ok(());
        }
        seq.set(seq.get() + 1);
        v["sequence"] = seq.get().into();
        v["category"] = if v["event"]
            .as_str()
            .is_some_and(|s| s.starts_with("etw_dns"))
        {
            "dns"
        } else {
            "network"
        }
        .into();
        // TCP/DNS PID observations are not verified socket snapshot owners.
        store.lock().unwrap().row(&v)
    });
    let cancel = store.lock().unwrap().cancel.clone();
    let mut verified_until = None;
    store.lock().unwrap().row(
        &json!({"event":"basic_start","event_unix_us":now(),"pid":req.pid,
        "birth":req.birth,"network_etw":trace.is_some(),"interval_ms":400}),
    )?;
    while !cancel.load(std::sync::atomic::Ordering::Relaxed)
        && start.elapsed() < Duration::from_secs(req.seconds)
    {
        if Instant::now() >= next {
            let check_start = now();
            let mut snapshot = collector.sample()?;
            snapshot.filter(req.pid, None);
            if let Some(pid) = req.pid
                && snapshot.processes.get(&pid).and_then(|p| p.birth.as_ref()) != req.birth.as_ref()
            {
                if previous.is_none() {
                    return Err(invalid("指定程序已經退出或身份有變。"));
                }
                snapshot.processes.clear();
                snapshot.sockets.clear();
                ended = true;
            } else if req.pid.is_some() {
                verified_until = Some(check_start);
            }
            let t = now();
            let mut st = store.lock().unwrap();
            for event in engine::changes(previous.as_ref(), &snapshot, false) {
                // Removed identities belong to the previous snapshot. A PID
                // recycled in the current one cannot safely become a parent.
                let (table, actor) = match &event {
                    Event::ProcessGone { process } => (previous.as_ref(), Some(*process)),
                    Event::SocketGone { socket } => (previous.as_ref(), socket.owner),
                    Event::ProcessSeen { process } | Event::ProcessPresent { process } => {
                        (Some(&snapshot), Some(*process))
                    }
                    Event::SocketChanged { socket, .. }
                    | Event::SocketPresent { socket }
                    | Event::SocketSeen { socket } => (Some(&snapshot), socket.owner),
                    Event::Baseline { .. } => continue,
                };
                let mut v = serde_json::to_value(&event)?;
                let process = v["process"].is_object();
                if process {
                    v["pid"] = v["process"]["pid"].clone();
                    v["actor"] = v["process"].clone()
                } else {
                    v["actor"] = v["owner"].clone()
                }
                if let (Some(table), Some(actor)) = (table, actor)
                    && let Some(parent) = table.processes.get(&actor.parent_pid)
                    && crate::tree::older(parent, actor)
                {
                    v["actor"]["parent_birth"] = serde_json::to_value(&parent.birth)?;
                }
                seq.set(seq.get() + 1);
                v["event_unix_us"] = t.into();
                v["sequence"] = seq.get().into();
                v["category"] = if process { "process" } else { "network" }.into();
                st.row(&v)?;
            }
            samples += 1;
            previous = Some(snapshot);
            next = Instant::now() + Duration::from_millis(400);
            if ended {
                st.note = "指定程序已退出或身份已改變，監察已停止。".into();
                break;
            }
        }
        if let Some(t) = &trace {
            t.drain(&mut lines, true)?;
        }
        thread::sleep(Duration::from_millis(40))
    }
    let check_start = now();
    if !ended
        && let Some(pid) = req.pid
        && crate::windows::process_tree(Some(pid)).is_ok_and(|nodes| {
            nodes
                .iter()
                .any(|n| n.process.pid == pid && n.process.birth == req.birth)
        })
    {
        verified_until = Some(check_start);
    }
    let result = if let Some(mut t) = trace.take() {
        t.finish(&mut lines, true)
    } else {
        Ok(())
    };
    lines.complete()?;
    store
        .lock()
        .unwrap()
        .row(&json!({"event":"basic_stats","samples":samples,
        "events":seq.get(),"network_etw":stats,"target_exited":ended,"verified_until_us":verified_until}))?;
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::Store;
    use std::sync::{Arc, Mutex};

    #[test]
    fn snapshot_file_cannot_upgrade_unverified_etw_identity() {
        let header = json!({"event":"basic_start","network_etw":true,"pid":9});
        let event = json!({"event":"etw_tcp_connect","category":"network","local":"127.0.0.1:1","remote":"127.0.0.1:2",
            "event_unix_us":1,"sequence":1,"pid":9,"status":0});
        let end = json!({"event":"basic_stats","events":1});
        let read = |v: Value| {
            let st = Arc::new(Mutex::new(Store::new("basic", "fixture".into(), false, 0)));
            basic_file(format!("{header}\n{v}\n{end}\n").as_bytes(), &st)
        };
        read(event.clone()).unwrap();
        for (key, value) in [
            ("pid", json!(43)),
            ("category", json!("dns")),
            ("sequence", json!(2)),
            (
                "actor",
                json!({"pid":9,"name":"bogus.exe","birth":"seq:1","parent_pid":0}),
            ),
            ("remote", json!("not an endpoint")),
            ("event", json!("alert")),
        ] {
            let mut row = event.clone();
            row[key] = value;
            assert!(read(row).is_err())
        }
    }
}
