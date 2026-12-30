//! One bounded session per window. The renderer polls for small, ordered
//! batches. A slow renderer cannot block the ETW consumer or lose references.
use crate::{
    detection::policy::{Policy, now_s},
    packet,
    pcap::{self, Frame},
};
use serde_json::{Value, json};
use std::{
    fs::File,
    io::{self, BufWriter, Write},
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Instant,
};

const MAX_ROWS: usize = 50_000;
const MAX_BYTES: usize = 64 * 1024 * 1024;
const MAX_LINE: usize = 1024 * 1024;
const BATCH: usize = 512;
pub const PAGE_BYTES: usize = 1024;
/// Start and end records carry loss counters at two possible levels.
pub(crate) fn coverage(v: &Value) -> Option<bool> {
    matches!(
        v["event"].as_str()?,
        "basic_start" | "basic_stats" | "timeline_start" | "timeline_stats" | "detection_stats"
    )
    .then(|| {
        v["coverage_limited"] == true
            || v["source_loss"] == true
            || v["network_etw"] == false
            || ["events_lost", "buffers_lost", "queue_dropped"]
                .iter()
                .any(|k| {
                    v[*k].as_u64().unwrap_or(0) > 0
                        || v["network_etw"][*k].as_u64().unwrap_or(0) > 0
                })
    })
}
pub fn invalid(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

#[derive(Clone)]
pub(crate) struct Packet {
    pub us: u64,
    pub link: u16,
    pub original: u32,
    pub bytes: Arc<[u8]>,
}
#[derive(Clone)]
pub(crate) struct Record {
    pub json: Arc<str>,
    pub frame: Option<Packet>,
}

/// Immutable copy of the handles, so storage never holds the display lock
/// during SQLite I/O. A partial recording cannot become an archive.
#[derive(Clone)]
pub struct Recording {
    pub(crate) inspection: Option<crate::reputation::Assessment>,
    pub(crate) elapsed_ms: u64,
    pub(crate) stopped: bool,
    pub(crate) kind: &'static str,
    pub(crate) label: String,
    pub(crate) origin: &'static str,
    pub(crate) records: Vec<Record>,
    pub(crate) dns_port: Option<u16>,
    pub(crate) note: String,
}

pub struct Store {
    kind: &'static str,
    label: String,
    live: bool,
    pub(crate) records: Vec<Record>,
    bytes: usize,
    ready: Option<Instant>,
    duration: u64,
    elapsed_ms: u64,
    pub finished: bool,
    pub note: String,
    pub demo: bool,
    pub reanalyzed: bool,
    pub archive_id: Option<i64>,
    pub persist: bool,
    pub indexing: bool,
    pub archive_error: String,
    pub inspection: Option<crate::reputation::Assessment>,
    pub inspection_error: String,
    pub has_profile: bool,
    pub profile_summary: Value,
    pub companion: Option<Recording>,
    dns_port: Option<u16>,
    pub(crate) error: String,
    pub cancel: Arc<AtomicBool>,
}
pub type Shared = Arc<Mutex<Store>>;

impl Store {
    pub fn new(kind: &'static str, label: String, live: bool, duration: u64) -> Self {
        Self {
            kind,
            label,
            live,
            records: Vec::new(),
            bytes: 0,
            ready: None,
            duration,
            elapsed_ms: 0,
            finished: false,
            note: String::new(),
            demo: false,
            reanalyzed: false,
            archive_id: None,
            persist: false,
            indexing: false,
            archive_error: String::new(),
            inspection: None,
            inspection_error: String::new(),
            has_profile: false,
            profile_summary: Value::Null,
            companion: None,
            dns_port: None,
            error: String::new(),
            cancel: Arc::new(AtomicBool::new(false)),
        }
    }
    pub fn ready(&mut self) {
        self.ready.get_or_insert_with(Instant::now);
    }
    pub fn is_live(&self) -> bool {
        self.live
    }
    pub fn label(&self) -> &str {
        &self.label
    }
    pub(crate) fn set_label(&mut self, label: String) {
        self.label = label;
    }
    pub fn set_kind(&mut self, kind: &'static str) {
        self.kind = kind;
    }
    pub fn can_archive(&self) -> bool {
        self.finished
            && self.error.is_empty()
            && !self.records.is_empty()
            && matches!(self.kind, "packet" | "timeline" | "basic")
    }
    pub fn recording(&self) -> io::Result<Recording> {
        if !self.can_archive() {
            return Err(invalid("只能儲存已完成且沒有讀取錯誤的工作階段。"));
        }
        Ok(Recording {
            inspection: self.inspection.clone(),
            elapsed_ms: self.elapsed_ms,
            stopped: self.stopped(),
            kind: self.kind,
            label: self.label.clone(),
            records: self.records.clone(),
            origin: if self.demo {
                "sample"
            } else if self.live {
                "live"
            } else {
                "import"
            },
            note: self.note.clone(),
            dns_port: self.dns_port,
        })
    }
    pub fn recordings(&self) -> io::Result<Vec<Recording>> {
        let mut all = vec![self.recording()?];
        all.extend(self.companion.clone());
        Ok(all)
    }
    pub fn review_input(&self) -> Option<Vec<u8>> {
        if self.kind != "timeline" || !self.finished || !self.error.is_empty() {
            return None;
        }
        let mut bytes = Vec::with_capacity(self.bytes + self.records.len());
        for r in &self.records {
            bytes.extend_from_slice(r.json.as_bytes());
            bytes.push(b'\n')
        }
        Some(bytes)
    }
    pub fn stop(&self) {
        self.cancel.store(true, Ordering::Relaxed)
    }
    pub fn stopped(&self) -> bool {
        self.cancel.load(Ordering::Relaxed)
    }
    pub fn finish(&mut self, result: io::Result<()>) {
        self.elapsed_ms = self.ms();
        self.finished = true;
        if let Err(e) = result {
            self.error = e.to_string()
        } else if self.records.is_empty() && self.kind != "idle" {
            self.error = if self.kind == "packet" && self.live {
                "未有符合條件的封包。請核對介面和端口，Windows 未必會提供環回封包。"
            } else {
                "未有符合條件的記錄。"
            }
            .into()
        }
    }
    fn ms(&self) -> u64 {
        if self.finished {
            self.elapsed_ms
        } else {
            self.ready.map_or(0, |t| t.elapsed().as_millis() as u64)
        }
    }
    fn append(&mut self, s: &str, frame: Option<Packet>) -> io::Result<()> {
        let size = s.len() + frame.as_ref().map_or(0, |p| p.bytes.len());
        if s.len() > MAX_LINE {
            return Err(invalid("單項記錄超過 1 MiB。"));
        }
        if self.records.len() >= MAX_ROWS || self.bytes + size > MAX_BYTES {
            return Err(invalid(
                "已達 50,000 筆記錄或 64 MiB 上限，收集已停止。只顯示已接收的部分。",
            ));
        }
        self.ready();
        self.bytes += size;
        self.records.push(Record {
            json: s.into(),
            frame,
        });
        Ok(())
    }
    pub fn row(&mut self, row: &Value) -> io::Result<()> {
        self.append(&serde_json::to_string(row)?, None)
    }
    pub fn packet(&mut self, f: Frame<'_>, dns_port: Option<u16>) -> io::Result<()> {
        if !self.records.is_empty() && self.dns_port != dns_port {
            return Err(invalid("封包工作階段中途變更 DNS 端口。"));
        }
        self.dns_port = dns_port;
        let decoded = packet::decode(f.link, f.data, dns_port);
        let row = json!({"event":"packet","event_unix_us":f.us,"link":f.link,
            "captured":f.data.len(),"original":f.original,"decoded":decoded,
            "category":"packet","sequence":self.records.len()+1});
        let frame = Packet {
            us: f.us,
            link: f.link,
            original: f.original,
            bytes: Arc::from(f.data),
        };
        self.append(&row.to_string(), Some(frame))
    }

    pub fn batch(&self, id: u64, offset: usize) -> String {
        let start = if offset > self.records.len() {
            0
        } else {
            offset
        };
        let mut text = String::from("[");
        for row in self.records.iter().skip(start).take(BATCH) {
            if text.len() > 1 && text.len() + row.json.len() > 512 * 1024 {
                break;
            }
            if text.len() > 1 {
                text.push(',')
            }
            text.push_str(&row.json);
        }
        text.push(']');
        let state = if self.indexing {
            "indexing"
        } else if self.finished {
            if self.error.is_empty() {
                "done"
            } else {
                "error"
            }
        } else if self.stopped() {
            "stopping"
        } else if self.ready.is_none() {
            "starting"
        } else {
            "running"
        };
        let mut data = json!({"type":"batch","id":id,"offset":start,"size":self.records.len(),
            "kind":self.kind,"label":self.label,"live":self.live,"demo":self.demo,"state":state,"elapsed":self.ms(),
            "duration":self.duration,"bytes":self.bytes,"error":self.error,"note":self.note,
            "reanalyzed":self.reanalyzed,"archive_id":self.archive_id,"companion":self.companion.is_some(),
            "profile":self.profile_summary,"inspected":self.inspection.is_some() || self.has_profile,"inspection_error":self.inspection_error,"archive_error":self.archive_error})
        .to_string();
        data.pop();
        data.push_str(",\"rows\":");
        data.push_str(&text);
        data.push('}');
        data
    }
    pub fn bytes(&self, index: usize, start: usize) -> io::Result<Value> {
        let bytes = &self
            .records
            .get(index)
            .and_then(|r| r.frame.as_ref())
            .ok_or_else(|| invalid("找不到封包。"))?
            .bytes;
        let part = bytes
            .get(start..)
            .ok_or_else(|| invalid("封包位移超出範圍。"))?;
        Ok(
            json!({"type":"hex","index":index,"start":start,"length":bytes.len(),"data":&part[..part.len().min(PAGE_BYTES)]}),
        )
    }
    fn alert(&self, i: usize) -> io::Result<Value> {
        if self.kind != "timeline" {
            return Err(invalid("需要完整時間線。"));
        }
        let r = self.records.get(i).ok_or_else(|| invalid("找不到告警。"))?;
        let a: Value = serde_json::from_str(&r.json)?;
        if a["event"] != "alert" {
            return Err(invalid("請先選擇告警。"));
        }
        Ok(a)
    }
    pub fn exception(&self, i: usize, reason: &str, days: u64) -> io::Result<Value> {
        if !self.finished || !self.error.is_empty() {
            return Err(invalid("請先完成收集及核對資料。"));
        }
        let a = self.alert(i)?;
        if !matches!(days, 1 | 7 | 30) || a["disposition"] != "active" {
            return Err(invalid("不適用的例外條件。"));
        }
        let now = now_s();
        if now == 0 {
            return Err(invalid("系統時間無效。"));
        }
        let v = json!({"version":1,"entries":[{
            "id":format!("review-{}",a["alert_id"].as_str().unwrap_or_default()),
            "rule_id":a["rule_id"],"image":a["actor"]["name"],"target":a["target"],
            "reason":reason.trim(),"max_score":a["score"],"expires_unix_s":now+days*86400
        }]});
        Policy::parse(&v.to_string())
            .map_err(|_| invalid("請確認原因為單行及不超過 512 bytes，目標和檔名須可精確配對。"))?;
        Ok(v)
    }
    pub fn evidence(&self, i: usize) -> io::Result<Value> {
        let a = self.alert(i)?;
        let mut refs = std::collections::BTreeSet::new();
        for n in a["evidence_sequences"]
            .as_array()
            .ok_or_else(|| invalid("沒有證據序號。"))?
        {
            refs.insert(n.as_u64().ok_or_else(|| invalid("無效證據序號。"))?);
        }
        refs.insert(
            a["actor_sequence"]
                .as_u64()
                .ok_or_else(|| invalid("無效程序序號。"))?,
        );
        let mut rows = Vec::new();
        let mut health = Value::Null;
        let mut summary = Value::Null;
        for r in &self.records {
            let row: Value = serde_json::from_str(&r.json)?;
            if row["event"] == "detection_stats" {
                health = row
            } else if row["event"] == "timeline_stats" {
                summary = row
            } else if row["sequence"].as_u64().is_some_and(|n| refs.remove(&n)) {
                rows.push(row)
            }
        }
        if !refs.is_empty() {
            return Err(invalid("缺少告警證據，請檢查原始檔案。"));
        }
        Ok(
            json!({"schema":"sentineltrace.evidence.v1","version":env!("CARGO_PKG_VERSION"),
           "alert":a,"records":rows,"detection":health,"summary":summary,"complete":self.finished&&self.error.is_empty()}),
        )
    }
    pub fn export(&self, selection: Option<Vec<usize>>) -> io::Result<Export> {
        if !self.finished || self.records.is_empty() {
            return Err(invalid("停止收集後才可以匯出。"));
        }
        let packets = self.kind == "packet";
        let selected = selection.is_some();
        let records = if let Some(ids) = selection {
            if !packets
                || ids.is_empty()
                || ids.len() > MAX_ROWS
                || ids.windows(2).any(|w| w[0] >= w[1])
            {
                return Err(invalid("封包範圍無效。"));
            }
            ids.into_iter()
                .map(|i| {
                    self.records
                        .get(i)
                        .cloned()
                        .ok_or_else(|| invalid("找不到封包。"))
                })
                .collect::<io::Result<Vec<_>>>()?
        } else {
            self.records.clone()
        };
        let label = if packets {
            if selected {
                "filtered.pcapng"
            } else if !self.error.is_empty() {
                "partial.pcapng"
            } else {
                "packets.pcapng"
            }
        } else if self.error.is_empty() {
            "session.jsonl"
        } else {
            "partial.jsonl"
        };
        Ok(Export {
            records,
            packets,
            label,
        })
    }
}
pub struct Export {
    records: Vec<Record>,
    packets: bool,
    pub label: &'static str,
}
impl Export {
    pub fn save(self, path: &Path) -> io::Result<()> {
        let mut file = BufWriter::new(File::create_new(path)?);
        if self.packets {
            let mut out = pcap::Writer::new(file)?;
            for r in self.records {
                let p = r.frame.ok_or_else(|| invalid("封包內容缺失。"))?;
                out.write(&Frame {
                    link: p.link,
                    us: p.us,
                    original: p.original,
                    data: &p.bytes,
                })?;
            }
            out.flush()
        } else {
            for r in self.records {
                writeln!(file, "{}", r.json)?
            }
            file.flush()
        }
    }
}

/// The Rust replay engine validates raw rows and recomputes every alert before
/// forwarding them. Typed host rows never accept commands from imported files.
pub struct Lines<F> {
    line: Vec<u8>,
    emit: F,
}
impl<F: FnMut(Value) -> io::Result<()>> Lines<F> {
    pub fn new(emit: F) -> Self {
        Self {
            line: Vec::new(),
            emit,
        }
    }
    pub fn complete(self) -> io::Result<()> {
        if self.line.is_empty() {
            Ok(())
        } else {
            Err(invalid("資料流中斷。"))
        }
    }
}
impl<F: FnMut(Value) -> io::Result<()>> Write for Lines<F> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        for part in buf.split_inclusive(|b| *b == b'\n') {
            if self.line.len() + part.len() > MAX_LINE + 1 {
                return Err(invalid("單行過長。"));
            }
            self.line.extend_from_slice(part);
            if part.ends_with(b"\n") {
                (self.emit)(serde_json::from_slice(&self.line)?)?;
                self.line.clear();
            }
        }
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
