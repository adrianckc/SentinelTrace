//! Local investigation archive. Only typed, validated recordings can be
//! ingested by the CLI and GUI. A transaction includes projections and links.
mod access;
mod behavior;
#[cfg(windows)]
mod encryption;
mod index;
mod pairing;
mod query;
mod report;
mod review;
#[cfg(test)]
mod tests;

use crate::vault::{self, Passphrase};
use crate::{
    detection::policy::Policy,
    intel::{Pack, Scan},
    pcap::Frame,
    source,
    store::{Recording, Shared, invalid},
};
pub use query::{Filter, Pivot};
pub use report::Report;
use rusqlite::{Connection, TransactionBehavior, params};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io,
    path::Path,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const APP_ID: i64 = 0x53545243;
const SCHEMA: i64 = 1;
pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;
pub struct Database {
    db: Connection,
}

fn now_us() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_micros() as i64
}

fn timestamp(t: Option<i64>) -> Result<i64> {
    t.filter(|t| (0..=9_007_199_254_740_991).contains(t))
        .ok_or_else(|| invalid("時間戳超出可精確儲存的範圍。").into())
}

fn feed(h: &mut Sha256, body: &str, frame: Option<&[u8]>) {
    h.update((body.len() as u64).to_le_bytes());
    h.update(body.as_bytes());
    if let Some(f) = frame {
        h.update((f.len() as u64).to_le_bytes());
        h.update(f)
    } else {
        h.update(u64::MAX.to_le_bytes())
    }
}
fn digest(h: Sha256) -> String {
    format!("{:x}", h.finalize())
}

pub(crate) fn parse_sessions(raw: &str) -> io::Result<Vec<i64>> {
    let ids = raw
        .split(',')
        .take(21)
        .map(|s| s.parse::<i64>().map_err(|_| invalid("Invalid session ID.")))
        .collect::<io::Result<Vec<_>>>()?;
    query::ids(&ids).map_err(|_| invalid("Use 1 to 20 distinct positive session IDs."))?;
    Ok(ids)
}

impl Database {
    pub fn open(path: &Path, write: bool) -> Result<Self> {
        Self::open_keyed(path, write, None)
    }

    pub fn open_from_env(path: &Path, write: bool) -> Result<Self> {
        let key = Passphrase::from_env()?;
        Self::open_keyed(path, write, key.as_ref())
    }

    pub fn open_keyed(path: &Path, write: bool, key: Option<&Passphrase>) -> Result<Self> {
        if path.as_os_str().is_empty() || path == Path::new(":memory:") {
            return Err(invalid("請指定本機 SQLite 檔案。").into());
        }
        let status = vault::state(path, key.is_some())?;
        if status == "locked" || (key.is_none() && vault::protected_path(path)) {
            return Err(invalid("請先建立或解鎖加密歷史庫。CLI 請使用 init 或提供密碼。").into());
        }
        if key.is_some() && !matches!(status, "open") {
            return Err(invalid("請用 init 建立新加密歷史庫，或先將舊庫轉為加密副本。").into());
        }
        let new = match path.symlink_metadata() {
            Ok(m) if m.is_file() && m.len() > 0 => false,
            Err(e) if write && e.kind() == io::ErrorKind::NotFound => {
                // Reserve the filename without ever adopting an unrelated
                // zero-byte database or overwriting a concurrently created file.
                let mut options = File::options();
                options.create_new(true).write(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    options.mode(0o600);
                }
                drop(options.open(path)?);
                true
            }
            Err(e) => return Err(e.into()),
            _ => return Err(invalid("資料庫必須是 SentinelTrace 建立的本機檔案。").into()),
        };
        let db = vault::connect(path, write, key)?;
        Self::setup(db, new)
    }
    pub fn memory() -> Result<Self> {
        let db = Connection::open_in_memory()?;
        vault::harden(&db)?;
        Self::setup(db, true)
    }
    fn setup(mut db: Connection, new: bool) -> Result<Self> {
        db.execute_batch("PRAGMA foreign_keys=ON; PRAGMA temp_store=MEMORY; PRAGMA synchronous=FULL; PRAGMA cell_size_check=ON;")?;
        if new {
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            tx.execute_batch(include_str!("schema.sql"))?;
            tx.commit()?;
        }
        let app: i64 = db.pragma_query_value(None, "application_id", |r| r.get(0))?;
        let schema: i64 = db.pragma_query_value(None, "user_version", |r| r.get(0))?;
        if app != APP_ID || schema != SCHEMA {
            return Err(invalid("資料庫格式或版本不相容。請保留原檔，另選資料庫。").into());
        }
        Ok(Self { db })
    }
    #[cfg(windows)]
    pub(crate) fn interrupt_handle(&self) -> rusqlite::InterruptHandle {
        self.db.get_interrupt_handle()
    }
    // Install a bound per operation, not per application lifetime.
    fn deadline(&mut self) -> Result<()> {
        let start = Instant::now();
        self.db.progress_handler(
            100_000,
            Some(move || start.elapsed() > Duration::from_secs(60)),
        )?;
        Ok(())
    }
    pub fn save(&mut self, recordings: &[Recording], host: &str) -> Result<Value> {
        self.deadline()?;
        if !(1..=2).contains(&recordings.len())
            || host.len() > 96
            || host.chars().any(char::is_control)
        {
            return Err(invalid("請檢查工作階段及來源標籤，標籤最多 96 UTF-8 bytes。").into());
        }
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut saved = vec![];
        let mut updated = std::collections::BTreeSet::new();
        for rec in recordings {
            let scope = match rec.origin {
                "live" => "local".to_owned(),
                "sample" => "sample".to_owned(),
                _ if host.trim().is_empty() => String::new(),
                _ => format!("import:{}", host.trim()),
            };
            let (id, created) = index::insert(&tx, rec, &scope)?;
            if created {
                if let Some(a) = &rec.inspection {
                    review::insert(&tx, rec, id, a)?;
                }
                pairing::affected(&tx, id, &mut updated)?;
            }
            saved.push(json!({"id":id,"created":created}))
        }
        for sid in &updated {
            pairing::refresh(&tx, *sid)?
        }
        tx.commit()?;
        Ok(json!({"saved":saved,"refreshed":updated}))
    }

    /// Re-read the original recording and verify the length-delimited byte
    /// digest. The normal replay path always reconstructs alert decisions.
    pub fn restore(&mut self, sid: i64, target: &Shared, policy: Policy) -> Result<()> {
        self.deadline()?;
        let tx = self.db.transaction()?;
        let meta = query::metadata(&tx, sid)?;
        let packet = meta["kind"] == "packet";
        let basic = meta["kind"] == "basic";
        {
            let mut s = target.lock().unwrap();
            s.set_kind(if packet {
                "packet"
            } else if basic {
                "basic"
            } else {
                "timeline"
            });
            s.archive_id = Some(sid);
            s.has_profile = review::has(&tx, sid)?;
            if s.has_profile {
                s.inspection = Some(review::assessment(&tx, sid)?);
            }
            s.set_label(meta["label"].as_str().unwrap_or_default().to_owned());
            s.note = if packet || basic {
                "從本機歷史庫載入"
            } else {
                "已按目前規則及例外重新分析，歷史告警保持原狀"
            }
            .into();
        }
        let dns_port = meta["dns_port"].as_u64().map(u16::try_from).transpose()?;
        let mut data = Vec::new();
        if packet {
            // Packets are streamed to the display. Verify the entire record
            // chain in this read transaction before exposing the first byte.
            let cancel = target.lock().unwrap().cancel.clone();
            read_rows(&tx, &meta, |_, _| {
                if cancel.load(std::sync::atomic::Ordering::Relaxed) {
                    return Err(invalid("已取消讀取。").into());
                }
                Ok(())
            })?;
        }
        read_rows(&tx, &meta, |body, blob| {
            let mut s = target.lock().unwrap();
            if s.stopped() {
                return Err(invalid("已取消讀取。").into());
            }
            if packet {
                let v: Value = serde_json::from_str(body)?;
                let frame = Frame {
                    us: v["event_unix_us"]
                        .as_u64()
                        .ok_or_else(|| invalid("無效封包時間。"))?,
                    link: serde_json::from_value(v["link"].clone())?,
                    original: serde_json::from_value(v["original"].clone())?,
                    data: blob.ok_or_else(|| invalid("封包內容缺失。"))?,
                };
                if frame.original < frame.data.len() as u32 || v["captured"] != frame.data.len() {
                    return Err(invalid("封包長度不符。").into());
                }
                s.packet(frame, dns_port)?
            } else {
                if blob.is_some() {
                    return Err(invalid("時間線不應包含封包內容。").into());
                }
                data.extend_from_slice(body.as_bytes());
                data.push(b'\n')
            }
            Ok(())
        })?;
        tx.commit()?;
        if basic {
            source::basic_file(data.as_slice(), target)?;
        } else if !packet {
            source::timeline(data.as_slice(), target, policy)?;
        }
        Ok(())
    }
    /// Re-evaluate only the selected originals, in one read transaction. A
    /// digest mismatch anywhere invalidates the whole hunt, including hits.
    pub fn hunt(&mut self, ids: &[i64], pack: &Pack) -> Result<Value> {
        query::ids(ids)?;
        if ids.is_empty() {
            return Err(invalid("請選擇 1 至 20 個工作階段。").into());
        }
        self.deadline()?;
        let tx = self.db.transaction()?;
        let mut scan = Scan::new(pack);
        let mut scope = Vec::new();
        for &sid in ids {
            let meta = query::metadata(&tx, sid)?;
            read_rows(&tx, &meta, |text, _| {
                scan.row(Some(sid), &serde_json::from_str(text)?);
                Ok(())
            })?;
            if review::has(&tx, sid)? {
                scan.assessment(Some(sid), &review::assessment(&tx, sid)?);
            }
            scope.push(json!({"sid":sid,"kind":meta["kind"],"digest":meta["digest"],"origin":meta["origin"]}));
        }
        tx.commit()?;
        let mut result = scan.result();
        result["sessions"] = scope.into();
        Ok(result)
    }
    pub fn verify(&mut self) -> Result<Value> {
        self.deadline()?;
        let tx = self.db.transaction()?;
        let result = Self::verify_records(&tx)?;
        tx.commit()?;
        Ok(result)
    }
    fn verify_records(tx: &Connection) -> Result<Value> {
        let db_ok: String = tx.query_row("PRAGMA integrity_check(1)", [], |r| r.get(0))?;
        if db_ok != "ok" || tx.prepare("PRAGMA foreign_key_check")?.exists([])? {
            return Err(invalid("SQLite 完整性或外鍵檢查失敗。").into());
        }
        let mut n = 0;
        let mut profiles = 0;
        {
            let mut ids = tx.prepare("SELECT id FROM sessions ORDER BY id")?;
            for id in ids.query_map([], |r| r.get(0))? {
                let m = query::metadata(tx, id?)?;
                read_rows(tx, &m, |_, _| Ok(()))?;
                let sid = m["id"].as_i64().unwrap_or_default();
                if review::has(tx, sid)? {
                    review::verify(tx, sid)?;
                    profiles += 1;
                }
                n += 1;
            }
        }
        Ok(
            json!({"integrity":"ok","sessions_verified":n,"profiles_verified":profiles,"sqlite":rusqlite::version()}),
        )
    }
}

fn read_rows(
    db: &Connection,
    meta: &Value,
    mut visit: impl FnMut(&str, Option<&[u8]>) -> Result<()>,
) -> Result<()> {
    let sid = meta["id"]
        .as_i64()
        .ok_or_else(|| invalid("無效工作階段。"))?;
    let mut stmt = db.prepare("SELECT pos,body,frame FROM records WHERE sid=?1 ORDER BY pos")?;
    let mut rows = stmt.query([sid])?;
    let (mut count, mut size) = (0_i64, 0usize);
    let mut h = Sha256::new();
    while let Some(r) = rows.next()? {
        let body = r.get_ref(1)?.as_str()?;
        let blob = r.get_ref(2)?.as_blob_or_null()?;
        size += body.len() + blob.map_or(0, <[u8]>::len);
        if count >= 50_000
            || size > 64 * 1024 * 1024
            || body.len() > 1024 * 1024
            || r.get::<_, i64>(0)? != count
        {
            return Err(invalid("記錄順序或大小不符。").into());
        }
        feed(&mut h, body, blob);
        visit(body, blob)?;
        count += 1
    }
    if count == 0 || meta["row_count"] != count || meta["digest"] != digest(h) {
        return Err(invalid("記錄數目或 SHA-256 不符，請檢查資料庫。").into());
    }
    Ok(())
}
