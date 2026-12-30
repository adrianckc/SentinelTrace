//! Additive v1 extension. No file paths from archived events are opened.
use super::{behavior::Profile, *};
use crate::reputation::{Assessment, normalize_hash};
use rusqlite::OptionalExtension;

pub(super) const TABLE: &str = "
CREATE TABLE IF NOT EXISTS inspections(
 sid INTEGER PRIMARY KEY REFERENCES sessions(id) ON DELETE CASCADE,
 sha TEXT NOT NULL,path TEXT NOT NULL,birth TEXT NOT NULL,
 start_us INTEGER NOT NULL,end_us INTEGER NOT NULL,
 assessment TEXT NOT NULL,behavior TEXT NOT NULL,checksum TEXT NOT NULL,
 learned_us INTEGER
);
CREATE INDEX IF NOT EXISTS inspected_hash ON inspections(sha,start_us);
CREATE INDEX IF NOT EXISTS inspected_path ON inspections(path,start_us);
CREATE INDEX IF NOT EXISTS learned_hash ON inspections(sha,end_us) WHERE learned_us IS NOT NULL;";
const MAX_BASE: i64 = 30;

pub(super) fn available(db: &Connection) -> Result<bool> {
    Ok(db
        .prepare("SELECT 1 FROM sqlite_schema WHERE type='table' AND name='inspections'")?
        .exists([])?)
}
pub(super) fn has(db: &Connection, sid: i64) -> Result<bool> {
    Ok(available(db)?
        && db
            .prepare("SELECT 1 FROM inspections WHERE sid=?")?
            .exists([sid])?)
}
fn checksum(sid: i64, record: &str, a: &str, b: &str, learned: Option<i64>) -> String {
    let mut h = Sha256::new();
    feed(
        &mut h,
        &format!("sentineltrace.inspection.1/{sid}/{learned:?}"),
        None,
    );
    for s in [record, a, b] {
        feed(&mut h, s, None);
    }
    digest(h)
}
pub(super) fn insert(db: &Connection, rec: &Recording, sid: i64, a: &Assessment) -> Result<()> {
    let actor = a
        .process
        .as_ref()
        .ok_or_else(|| invalid("missing live process"))?;
    let mut profile = behavior::extract(rec, actor)?;
    let (digest, limited): (String, bool) = db.query_row(
        "SELECT digest,limited FROM sessions WHERE id=?",
        [sid],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    if limited && !profile.exclusions.iter().any(|s| s == "coverage") {
        profile.exclusions.push("coverage".into());
    }
    let scan = serde_json::to_string(a)?;
    let data = serde_json::to_string(&profile)?;
    if scan.len() > 512 * 1024 || data.len() > 1024 * 1024 {
        return Err(invalid("profile too large").into());
    }
    db.execute_batch(TABLE)?;
    db.execute(
        "INSERT INTO inspections(sid,sha,path,birth,start_us,end_us,assessment,behavior,checksum)
        VALUES(?,?,?,?,?,?,?,?,?)",
        params![
            sid,
            a.sha256,
            a.path.to_lowercase(),
            actor.birth,
            profile.start,
            profile.end,
            scan,
            data,
            checksum(sid, &digest, &scan, &data, None)
        ],
    )?;
    Ok(())
}

struct Saved {
    a: Assessment,
    b: Profile,
    kind: String,
    birth: String,
    active: i64,
    learned: Option<i64>,
    digest: String,
}
fn load(db: &Connection, sid: i64) -> Result<Saved> {
    if !has(db, sid)? {
        return Err(invalid("這個工作階段沒有實機程序分析。").into());
    }
    let mut stmt=db.prepare("SELECT s.digest,s.kind,s.active,i.sha,i.path,i.birth,i.start_us,i.end_us,
        i.assessment,i.behavior,i.checksum,i.learned_us FROM inspections i JOIN sessions s ON s.id=i.sid
        WHERE i.sid=? AND s.scope='local' AND s.origin='live' AND s.kind IN ('basic','timeline')")?;
    let mut rows = stmt.query([sid])?;
    let bad = || invalid("程序分析與封存記錄不符，請檢查資料庫。");
    let r = rows.next()?.ok_or_else(bad)?;
    let digest: String = r.get(0)?;
    let birth: String = r.get(5)?;
    let scan = r.get_ref(8)?.as_str()?;
    let data = r.get_ref(9)?.as_str()?;
    let learned = r.get(11)?;
    if scan.len() > 512 * 1024
        || data.len() > 1024 * 1024
        || checksum(sid, &digest, scan, data, learned) != r.get_ref(10)?.as_str()?
    {
        return Err(bad().into());
    }
    let a: Assessment = serde_json::from_str(scan)?;
    let b: Profile = serde_json::from_str(data)?;
    if a.schema != 1
        || normalize_hash(&a.sha256)? != r.get_ref(3)?.as_str()?
        || a.path.to_lowercase() != r.get_ref(4)?.as_str()?
        || a.process.as_ref().and_then(|p| p.birth.as_ref()) != Some(&birth)
        || b.start != r.get::<_, i64>(6)?
        || b.end != r.get::<_, i64>(7)?
        || b.end < b.start
    {
        return Err(bad().into());
    }
    Ok(Saved {
        a,
        b,
        kind: r.get(1)?,
        birth,
        active: r.get(2)?,
        learned,
        digest,
    })
}
pub(super) fn assessment(db: &Connection, sid: i64) -> Result<Assessment> {
    Ok(load(db, sid)?.a)
}

pub(super) fn verify(db: &Connection, sid: i64) -> Result<()> {
    let saved = load(db, sid)?;
    if saved.learned.is_some() && !blocked(&saved).is_empty() {
        return Err(invalid("invalid baseline entry").into());
    }
    Ok(())
}

fn blocked(s: &Saved) -> Vec<String> {
    let mut reasons = s.b.exclusions.clone();
    if s.active > 0 {
        reasons.push("alert".into());
    }
    if s.a.hash_match == Some(false) {
        reasons.push("hash_mismatch".into());
    }
    if !matches!(s.a.signature.state.as_str(), "trusted" | "unsigned") {
        reasons.push("signature".into());
    }
    if !s.a.yara.matches.is_empty() {
        reasons.push("yara".into());
    }
    reasons
}

fn overlaps(db: &Connection, sid: i64, s: &Saved) -> Result<bool> {
    Ok(db
        .prepare(
            "SELECT 1 FROM inspections i JOIN sessions s ON s.id=i.sid
        WHERE i.learned_us IS NOT NULL AND i.sid<>? AND i.sha=? AND s.kind=?
        AND (i.birth=? OR (i.end_us>=? AND i.start_us<=?))",
        )?
        .exists(params![
            sid, s.a.sha256, s.kind, s.birth, s.b.start, s.b.end
        ])?)
}
fn training(db: &Connection, sid: i64, current: &Saved) -> Result<Vec<Profile>> {
    let mut q=db.prepare("SELECT i.sid FROM inspections i JOIN sessions s ON i.sid=s.id
        WHERE i.learned_us IS NOT NULL AND i.sha=? AND s.kind=? AND i.sid<? AND i.end_us<? AND i.birth<>?
        ORDER BY i.end_us DESC,i.sid DESC LIMIT ?")?;
    let ids = q.query_map(
        params![
            current.a.sha256,
            current.kind,
            sid,
            current.b.start,
            current.birth,
            MAX_BASE
        ],
        |r| r.get::<_, i64>(0),
    )?;
    let mut selected = vec![];
    let mut oldest = current.b.start;
    let mut births = std::collections::BTreeSet::new();
    for id in ids {
        let prev = load(db, id?)?;
        if !blocked(&prev).is_empty() || prev.b.end >= oldest || !births.insert(prev.birth) {
            return Err(invalid("基線中有重複或不合資格的記錄。").into());
        }
        oldest = prev.b.start;
        selected.push(prev.b);
    }
    Ok(selected)
}

fn prior(db: &Connection, a: &Assessment, sid: i64, at: i64) -> Result<Value> {
    if !available(db)? {
        return Ok(json!({"same_hash":0,"path_changed":false}));
    }
    let seen: i64 = db.query_row(
        "SELECT count(*) FROM inspections WHERE sha=? AND sid<? AND end_us<?",
        params![a.sha256, sid, at],
        |r| r.get(0),
    )?;
    let last:Option<String>=db.query_row("SELECT sha FROM inspections WHERE path=? AND sid<? AND end_us<? ORDER BY end_us DESC LIMIT 1",
        params![a.path.to_lowercase(),sid,at],|r|r.get(0)).optional()?;
    Ok(json!({"same_hash":seen,"path_changed":last.is_some_and(|v|v!=a.sha256)}))
}

pub(super) fn profile(db: &Connection, sid: i64) -> Result<Value> {
    let s = load(db, sid)?;
    analyze(db, sid, s)
}
fn analyze(db: &Connection, sid: i64, s: Saved) -> Result<Value> {
    let extension = available(db)?;
    let earlier = if extension {
        training(db, sid, &s)?
    } else {
        vec![]
    };
    let behavior = behavior::compare(&s.b, &earlier);
    let mut reasons = blocked(&s);
    if extension && overlaps(db, sid, &s)? {
        reasons.push("duplicate".into());
    }
    let history = prior(db, &s.a, sid, s.b.start)?;
    let path_points = if history["path_changed"] == true {
        15
    } else {
        0
    };
    let score =
        (i64::from(s.a.score) + behavior["points"].as_i64().unwrap_or_default() + path_points)
            .min(100);
    Ok(
        json!({"sid":sid,"kind":s.kind,"assessment":s.a,"behavior":behavior,"prior":history,
        "learned_us":s.learned,"can_learn":reasons.is_empty(),"blocked":reasons,
        "score":score,"path_points":path_points,"start_us":s.b.start,"end_us":s.b.end}),
    )
}

impl Database {
    /// An unsaved session uses a separate read transaction against the local
    /// archive and never enters its candidate baseline or ID space.
    pub fn transient_profile(&mut self, path: &Path, key: Option<&Passphrase>) -> Result<Value> {
        let current = load(&self.db, 1)?;
        let mut result = if path.try_exists()? {
            let mut db = Self::open_keyed(path, false, key)?;
            db.deadline()?;
            let tx = db.db.transaction()?;
            let result = analyze(&tx, i64::MAX, current)?;
            tx.commit()?;
            result
        } else {
            analyze(&self.db, 1, current)?
        };
        result["sid"] = Value::Null;
        result["can_learn"] = false.into();
        Ok(result)
    }
    pub fn file_context(&mut self, a: &Assessment) -> Result<Value> {
        self.deadline()?;
        prior(&self.db, a, i64::MAX, a.scanned_us)
    }
    pub fn profile(&mut self, sid: i64) -> Result<Value> {
        self.deadline()?;
        let tx = self.db.transaction()?;
        let result = profile(&tx, sid)?;
        tx.commit()?;
        Ok(result)
    }
    pub fn profiles(
        &mut self,
        sha: Option<&str>,
        only_learned: bool,
        offset: u32,
        limit: u32,
    ) -> Result<Value> {
        self.deadline()?;
        if !(1..=200).contains(&limit) {
            return Err(invalid("page size must be 1..200").into());
        }
        let sha = sha.map(normalize_hash).transpose()?;
        let tx = self.db.transaction()?;
        let mut items = vec![];
        let mut count = 0;
        if available(&tx)? {
            let clause = " FROM inspections WHERE (?1 IS NULL OR sha=?1) AND (?2=0 OR learned_us IS NOT NULL)";
            count = tx.query_row(
                &format!("SELECT count(*){clause}"),
                params![sha, only_learned],
                |r| r.get::<_, i64>(0),
            )?;
            let mut stmt = tx.prepare(&format!(
                "SELECT sid{clause} ORDER BY start_us DESC,sid DESC LIMIT ?3 OFFSET ?4"
            ))?;
            let ids = stmt.query_map(params![sha, only_learned, limit, offset], |r| {
                r.get::<_, i64>(0)
            })?;
            for id in ids {
                let sid = id?;
                let s = load(&tx, sid)?;
                items.push(json!({"sid":sid,"kind":s.kind,"start_us":s.b.start,"process":s.a.process,"sha256":s.a.sha256,
                    "file_score":s.a.score,"signature":s.a.signature.state,"hits":s.a.yara.matches.len(),"learned_us":s.learned}));
            }
        }
        tx.commit()?;
        Ok(json!({"items":items,"total":count,"limit":limit,"offset":offset}))
    }
    pub fn baseline(&mut self, sid: i64, enable: bool) -> Result<Value> {
        self.deadline()?;
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let s = load(&tx, sid)?;
        if enable != s.learned.is_some() {
            if enable {
                read_rows(&tx, &query::metadata(&tx, sid)?, |_, _| Ok(()))?;
                if !blocked(&s).is_empty() || overlaps(&tx, sid, &s)? {
                    return Err(invalid("記錄未符合基線條件，或與已有樣本重疊。").into());
                }
            }
            let learned = enable.then(now_us);
            let hash = checksum(
                sid,
                &s.digest,
                &serde_json::to_string(&s.a)?,
                &serde_json::to_string(&s.b)?,
                learned,
            );
            tx.execute(
                "UPDATE inspections SET learned_us=?,checksum=? WHERE sid=?",
                params![learned, hash, sid],
            )?;
        }
        let result = profile(&tx, sid)?;
        tx.commit()?;
        Ok(result)
    }
}
