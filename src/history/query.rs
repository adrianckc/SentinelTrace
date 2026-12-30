use super::*;
use rusqlite::{
    Params, params_from_iter,
    types::{Value as Sql, ValueRef},
};
use serde::{Deserialize, Serialize};

const META: &str =
    "SELECT s.id,s.label,s.kind,s.origin,s.scope,s.note,s.dns_port,s.saved_us,s.version,s.first_us,s.last_us,
 s.events,s.alerts,s.active,s.peak,s.limited,s.row_count,s.digest,s.source_hash, (SELECT count(*) FROM pairings WHERE sid=s.id AND state='matched') AS matched,
 (SELECT count(*) FROM pairings WHERE sid=s.id AND state='ambiguous') AS ambiguous FROM sessions s";

/// The renderer receives projections only. No raw packet BLOB, database
/// pathname or arbitrary query can pass through this API.
pub(super) fn row_value(r: &rusqlite::Row<'_>) -> rusqlite::Result<Value> {
    let mut row = serde_json::Map::new();
    for (index, name) in r.as_ref().column_names().enumerate() {
        let v = match r.get_ref(index)? {
            ValueRef::Integer(n) => Value::from(n),
            ValueRef::Text(s) => Value::String(String::from_utf8_lossy(s).into_owned()),
            ValueRef::Null => Value::Null,
            _ => return Err(rusqlite::Error::InvalidColumnName(name.into())),
        };
        row.insert(name.to_owned(), v);
    }
    Ok(Value::Object(row))
}

pub(super) fn list(db: &Connection, sql: &str, args: impl Params) -> Result<Vec<Value>> {
    let mut stmt = db.prepare(sql)?;
    let mut rows = stmt.query(args)?;
    let mut results = vec![];
    let mut size = 0;
    while let Some(r) = rows.next()? {
        let row = row_value(r)?;
        size += row.to_string().len();
        if size > 8 * 1024 * 1024 {
            return Err(invalid("結果超出 8 MiB，請縮小範圍。").into());
        }
        results.push(row)
    }
    Ok(results)
}
pub(super) fn metadata(db: &Connection, sid: i64) -> Result<Value> {
    Ok(db.query_row(&format!("{META} WHERE s.id=?1"), [sid], row_value)?)
}

#[derive(Deserialize, Serialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct Pivot {
    pub kind: String,
    pub value: String,
}

#[derive(Deserialize, Serialize, Default, Clone, Debug)]
#[serde(default, deny_unknown_fields)]
pub struct Filter {
    pub session: Option<i64>,
    pub sessions: Vec<i64>,
    pub seq: Option<u32>,
    pub q: String,
    pub category: String,
    pub protocol: String,
    pub pid: Option<u32>,
    pub port: Option<u16>,
    pub from_us: Option<i64>,
    pub to_us: Option<i64>,
    pub min_score: Option<u8>,
    pub rule: String,
    pub disposition: String,
    pub pairing: String,
    pub pivot: Option<Pivot>,
    pub offset: u32,
    pub limit: Option<u32>,
}
const JOINS: &str = " FROM events e JOIN sessions s ON e.sid=s.id
 LEFT JOIN pairings p ON p.sid=e.sid AND p.pos=e.pos";
const PEER: &str = " LEFT JOIN events m ON m.sid=p.peer_sid AND m.pos=p.peer_pos ";
const SELECT:&str="SELECT e.sid,e.pos,e.seq,e.ts,e.category,e.event,e.pid,substr(e.image,1,256) AS image,e.birth,
 substr(e.detail,1,1024) AS detail, length(e.detail)>1024 AS clipped,e.score,e.rule,e.disposition,e.proto,s.label,s.origin,
 p.state AS pairing,p.reason,p.candidates,p.delta_us,p.peer_sid,m.seq AS peer_seq,m.event AS peer_event,
 m.pid AS peer_pid,substr(m.image,1,256) AS peer_image,m.birth AS peer_birth,m.evidence AS method";
fn window(limit: Option<u32>, offset: u32) -> Result<u32> {
    let n = limit.unwrap_or(75);
    if !(1..=200).contains(&n) || offset > 100_000_000 {
        return Err(invalid("每頁可讀取 1 至 200 項。").into());
    }
    Ok(n)
}

fn validate(f: &Filter) -> Result<()> {
    if f.q.len() > 512
        || f.q.chars().any(char::is_control)
        || f.session.is_some_and(|n| n <= 0)
        || f.seq == Some(0)
        || f.min_score.is_some_and(|s| s > 100)
        || f.port == Some(0)
        || !matches!(
            f.category.as_str(),
            "" | "process" | "network" | "dns" | "file" | "registry" | "alert" | "packet"
        )
        || !matches!(f.protocol.as_str(), "" | "TCP" | "UDP")
        || !matches!(
            f.pairing.as_str(),
            "" | "matched" | "unmatched" | "ambiguous"
        )
        || !matches!(f.disposition.as_str(), "" | "active" | "suppressed")
        || f.rule.len() > 64
        || f.from_us.zip(f.to_us).is_some_and(|(a, b)| a > b)
        || f.pivot
            .as_ref()
            .is_some_and(|p| p.kind.len() > 32 || p.value.is_empty() || p.value.len() > 12288)
    {
        return Err(invalid("搜尋條件或時間範圍無效。").into());
    }
    for value in [f.from_us, f.to_us].into_iter().flatten() {
        timestamp(Some(value))?;
    }
    Ok(())
}

pub(super) fn search(db: &Connection, f: &Filter, peers: &[i64]) -> Result<Value> {
    let limit = window(f.limit, f.offset)?;
    validate(f)?;
    let group = if f.sessions.is_empty() {
        "1".into()
    } else {
        format!("e.sid IN ({})", ids(&f.sessions)?)
    };
    let mut clauses = vec![group.as_str()];
    let mut bind: Vec<Sql> = f.sessions.iter().copied().map(Sql::from).collect();
    macro_rules! add {
        ($sql:expr, $($arg:expr),+) => {{
            clauses.push($sql);
            $(bind.push(Sql::from($arg));)+
        }};
    }
    if let Some(id) = f.session {
        add!("e.sid=?", id)
    }
    if let Some(seq) = f.seq {
        add!("e.seq=?", seq)
    }
    if let Some(from) = f.from_us {
        add!("e.ts>=?", from)
    }
    if let Some(to) = f.to_us {
        add!("e.ts<=?", to)
    }
    if let Some(pid) = f.pid {
        add!("(e.pid=? OR m.pid=?)", pid, pid)
    }
    if let Some(port) = f.port {
        add!("(e.port_a=? OR e.port_b=?)", port, port)
    }
    if let Some(min) = f.min_score {
        add!("e.score>=?", min)
    }
    for (key, value) in [
        ("e.category=?", &f.category),
        ("e.proto=?", &f.protocol),
        ("e.rule=?", &f.rule),
        ("e.disposition=?", &f.disposition),
        ("p.state=?", &f.pairing),
    ] {
        if !value.is_empty() {
            add!(key, value.clone())
        }
    }
    if !f.q.trim().is_empty() {
        let q = f.q.trim().to_lowercase();
        add!(
            "(instr(e.searchable,?)>0 OR instr(m.searchable,?)>0)",
            q.clone(),
            q
        )
    }
    if let Some(p) = &f.pivot {
        add!(
            "(e.sid,e.pos) IN (SELECT sid,pos FROM indicators WHERE kind=? AND value=?)",
            p.kind.clone(),
            p.value.clone()
        )
    }
    // Restrict the joined peer before applying filters, so even a PID or
    // text search cannot be used to probe a session outside the MCP scope.
    let peer_filter = if peers.is_empty() {
        String::new()
    } else {
        let slots = ids(peers)?;
        bind.splice(0..0, peers.iter().copied().map(Sql::from));
        format!(" AND (p.peer_sid IS NULL OR p.peer_sid IN ({slots}))")
    };
    let tail = format!("{JOINS}{peer_filter}{PEER} WHERE {}", clauses.join(" AND "));
    let total: i64 = db.query_row(
        &format!("SELECT count(*){tail}"),
        params_from_iter(&bind),
        |r| r.get(0),
    )?;
    bind.extend([Sql::from(limit), Sql::from(f.offset)]);
    let sql = format!("{SELECT}{tail} ORDER BY e.ts DESC,e.sid DESC,e.pos DESC LIMIT ? OFFSET ?");
    let items = list(db, &sql, params_from_iter(&bind))?;
    Ok(json!({"items":items,"offset":f.offset,"total":total,"limit":limit}))
}

pub(super) fn ids(ids: &[i64]) -> Result<String> {
    if ids.len() > 20
        || ids.iter().any(|n| *n < 1)
        || ids.iter().collect::<std::collections::BTreeSet<_>>().len() != ids.len()
    {
        return Err(invalid("請選擇最多 20 個不同的工作階段。").into());
    }
    Ok(std::iter::repeat_n("?", ids.len())
        .collect::<Vec<_>>()
        .join(","))
}

pub(super) fn related(
    db: &Connection,
    selected: &[i64],
    kind: &str,
    offset: u32,
    limit: u32,
) -> Result<Value> {
    window(Some(limit), offset)?;
    if !matches!(
        kind,
        "" | "dns" | "image" | "registry" | "rule" | "file" | "endpoint"
    ) {
        return Err(invalid("不支援的關聯欄位。").into());
    }
    let mut bind = vec![];
    let mut sql = String::from(" FROM indicators i JOIN sessions s ON s.id=i.sid WHERE 1");
    if !selected.is_empty() {
        sql.push_str(&format!(" AND i.sid IN ({})", ids(selected)?));
        bind.extend(selected.iter().copied().map(Sql::from))
    }
    if !kind.is_empty() {
        sql.push_str(" AND i.kind=?");
        bind.push(Sql::from(kind.to_owned()))
    }
    // The same recording in two user-defined host groups is one source,
    // not independent evidence of recurrence.
    sql.push_str(" GROUP BY i.kind,i.value HAVING count(DISTINCT s.source_hash)>1");
    let total: i64 = db.query_row(
        &format!("SELECT count(*) FROM (SELECT 1 {sql})"),
        params_from_iter(&bind),
        |r| r.get(0),
    )?;
    let select="SELECT i.kind,i.value,count(DISTINCT s.source_hash) AS sources,count(DISTINCT i.sid) AS sessions,
        count(*) AS hits,min(i.ts) AS first_us,max(i.ts) AS last_us,
        min(i.sid) AS first_sid,max(i.sid) AS last_sid";
    bind.extend([Sql::from(limit), Sql::from(offset)]);
    let items = list(
        db,
        &format!(
            "{select}{sql} ORDER BY sources DESC,hits DESC,last_us DESC,i.kind,i.value LIMIT ? OFFSET ?"
        ),
        params_from_iter(&bind),
    )?;
    Ok(json!({"items":items,"offset":offset,"total":total,"limit":limit}))
}

impl Database {
    pub fn sessions(&mut self, offset: u32, limit: u32) -> Result<Value> {
        window(Some(limit), offset)?;
        self.deadline()?;
        let tx = self.db.transaction()?;
        let totals=tx.query_row("SELECT count(*) AS sessions,ifnull(sum(events),0) AS events,ifnull(sum(active),0) AS active,
          (SELECT count(*) FROM pairings WHERE state='matched') AS matched FROM sessions",[],row_value)?;
        let mut items = list(
            &tx,
            &format!("{META} ORDER BY s.id DESC LIMIT ? OFFSET ?"),
            params![limit, offset],
        )?;
        for s in &mut items {
            s["inspected"] = review::has(&tx, s["id"].as_i64().unwrap_or_default())?.into();
        }
        tx.commit()?;
        Ok(
            json!({"items":items,"total":totals["sessions"],"totals":totals,"limit":limit,"offset":offset,"sqlite":rusqlite::version()}),
        )
    }
    pub fn search(&mut self, f: &Filter) -> Result<Value> {
        self.deadline()?;
        let tx = self.db.transaction()?;
        let result = search(&tx, f, &[])?;
        tx.commit()?;
        Ok(result)
    }
    pub fn related(
        &mut self,
        sessions: &[i64],
        kind: &str,
        offset: u32,
        limit: u32,
    ) -> Result<Value> {
        self.deadline()?;
        let tx = self.db.transaction()?;
        let result = related(&tx, sessions, kind, offset, limit)?;
        tx.commit()?;
        Ok(result)
    }
    pub fn links(&mut self, sid: i64, offset: u32) -> Result<Value> {
        self.deadline()?;
        let tx = self.db.transaction()?;
        let meta = metadata(&tx, sid)?;
        if meta["kind"] != "packet" {
            return Err(invalid("請選擇封包工作階段。").into());
        }
        let sql="SELECT e.seq,p.state,p.reason,p.candidates,p.delta_us,p.peer_sid,m.seq AS peer_seq,m.event AS peer_event,
          m.pid,substr(m.image,1,256) AS image,m.birth,m.evidence AS method FROM pairings p
          JOIN events e ON e.sid=p.sid AND e.pos=p.pos LEFT JOIN events m ON m.sid=p.peer_sid AND m.pos=p.peer_pos
          WHERE p.sid=?1 AND p.pos>=?2 ORDER BY p.pos LIMIT 1000";
        let items = list(&tx, sql, params![sid, offset])?;
        tx.commit()?;
        Ok(
            json!({"items":items,"session":sid,"total":meta["events"],"matched":meta["matched"],"ambiguous":meta["ambiguous"]}),
        )
    }
}
