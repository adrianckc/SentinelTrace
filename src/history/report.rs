//! Self-contained reports contain no packet payloads, external resources,
//! executable content or links to files. Detail limits are explicit.
use super::*;
use query::list;
use serde::Deserialize;
use std::{collections::BTreeSet, io::Write};

#[derive(Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct Report {
    pub sessions: Vec<i64>,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub notes: String,
    pub format: String,
}

impl Report {
    pub fn validate(&self) -> Result<()> {
        query::ids(&self.sessions)?;
        if self.sessions.is_empty()
            || self.title.len() > 256
            || self.notes.len() > 8192
            || self.title.chars().any(char::is_control)
            || self.notes.contains('\0')
            || !matches!(self.format.as_str(), "json" | "html")
        {
            return Err(invalid(
                "請選擇工作階段及 HTML 或 JSON，標題上限 256 bytes，備註上限 8 KiB。",
            )
            .into());
        }
        Ok(())
    }
}

const SUMMARY:&str="e.sid,e.seq,e.ts,e.event,e.pid,substr(e.image,1,256) AS image,e.birth,substr(e.detail,1,512) AS detail,
 length(e.detail)>512 AS clipped, strftime('%Y-%m-%d %H:%M:%S',e.ts/1000000,'unixepoch','+8 hours') || printf('.%06d',e.ts%1000000) AS hkt";

fn build(db: &Connection, spec: &Report, pack: Option<&Pack>) -> Result<Value> {
    spec.validate()?;
    let mut scan = pack.map(Scan::new);
    let ids = &spec.sessions;
    let mut sessions = Vec::new();
    let mut profiles = Vec::new();
    let mut budget = 0;
    let mut refs = BTreeSet::new();
    let mut events = 0;
    let mut alerts = 0;
    let mut packet_count = 0;
    for &sid in ids {
        let mut meta = query::metadata(db, sid)?;
        let mut health = vec![];
        read_rows(db, &meta, |body, _| {
            let v: Value = serde_json::from_str(body)?;
            if let Some(scan) = &mut scan {
                scan.row(Some(sid), &v);
            }
            if matches!(
                v["event"].as_str(),
                Some("basic_stats" | "timeline_stats" | "detection_stats")
            ) {
                // A supplied footer may carry arbitrary extra fields.
                let mut stats = json!({});
                for key in [
                    "event",
                    "events",
                    "events_lost",
                    "buffers_lost",
                    "queue_dropped",
                    "late",
                    "coverage_limited",
                    "source_loss",
                    "late_skipped",
                    "unresolved_skipped",
                    "identity_skipped",
                    "oversized_skipped",
                    "evictions",
                    "active",
                    "suppressed",
                    "samples",
                    "ruleset",
                ] {
                    if v[key].is_number()
                        || v[key].is_boolean()
                        || matches!(key, "event" | "ruleset") && v[key].is_string()
                    {
                        stats[key] = v[key].clone()
                    }
                }
                for key in ["events_lost", "buffers_lost", "queue_dropped"] {
                    if v["network_etw"][key].is_u64() {
                        stats[key] = v["network_etw"][key].clone()
                    }
                }
                health.push(stats)
            }
            Ok(())
        })?;
        if review::has(db, sid)? {
            let p = review::profile(db, sid)?;
            if let Some(scan) = &mut scan {
                scan.assessment(Some(sid), &serde_json::from_value(p["assessment"].clone())?);
            }
            budget += serde_json::to_vec(&p)?.len();
            if budget > 8 * 1024 * 1024 {
                return Err(invalid("程序分析超過 8 MiB，請縮小範圍。").into());
            }
            for hit in array(&p["behavior"], "findings") {
                for k in ["first_seq", "seq"] {
                    if let Some(seq) = hit[k].as_i64() {
                        refs.insert((sid, seq));
                    }
                }
            }
            profiles.push(p);
        }
        meta["health"] = health.into();
        events += meta["events"].as_i64().unwrap_or(0);
        alerts += meta["alerts"].as_i64().unwrap_or(0);
        if meta["kind"] == "packet" {
            packet_count += meta["events"].as_i64().unwrap_or(0)
        }
        sessions.push(meta)
    }
    let placeholders = query::ids(ids)?;
    let values = || rusqlite::params_from_iter(ids);
    let alerts_sql=format!(
        "SELECT {SUMMARY},e.rule,e.score,e.disposition,e.pos FROM events e WHERE e.category='alert' AND e.sid IN ({placeholders})
         ORDER BY e.disposition,e.score DESC,e.ts,e.sid,e.pos LIMIT 100"
    );
    let mut findings = list(db, &alerts_sql, values())?;

    for a in &mut findings {
        let sid = a["sid"].as_i64().unwrap_or_default();
        let body: String = db.query_row(
            "SELECT body FROM records WHERE sid=? AND pos=?",
            params![sid, a["pos"].as_i64()],
            |r| r.get(0),
        )?;
        budget += body.len();
        if budget > 8 * 1024 * 1024 {
            return Err(invalid("告警內容超過 8 MiB，請縮小範圍。").into());
        }
        let row: Value = serde_json::from_str(&body)?;
        for field in [
            "title",
            "technique_id",
            "target",
            "trigger_sequence",
            "actor_sequence",
            "evidence_sequences",
            "factors",
            "benign",
            "review",
        ] {
            a[field] = row[field].clone()
        }
        for seq in row["evidence_sequences"]
            .as_array()
            .ok_or_else(|| invalid("缺少證據序號。"))?
            .iter()
            .chain([&row["actor_sequence"]])
        {
            refs.insert((sid, seq.as_i64().ok_or_else(|| invalid("證據序號無效。"))?));
            if refs.len() > 5000 {
                return Err(invalid("證據超過 5,000 項，請減少工作階段。").into());
            }
        }
    }
    let intel = scan.map(|s| s.result());
    if let Some(hunt) = &intel {
        for group in array(hunt, "groups") {
            for sample in array(group, "samples") {
                if let (Some(sid), Some(seq)) = (sample["sid"].as_i64(), sample["seq"].as_i64()) {
                    refs.insert((sid, seq));
                }
            }
        }
    }
    if refs.len() > 5000 {
        return Err(invalid("證據超過 5,000 項，請減少工作階段。").into());
    }
    let mut evidence = vec![];
    let mut lookup = db.prepare(&format!(
        "SELECT {SUMMARY} FROM events e WHERE e.sid=? AND e.seq=?"
    ))?;
    for key in refs {
        let r = lookup.query_row(key, query::row_value)?;
        budget += r.to_string().len();
        if budget > 16 * 1024 * 1024 {
            return Err(invalid("證據超過 16 MiB，請縮小報告範圍。").into());
        }
        evidence.push(r)
    }
    evidence.sort_by_key(|v| v["ts"].as_i64());
    let timeline = list(
        db,
        &format!(
            "SELECT {SUMMARY} FROM events e WHERE e.sid IN ({placeholders}) AND e.seq IS NOT NULL ORDER BY e.ts,e.sid,e.pos LIMIT 150"
        ),
        values(),
    )?;
    let links=list(db,&format!(
        "SELECT {SUMMARY},p.state,p.reason,p.candidates,
          CASE WHEN m.sid IS NOT NULL THEN p.delta_us END AS delta_us,m.evidence AS method,
          m.sid AS peer_sid,m.seq AS peer_seq,substr(m.image,1,256) AS peer_image,m.pid AS peer_pid,m.birth AS peer_birth
         FROM pairings p JOIN events e ON p.sid=e.sid AND p.pos=e.pos
         LEFT JOIN events m ON m.sid=p.peer_sid AND m.pos=p.peer_pos AND m.sid IN ({placeholders})
         WHERE p.sid IN ({placeholders}) ORDER BY e.ts,e.sid,e.pos LIMIT 250"
    ),rusqlite::params_from_iter(ids.iter().chain(ids)))?;
    let mut related = query::related(db, ids, "", 0, 100)?;
    // Include a navigable, bounded reference for each selected session.
    // A rule match references the trigger, all other indicators the event.
    let mut pivot = db.prepare(&format!(
        "WITH first_hit AS (
            SELECT sid,min(pos) AS pos FROM indicators
            WHERE kind=? AND value=? AND sid IN ({placeholders}) GROUP BY sid
         )
         SELECT e.sid,coalesce(e.seq,json_extract(r.body,'$.trigger_sequence')) AS seq,e.ts
         FROM first_hit f JOIN events e ON f.sid=e.sid AND f.pos=e.pos
         JOIN records r ON e.sid=r.sid AND e.pos=r.pos ORDER BY e.sid"
    ))?;
    if let Some(items) = related["items"].as_array_mut() {
        for item in items {
            let mut args = vec![
                rusqlite::types::Value::from(item["kind"].as_str().unwrap_or_default().to_owned()),
                rusqlite::types::Value::from(item["value"].as_str().unwrap_or_default().to_owned()),
            ];
            args.extend(ids.iter().copied().map(rusqlite::types::Value::from));
            let rows = pivot.query_map(rusqlite::params_from_iter(args), query::row_value)?;
            let references = rows.collect::<rusqlite::Result<Vec<Value>>>()?;
            item["locations"] = references
                .iter()
                .map(|r| format!("S{} #{}", r["sid"], r["seq"]))
                .collect::<Vec<_>>()
                .join(", ")
                .into();
            item["evidence"] = references.into();
        }
    }
    let generated = now_us();
    let hkt: String = db.query_row(
        "SELECT datetime(?/1000000,'unixepoch','+8 hours')",
        [generated],
        |r| r.get(0),
    )?;
    let title = if spec.title.trim().is_empty() {
        "活動調查報告"
    } else {
        spec.title.trim()
    };
    let mut data = json!({
        "schema":"sentineltrace.investigation.v1","version":env!("CARGO_PKG_VERSION"),
        "title":title,"notes":spec.notes,"generated_us":generated,"generated_hkt":hkt,
        "sessions":sessions,"events":events,"alerts":alerts,"packets":packet_count,
        "profiles":profiles,"findings":findings,"evidence":evidence,"timeline":timeline,"pairings":links,"related":related,
        "limits":{"findings":100,"timeline":150,"pairings":250,"related":100,"detail_chars":512,"image_chars":256},
        "scope":"Selected sessions and aggregate historical comparisons only. Outside match identities and raw packet bytes excluded. Session SHA-256 covers stored rows. Inspection SHA-256 identifies the on-disk file.",
        "interpretation":"Candidate process by full tuple and time, not proof. TCP ETW ±2 s, TCP snapshot ±500 ms, directional UDP ETW ±250 ms. Recurrence alone is not malicious."
    });
    if let Some(intel) = intel {
        data["intelligence"] = intel;
    }
    Ok(data)
}

impl Database {
    pub fn report(&mut self, spec: &Report) -> Result<Value> {
        self.report_with_intel(spec, None)
    }
    pub fn report_with_intel(&mut self, spec: &Report, pack: Option<&Pack>) -> Result<Value> {
        self.deadline()?;
        let tx = self.db.transaction()?;
        let data = build(&tx, spec, pack)?;
        tx.commit()?;
        Ok(data)
    }
    pub fn export_report(&mut self, spec: &Report, path: &Path) -> Result<Value> {
        self.export_with_intel(spec, path, None)
    }
    pub fn export_with_intel(
        &mut self,
        spec: &Report,
        path: &Path,
        pack: Option<&Pack>,
    ) -> Result<Value> {
        spec.validate()?;
        if !path
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case(&spec.format))
        {
            return Err(invalid("檔案副檔名必須與報告格式相同。").into());
        }
        let data = self.report_with_intel(spec, pack)?;
        let bytes = if spec.format == "json" {
            serde_json::to_vec_pretty(&data)?
        } else {
            html(&data).into_bytes()
        };
        let mut file = File::create_new(path)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        Ok(
            json!({"bytes":bytes.len(),"sha256":format!("{:x}",Sha256::digest(&bytes)),"sessions":spec.sessions}),
        )
    }
}

fn escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}
fn val(v: &Value, key: &str) -> String {
    match &v[key] {
        Value::Null => "—".into(),
        Value::String(s) => escape(s),
        other => escape(&other.to_string()),
    }
}
fn array<'a>(v: &'a Value, key: &str) -> &'a [Value] {
    v[key].as_array().map_or(&[], Vec::as_slice)
}
const BACK: &str = r##"<a class="back" href="#contents">返回目錄</a>"##;

fn coverage(s: &Value) -> String {
    let mut fields = vec![];
    if let (Some(first), Some(last)) = (s["first_us"].as_i64(), s["last_us"].as_i64())
        && let Some(span) = last.checked_sub(first).filter(|v| *v >= 0)
    {
        // Event timestamps do not establish the duration of a capture.
        fields.push(format!("首末事件相距 {:.3} 秒", span as f64 / 1_000_000.0));
    }
    for stats in array(s, "health") {
        for (key, label) in [
            ("events_lost", "ETW 遺失事件"),
            ("buffers_lost", "ETW 遺失緩衝區"),
            ("queue_dropped", "佇列遺失"),
            ("unresolved_skipped", "未解析跳過"),
            ("late_skipped", "逾時跳過"),
        ] {
            if let Some(n) = stats[key].as_u64().filter(|n| *n > 0) {
                fields.push(format!("{label} {n}"));
            }
        }
    }
    fields.join("　·　")
}

fn table(
    out: &mut String,
    id: &str,
    title: &str,
    total: &Value,
    items: &[Value],
    columns: &[(&str, &str)],
) {
    out.push_str(&format!(
        "{BACK}<h2 id=\"{id}\" tabindex=\"-1\">{title} <small>{} / {total}</small></h2>",
        items.len()
    ));
    if items.is_empty() {
        out.push_str("<p>所選範圍內沒有記錄。</p>");
        return;
    }
    out.push_str(&format!(
        r#"<div class="dataTable" tabindex="0" role="region" aria-label="{title}"><table><thead><tr>"#
    ));
    for (label, _) in columns {
        out.push_str(&format!("<th>{label}</th>"))
    }
    out.push_str("</tr></thead><tbody>");
    for v in items {
        out.push_str("<tr>");
        for (_, key) in columns {
            let mut value = val(v, key);
            if *key == "detail" && v["clipped"] == 1 {
                value.push('…')
            }
            out.push_str(&format!("<td>{value}</td>"))
        }
        out.push_str("</tr>")
    }
    out.push_str("</tbody></table></div>")
}

fn html(d: &Value) -> String {
    let title = val(d, "title");
    let limited = array(d, "sessions")
        .iter()
        .filter(|s| s["limited"] == 1)
        .count();
    let scope = if limited > 0 {
        format!(
            "<p class=\"limit\">有 {limited} 個工作階段覆蓋受限，請核對來源統計。未見告警亦未能排除其他活動。</p>"
        )
    } else {
        "<p>只反映所選記錄。未見告警亦未能排除其他活動。</p>".to_owned()
    };
    let mut out = format!(
        r#"<!doctype html><html lang="zh-HK"><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>{title}</title><style>{}</style><body>
<header><b>SentinelTrace　 /　 本機調查快照</b><span>v{}　·　{} HKT</span></header><h1>{title}</h1>
<div class="counts"><div><strong>{}</strong>工作階段</div><div><strong>{}</strong>事件（含封包）</div><div><strong>{}</strong>告警（含已抑制）</div><div><strong>{}</strong>封包</div></div>
{scope}<p class="note">{}</p><p>所有時間為香港時間。告警、重複指標及程序配對均需覆核。報告不含封包原始位元組，仍可包含內部路徑、程序、位址及網域。分享前請先檢查。</p>
<nav id="contents" tabindex="-1" aria-label="調查目錄">"#,
        include_str!("report.css"),
        val(d, "version"),
        val(d, "generated_hkt"),
        array(d, "sessions").len(),
        d["events"],
        d["alerts"],
        d["packets"],
        val(d, "notes")
    );
    for (id, label, present) in [
        ("sources", "來源", true),
        ("intel", "威脅情報", d.get("intelligence").is_some()),
        ("groups", "命中組別", d.get("intelligence").is_some()),
        ("profiles", "程序信譽", !array(d, "profiles").is_empty()),
        ("alerts", "告警", true),
        ("evidence", "證據", true),
        ("related", "跨階段線索", true),
        ("pairs", "封包配對", true),
        ("timeline", "時間線", true),
    ] {
        if present {
            out.push_str(&format!(r##"<a href="#{id}">{label}</a>"##));
        }
    }
    out.push_str("</nav><h2 id=\"sources\" tabindex=\"-1\">來源及完整性</h2>");
    for s in array(d, "sessions") {
        let health = if s["limited"] == 1 {
            "覆蓋受限"
        } else if s["kind"] == "packet" {
            "無核心丟包統計"
        } else {
            "未標示遺失"
        };
        let coverage = coverage(s);
        out.push_str(&format!("<article><b>S{}　{}</b>　·　{} / {}　·　{health}<p>{coverage}</p><p>{} 項事件　{} 項待覆核　最高 {} 分　{} 項配對　{} 項有歧義</p><code>SHA-256　{}</code><details><summary>來源統計</summary><pre>{}</pre></details></article>",
         val(s,"id"),val(s,"label"),val(s,"kind"),val(s,"origin"),val(s,"events"),val(s,"active"),val(s,"peak"),val(s,"matched"),val(s,"ambiguous"),val(s,"digest"),escape(&serde_json::to_string_pretty(&s["health"]).unwrap_or_default())));
    }
    out.push_str("<p>以上 SHA-256 涵蓋封存記錄及封包內容。下列各節標明列出及總計數量。</p>");
    if let Some(hunt) = d.get("intelligence") {
        let stats = &hunt["stats"];
        out.push_str(&format!("{BACK}<h2 id=\"intel\" tabindex=\"-1\">本機威脅情報</h2><code>情報包 SHA-256　{}</code><p>IOC 命中 {} 次　·　Sigma 命中 {} 次　·　資料不足 {} 次　·　未解碼封包 {} 個　·　來源受限 {}</p><p>以報告分析時啟用的情報重新比對，命中需人工覆核。每組最多列出首 6 項證據。不同規則可以命中同一項事件。</p>",
            val(hunt,"pack_sha256"),val(stats,"ioc_hits"),val(stats,"sigma_hits"),val(stats,"unknown_evaluations"),val(stats,"undecoded_packets"),
            if stats["source_limited"]==true{"是"}else{"未標示"}));
        let rules = array(hunt, "rule_coverage");
        if !rules.is_empty() {
            out.push_str("<details><summary>Sigma 規則覆蓋</summary><ul>");
            for rule in rules {
                let status = if rule["enabled"] == false {
                    "已停用".to_string()
                } else if rule["eligible"] == 0 {
                    "沒有適用事件".to_string()
                } else {
                    format!(
                        "{} 項適用，命中 {} 次，資料不足 {} 次",
                        val(rule, "eligible"),
                        val(rule, "hits"),
                        val(rule, "unknown")
                    )
                };
                out.push_str(&format!(
                    "<li><code>{}</code>　{}　{status}</li>",
                    val(rule, "id"),
                    val(rule, "category")
                ));
            }
            out.push_str("</ul></details>");
        }
        let mut rows = array(hunt, "groups").to_vec();
        for row in &mut rows {
            row["locations"] = array(row, "samples")
                .iter()
                .map(|s| {
                    let id = s["sid"].as_i64().unwrap_or_default();
                    s["seq"]
                        .as_i64()
                        .map_or_else(|| format!("S{id} 檔案分析"), |n| format!("S{id} #{n}"))
                })
                .collect::<Vec<_>>()
                .join(", ")
                .into();
        }
        table(
            &mut out,
            "groups",
            "情報命中組別",
            &hunt["group_count"],
            &rows,
            &[
                ("編號", "id"),
                ("類別", "kind"),
                ("名稱或值", "title"),
                ("優先級", "level"),
                ("來源", "source"),
                ("次數", "count"),
                ("證據", "locations"),
            ],
        );
        out.push_str(&format!(
            "<details><summary>情報依據及配對欄位</summary><pre>{}</pre></details>",
            escape(&serde_json::to_string_pretty(hunt).unwrap_or_default())
        ));
    }
    if !array(d, "profiles").is_empty() {
        out.push_str(BACK);
        out.push_str("<h2 id=\"profiles\" tabindex=\"-1\">程序信譽及行為基線</h2><p>以下 SHA-256 來自監察前的磁碟檔案。簽署按當時本機信任設定驗證，沒有查詢網上撤銷狀態。分數表示覆核優先次序。只比較同版程式及收集模式中已確認的較早樣本，列出最多 32 項異常。</p>");
        for p in array(d, "profiles") {
            let a = &p["assessment"];
            let b = &p["behavior"];
            let s = &a["signature"];
            out.push_str(&format!("<article><b>S{}　{}　PID {}　·　{} 分</b><p>{}</p><code>SHA-256　{}</code><p>簽署　{} · {} · {}　　YARA　{} 項命中</p><p>基線　{} · {} 個樣本　　行為異常　{} 項</p>",
                val(p,"sid"),val(&a["process"],"name"),val(&a["process"],"pid"),val(p,"score"),val(a,"path"),val(a,"sha256"),
                val(s,"state"),val(s,"method"),val(s,"subject"),array(&a["yara"],"matches").len(),val(b,"state"),val(b,"samples"),val(b,"total")));
            for m in array(&a["yara"], "matches") {
                out.push_str(&format!(
                    "<p>YARA　{} · {}</p>",
                    val(m, "source"),
                    val(m, "rule")
                ));
            }
            for hit in array(b, "findings") {
                let desc = if hit["code"] == "burst" {
                    format!(
                        "5 秒內 {} 次，門檻 {} 次",
                        val(hit, "observed"),
                        val(hit, "threshold")
                    )
                } else {
                    format!("首次觀察到 {}", val(hit, "value"))
                };
                out.push_str(&format!(
                    "<p>S{} #{}　{}　{desc}</p>",
                    val(p, "sid"),
                    val(hit, "seq"),
                    val(hit, "kind")
                ));
            }
            out.push_str(&format!("<details><summary>檔案證據、評分及基線統計</summary><pre>{}</pre></details></article>",escape(&serde_json::to_string_pretty(p).unwrap_or_default())));
        }
    }
    out.push_str(&format!(
        "{BACK}<h2 id=\"alerts\" tabindex=\"-1\">告警及覆核 <small>{} / {}</small></h2>",
        array(d, "findings").len(),
        d["alerts"]
    ));
    for a in array(d, "findings") {
        let state = if a["disposition"] == "active" {
            "待覆核"
        } else {
            "已抑制"
        };
        out.push_str(&format!("<article><b>{}　{}　{} 分　{state}</b><p>S{} #{}　{}　·　{} PID {}　·　{}</p><p>{}</p>",
            val(a,"rule"),val(a,"title"),val(a,"score"),val(a,"sid"),val(a,"trigger_sequence"),val(a,"hkt"),val(a,"image"),val(a,"pid"),val(a,"technique_id"),val(a,"target")));
        for f in array(a, "factors") {
            out.push_str(&format!(
                "<p>+{}　{}　<code>{}</code></p>",
                val(f, "points"),
                val(f, "reason"),
                val(f, "sequences")
            ))
        }
        out.push_str(&format!(
            "<p>證據序號　{}　｜　程序身份 #{}</p><p>{} {}</p></article>",
            val(a, "evidence_sequences"),
            val(a, "actor_sequence"),
            val(a, "benign"),
            val(a, "review")
        ))
    }
    let cols = [
        ("階段", "sid"),
        ("#", "seq"),
        ("時間", "hkt"),
        ("程序", "image"),
        ("PID", "pid"),
        ("操作", "event"),
        ("目標", "detail"),
    ];
    table(
        &mut out,
        "evidence",
        if d.get("intelligence").is_some() {
            "告警及情報證據"
        } else {
            "告警證據"
        },
        &json!(array(d, "evidence").len()),
        array(d, "evidence"),
        &cols,
    );
    table(
        &mut out,
        "related",
        "跨工作階段線索",
        &d["related"]["total"],
        array(&d["related"], "items"),
        &[
            ("欄位", "kind"),
            ("值", "value"),
            ("不同來源", "sources"),
            ("命中", "hits"),
            ("各階段首項證據", "locations"),
        ],
    );
    table(
        &mut out,
        "pairs",
        "封包與程序配對",
        &d["packets"],
        array(d, "pairings"),
        &[
            ("階段", "sid"),
            ("#", "seq"),
            ("協定及端點", "detail"),
            ("狀態", "state"),
            ("依據", "reason"),
            ("觀察方式", "method"),
            ("候選程序", "peer_image"),
            ("PID", "peer_pid"),
            ("證據階段", "peer_sid"),
            ("事件", "peer_seq"),
            ("差距 µs", "delta_us"),
        ],
    );
    out.push_str("<p>以協定、完整雙向端點及時間比對。TCP ETW ±2 秒，已核實 TCP 快照 ±500 毫秒，UDP ETW 另核對方向及 ±250 毫秒。差距為事件時間減封包時間。matched 代表單一候選，ambiguous 代表有歧義，unmatched 代表證據不足。未選取的階段不會顯示程序身份。重複名稱無法確認為同一程序。</p>");
    table(
        &mut out,
        "timeline",
        "事件時間線",
        &d["events"],
        array(d, "timeline"),
        &cols,
    );
    out.push_str(BACK);
    out.push_str("<footer>告警依狀態及分數排列，最多 100 項。其餘依時間列出首 150 項事件、250 個封包，線索按不同來源數列首 100 項。目標摘要最長 512 字，程序名稱最長 256 字。請以工作階段 ID 及序號在本機查閱原始資料。</footer></body></html>");
    out
}
