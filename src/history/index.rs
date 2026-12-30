//! Projection shared by live and offline sources. Never take a flow key,
//! indicator, event class or pair supplied in an untrusted file on faith.
use super::*;
use rusqlite::OptionalExtension;
use std::net::SocketAddr;

fn field<'a>(v: &'a Value, key: &str) -> &'a str {
    v[key].as_str().unwrap_or("")
}
fn owner(actor: &Value, pid: Option<u32>) -> bool {
    let birth = field(actor, "birth");
    let token = birth.strip_prefix("seq:").unwrap_or(birth);
    pid.is_some_and(|v| v != 0 && actor["pid"] == v)
        && !field(actor, "name").is_empty()
        && token.bytes().all(|c| c.is_ascii_digit())
        && token.parse::<u64>().is_ok_and(|n| n != 0)
}
fn endpoint(value: &Value) -> Option<SocketAddr> {
    let addr: SocketAddr = value.as_str()?.parse().ok()?;
    if addr.port() == 0 || addr.ip().is_unspecified() || addr.ip().is_multicast() {
        return None;
    }
    match addr {
        SocketAddr::V6(a) if a.scope_id() != 0 => None,
        SocketAddr::V6(a) => Some(SocketAddr::new(
            std::net::IpAddr::V6(*a.ip()).to_canonical(),
            a.port(),
        )),
        SocketAddr::V4(a) if a.ip().is_broadcast() => None,
        _ => Some(addr),
    }
}
fn protocol<'a>(event: &str, v: &'a Value) -> &'a str {
    match event {
        "etw_tcp_connect" | "etw_tcp_accept" | "etw_tcp_disconnect" => "TCP",
        "etw_udp_send" | "etw_udp_receive" => "UDP",
        _ => match field(v, "protocol") {
            "TCP" => "TCP",
            "UDP" => "UDP",
            _ => "",
        },
    }
}
fn clip(s: &str, n: usize) -> String {
    if s.len() <= n {
        s.to_owned()
    } else {
        s.chars().take(n).collect()
    }
}

#[derive(Default)]
pub(super) struct Boundary {
    pub(super) from: i64,
    pub(super) until: i64,
    actor: Value,
}

impl Boundary {
    // PID-only ETW is usable only inside an explicit positive identity
    // bracket. An old basic export, a PID or a nearby snapshot alone cannot
    // upgrade the event. The stored raw event is never rewritten.
    pub(super) fn read(rec: &Recording) -> Result<Self> {
        if rec.kind == "basic" && rec.records.len() >= 3 {
            let start: Value = serde_json::from_str(&rec.records[0].json)?;
            let first: Value = serde_json::from_str(&rec.records[1].json)?;
            let end: Value = serde_json::from_str(&rec.records.last().unwrap().json)?;
            if let (Some(from), Some(until)) = (
                first["event_unix_us"].as_i64(),
                end["verified_until_us"].as_i64(),
            ) && first["event"] == "process_present"
                && first["pid"] == start["pid"]
                && first["actor"]["birth"] == start["birth"]
                && start["network_etw"] == true
                && end["event"] == "basic_stats"
                && end["network_etw"]["events_lost"] == 0
                && end["network_etw"]["buffers_lost"] == 0
                && end["network_etw"]["queue_dropped"] == 0
                && from > 0
                && from <= until
                && until - from <= 305_000_000
            {
                return Ok(Self {
                    from,
                    until,
                    actor: first["actor"].clone(),
                });
            }
        }
        Ok(Self::default())
    }
}

pub(super) fn insert(db: &Connection, rec: &Recording, scope: &str) -> Result<(i64, bool)> {
    let mut raw = Sha256::new();
    let mut full = Sha256::new();
    let mut lives = std::collections::HashMap::new();
    for line in &rec.records {
        let bytes = line.frame.as_ref().map(|p| p.bytes.as_ref());
        feed(&mut full, &line.json, bytes);
        let v: Value = serde_json::from_str(&line.json)?;
        let op = field(&v, "event");
        if matches!(op, "process_start" | "process_exit" | "process_gone")
            && let Some(pid) = v["pid"].as_u64().and_then(|n| u32::try_from(n).ok())
            && owner(&v["actor"], Some(pid))
        {
            let ts = timestamp(v["event_unix_us"].as_i64())?;
            let bounds = lives
                .entry((pid, field(&v["actor"], "birth").to_owned()))
                .or_insert((0, i64::MAX));
            if op == "process_start" {
                bounds.0 = bounds.0.max(ts)
            } else {
                bounds.1 = bounds.1.min(ts)
            }
        }
        // A second decoder setting, different policy or changed footer is not
        // a second independent observation of the same source.
        if let Some(p) = &line.frame {
            feed(
                &mut raw,
                &format!("{}:{}:{}", p.us, p.link, p.original),
                bytes,
            );
        } else if v["sequence"].is_u64() && field(&v, "event") != "alert" {
            feed(&mut raw, &line.json, bytes)
        }
    }
    let source_hash = digest(raw);
    if let Some(id) = db
        .query_row(
            "SELECT id FROM sessions WHERE scope=?1 AND source_hash=?2",
            params![scope, source_hash],
            |r| r.get(0),
        )
        .optional()?
    {
        return Ok((id, false));
    }
    let bracket = Boundary::read(rec)?;
    db.execute("INSERT INTO sessions(label,kind,origin,scope,note,dns_port,saved_us,version,events,alerts,active,peak,limited,row_count,digest,source_hash)
        VALUES(?1,?2,?3,?4,?5,?6,?7,?8,0,0,0,0,0,?9,?10,?11)",
        params![clip(&rec.label,512),rec.kind,rec.origin,scope,clip(&rec.note,2048),rec.dns_port,now_us(),env!("CARGO_PKG_VERSION"),
            rec.records.len() as i64,digest(full),source_hash])?;
    let sid = db.last_insert_rowid();
    let (mut events, mut alerts, mut active, mut peak, mut limited) = (0, 0, 0, 0, false);
    let (mut first, mut last) = (i64::MAX, 0);
    let mut put = db.prepare("INSERT INTO records(sid,pos,body,frame) VALUES(?1,?2,?3,?4)")?;
    let mut project=db.prepare("INSERT INTO events(sid,pos,seq,ts,category,event,pid,birth,image,detail,proto,port_a,port_b,flow,local_ep,evidence,valid_from,valid_until,score,rule,disposition,searchable)
        VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)")?;
    let mut tag = db.prepare(
        "INSERT OR IGNORE INTO indicators(kind,value,sid,pos,ts) VALUES(?1,?2,?3,?4,?5)",
    )?;
    for (pos, line) in rec.records.iter().enumerate() {
        let pos = pos as i64;
        let v: Value = serde_json::from_str(&line.json)?;
        let event = field(&v, "event");
        put.execute(params![
            sid,
            pos,
            line.json.as_ref(),
            line.frame.as_ref().map(|p| p.bytes.as_ref())
        ])?;
        if let Some(loss) = crate::store::coverage(&v) {
            limited |= loss;
            continue;
        }
        let alert = event == "alert";
        let class = if alert {
            "alert"
        } else {
            field(&v, "category")
        };
        let time = timestamp(v["event_unix_us"].as_i64())?;
        first = first.min(time);
        last = last.max(time);
        let seq = if alert {
            alerts += 1;
            if v["disposition"] == "active" {
                active += 1;
                peak = peak.max(v["score"].as_i64().unwrap_or(0))
            }
            None
        } else {
            events += 1;
            if v["sequence"] != events {
                return Err(invalid("封存記錄的序號不連續。").into());
            }
            Some(events)
        };
        let packet = class == "packet";
        let net = if packet { &v["decoded"] } else { &v };
        let proto = if packet || class == "network" {
            protocol(event, net)
        } else {
            ""
        };
        let (a, b) = if packet {
            (&net["source"], &net["destination"])
        } else if class == "network" {
            (&v["local"], &v["remote"])
        } else {
            (&Value::Null, &Value::Null)
        };
        let (left, right) = (endpoint(a), endpoint(b));
        let flow = left
            .zip(right)
            .filter(|(l, r)| l != r && !proto.is_empty())
            .map(|(l, r)| {
                if l < r {
                    format!("{proto}|{l}|{r}")
                } else {
                    format!("{proto}|{r}|{l}")
                }
            });
        let pid = v["actor"]["pid"]
            .as_u64()
            .or_else(|| v["pid"].as_u64())
            .and_then(|n| u32::try_from(n).ok());
        let bracketed = rec.kind == "basic"
            && class == "network"
            && event.starts_with("etw_")
            && (bracket.from..=bracket.until).contains(&time)
            && owner(&bracket.actor, pid);
        let actor = if bracketed {
            &bracket.actor
        } else {
            &v["actor"]
        };
        let image = field(actor, "name");
        let birth = field(actor, "birth");
        let evidence = if class == "network" && flow.is_some() && v["late"] != true {
            match event {
                "etw_tcp_connect" | "etw_tcp_accept" if v["status"] != 0 => None,
                "etw_tcp_connect" | "etw_tcp_accept" | "etw_udp_send" | "etw_udp_receive" => {
                    if bracketed {
                        Some("bracketed_etw")
                    } else if rec.kind == "timeline" && owner(actor, pid) {
                        Some("timeline_etw")
                    } else {
                        Some("unverified")
                    }
                }
                "socket_present" | "socket_seen" | "socket_changed"
                    if v["state"] == "ESTABLISHED" && proto == "TCP" =>
                {
                    if v["owner_status"] == "matched"
                        && owner(actor, pid)
                        && v["owner_birth"] == birth
                    {
                        Some("snapshot")
                    } else {
                        Some("unverified")
                    }
                }
                _ => None,
            }
        } else {
            None
        };
        // A close-in-time packet can still predate a known process creation
        // or follow an observed exit. Intersect both boundaries when known.
        let bounds = evidence.map(|_| {
            let (from, until) = lives
                .get(&(pid.unwrap_or_default(), birth.to_owned()))
                .copied()
                .unwrap_or((0, i64::MAX));
            if bracketed {
                (from.max(bracket.from), until.min(bracket.until))
            } else {
                (from, until)
            }
        });
        let dns = if packet {
            field(&net["dns"], "name")
        } else if class == "dns" {
            field(&v, "query")
        } else {
            ""
        };
        let detail = match class {
            "alert" => format!(
                "{} · {} · {}",
                field(&v, "rule_id"),
                field(&v, "title"),
                field(&v, "target")
            ),
            "file" => field(&v, "path").to_owned(),
            "registry" => [field(&v, "key"), field(&v, "value_name")]
                .join(" ")
                .trim()
                .to_owned(),
            "dns" => dns.to_owned(),
            "packet" | "network" => format!(
                "{proto} {} {} {} {dns}",
                a.as_str().unwrap_or(""),
                if packet { "→" } else { "↔" },
                b.as_str().unwrap_or("")
            )
            .trim()
            .to_owned(),
            _ => image.to_owned(),
        };
        let searchable = format!(
            "{event} {class} {image} {} {birth} {detail} {} {} {}",
            pid.map_or(String::new(), |n| n.to_string()),
            field(&v, "technique_id"),
            field(&v, "disposition"),
            field(&v, "state")
        )
        .to_lowercase();
        let port = |v: &Value| v.as_str()?.parse::<SocketAddr>().ok().map(|s| s.port());
        project.execute(params![
            sid,
            pos,
            seq,
            time,
            class,
            event,
            pid,
            birth,
            image,
            detail,
            proto,
            port(a),
            port(b),
            flow,
            left.map(|s| s.to_string()),
            evidence,
            bounds.map(|b| b.0),
            bounds.map(|b| b.1),
            alert.then(|| v["score"].as_i64()).flatten(),
            alert.then(|| field(&v, "rule_id")),
            alert.then(|| field(&v, "disposition")),
            searchable
        ])?;
        let mut key = |kind: &str, value: &str| -> Result<()> {
            if !value.is_empty() && value.len() <= 4096 && !value.chars().any(char::is_control) {
                tag.execute(params![kind, value.to_lowercase(), sid, pos, time])?;
            }
            Ok(())
        };
        if !alert {
            key("image", image)?
        }
        key("dns", dns.trim_end_matches('.'))?;
        match class {
            "file" => {
                let path = field(&v, "path");
                if path.contains(['\\', '/']) {
                    key("file", &path.replace('/', "\\"))?
                }
            }
            "registry" => key("registry", field(&v, "key"))?,
            "alert" => key(
                "rule",
                &format!("{} · {}", field(&v, "rule_id"), field(&v, "target")),
            )?,
            "network" | "packet" if !proto.is_empty() => {
                if let Some(ep) = right {
                    key("endpoint", &format!("{proto} {ep}"))?
                }
                if packet && let Some(ep) = left {
                    key("endpoint", &format!("{proto} {ep}"))?
                }
            }
            _ => {}
        }
    }
    if events == 0 {
        return Err(invalid("沒有可封存的事件。").into());
    }
    db.execute("UPDATE sessions SET first_us=?,last_us=?,events=?,alerts=?,active=?,peak=?,limited=? WHERE id=?",
        params![first,last,events,alerts,active,peak,limited,sid])?;
    Ok((sid, true))
}
