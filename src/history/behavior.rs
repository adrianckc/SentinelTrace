//! Deterministic root-only behavior features. Never learn from an imported
//! recording, a neighboring PID, a packet guess or a late event.
use super::{Result, index, invalid};
use crate::{model::Process, store::Recording};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::SocketAddr,
};

pub(super) const MIN_SAMPLES: usize = 3;
const WINDOW_US: i64 = 5_000_000;
const MAX_KEYS: usize = 512;
const MAX_FINDINGS: usize = 32;

#[derive(Debug, Default, Serialize, Deserialize, Clone)]
pub(super) struct Profile {
    pub start: i64,
    pub end: i64,
    pub exclusions: Vec<String>,
    pub ignored: usize,
    pub peaks: BTreeMap<String, Peak>,
    pub values: BTreeMap<String, Point>,
}
#[derive(Debug, Default, Serialize, Deserialize, Clone)]
pub(super) struct Point {
    seq: i64,
    ts: i64,
}
#[derive(Debug, Default, Serialize, Deserialize, Clone)]
pub(super) struct Peak {
    total: usize,
    peak: usize,
    first: i64,
    last: i64,
    at: i64,
}

fn peak(points: &mut [Point]) -> Peak {
    points.sort_by_key(|p| (p.ts, p.seq));
    let mut result = Peak {
        total: points.len(),
        ..Default::default()
    };
    let mut first = 0;
    for (i, p) in points.iter().enumerate() {
        while p.ts - points[first].ts >= WINDOW_US {
            first += 1;
        }
        if i + 1 - first > result.peak {
            result.peak = i + 1 - first;
            result.first = points[first].seq;
            result.last = p.seq;
            result.at = p.ts;
        }
    }
    result
}

fn feature(v: &Value, child: bool) -> Option<(&'static str, String)> {
    if child {
        return Some(("child", v["actor"]["name"].as_str()?.to_lowercase()));
    }
    let op = v["event"].as_str()?;
    let value = match op {
        "etw_tcp_connect" if v["status"] != 0 => return None,
        "etw_tcp_connect" | "etw_udp_send" => {
            let addr = v["remote"].as_str()?.parse::<SocketAddr>().ok()?;
            let port = if addr.port() >= 49152 {
                "dynamic".into()
            } else {
                addr.port().to_string()
            };
            (
                if op == "etw_tcp_connect" {
                    "tcp"
                } else {
                    "udp"
                },
                format!("{} / {port}", addr.ip()),
            )
        }
        "etw_dns_query" => (
            "dns",
            v["query"].as_str()?.trim_end_matches('.').to_lowercase(),
        ),
        "file_write" => (
            "file",
            v["path"]
                .as_str()?
                .rsplit_once(['\\', '/'])?
                .0
                .to_lowercase(),
        ),
        "registry_set_value" if v["status"] == 0 => ("registry", v["key"].as_str()?.to_lowercase()),
        _ => return None,
    };
    Some(value)
}

pub(super) fn extract(rec: &Recording, actor: &Process) -> Result<Profile> {
    let header: Value = serde_json::from_str(
        &rec.records
            .first()
            .ok_or_else(|| invalid("missing header"))?
            .json,
    )?;
    let basic = rec.kind == "basic";
    if rec.origin != "live"
        || actor.birth.is_none()
        || actor.pid == 0
        || !(basic
            && header["event"] == "basic_start"
            && header["pid"] == actor.pid
            && header["birth"] == actor.birth.as_deref().unwrap_or_default()
            || rec.kind == "timeline"
                && header["event"] == "timeline_start"
                && header["root_pid"] == actor.pid)
    {
        return Err(invalid("only the inspected live root may be profiled").into());
    }
    let start = super::timestamp(header["event_unix_us"].as_i64())?;
    let mut out = Profile {
        start,
        end: start + (rec.elapsed_ms.min(3_600_000) as i64) * 1000,
        ..Default::default()
    };
    let bracket = index::Boundary::read(rec)?;
    let mut seen = false;
    let mut complete = false;
    let mut ended = false;
    let mut truncated = false;
    let mut series: BTreeMap<String, Vec<Point>> = BTreeMap::new();
    let birth = actor.birth.as_deref().unwrap_or_default();
    for r in rec.records.iter().skip(1) {
        let v: Value = serde_json::from_str(&r.json)?;
        let event = v["event"].as_str().unwrap_or_default();
        if (basic && event == "basic_stats") || (!basic && event == "timeline_stats") {
            let stats = if basic { &v["network_etw"] } else { &v };
            complete = ["events_lost", "buffers_lost", "queue_dropped"]
                .iter()
                .all(|k| stats[*k] == 0);
            ended |= v["target_exited"] == true;
        }
        let Some(seq) = v["sequence"].as_i64() else {
            continue;
        };
        let ts = super::timestamp(v["event_unix_us"].as_i64())?;
        let a = &v["actor"];
        let root = a["pid"] == actor.pid && a["birth"] == birth && a["name"] == actor.name;
        if event == "process_present" && root {
            seen = true;
        }
        if root && matches!(event, "process_exit" | "process_gone") {
            ended = true;
        }
        let child = !basic
            && event == "process_start"
            && a["parent_pid"] == actor.pid
            && a["parent_birth"] == birth
            && a["birth"].is_string();
        let Some((kind, value)) = feature(&v, child) else {
            continue;
        };
        let attributed = if basic {
            v["pid"] == actor.pid && (bracket.from..=bracket.until).contains(&ts)
        } else {
            root || child
        };
        if !attributed || v["late"] == true || ts < start || value.is_empty() {
            out.ignored += 1;
            continue;
        }
        let point = Point { seq, ts };
        out.end = out.end.max(ts);
        series.entry(kind.into()).or_default().push(point.clone());
        let key = format!("{kind}|{value}");
        if key.len() > 512 || (out.values.len() >= MAX_KEYS && !out.values.contains_key(&key)) {
            truncated = true;
        } else {
            out.values.entry(key).or_insert(point);
        }
    }
    if !seen {
        return Err(invalid("root PID, birth or executable did not match the recording").into());
    }
    if !complete || (basic && bracket.from == 0) {
        out.exclusions.push("coverage".into());
    }
    if rec.stopped || ended {
        out.exclusions.push("interrupted".into());
    }
    if rec.elapsed_ms < 5000 || (basic && bracket.until - bracket.from < WINDOW_US) {
        out.exclusions.push("short".into());
    }
    if truncated {
        out.exclusions.push("feature_limit".into());
    }
    for (kind, mut v) in series {
        out.peaks.insert(kind, peak(&mut v));
    }
    Ok(out)
}

fn median(values: &mut [usize]) -> usize {
    values.sort_unstable();
    values[values.len() / 2]
}

pub(super) fn compare(current: &Profile, history: &[Profile]) -> Value {
    let enough = history.len() >= MIN_SAMPLES;
    let state = if !current.exclusions.is_empty() {
        "insufficient_coverage"
    } else if enough {
        "ready"
    } else {
        "learning"
    };
    let mut findings = Vec::new();
    let mut stats = Vec::new();
    let mut count = 0;
    let mut points = 0;
    if state == "ready" {
        for kind in ["tcp", "udp", "dns", "file", "registry", "child"] {
            let mut values = history
                .iter()
                .map(|h| h.peaks.get(kind).map_or(0, |p| p.peak))
                .collect::<Vec<_>>();
            let center = median(&mut values);
            let max = values.last().copied().unwrap_or_default();
            let mad = median(
                &mut values
                    .iter()
                    .map(|n| n.abs_diff(center))
                    .collect::<Vec<_>>(),
            );
            let threshold = max.max(center.saturating_add(mad.saturating_mul(6).max(5)));
            stats.push(
                json!({"kind":kind,"median":center,"mad":mad,"max":max,"threshold":threshold}),
            );
            if let Some(p) = current.peaks.get(kind)
                && p.peak > threshold
            {
                findings.push(json!({"kind":kind,"code":"burst","first_seq":p.first,"seq":p.last,"ts":p.at,"observed":p.peak,"threshold":threshold}));
                count += 1;
                points += 25;
            }
        }
        let known = history
            .iter()
            .flat_map(|h| h.values.keys())
            .collect::<BTreeSet<_>>();
        for (key, p) in &current.values {
            if !known.contains(key)
                && let Some((kind, value)) = key.split_once('|')
            {
                if findings.len() < MAX_FINDINGS {
                    findings.push(
                        json!({"code":"novel","kind":kind,"value":value,"seq":p.seq,"ts":p.ts}),
                    );
                }
                count += 1;
                points += 10;
            }
        }
    }
    json!({"state":state,"window_s":5,"minimum":MIN_SAMPLES,"samples":history.len(),
        "thresholds":stats,"peaks":current.peaks,"distinct":current.values.len(),"ignored":current.ignored,
        "exclusions":current.exclusions,"findings":findings,"total":count,"points":points.min(60)})
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn half_open_peak_and_no_cold_start_detection() {
        let mut events = vec![
            Point {
                ts: WINDOW_US,
                seq: 3,
            },
            Point { ts: 0, seq: 1 },
            Point { ts: 4, seq: 2 },
        ];
        let p = peak(&mut events);
        assert_eq!((p.first, p.last, p.peak), (1, 2, 2));
        let mut current = Profile::default();
        current.peaks.insert("tcp".into(), Peak { peak: 15, ..p });
        current
            .values
            .insert("tcp|127.0.0.1 / 80".into(), Point { seq: 7, ts: 500 });
        let old = Profile::default();
        assert_eq!(compare(&current, &[old.clone(), old.clone()])["total"], 0);
        let base = vec![old; 3];
        let v = compare(&current, &base);
        assert_eq!(v["total"], 2);
        assert_eq!(v["findings"][0]["threshold"], 5);
        assert_eq!(v["findings"][1]["seq"], 7);
        assert_eq!(compare(&current, &vec![current.clone(); 3])["total"], 0);
        current.exclusions.push("short".into());
        assert_eq!(compare(&current, &base)["state"], "insufficient_coverage");
    }
    #[test]
    fn normalized_features() {
        assert_eq!(
            feature(
                &json!({"event":"etw_dns_query","query":"WWW.Example."}),
                false
            )
            .unwrap()
            .1,
            "www.example"
        );
        assert_eq!(
            feature(
                &json!({"event":"etw_udp_send","remote":"[::1]:55555"}),
                false
            )
            .unwrap()
            .1,
            "::1 / dynamic"
        );
        assert!(
            feature(
                &json!({"event":"etw_tcp_connect","status":1,"remote":"127.0.0.1:80"}),
                false
            )
            .is_none()
        );
        assert!(
            feature(
                &json!({"event":"registry_set_value","status":1,"key":"example"}),
                false
            )
            .is_none()
        );
    }
}
