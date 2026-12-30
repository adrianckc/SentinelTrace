//! Positive projections only. Archive text cannot enter the default view
//! through an unknown event type, tag, label, free-form ID or error string.
use crate::{detection::catalog::RULES, reputation::Assessment};
use serde_json::{Value, json};
pub(super) const SESSION: &[&str] = &[
    "id",
    "kind",
    "origin",
    "saved_us",
    "first_us",
    "last_us",
    "events",
    "alerts",
    "active",
    "peak",
    "limited",
    "inspected",
];
pub(super) const EVENT: &[&str] = &[
    "sid",
    "pos",
    "seq",
    "ts",
    "category",
    "event",
    "pid",
    "score",
    "rule",
    "disposition",
    "proto",
    "pairing",
    "delta_us",
    "peer_sid",
    "peer_seq",
    "peer_pid",
    "peer_event",
    "method",
];
pub(super) const RELATED: &[&str] = &[
    "kind",
    "sources",
    "sessions",
    "hits",
    "first_us",
    "last_us",
    "first_sid",
    "last_sid",
];

fn tag(s: &str) -> bool {
    matches!(
        s,
        "timeline"
            | "basic"
            | "packet"
            | "live"
            | "sample"
            | "import"
            | "process"
            | "file"
            | "network"
            | "registry"
            | "alert"
            | "dns"
            | "image"
            | "rule"
            | "endpoint"
            | "TCP"
            | "UDP"
            | "active"
            | "suppressed"
            | "matched"
            | "unmatched"
            | "ambiguous"
            | "snapshot"
            | "timeline_etw"
            | "bracketed_etw"
            | "unverified"
            | "process_start"
            | "process_snapshot"
            | "process_exit"
            | "process_seen"
            | "process_gone"
            | "process_present"
            | "process_missing"
            | "socket_seen"
            | "socket_present"
            | "socket_changed"
            | "socket_gone"
            | "etw_dns_query"
            | "etw_dns_result"
            | "etw_tcp_accept"
            | "etw_tcp_connect"
            | "etw_tcp_disconnect"
            | "etw_udp_send"
            | "etw_udp_receive"
            | "file_create"
            | "file_delete_request"
            | "file_delete"
            | "file_open"
            | "file_read"
            | "file_rename_request"
            | "file_rename"
            | "file_write"
            | "registry_create"
            | "registry_delete_value"
            | "registry_delete"
            | "registry_open"
            | "registry_query_value"
            | "registry_set_value"
            | "trusted"
            | "unsigned"
            | "bad_digest"
            | "malformed"
            | "revoked"
            | "distrusted"
            | "expired"
            | "untrusted"
            | "unsupported"
            | "error"
            | "critical"
            | "high"
            | "medium"
            | "low"
            | "informational"
            | "sigma"
            | "domain"
            | "cidr"
            | "ip"
            | "sha256"
            | "inspection"
            | "image_assessment"
            | ""
    ) || RULES.iter().any(|r| r.rule_id == s)
}
fn clip(v: &Value) -> Value {
    let Some(s) = v.as_str() else {
        return Value::Null;
    };
    let mut chars = s.chars().filter(|c| !c.is_control());
    let mut out = chars.by_ref().take(256).collect::<String>();
    if chars.next().is_some() {
        out.push('…')
    }
    out.into()
}
fn select(row: &Value, fields: &[&str], text: &[&str]) -> Value {
    let mut out = json!({});
    for &key in fields {
        match row.get(key) {
            Some(v @ (Value::Bool(_) | Value::Number(_))) => out[key] = v.clone(),
            Some(Value::String(s)) if tag(s) => out[key] = s.as_str().into(),
            _ => {}
        }
    }
    for &key in text {
        if row[key].is_string() {
            out[key] = clip(&row[key])
        }
    }
    out
}

pub(super) fn page(v: &mut Value, fields: &[&str], text: &[&str]) {
    if let Some(items) = v["items"].as_array_mut() {
        for row in items {
            *row = select(row, fields, text);
        }
    }
}
pub(super) fn alert(sid: i64, pos: u32, a: &Value, records: &[Value], details: bool) -> Value {
    let mut alert = select(
        a,
        &[
            "rule_id",
            "score",
            "event_unix_us",
            "actor_sequence",
            "trigger_sequence",
            "disposition",
        ],
        if details { &["target"] } else { &[] },
    );
    alert["evidence_sequences"] = json!(
        a["evidence_sequences"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_u64)
            .collect::<Vec<_>>()
    );
    if let Some(rule) = RULES.iter().find(|r| a["rule_id"] == r.rule_id) {
        alert["technique_id"] = rule.technique_id.into();
    }
    let evidence = records
        .iter()
        .map(|r| {
            let mut e = select(
                r,
                &[
                    "sequence",
                    "event",
                    "event_unix_us",
                    "pid",
                    "category",
                    "late",
                ],
                if details {
                    &["path", "key", "query", "remote", "local", "value_name"]
                } else {
                    &[]
                },
            );
            if let Some(pid) = r["actor"]["pid"].as_u64() {
                e["pid"] = pid.into();
            }
            if details && r["actor"]["name"].is_string() {
                e["image"] = clip(&r["actor"]["name"]);
            }
            e
        })
        .collect::<Vec<_>>();
    json!({"sid":sid,"pos":pos,"alert":alert,"evidence":evidence,"verified":true})
}
pub(super) fn profile(sid: i64, a: Option<Assessment>, details: bool) -> Value {
    let Some(a) = a else {
        return json!({"sid":sid,"available":false});
    };
    let state = if tag(&a.signature.state) {
        &a.signature.state
    } else {
        "unknown"
    };
    let mut v = json!({"sid":sid,"available":true,"verified":true,"scanned_us":a.scanned_us,"size":a.size,"score":a.score,"pe":a.pe,"hash_match":a.hash_match,
        "signature":state,"revocation_checked":a.signature.revocation_checked,"yara_hits":a.yara.matches.len(),"signals":a.signals.len()});
    if details {
        v["path"] = clip(&json!(a.path));
        v["sha256"] = clip(&json!(a.sha256));
    }
    v
}

pub(super) fn hunt(v: &Value, details: bool, offset: u32, limit: u32) -> Value {
    let groups = v["groups"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default();
    let items = groups
        .iter()
        .skip(offset as usize)
        .take(limit as usize)
        .map(|g| {
            let mut group = select(
                g,
                &["level", "count", "kind", "confidence"],
                if details { &["id", "title"] } else { &[] },
            );
            let samples = g["samples"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|r| {
                    select(
                        r,
                        &["sid", "seq", "ts", "event", "pid"],
                        if details { &["observed"] } else { &[] },
                    )
                })
                .collect::<Vec<_>>();
            group["samples"] = samples.into();
            group
        })
        .collect::<Vec<_>>();
    json!({"stats":v["stats"],"total_hits":v["total"],"total_groups":v["group_count"],"available_groups":groups.len(),
        "offset":offset,"limit":limit,"items":items})
}
