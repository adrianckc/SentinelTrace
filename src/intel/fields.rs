//! Project only fields collected by this version. A socket snapshot has
//! endpoints but no direction. A DNS packet has no host process attribution.
use serde_json::Value;
use std::{collections::BTreeMap, net::SocketAddr};

pub(super) type Fields = BTreeMap<&'static str, String>;

pub(super) fn supports(category: &str, key: &str) -> bool {
    if key == "EventType" || (category != "packet" && matches!(key, "Image" | "ProcessId")) {
        return true;
    }
    match category {
        "process_creation" | "process_snapshot" => key == "ParentProcessId",
        "network_connection" | "packet" => {
            matches!(
                key,
                "SourceIp" | "DestinationIp" | "SourcePort" | "DestinationPort" | "Protocol"
            ) || category == "packet" && matches!(key, "QueryName" | "QueryType" | "Response")
                || category == "network_connection" && matches!(key, "Initiated" | "Status")
        }
        "dns_query" => matches!(key, "QueryName" | "QueryType"),
        "file_event" => matches!(key, "TargetFilename" | "Bytes"),
        "registry_event" | "registry_set" => {
            matches!(key, "TargetObject" | "Key" | "ValueName" | "Status")
        }
        _ => false,
    }
}

pub(super) fn accepts(category: &str, event: &str) -> bool {
    match category {
        "process_creation" => event == "process_start",
        "process_snapshot" => matches!(event, "process_present" | "process_seen"),
        "process_termination" => event == "process_exit",
        "network_connection" => matches!(
            event,
            "etw_tcp_connect" | "etw_tcp_accept" | "etw_udp_send" | "etw_udp_receive"
        ),
        "dns_query" => event == "etw_dns_query",
        "file_event" => event.starts_with("file_"),
        "registry_event" => event.starts_with("registry_"),
        "registry_set" => event == "registry_set_value",
        "packet" => event == "packet",
        _ => false,
    }
}

pub(super) const CATEGORIES: &[&str] = &[
    "process_creation",
    "process_snapshot",
    "process_termination",
    "network_connection",
    "dns_query",
    "file_event",
    "registry_event",
    "registry_set",
    "packet",
];

fn text(f: &mut Fields, key: &'static str, v: &Value) {
    if let Some(s) = v.as_str().filter(|s| !s.is_empty() && s.len() <= 8192) {
        f.insert(key, s.into());
    }
}
fn number(f: &mut Fields, key: &'static str, v: &Value) {
    if let Some(n) = v.as_u64() {
        f.insert(key, n.to_string());
    }
}
fn endpoint(f: &mut Fields, v: &Value, ip: &'static str, port: &'static str) {
    if let Some(addr) = v.as_str().and_then(|s| s.parse::<SocketAddr>().ok()) {
        f.insert(ip, addr.ip().to_string());
        f.insert(port, addr.port().to_string());
    }
}

pub(super) fn project(event: &str, v: &Value) -> Fields {
    let mut f = Fields::new();
    f.insert("EventType", event.into());
    if event != "packet" {
        number(&mut f, "ProcessId", &v["pid"]);
        if let Some(image) = v["actor"]["name"]
            .as_str()
            .and_then(|s| s.rsplit(['\\', '/']).next())
            && !image.is_empty()
            && image.len() <= 4096
        {
            f.insert("Image", image.into());
        }
    }
    match v["category"].as_str() {
        Some("process") => number(&mut f, "ParentProcessId", &v["actor"]["parent_pid"]),
        Some("dns") => {
            text(&mut f, "QueryName", &v["query"]);
            number(&mut f, "QueryType", &v["qtype"]);
        }
        Some("network") if event.starts_with("socket_") || event == "etw_tcp_disconnect" => {
            endpoint(&mut f, &v["local"], "LocalIp", "LocalPort");
            endpoint(&mut f, &v["remote"], "RemoteIp", "RemotePort");
        }
        Some("network") => {
            let outbound = matches!(event, "etw_tcp_connect" | "etw_udp_send");
            let (src, dst) = if outbound {
                ("local", "remote")
            } else {
                ("remote", "local")
            };
            endpoint(&mut f, &v[src], "SourceIp", "SourcePort");
            endpoint(&mut f, &v[dst], "DestinationIp", "DestinationPort");
            f.insert("Initiated", outbound.to_string());
            f.insert(
                "Protocol",
                if event.starts_with("etw_tcp") {
                    "TCP"
                } else {
                    "UDP"
                }
                .into(),
            );
            number(&mut f, "Status", &v["status"]);
        }
        Some("packet") => {
            let d = &v["decoded"];
            endpoint(&mut f, &d["source"], "SourceIp", "SourcePort");
            endpoint(
                &mut f,
                &d["destination"],
                "DestinationIp",
                "DestinationPort",
            );
            text(&mut f, "Protocol", &d["protocol"]);
            text(&mut f, "QueryName", &d["dns"]["name"]);
            number(&mut f, "QueryType", &d["dns"]["qtype"]);
            if let Some(b) = d["dns"]["response"].as_bool() {
                f.insert("Response", b.to_string());
            }
        }
        Some("file") => {
            if v["path"].as_str().is_some_and(|p| p.contains(['\\', '/'])) {
                text(&mut f, "TargetFilename", &v["path"]);
            }
            number(&mut f, "Bytes", &v["bytes"]);
        }
        Some("registry") => {
            text(&mut f, "ValueName", &v["value_name"]);
            number(&mut f, "Status", &v["status"]);
            if !matches!(v["key_source"].as_str(), Some("relative" | "unresolved")) {
                text(&mut f, "Key", &v["key"]);
                if let Some(k) = f.get("Key") {
                    let target = if let Some(name) = f.get("ValueName") {
                        format!(r"{k}\{name}")
                    } else {
                        k.clone()
                    };
                    f.insert("TargetObject", target);
                }
            }
        }
        _ => {}
    }
    if let Some(q) = f.get_mut("QueryName")
        && q.len() > 1
        && q.ends_with('.')
        && !q.ends_with("..")
    {
        q.pop();
    }
    f
}
