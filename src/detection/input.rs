//! Small shared projection of the v0.3 to v1.1 timeline schemas.
use super::invalid;
use crate::tree::Node;
use serde::Deserialize;
use std::{
    io,
    net::{IpAddr, SocketAddr},
};

#[derive(Debug, Deserialize)]
pub struct Event {
    pub sequence: u64,
    pub event_unix_us: i64,
    pub category: String,
    pub event: String,
    pub pid: u32,
    pub actor: Node,
    pub late: bool,
    pub path: Option<String>,
    pub bytes: Option<u32>,
    pub status: Option<u32>,
    pub key: Option<String>,
    pub value_name: Option<String>,
    pub query: Option<String>,
    pub qtype: Option<u32>,
    pub remote: Option<SocketAddr>,
}

impl Event {
    pub fn known_identity(&self) -> bool {
        self.actor.process.birth.as_deref().is_some_and(|s| {
            let token = s.strip_prefix("seq:").unwrap_or(s);
            token.bytes().all(|b| b.is_ascii_digit()) && token.parse::<u64>().is_ok_and(|v| v > 0)
        })
    }

    pub fn unresolved(&self) -> bool {
        match self.event.as_str() {
            "file_read" | "file_write" if self.bytes == Some(0) => false,
            "file_read" | "file_write" | "file_rename_request" => self
                .path
                .as_deref()
                .is_none_or(|p| !p.contains(['\\', '/'])),
            "registry_open" | "registry_create" | "registry_set_value" => {
                self.status == Some(0) && self.key.as_deref().is_none_or(str::is_empty)
            }
            "etw_dns_query" => self.query.as_deref().is_none_or(str::is_empty),
            _ => false,
        }
    }

    pub fn validate(&self) -> io::Result<()> {
        let expected = match self.event.as_str() {
            "process_present" | "process_start" | "process_exit" => "process",
            "file_open"
            | "file_create"
            | "file_write"
            | "file_read"
            | "file_delete_request"
            | "file_rename_request"
            | "file_delete"
            | "file_rename" => "file",
            "registry_create"
            | "registry_open"
            | "registry_delete"
            | "registry_set_value"
            | "registry_delete_value"
            | "registry_query_value" => "registry",
            "etw_dns_query" | "etw_dns_result" => "dns",
            "etw_tcp_connect" | "etw_tcp_accept" | "etw_tcp_disconnect" | "etw_udp_send"
            | "etw_udp_receive" => "network",
            _ => return Err(invalid("unrecognized timeline event")),
        };
        let p = &self.actor.process;
        if self.pid != p.pid
            || self.sequence == 0
            || self.event_unix_us <= 0
            || self.event_unix_us > 9_007_199_254_740_991
            || self.category != expected
            || p.name.len() > 4096
            || p.name.is_empty()
            || p.birth
                .as_ref()
                .is_some_and(|s| s.len() > 128 || s.is_empty())
            || self
                .actor
                .parent_birth
                .as_ref()
                .is_some_and(|s| s.len() > 128)
            || expected == "network" && self.remote.is_none()
            || (self.event == "etw_tcp_connect" || expected == "registry") && self.status.is_none()
            || expected == "dns" && (self.query.is_none() || self.qtype.is_none())
            || expected == "registry" && self.key.is_none()
            || matches!(self.event.as_str(), "file_read" | "file_write") && self.bytes.is_none()
        {
            return Err(invalid(format!(
                "inconsistent fields at sequence {}",
                self.sequence
            )));
        }
        Ok(())
    }
}

pub fn normalize(s: &str) -> String {
    s.replace('/', "\\").to_ascii_lowercase()
}
pub fn extension(s: &str) -> &str {
    s.rsplit('\\')
        .next()
        .and_then(|f| f.rsplit_once('.'))
        .map_or("", |(_, ext)| ext)
}
pub fn document(path: &str) -> bool {
    matches!(
        extension(path),
        "txt"
            | "csv"
            | "doc"
            | "docx"
            | "xls"
            | "xlsx"
            | "ppt"
            | "pptx"
            | "odt"
            | "ods"
            | "pdf"
            | "jpg"
            | "jpeg"
            | "png"
            | "rtf"
            | "sql"
    )
}
pub fn script(path: &str) -> bool {
    matches!(
        extension(path),
        "ps1" | "psm1" | "bat" | "cmd" | "vbs" | "js" | "jse" | "py" | "pyw" | "wsf" | "hta"
    )
}
pub fn executable(path: &str) -> bool {
    script(path)
        || matches!(
            extension(path),
            "exe" | "dll" | "msi" | "scr" | "com" | "lnk"
        )
}
pub fn interpreter(name: &str) -> bool {
    matches!(
        name,
        "powershell.exe"
            | "powershell_ise.exe"
            | "pwsh.exe"
            | "cmd.exe"
            | "wscript.exe"
            | "cscript.exe"
            | "python.exe"
            | "pythonw.exe"
            | "python3.exe"
            | "mshta.exe"
    )
}
pub fn office(name: &str) -> bool {
    matches!(
        name,
        "winword.exe"
            | "excel.exe"
            | "powerpnt.exe"
            | "outlook.exe"
            | "msaccess.exe"
            | "onenote.exe"
    )
}

pub fn run_key(key: &str) -> bool {
    // Match exact Windows roots or the relative Software path that the ETW
    // registry provider can return. Reject arbitrary keys ending in \Run.
    let key = key.trim_end_matches('\\');
    let mut relative = key;
    for root in [
        r"hklm\",
        r"hkcu\",
        r"hkey_current_user\",
        r"hkey_local_machine\",
        r"\registry\machine\",
    ] {
        if let Some(rest) = key.strip_prefix(root) {
            relative = rest;
            break;
        }
    }
    for root in [r"\registry\user\", r"hku\", r"hkey_users\"] {
        if let Some(rest) = key.strip_prefix(root) {
            let Some((sid, subkey)) = rest.split_once('\\') else {
                return false;
            };
            if !sid.starts_with("s-1-") {
                return false;
            }
            relative = subkey;
        }
    }
    let Some(path) = relative.strip_prefix(r"software\") else {
        return false;
    };
    let path = path.strip_prefix(r"wow6432node\").unwrap_or(path);
    matches!(
        path,
        r"microsoft\windows\currentversion\run" | r"microsoft\windows\currentversion\runonce"
    )
}

pub fn dns_group(query: &str) -> Option<(String, String)> {
    let query = query
        .strip_suffix('.')
        .unwrap_or(query)
        .to_ascii_lowercase();
    if query.len() > 253 || !query.is_ascii() {
        return None;
    }
    let (first, suffix) = query.split_once('.')?;
    if !suffix.contains('.')
        || !(32..=63).contains(&first.len())
        || query.split('.').any(|s| {
            s.is_empty()
                || s.len() > 63
                || s.starts_with('-')
                || s.ends_with('-')
                || !s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return None;
    }
    let mut seen = [false; 128];
    for b in first.bytes() {
        seen[usize::from(b)] = true;
    }
    (seen.iter().filter(|b| **b).count() >= 8).then(|| (first.into(), suffix.into()))
}

pub fn loopback(addr: SocketAddr) -> Option<bool> {
    if addr.port() == 0 {
        return None;
    }
    let ip = match addr.ip() {
        IpAddr::V6(v) => v.to_ipv4_mapped().map_or(addr.ip(), IpAddr::V4),
        other => other,
    };
    if ip.is_multicast() || ip.is_unspecified() || matches!(ip,IpAddr::V4(v) if v.is_broadcast()) {
        return None;
    }
    Some(ip.is_loopback())
}
