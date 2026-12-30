use crate::{reputation::normalize_hash, store::invalid};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeSet, HashMap},
    io,
    net::IpAddr,
};

use super::{Level, fields::Fields};

pub(super) fn yes() -> bool {
    true
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Indicator {
    pub id: String,
    pub kind: String,
    pub value: String,
    pub source: String,
    pub confidence: u8,
    pub level: Level,
    #[serde(default = "yes")]
    pub enabled: bool,
    #[serde(default)]
    pub include_subdomains: bool,
    pub expires_unix_s: Option<u64>,
    #[serde(default)]
    pub note: String,
}
fn domain(value: &str) -> io::Result<String> {
    let name = value.strip_suffix('.').unwrap_or(value);
    if name.len() > 253
        || name.parse::<IpAddr>().is_ok()
        || !name.bytes().any(|c| c.is_ascii_alphabetic())
        || name.split('.').any(|p| {
            p.is_empty()
                || p.len() > 63
                || p.starts_with('-')
                || p.ends_with('-')
                || p.bytes()
                    .any(|b| !b.is_ascii_alphanumeric() && !matches!(b, b'_' | b'-'))
        })
    {
        return Err(invalid("網域請用 ASCII 或 Punycode，毋須通配符或 URL。"));
    }
    Ok(name.to_ascii_lowercase())
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(super) struct Network(IpAddr, u8);
impl Network {
    pub fn parse(s: &str) -> io::Result<Self> {
        let err = || invalid("CIDR 需要網絡位址和有效前綴長度，請清除主機位元。");
        let (ip, n) = s.split_once('/').ok_or_else(err)?;
        let ip = ip.parse::<IpAddr>().map_err(|_| err())?;
        let n = n.parse::<u8>().map_err(|_| err())?;
        let value = Self::masked(ip, n).ok_or_else(err)?;
        if value.0 != ip {
            return Err(err());
        }
        Ok(value)
    }
    fn masked(ip: IpAddr, prefix: u8) -> Option<Self> {
        let addr = match ip {
            IpAddr::V4(v) if prefix <= 32 => IpAddr::V4(
                (u32::from(v) & u32::MAX.checked_shl(32 - prefix as u32).unwrap_or(0)).into(),
            ),
            IpAddr::V6(v) if prefix <= 128 => IpAddr::V6(
                (u128::from(v) & u128::MAX.checked_shl(128 - prefix as u32).unwrap_or(0)).into(),
            ),
            _ => return None,
        };
        Some(Self(addr, prefix))
    }
    pub fn contains(&self, s: &str) -> bool {
        s.parse().ok().and_then(|ip| Self::masked(ip, self.1)) == Some(*self)
    }
}

fn path(s: &str) -> String {
    s.replace('/', r"\").to_lowercase()
}

impl Indicator {
    pub(super) fn validate(&mut self) -> io::Result<()> {
        let valid = |s: &str, limit| {
            !s.trim().is_empty()
                && s.trim() == s
                && s.len() <= limit
                && !s.chars().any(char::is_control)
        };
        if !valid(&self.id, 64)
            || !self
                .id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b))
            || !valid(&self.value, 1024)
            || !valid(&self.source, 128)
            || self.confidence > 100
            || self.note.len() > 512
            || self.note.chars().any(char::is_control)
            || self
                .expires_unix_s
                .is_some_and(|n| !(1..=253402300799).contains(&n))
            || self.include_subdomains && self.kind != "domain"
        {
            return Err(invalid(
                "請核對 IOC 編號、數值、來源、可信度、期限和子網域選項。",
            ));
        }
        let v = &self.value;
        self.value = match self.kind.as_str() {
            "domain" => domain(v)?,
            "ip" => v
                .parse::<IpAddr>()
                .map_err(|_| invalid("需要有效 IPv4 或 IPv6 位址。"))?
                .to_string(),
            "cidr" => {
                let Network(ip, n) = Network::parse(v)?;
                format!("{ip}/{n}")
            }
            "sha256" => normalize_hash(v)?,
            "image" if !v.contains(['\\', '/', ':', '*', '?']) => v.to_lowercase(),
            "file" | "registry" if v.contains(['\\', '/']) && !v.contains(['*', '?']) => path(v),
            _ => {
                return Err(invalid(
                    "請選擇支援的 IOC 類別，使用精確檔名、檔案路徑或機碼。",
                ));
            }
        };
        if self.value.len() > 1024 {
            return Err(invalid("正規化後的 IOC 過長。"));
        }
        Ok(())
    }
    pub fn expired(&self, now: u64) -> bool {
        self.expires_unix_s.is_some_and(|s| s <= now)
    }
}

/// Lookups cost one hash access per label boundary or distinct CIDR prefix,
/// independent of how many indicators share it.
#[derive(Default)]
pub(super) struct Index {
    exact: HashMap<String, HashMap<String, usize>>,
    subdomains: HashMap<String, usize>,
    networks: HashMap<Network, usize>,
    prefixes: BTreeSet<u8>,
}
impl Index {
    pub fn insert(&mut self, i: usize, item: &Indicator) -> io::Result<()> {
        if self
            .exact
            .entry(item.kind.clone())
            .or_default()
            .insert(item.value.clone(), i)
            .is_some()
        {
            return Err(invalid("IOC 類別和正規化數值重複。"));
        }
        if item.include_subdomains {
            self.subdomains.insert(item.value.clone(), i);
        }
        if item.kind == "cidr" {
            let n = Network::parse(&item.value)?;
            self.networks.insert(n, i);
            self.prefixes.insert(n.1);
        }
        Ok(())
    }

    pub fn matches(&self, fields: &Fields) -> Vec<(usize, &'static str)> {
        let mut hits = Vec::new();
        let mut add = |index: Option<&usize>, key| {
            if let Some(&i) = index {
                hits.push((i, key))
            }
        };
        for (&key, value) in fields {
            let kind = match key {
                "QueryName" => "domain",
                "SourceIp" | "DestinationIp" | "RemoteIp" | "LocalIp" => "ip",
                "Image" => "image",
                "TargetFilename" => "file",
                "Key" => "registry",
                "SHA256" => "sha256",
                _ => continue,
            };
            if kind == "ip"
                && !self.networks.is_empty()
                && let Ok(ip) = value.parse()
            {
                for &prefix in &self.prefixes {
                    if let Some(net) = Network::masked(ip, prefix) {
                        add(self.networks.get(&net), key)
                    }
                }
            }
            let Some(table) = self.exact.get(kind) else {
                continue;
            };
            match kind {
                "domain" => {
                    // The projection has already removed one optional root dot.
                    if value.ends_with('.') {
                        continue;
                    }
                    let Ok(name) = domain(value) else { continue };
                    add(table.get(&name), key);
                    if !self.subdomains.is_empty() {
                        for (i, _) in name.match_indices('.') {
                            add(self.subdomains.get(&name[i + 1..]), key)
                        }
                    }
                }
                "image" | "registry" | "file" => add(table.get(&path(value)), key),
                _ => add(table.get(value), key),
            }
        }
        // One finding per indicator and event, even for loopback traffic.
        hits.sort_unstable();
        hits.dedup_by_key(|h| h.0);
        hits
    }
}
