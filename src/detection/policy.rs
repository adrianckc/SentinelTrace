//! Explicit, expiring and exact matches only. Never drop evidence.
use super::{catalog::RULES, invalid};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashSet,
    fs::File,
    io::{self, Read},
    time::{SystemTime, UNIX_EPOCH},
};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Exception {
    pub id: String,
    pub rule_id: String,
    pub image: String,
    pub target: String,
    pub max_score: u8,
    pub expires_unix_s: u64,
    pub reason: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    version: u8,
    pub entries: Vec<Exception>,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            version: 1,
            entries: Vec::new(),
        }
    }
}

pub fn now_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|t| t.as_secs())
        .unwrap_or(0)
}

impl Policy {
    pub fn load(path: Option<&str>) -> io::Result<Self> {
        let Some(path) = path else {
            return Ok(Self::default());
        };
        let mut data = String::new();
        File::open(path)?
            .take(1_048_577)
            .read_to_string(&mut data)?;
        if data.len() > 1_048_576 {
            return Err(invalid("exception file exceeds 1 MiB"));
        }
        Self::parse(data.trim_start_matches('\u{feff}'))
    }

    pub fn parse(raw: &str) -> io::Result<Self> {
        let p: Policy = serde_json::from_str(raw).map_err(|e| {
            invalid(format!(
                "invalid exceptions JSON at line {} column {}",
                e.line(),
                e.column()
            ))
        })?;
        if p.version != 1 || p.entries.len() > 1024 {
            return Err(invalid(
                "expected exceptions version 1 and at most 1024 entries",
            ));
        }
        let mut ids = HashSet::new();
        let mut scopes = HashSet::new();
        for (i, e) in p.entries.iter().enumerate() {
            let valid = |s: &str, n: usize| {
                !s.trim().is_empty() && s.len() <= n && !s.chars().any(char::is_control)
            };
            if !valid(&e.id, 80)
                || !e
                    .id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
                || !valid(&e.reason, 512)
                || !valid(&e.image, 512)
                || e.image.contains(['*', '?', '/', '\\'])
                || !valid(&e.target, 8192)
                || e.target.contains(['*', '?'])
                || e.target != e.target.trim()
                || e.max_score > 100
                || e.max_score == 0
                || !(1..=253402300799).contains(&e.expires_unix_s)
                || !RULES.iter().any(|r| r.rule_id == e.rule_id)
                || !ids.insert(&e.id)
                || !scopes.insert((
                    &e.rule_id,
                    e.image.to_ascii_lowercase(),
                    e.target.to_ascii_lowercase(),
                ))
            {
                return Err(invalid(format!(
                    "invalid or duplicate exception at entry {}",
                    i + 1
                )));
            }
        }
        Ok(p)
    }

    pub fn matching(
        &self,
        rule: &str,
        image: &str,
        target: &str,
        score: u8,
        now: u64,
    ) -> Option<Exception> {
        self.entries
            .iter()
            .find(|e| {
                now > 0
                    && now < e.expires_unix_s
                    && e.rule_id == rule
                    && e.image.eq_ignore_ascii_case(image)
                    && e.target.eq_ignore_ascii_case(target)
                    && score <= e.max_score
            })
            .cloned()
    }
}
