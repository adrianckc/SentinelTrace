//! Opt-in, aggregate-only notifications. The wire type has no free-text
//! fields from the archive, indicator pack or renderer.
mod cli;
mod delivery;
#[cfg(test)]
mod tests;

use crate::{
    detection::catalog::RULES,
    intel::{Pack, Scan},
    store::{Recording, coverage},
};
pub use cli::command;
pub use delivery::Endpoint;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{collections::BTreeMap, io};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    Off,
    Matches,
    Always,
}

#[derive(Default, Serialize)]
pub struct Summary {
    sessions: u64,
    events: u64,
    packets: u64,
    alerts: u64,
    active: u64,
    suppressed: u64,
    peak_score: u64,
    active_by_rule: BTreeMap<&'static str, u64>,
    intel_applied: bool,
    ioc_hits: u64,
    sigma_hits: u64,
    unknown_evaluations: u64,
    source_limited: bool,
}
impl Summary {
    pub(crate) fn session(&mut self, limited: bool) {
        self.sessions += 1;
        self.source_limited |= limited;
    }
    pub(crate) fn row(&mut self, v: &Value) {
        if let Some(loss) = coverage(v) {
            self.source_limited |= loss;
        } else if v["event"] == "alert" {
            self.alerts += 1;
            match v["disposition"].as_str() {
                Some("active") => {
                    self.active += 1;
                    self.peak_score = self
                        .peak_score
                        .max(v["score"].as_u64().unwrap_or(0).min(100));
                    if let Some(r) = RULES.iter().find(|r| v["rule_id"] == r.rule_id) {
                        *self.active_by_rule.entry(r.rule_id).or_default() += 1;
                    }
                }
                Some("suppressed") => self.suppressed += 1,
                _ => self.source_limited = true,
            }
        } else if v["sequence"].is_u64() {
            self.events += 1;
            if v["category"] == "packet" {
                self.packets += 1;
            }
        }
    }
    pub(crate) fn intel(&mut self, result: Option<Value>) {
        if let Some(v) = result {
            let s = &v["stats"];
            self.intel_applied = true;
            self.ioc_hits = s["ioc_hits"].as_u64().unwrap_or_default();
            self.sigma_hits = s["sigma_hits"].as_u64().unwrap_or_default();
            self.unknown_evaluations = s["unknown_evaluations"].as_u64().unwrap_or_default();
            self.source_limited |= s["source_limited"] == true;
        }
    }
    pub fn recording(rec: &Recording, pack: Option<&Pack>) -> io::Result<Self> {
        let mut summary = Self::default();
        summary.session(false);
        let mut scan = pack.map(Scan::new);
        if let (Some(s), Some(a)) = (scan.as_mut(), &rec.inspection) {
            s.assessment(None, a);
        }
        for row in &rec.records {
            let v = serde_json::from_str(&row.json)?;
            summary.row(&v);
            if let Some(s) = scan.as_mut() {
                s.row(None, &v)
            }
        }
        summary.intel(scan.as_ref().map(Scan::result));
        Ok(summary)
    }
    pub fn payload(&self) -> Value {
        json!({"schema":"sentineltrace.webhook.v1","type":"sentineltrace.summary","data":self})
    }
    pub fn matches(&self, mode: Mode) -> bool {
        match mode {
            Mode::Off => false,
            Mode::Matches => self.active > 0 || self.ioc_hits > 0 || self.sigma_hits > 0,
            Mode::Always => true,
        }
    }
}

pub fn test_payload() -> Value {
    json!({"schema":"sentineltrace.webhook.v1","type":"sentineltrace.test","data":{"synthetic":true}})
}
