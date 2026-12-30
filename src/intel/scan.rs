use super::{
    Pack,
    fields::{self, Fields},
    now_s,
};
use crate::reputation::Assessment;
use serde_json::{Value, json};
use std::collections::BTreeMap;

const GROUP_LIMIT: usize = 256;
const EVIDENCE_LIMIT: usize = 6;

#[derive(Default)]
struct Group {
    count: u64,
    samples: Vec<Value>,
    sessions: BTreeMap<i64, u64>,
}

#[derive(serde::Serialize)]
struct Coverage<'a> {
    id: &'a str,
    category: &'a str,
    rule_sha256: &'a str,
    enabled: bool,
    eligible: u64,
    unknown: u64,
    hits: u64,
}

#[derive(Default, serde::Serialize)]
struct Stats {
    events: u64,
    inspections: u64,
    undecoded_packets: u64,
    source_limited: bool,
    ioc_hits: u64,
    sigma_hits: u64,
    unknown_evaluations: u64,
}

pub(crate) struct Scan<'a> {
    pack: &'a Pack,
    as_of: u64,
    stats: Stats,
    coverage: Vec<Coverage<'a>>,
    groups: BTreeMap<usize, Group>,
}
struct Reference<'a> {
    sid: Option<i64>,
    seq: Option<u64>,
    pid: Option<u64>,
    ts: Option<i64>,
    event: &'a str,
}

impl<'a> Scan<'a> {
    pub fn new(pack: &'a Pack) -> Self {
        Self::at(pack, now_s())
    }
    pub(super) fn at(pack: &'a Pack, as_of: u64) -> Self {
        Self {
            pack,
            as_of,
            stats: Stats::default(),
            // The evidence groups only contain hits. Keep every coverage
            // row identifiable even if its rule was disabled or had no hits.
            coverage: pack
                .rules
                .iter()
                .zip(&pack.doc.rules)
                .map(|(rule, entry)| Coverage {
                    id: &rule.id,
                    category: &rule.category,
                    rule_sha256: &rule.sha256,
                    enabled: entry.enabled,
                    eligible: 0,
                    unknown: 0,
                    hits: 0,
                })
                .collect(),
            groups: BTreeMap::new(),
        }
    }
    pub fn assessment(&mut self, sid: Option<i64>, a: &Assessment) {
        self.stats.inspections += 1;
        let fields = Fields::from([("SHA256", a.sha256.to_ascii_lowercase())]);
        self.indicators(
            &Reference {
                sid,
                seq: None,
                pid: a.process.as_ref().map(|p| p.pid as u64),
                ts: Some(a.scanned_us),
                event: "inspection",
            },
            &fields,
        );
    }
    fn hit(&mut self, i: usize, r: &Reference<'_>, field: &str, value: &str) {
        let group = self.groups.entry(i).or_default();
        group.count += 1;
        if let Some(sid) = r.sid {
            *group.sessions.entry(sid).or_default() += 1
        }
        if group.samples.len() < EVIDENCE_LIMIT {
            let mut excerpt = value.chars().take(256).collect::<String>();
            if excerpt.len() < value.len() {
                excerpt.push('…')
            }
            group
                .samples
                .push(json!({"sid":r.sid,"seq":r.seq,"ts":r.ts,"pid":r.pid,
                "event":r.event,"field":field,"observed":excerpt}));
        }
    }
    fn indicators(&mut self, r: &Reference<'_>, fields: &Fields) {
        for (i, key) in self.pack.index.matches(fields) {
            let item = &self.pack.doc.indicators[i];
            if item.enabled && !item.expired(self.as_of) {
                self.stats.ioc_hits += 1;
                self.hit(i, r, key, &fields[key]);
            }
        }
    }
    pub fn row(&mut self, sid: Option<i64>, v: &Value) {
        let Some(event) = v["event"].as_str() else {
            return;
        };
        if event == "alert" {
            return;
        }
        if let Some(loss) = crate::store::coverage(v) {
            self.stats.source_limited |= loss;
            return;
        }
        let Some(seq) = v["sequence"].as_u64() else {
            return;
        };
        self.stats.events += 1;
        if event == "packet" && v["decoded"].is_null() {
            self.stats.undecoded_packets += 1;
        }
        let r = Reference {
            sid,
            seq: Some(seq),
            ts: v["event_unix_us"].as_i64(),
            pid: v["pid"].as_u64(),
            event,
        };
        let fields = fields::project(event, v);
        self.indicators(&r, &fields);
        for (i, rule) in self.pack.rules.iter().enumerate() {
            if !self.coverage[i].enabled || !fields::accepts(&rule.category, event) {
                continue;
            }
            let (truth, label) = rule.eval(&fields);
            self.coverage[i].eligible += 1;
            match truth {
                Some(true) => {
                    self.coverage[i].hits += 1;
                    self.stats.sigma_hits += 1;
                    self.hit(self.pack.doc.indicators.len() + i, &r, "condition", &label);
                }
                None => {
                    self.stats.unknown_evaluations += 1;
                    self.coverage[i].unknown += 1;
                }
                _ => {}
            }
        }
    }
    pub fn result(&self) -> Value {
        let items = &self.pack.doc.indicators;
        let mut top = self.groups.iter().collect::<Vec<_>>();
        top.sort_by_key(|&(&i, _)| {
            let level = if i < items.len() {
                items[i].level
            } else {
                self.pack.rules[i - items.len()].level
            };
            (std::cmp::Reverse(level), i)
        });
        let mut groups = vec![];
        for (&i, g) in top.into_iter().take(GROUP_LIMIT) {
            let mut group = if let Some(item) = items.get(i) {
                json!({"kind":item.kind,"id":item.id,"title":item.value,"level":item.level,
                    "confidence":item.confidence,"source":item.source,"expires_unix_s":item.expires_unix_s,
                    "include_subdomains":item.include_subdomains})
            } else {
                let rule = &self.pack.rules[i - items.len()];
                json!({"kind":"sigma","id":rule.id,"title":rule.title,"category":rule.category,
                    "level":rule.level,"source":rule.source,"tags":rule.tags,"rule_sha256":rule.sha256})
            };
            group["count"] = g.count.into();
            group["samples"] = json!(g.samples);
            group["sessions"] = json!(g.sessions);
            groups.push(group)
        }
        let mut v = self.pack.summary_at(self.as_of);
        v["schema"] = "sentineltrace.hunt.v1".into();
        v["version"] = env!("CARGO_PKG_VERSION").into();
        v["stats"] = json!(self.stats);
        v["rule_coverage"] = json!(self.coverage);
        v["total"] = (self.stats.ioc_hits + self.stats.sigma_hits).into();
        v["group_count"] = self.groups.len().into();
        v["groups"] = groups.into();
        v["limits"] =
            json!({"groups":GROUP_LIMIT,"samples_per_group":EVIDENCE_LIMIT,"excerpt_chars":256});
        v
    }
}
