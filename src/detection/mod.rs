//! Read-only detection over the same evidence stream in live and replay modes.
pub mod catalog;
mod input;
pub mod policy;
mod replay;
mod rules;
use self::{
    catalog::{HANDOFF, Rule},
    input::Event,
    policy::{Exception, Policy},
    rules::{Context, Hit, Kind, Parent},
};
pub use replay::{analyze, replay};
use serde::Serialize;
use std::{
    collections::{HashMap, HashSet, VecDeque},
    io::{self, Write},
};

const MAX_ACTORS: usize = 8192;
const MAX_FACTS: usize = 512;
const MAX_RECENT: usize = 65536;
const MAX_ALERT_KEYS: usize = 128;
const MAX_SCRIPTS: usize = 32;
const COOLDOWN_US: i64 = 60_000_000;

fn invalid(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.into())
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
struct Mark {
    sequence: u64,
    time: i64,
}
impl Mark {
    fn within(self, prior: Self, rule: Rule) -> bool {
        self.time >= prior.time && self.time - prior.time <= i64::from(rule.window_s) * 1_000_000
    }
}
#[derive(Debug, Serialize)]
pub struct Factor {
    pub points: u8,
    pub reason: &'static str,
    pub sequences: Vec<u64>,
}

#[derive(Debug, Serialize)]
pub struct Alert {
    pub event: &'static str,
    pub alert_id: String,
    #[serde(flatten)]
    pub rule: Rule,
    pub event_unix_us: i64,
    pub trigger_sequence: u64,
    pub actor_sequence: u64,
    pub actor: crate::tree::Node,
    pub target: String,
    pub score: u8,
    pub severity: &'static str,
    pub factors: Vec<Factor>,
    pub evidence_sequences: Vec<u64>,
    pub disposition: &'static str,
    pub exception: Option<Exception>,
}
impl Alert {
    pub fn print(&self, w: &mut impl Write) -> io::Result<()> {
        writeln!(
            w,
            "[{} · {} · {}/100] {} {} | PID {} {:?} | {:?} | {} | evidence {:?}",
            self.disposition,
            self.severity,
            self.score,
            self.rule.rule_id,
            self.rule.title,
            self.actor.process.pid,
            self.actor.process.name,
            self.target,
            self.rule.technique_id,
            self.evidence_sequences
        )
    }
}

#[derive(Default, Debug, Serialize)]
pub struct Stats {
    pub alerts: u64,
    pub active: u64,
    pub suppressed: u64,
    pub duplicates: u64,
    pub max_active_score: u8,
    pub late_skipped: u64,
    pub identity_skipped: u64,
    pub unresolved_skipped: u64,
    pub oversized_skipped: u64,
    pub evictions: u64,
    pub source_loss: bool,
}

struct Previous {
    id: &'static str,
    target: String,
    time: i64,
    score: u8,
    suppressed: bool,
}

struct State {
    ctx: Context,
    emitted: VecDeque<Previous>,
}

pub struct Engine {
    actors: HashMap<u32, State>,
    facts: usize,
    watermark: i64,
    policy: Policy,
    stats: Stats,
}

fn severity(n: u8) -> &'static str {
    match n {
        90.. => "critical",
        70.. => "high",
        40.. => "medium",
        _ => "low",
    }
}
impl Engine {
    pub fn new(policy: Policy) -> Self {
        Self {
            actors: HashMap::new(),
            facts: 0,
            watermark: 0,
            policy,
            stats: Stats::default(),
        }
    }

    pub fn report(&self, source_loss: bool) -> serde_json::Value {
        let mut v = serde_json::to_value(&self.stats).expect("flat numeric stats");
        v["event"] = "detection_stats".into();
        v["ruleset"] = env!("CARGO_PKG_VERSION").into();
        v["source_loss"] = source_loss.into();
        v["coverage_limited"] = (source_loss
            || self.stats.identity_skipped > 0
            || self.stats.unresolved_skipped > 0
            || self.stats.late_skipped > 0
            || self.stats.evictions > 0
            || self.stats.oversized_skipped > 0)
            .into();
        v["exceptions_loaded"] = self.policy.entries.len().into();
        v
    }
    fn remove(&mut self, pid: u32) {
        if let Some(old) = self.actors.remove(&pid) {
            self.facts -= old.ctx.recent.len();
        }
    }
    fn register(&mut self, e: Event, now: Mark) {
        let pid = e.pid;
        let image = e.actor.process.name.to_ascii_lowercase();
        let spawned = e.event == "process_start";
        self.remove(pid);
        if self.actors.len() >= MAX_ACTORS {
            self.stats.evictions += 1;
            return;
        }
        let parent = self
            .actors
            .get(&e.actor.process.parent_pid)
            .map(|s| &s.ctx)
            .filter(|p| {
                spawned
                    && e.actor.parent_birth.is_some()
                    && e.actor.parent_birth == p.node.process.birth
                    && now.time >= p.seen.time
                    && crate::tree::older(&p.node.process, &e.actor.process)
            })
            .map(|p| {
                let mut scripts = Vec::new();
                if input::interpreter(&image) {
                    let mut seen = HashSet::new();
                    for fact in p.recent.iter().rev() {
                        if !now.within(fact.mark, HANDOFF) {
                            break;
                        }
                        if fact.kind == Kind::ExecWrite
                            && input::script(&fact.target)
                            && seen.insert(&fact.target)
                        {
                            if scripts.len() == MAX_SCRIPTS {
                                self.stats.evictions += 1;
                                break;
                            }
                            scripts.push(fact.clone());
                        }
                    }
                }
                Parent {
                    name: p.image.clone(),
                    seen: p.seen,
                    scripts,
                }
            });
        let ctx = Context {
            node: e.actor,
            image,
            seen: now,
            spawned,
            parent,
            recent: VecDeque::new(),
        };
        self.actors.insert(
            pid,
            State {
                ctx,
                emitted: VecDeque::new(),
            },
        );
    }

    pub fn observe(&mut self, raw: serde_json::Value) -> io::Result<Vec<Alert>> {
        let e: Event = serde_json::from_value(raw)
            .map_err(|_| invalid("invalid v0.3 to v1.1 timeline fields"))?;
        self.process(e, policy::now_s())
    }

    fn process(&mut self, e: Event, clock: u64) -> io::Result<Vec<Alert>> {
        e.validate()?;
        let now = Mark {
            sequence: e.sequence,
            time: e.event_unix_us,
        };
        let pid = e.pid;
        if e.late || now.time < self.watermark {
            self.stats.late_skipped += 1;
            if matches!(e.event.as_str(), "process_start" | "process_exit")
                && self
                    .actors
                    .get(&pid)
                    .is_some_and(|s| s.ctx.node.process.birth == e.actor.process.birth)
            {
                self.remove(pid);
            }
            return Ok(Vec::new());
        }
        self.watermark = now.time;
        if pid == 0 || !e.known_identity() {
            if matches!(e.event.as_str(), "process_start" | "process_present") {
                self.remove(pid);
            }
            if pid != 0 || e.event != "process_present" {
                self.stats.identity_skipped += 1;
            }
            return Ok(Vec::new());
        }
        if matches!(e.event.as_str(), "process_start" | "process_present") {
            self.register(e, now);
            return Ok(Vec::new());
        }
        if self.actors.get(&pid).is_none_or(|a| a.ctx.node != e.actor) {
            self.stats.identity_skipped += 1;
            return Ok(Vec::new());
        }
        if e.event == "process_exit" {
            self.remove(pid);
            return Ok(Vec::new());
        }
        if e.unresolved() {
            self.stats.unresolved_skipped += 1;
            return Ok(Vec::new());
        }
        if [
            e.path.as_ref(),
            e.key.as_ref(),
            e.value_name.as_ref(),
            e.query.as_ref(),
        ]
        .into_iter()
        .flatten()
        .any(|v| v.len() > 4096)
        {
            self.stats.oversized_skipped += 1;
            return Ok(Vec::new());
        }
        if self.facts >= MAX_RECENT {
            // The longest rule spans 120s. Reclaim stale histories before
            // considering eviction across actors.
            for state in self.actors.values_mut() {
                let old = state.ctx.recent.len();
                state
                    .ctx
                    .recent
                    .retain(|f| now.within(f.mark, catalog::AUTORUN));
                self.facts -= old - state.ctx.recent.len();
            }
            if self.facts >= MAX_RECENT {
                for s in self.actors.values_mut() {
                    let n = s.ctx.recent.len().div_ceil(2);
                    s.ctx.recent.drain(..n);
                    self.facts -= n;
                    self.stats.evictions += n as u64;
                }
            }
        }
        let state = self.actors.get_mut(&pid).unwrap();
        self.facts -= state.ctx.recent.len();
        while state
            .ctx
            .recent
            .front()
            .is_some_and(|f| !now.within(f.mark, catalog::AUTORUN))
        {
            state.ctx.recent.pop_front();
        }
        let hits = state.ctx.evaluate(&e, now);
        while state.ctx.recent.len() > MAX_FACTS {
            state.ctx.recent.pop_front();
            self.stats.evictions += 1;
        }
        self.facts += state.ctx.recent.len();
        let mut alerts = Vec::new();
        for hit in hits {
            if let Some(a) = state.emit(hit, now, clock, &self.policy, &mut self.stats) {
                alerts.push(a);
            }
        }
        Ok(alerts)
    }
}

impl State {
    fn emit(
        &mut self,
        mut hit: Hit,
        now: Mark,
        clock: u64,
        policy: &Policy,
        stats: &mut Stats,
    ) -> Option<Alert> {
        let score = hit
            .factors
            .iter()
            .map(|f| u16::from(f.points))
            .sum::<u16>()
            .min(100) as u8;
        let id = hit.rule.rule_id;
        let exception = policy.matching(id, &self.ctx.image, &hit.target, score, clock);
        let suppressed = exception.is_some();
        self.emitted.retain(|p| now.time - p.time < COOLDOWN_US);
        if let Some(idx) = self
            .emitted
            .iter()
            .position(|p| p.id == id && p.target.eq_ignore_ascii_case(&hit.target))
        {
            let p = &self.emitted[idx];
            if p.score >= score && p.suppressed == suppressed {
                stats.duplicates += 1;
                return None;
            }
            self.emitted.remove(idx);
        }
        if self.emitted.len() >= MAX_ALERT_KEYS {
            self.emitted.pop_front();
            stats.evictions += 1;
        }
        self.emitted.push_back(Previous {
            id,
            target: hit.target.clone(),
            time: now.time,
            score,
            suppressed,
        });
        hit.refs.push(now.sequence);
        hit.refs.sort_unstable();
        hit.refs.dedup();
        stats.alerts += 1;
        if suppressed {
            stats.suppressed += 1;
        } else {
            stats.active += 1;
            stats.max_active_score = stats.max_active_score.max(score);
        }
        Some(Alert {
            event: "alert",
            alert_id: format!("{id}-{}-{}", now.time, now.sequence),
            rule: hit.rule,
            event_unix_us: now.time,
            trigger_sequence: now.sequence,
            actor_sequence: self.ctx.seen.sequence,
            actor: self.ctx.node.clone(),
            target: hit.target,
            score,
            severity: severity(score),
            factors: hit.factors,
            evidence_sequences: hit.refs,
            disposition: if suppressed { "suppressed" } else { "active" },
            exception,
        })
    }
}
