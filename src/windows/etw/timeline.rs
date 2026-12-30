use super::{
    Detail, Session, TraceEvent,
    host::{Data, Tracker},
};
use crate::detection::{Engine, policy::Policy};
use serde::Serialize;
use serde_json::json;
use std::{
    fs::File,
    io::{self, BufWriter, Write},
    sync::atomic::Ordering,
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

fn micros() -> io::Result<i64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(io::Error::other)?
        .as_micros() as i64)
}

#[derive(Serialize)]
struct Row<'a> {
    sequence: u64,
    category: &'static str,
    late: bool,
    #[serde(flatten)]
    event: &'a TraceEvent,
}

#[derive(Default)]
struct Stream {
    pending: Vec<TraceEvent>,
    watermark: i64,
    late: u64,
    emitted: u64,
    detector: Option<Engine>,
    mirror_alerts: bool,
}

impl Stream {
    fn flush(&mut self, writer: &mut impl Write, json: bool, cutoff: i64) -> io::Result<()> {
        if self.pending.is_empty() {
            return Ok(());
        }
        self.pending.sort_by_key(|e| e.event_unix_us);
        let count = self.pending.partition_point(|e| e.event_unix_us <= cutoff);
        for e in self.pending.drain(..count) {
            let category = match &e.detail {
                Detail::Transport { .. } => "network",
                Detail::Dns { .. } => "dns",
                Detail::Host(Data::Life { .. }) => "process",
                Detail::Host(Data::File { .. }) => "file",
                Detail::Host(Data::Registry { .. }) => "registry",
            };
            let late = e.event_unix_us < self.watermark;
            self.watermark = self.watermark.max(e.event_unix_us);
            self.late += u64::from(late);
            self.emitted += 1;
            let row = Row {
                sequence: self.emitted,
                category,
                late,
                event: &e,
            };
            if let Some(detector) = &mut self.detector {
                let value = serde_json::to_value(&row)?;
                if json {
                    writeln!(writer, "{value}")?;
                }
                for a in detector.observe(value)? {
                    if json {
                        writeln!(writer, "{}", serde_json::to_string(&a)?)?;
                    } else {
                        a.print(writer)?;
                    }
                    if self.mirror_alerts && a.disposition == "active" {
                        let _ = writeln!(
                            io::stderr(),
                            "{} {} {}/100  PID {}  {}",
                            a.rule.rule_id,
                            a.severity,
                            a.score,
                            e.pid,
                            a.rule.title
                        );
                    }
                }
            } else if json {
                writeln!(writer, "{}", serde_json::to_string(&row)?)?;
            } else {
                let actor = e
                    .actor
                    .as_ref()
                    .expect("every timeline event has a process");
                let t = e.event_unix_us;
                writeln!(
                    writer,
                    "{:02}:{:02}:{:02}.{:06}Z {}{:>6} {:?} [{}] {:<23} {}",
                    t / 3_600_000_000 % 24,
                    t / 60_000_000 % 60,
                    t / 1_000_000 % 60,
                    t % 1_000_000,
                    if late { "late " } else { "" },
                    e.pid,
                    actor.process.name,
                    actor.process.birth.as_deref().unwrap_or("?"),
                    e.event,
                    serde_json::to_string(&e.detail)?
                )?;
            }
        }
        writer.flush()
    }
}

/// The session is never persisted. JSONL output is opt-in and create-only.
pub fn run(
    root: Option<u32>,
    seconds: Option<u64>,
    out: Option<&str>,
    json: bool,
    policy: Option<Policy>,
) -> io::Result<()> {
    record(root, seconds, json, policy, Output::Console(out), || false)
}

/// Emit only the selected subtree over a caller-provided stream. No filenames
/// or policy come from the elevated side. Recheck identity across the UAC delay.
pub fn stream_subtree(
    pid: u32,
    birth: &str,
    seconds: u64,
    writer: &mut dyn Write,
    stop: impl Fn() -> bool,
) -> io::Result<()> {
    record(
        Some(pid),
        Some(seconds),
        true,
        None,
        Output::Stream { birth, writer },
        stop,
    )
}

enum Output<'a> {
    Console(Option<&'a str>),
    Stream {
        birth: &'a str,
        writer: &'a mut dyn Write,
    },
}

fn record(
    root: Option<u32>,
    seconds: Option<u64>,
    json: bool,
    policy: Option<Policy>,
    output: Output<'_>,
    stop: impl Fn() -> bool,
) -> io::Result<()> {
    let nodes = super::super::process_tree(root)?;
    if let Output::Stream { birth, .. } = &output
        && nodes.first().and_then(|n| n.process.birth.as_deref()) != Some(*birth)
    {
        return Err(io::Error::other("target process exited or PID was reused"));
    }
    let time = micros()?;
    let tracker = Tracker::new(root.is_none(), &nodes, time);
    let mut session = Session::open(None, Some(tracker), matches!(output, Output::Console(_)))?;
    if let Some(pid) = root {
        let current = super::super::process_tree(Some(pid))?;
        if nodes[0].process.birth.is_none() || current[0].process.birth != nodes[0].process.birth {
            return Err(io::Error::other(
                "root process identity unavailable or changed",
            ));
        }
    }
    let streaming = matches!(output, Output::Stream { .. });
    let mirror_alerts = matches!(output, Output::Console(Some(_)));
    let json = json || mirror_alerts;
    let stdout = io::stdout();
    let mut w: Box<dyn Write + '_> = match output {
        Output::Console(Some(path)) => Box::new(BufWriter::new(File::create_new(path)?)),
        Output::Console(None) => Box::new(stdout.lock()),
        Output::Stream { writer, .. } => Box::new(writer),
    };
    let started = Instant::now();
    if json {
        writeln!(
            w,
            "{}",
            json!({"event":"timeline_start","event_unix_us":time,"root_pid":root,"scope":if root.is_some(){"subtree"}else{"all"}})
        )?;
    } else {
        writeln!(
            w,
            "SentinelTrace | UTC | process + file + registry + network + DNS | Ctrl+C stops"
        )?;
    }
    let mut stream = Stream {
        detector: policy.map(Engine::new),
        mirror_alerts,
        ..Default::default()
    };
    for actor in nodes {
        if actor.process.pid == std::process::id() {
            continue;
        }
        stream.pending.push(TraceEvent {
            event: "process_present",
            event_unix_us: time,
            pid: actor.process.pid,
            actor: Some(actor),
            detail: Detail::Host(Data::Life { exit_code: None }),
        });
    }
    stream.flush(&mut w, json, time)?;
    let mut last_flush = Instant::now();
    while !stop()
        && !session.stopping()
        && seconds.is_none_or(|s| started.elapsed() < Duration::from_secs(s))
    {
        if session.worker.as_ref().is_some_and(|w| w.is_finished()) {
            return Err(io::Error::other("timeline consumer stopped unexpectedly"));
        }
        stream.pending.extend(session.rx.try_iter().take(4096));
        // Bound memory even if the clock moves backwards or traffic spikes.
        if stream.pending.len() >= 16384 {
            stream.flush(&mut w, json, i64::MAX)?;
        } else if last_flush.elapsed() >= Duration::from_millis(200) {
            stream.flush(&mut w, json, micros()? - 1_250_000)?;
            last_flush = Instant::now();
        } else {
            thread::sleep(Duration::from_millis(20));
        }
    }
    let (lost, buffers) = session.stop()?;
    stream.pending.extend(session.rx.try_iter());
    stream.flush(&mut w, json, i64::MAX)?;
    let dropped = session.dropped.load(Ordering::Relaxed);
    if let Some(detector) = stream.detector {
        let report = detector.report(lost != 0 || buffers != 0 || dropped != 0);
        writeln!(w, "{report}")?;
    }
    writeln!(
        w,
        "{}",
        json!({"event":"timeline_stats","events":stream.emitted,"late":stream.late,
        "events_lost":lost,"buffers_lost":buffers,"queue_dropped":dropped})
    )?;
    w.flush()?;
    // The desktop replay consumer evaluates the loss counters itself.
    // Do not append a text error after the final JSON record in that stream.
    if !streaming && (lost != 0 || buffers != 0 || dropped != 0) {
        return Err(io::Error::other("timeline loss; see timeline_stats"));
    }
    Ok(())
}
