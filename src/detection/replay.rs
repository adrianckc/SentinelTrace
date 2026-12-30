use super::{Engine, invalid, policy::Policy};
use serde_json::Value;
use std::{
    fs::File,
    io::{self, BufRead, BufReader, BufWriter, Read, Write},
};

const LINE_LIMIT: u64 = 1024 * 1024;

pub fn analyze(input: &str, out: Option<&str>, json: bool, policy: Policy) -> io::Result<()> {
    let source = BufReader::new(File::open(input)?);
    let stdout = io::stdout();
    let mut dest: Box<dyn Write> = match out {
        None => Box::new(stdout.lock()),
        Some(path) => Box::new(BufWriter::new(File::create_new(path)?)),
    };
    let result = replay(source, &mut dest, json || out.is_some(), policy);
    dest.flush()?;
    result
}

fn count(value: &Value, k: &str) -> io::Result<u64> {
    value
        .get(k)
        .and_then(Value::as_u64)
        .ok_or_else(|| invalid(format!("expected unsigned {k}")))
}

/// Replay one complete session. Discard any embedded decisions and recompute.
/// Do not issue a completion record until EOF validates the single footer.
pub fn replay(
    mut src: impl BufRead,
    dest: &mut impl Write,
    json: bool,
    policy: Policy,
) -> io::Result<()> {
    let mut engine = Engine::new(policy);
    let mut line = String::new();
    let mut index = 0;
    let mut started = false;
    let mut root = None;
    let mut events = 0;
    let mut late = 0;
    let mut high = 0;
    let mut end = None;
    loop {
        line.clear();
        if src.by_ref().take(LINE_LIMIT + 1).read_line(&mut line)? == 0 {
            break;
        }
        index += 1;
        if line.len() as u64 > LINE_LIMIT {
            return Err(invalid(format!("line {index} exceeds 1 MiB")));
        }
        let body = line.trim_start_matches('\u{feff}').trim();
        if body.is_empty() {
            continue;
        }
        let row: Value = serde_json::from_str(body)
            .map_err(|_| invalid(format!("invalid JSON on line {index}")))?;
        let event = row
            .get("event")
            .and_then(Value::as_str)
            .ok_or_else(|| invalid(format!("no event on line {index}")))?;
        if end.is_some() {
            return Err(invalid("data after timeline_stats; use a single recording"));
        }
        if !started {
            if event != "timeline_start"
                || !(1..=9_007_199_254_740_991).contains(&count(&row, "event_unix_us")?)
            {
                return Err(invalid("expected a v0.3 to v1.1 timeline_start"));
            }
            match row["scope"].as_str() {
                Some("subtree") => {
                    let pid = count(&row, "root_pid")?;
                    if !(1..=u64::from(u32::MAX)).contains(&pid) {
                        return Err(invalid("invalid subtree root PID"));
                    }
                    root = Some(pid);
                }
                Some("all") if row["root_pid"].is_null() => {}
                _ => return Err(invalid("invalid timeline scope")),
            }
            started = true;
            if json {
                writeln!(dest, "{body}")?;
            }
            continue;
        }
        match event {
            "timeline_start" => return Err(invalid("duplicate timeline_start")),
            "alert" | "detection_stats" => continue,
            "timeline_stats" => {
                end = Some(row);
                continue;
            }
            _ => {}
        }
        events += 1;
        if events == 1
            && root.is_some()
            && (event != "process_present" || row["pid"].as_u64() != root)
        {
            return Err(invalid("subtree recording lacks its starting process"));
        }
        if count(&row, "sequence")? != events {
            return Err(invalid(format!(
                "sequence gap or duplicate on line {index}"
            )));
        }
        let time = count(&row, "event_unix_us")?;
        let delayed = time < high;
        if row["late"].as_bool() != Some(delayed) {
            return Err(invalid(format!("inconsistent late flag on line {index}")));
        }
        if delayed {
            late += 1;
        }
        high = high.max(time);
        let alerts = engine
            .observe(row)
            .map_err(|e| invalid(format!("line {index}: {e}")))?;
        if json {
            writeln!(dest, "{body}")?;
        }
        for alert in alerts {
            if json {
                writeln!(dest, "{}", serde_json::to_string(&alert)?)?;
            } else {
                alert.print(dest)?;
            }
        }
    }
    let end = end.ok_or_else(|| invalid("missing timeline_stats; recording incomplete"))?;
    if events == 0 || count(&end, "events")? != events || count(&end, "late")? != late {
        return Err(invalid("empty recording or inconsistent timeline_stats"));
    }
    let mut loss = false;
    for field in ["events_lost", "buffers_lost", "queue_dropped"] {
        loss |= count(&end, field)? > 0;
    }
    writeln!(dest, "{}", engine.report(loss))?;
    if json {
        writeln!(dest, "{end}")?;
    }
    if loss {
        return Err(invalid(
            "the source recording reports lost events; review partial results",
        ));
    }
    Ok(())
}
