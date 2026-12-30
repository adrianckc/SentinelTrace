use super::{Endpoint, Summary};
use crate::{
    detection::policy::Policy,
    history::{Database, Result},
    intel::Pack,
    portable, source,
    store::{Store, invalid},
};
use serde_json::Value;
use std::{
    io::{self, Write},
    path::Path,
    sync::{Arc, Mutex},
};

const HELP:&str="SentinelTrace webhook • aggregate JSON only

  --webhook preview --demo | --scan FILE [--dns-port N] | --db PATH --sessions 1,2 [--intel FILE]
  --webhook send    Same inputs as preview, with one POST
  --webhook test    Send synthetic data only

Use SENTINELTRACE_WEBHOOK_URL and optional SENTINELTRACE_WEBHOOK_SECRET in the process environment.
Use --db @portable for the history under Data next to this executable. No endpoint is needed to preview.";

fn run(args: Vec<String>) -> Result<Value> {
    let usage = || invalid(HELP);
    let mut it = args.into_iter();
    let action = it.next().ok_or_else(usage)?;
    if action == "test" && it.len() == 0 {
        return Ok(Endpoint::from_env()?.test()?);
    }
    if !matches!(action.as_str(), "preview" | "send") {
        return Err(usage().into());
    }
    let mut demo = false;
    let (mut scan, mut db, mut sessions, mut intel, mut port) = (None, None, None, None, None);
    while let Some(k) = it.next() {
        if k == "--demo" && !demo {
            demo = true;
            continue;
        }
        let target = match k.as_str() {
            "--scan" => &mut scan,
            "--db" => &mut db,
            "--sessions" => &mut sessions,
            "--intel" => &mut intel,
            "--dns-port" => &mut port,
            _ => return Err(usage().into()),
        };
        if target
            .replace(
                it.next()
                    .filter(|s| !s.is_empty() && !s.starts_with("--"))
                    .ok_or_else(usage)?,
            )
            .is_some()
        {
            return Err(usage().into());
        }
    }
    if [demo, scan.is_some(), db.is_some()]
        .into_iter()
        .filter(|b| *b)
        .count()
        != 1
        || sessions.is_some() != db.is_some()
        || port.is_some() && scan.is_none()
    {
        return Err(usage().into());
    }
    let dns_port = port.as_deref().map(|p| p.parse::<u16>()).transpose()?;
    if dns_port == Some(0) {
        return Err(usage().into());
    }
    let pack = intel
        .as_deref()
        .map(|s| Pack::load(Path::new(s)))
        .transpose()?;
    let summary = if let (Some(file), Some(ids)) = (db, sessions) {
        let ids = crate::history::parse_sessions(&ids)?;
        Database::open_from_env(&portable::resolve(&file)?, false)?
            .verified_summary(&ids, pack.as_ref())?
    } else {
        let mut st = Store::new(
            if demo { "timeline" } else { "file" },
            String::new(),
            false,
            0,
        );
        st.demo = demo;
        let shared = Arc::new(Mutex::new(st));
        if let Some(path) = scan {
            source::open(Path::new(&path), &shared, Policy::default(), dns_port)?;
        } else {
            source::demo(&shared, Policy::default())?;
        }
        let mut st = shared.lock().unwrap();
        st.finish(Ok(()));
        let rec = st.recording()?;
        drop(st);
        Summary::recording(&rec, pack.as_ref())?
    };
    if action == "preview" {
        Ok(summary.payload())
    } else {
        Ok(Endpoint::from_env()?.send(&summary)?)
    }
}

pub fn command(args: Vec<String>) -> io::Result<()> {
    if matches!(args.as_slice(),[a] if a=="--help" || a=="-h") {
        return writeln!(io::stdout().lock(), "{HELP}");
    }
    let result = run(args).map_err(|e| invalid(&e.to_string()))?;
    writeln!(io::stdout().lock(), "{result}")
}
