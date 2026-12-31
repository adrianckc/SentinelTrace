mod archive;
mod capture;
use sentineltrace::{
    engine::{Event, Socket, changes},
    model::{Collector, Process, Snapshot},
};
use serde::Serialize;
use std::{
    env,
    io::{self, Write},
    process::ExitCode,
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const HELP: &str = "SentinelTrace 1.1.1 | Windows activity monitor

Usage: sentineltrace [OPTIONS]
  --mcp --demo       Local, read-only MCP server over stdio (sample data)
  --mcp --desktop    Read only sessions shared by the GUI (Windows)
  --mcp --db FILE    [--sessions 1,2] [--intel FILE] [--details]
  --webhook test     Send a synthetic test to SENTINELTRACE_WEBHOOK_URL
  --webhook preview  --demo | --scan FILE [--dns-port N] | --db FILE --sessions 1,2
  --webhook send     Same inputs as preview. Both accept optional --intel FILE
  --portable         Show paths next to this EXE. Use --db @portable or @vault.
  --portable check   Windows, test the portable EXE pair and Data write access.
  --intel PACK       Check a JSON pack, CSV list or one Sigma YAML rule
                     [--scan JSONL|PCAPNG|PCAP] [--dns-port N] [--out NEW.json]
  --inspect FILE     Local SHA-256, Authenticode and YARA checks
  --inspect-pid PID  Inspect the current on-disk image for a Windows process
                     [--yara FILE] [--expect-sha256 HEX] [--intel PACK] [--out NEW.json]
  --db FILE COMMAND  SQLite / SQLCipher history, search, matching and reports
                     Use sentineltrace --db --help to see all commands
  --tree             Show process forest once. Use --pid to select a subtree
  --timeline         Live process, file, registry, network and DNS (Administrator)
                     Select --pid N for a subtree or --all for system activity
                     Use --seconds N to stop and --out FILE to save new JSONL
  --detect           Add real-time alerts to --timeline, with source evidence
  --analyze FILE     Replay a v0.3 to v1.1 timeline with the detection engine
  --exceptions FILE  JSON policy for --detect or --analyze (opt-in)
  --rules            Show rule catalog and MITRE ATT&CK references
  --once             Print one snapshot and exit
  --samples N        Stop after N snapshots, including the baseline
  --interval-ms N    Sampling period in ms, 50..60000 (default 250)
  --pid PID          Match the numeric PID, including unresolved sockets
  --name EXE         Exact image name (ASCII case-insensitive), verified owners only
  --changes-only     Suppress individual baseline rows
  --etw              Add live TCP, UDP and DNS Client events (supports --pid)
  --capture IPv4     Windows IP capture on a local interface (Administrator)
  --seconds N        1..300 seconds (capture default 10, timeline until Ctrl+C)
  --read FILE        Read PCAPNG or PCAP, use - for a binary stream on stdin
  --out FILE         New PCAPNG for packets or new JSONL for timeline/replay
  --port N           Only decode/save TCP or UDP packets matching this port
  --peer IP          Only display/save packets with this source or destination
  --dns-port N       Also parse DNS on this TCP/UDP port (default 53, 5353)
  --json             JSON Lines to stdout instead of text
  -h, --help         Show this help in English
  --help-zh-HK       Show help in Traditional Chinese (Hong Kong)
  -V, --version      Print version

Ctrl+C stops monitoring. Times are UTC observations. Short activity can be missed.
TCP peers have no inferred direction. UDP shows local bindings only.";

#[derive(Debug)]
struct Options {
    period: Duration,
    samples: Option<u64>,
    pid: Option<u32>,
    name: Option<String>,
    json: bool,
    changes_only: bool,
    etw: bool,
    tree: bool,
    timeline: bool,
    all: bool,
    detect: bool,
    analyze: Option<String>,
    exceptions: Option<String>,
    rules: bool,
    packets: capture::Config,
}

fn parse(args: impl Iterator<Item = String>) -> Result<Option<Options>, String> {
    let mut opt = Options {
        period: Duration::from_millis(250),
        samples: None,
        pid: None,
        name: None,
        json: false,
        changes_only: false,
        etw: false,
        tree: false,
        timeline: false,
        all: false,
        detect: false,
        analyze: None,
        exceptions: None,
        rules: false,
        packets: capture::Config::default(),
    };
    let mut args = args;
    let mut seen = std::collections::HashSet::new();
    while let Some(flag) = args.next() {
        if !seen.insert(flag.clone()) {
            return Err(format!("duplicate option: {flag}"));
        }
        let mut value = || {
            args.next()
                .filter(|s| !s.is_empty() && !s.starts_with('-'))
                .ok_or_else(|| format!("missing value for {flag}"))
        };
        match flag.as_str() {
            "--help-zh-HK" => {
                print!("{}", include_str!("help.zh-HK.txt"));
                return Ok(None);
            }
            "-h" | "--help" => {
                println!("{HELP}");
                return Ok(None);
            }
            "-V" | "--version" => {
                println!("sentineltrace {}", env!("CARGO_PKG_VERSION"));
                return Ok(None);
            }
            "--json" => opt.json = true,
            "--etw" => opt.etw = true,
            "--detect" => opt.detect = true,
            "--analyze" => opt.analyze = Some(value()?),
            "--rules" => opt.rules = true,
            "--exceptions" => opt.exceptions = Some(value()?),
            "--tree" => opt.tree = true,
            "--timeline" => opt.timeline = true,
            "--all" => opt.all = true,
            "--capture" => {
                opt.packets.ip = Some(
                    value()?
                        .parse()
                        .map_err(|_| "expected local IPv4 address")?,
                )
            }
            "--read" => {
                opt.packets.read = Some(
                    args.next()
                        .filter(|s| s == "-" || (!s.is_empty() && !s.starts_with('-')))
                        .ok_or("expected capture path or -")?,
                )
            }
            "--out" => opt.packets.out = Some(value()?),
            "--peer" => opt.packets.peer = Some(value()?.parse().map_err(|_| "expected peer IP")?),
            "--dns-port" => {
                opt.packets.dns_port = Some(value()?.parse().map_err(|_| "expected DNS port")?)
            }
            "--port" => {
                opt.packets.port = Some(value()?.parse().map_err(|_| "expected port number")?)
            }
            "--seconds" => {
                opt.packets.seconds = Some(
                    value()?
                        .parse()
                        .ok()
                        .filter(|n| (1..=300).contains(n))
                        .ok_or("--seconds must be 1..300")?,
                )
            }
            "--changes-only" => opt.changes_only = true,
            "--once" | "--samples" => {
                if opt.samples.is_some() {
                    return Err("use --once or --samples only once".into());
                }
                opt.samples = Some(if flag == "--once" {
                    1
                } else {
                    value()?
                        .parse()
                        .ok()
                        .filter(|n| *n > 0)
                        .ok_or("--samples needs a positive integer")?
                });
            }
            "--interval-ms" => {
                let ms = value()?
                    .parse()
                    .ok()
                    .filter(|n| (50..=60000).contains(n))
                    .ok_or("--interval-ms must be 50..60000")?;
                opt.period = Duration::from_millis(ms);
            }
            "--pid" => opt.pid = Some(value()?.parse().map_err(|_| "invalid PID")?),
            "--name" => opt.name = Some(value()?),
            _ => return Err(format!("unknown option: {flag}")),
        }
    }
    if opt.detect && !opt.timeline {
        return Err(
            "--detect requires --timeline and a scope; use --analyze FILE for replay".into(),
        );
    }
    if opt.exceptions.is_some() && !opt.detect && opt.analyze.is_none() {
        return Err("--exceptions requires --detect or --analyze".into());
    }
    if opt.rules || opt.analyze.is_some() {
        if (opt.rules && (opt.analyze.is_some() || opt.packets.out.is_some()))
            || opt.tree
            || opt.all
            || opt.timeline
            || opt.etw
            || opt.pid.is_some()
            || opt.name.is_some()
            || opt.changes_only
            || opt.samples.is_some()
            || seen.contains("--interval-ms")
            || opt.packets.active()
            || opt.packets.seconds.is_some()
            || opt.packets.port.is_some()
            || opt.packets.peer.is_some()
            || opt.packets.dns_port.is_some()
        {
            return Err("use --rules or --analyze separately from other modes".into());
        }
        return Ok(Some(opt));
    }
    if opt.all && !opt.timeline {
        return Err("--all requires --timeline".into());
    }
    if opt.tree || opt.timeline {
        if (opt.tree && opt.timeline)
            || opt.name.is_some()
            || opt.samples.is_some()
            || opt.changes_only
            || opt.etw
            || opt.packets.active()
            || opt.packets.port.is_some()
            || opt.packets.dns_port.is_some()
            || opt.packets.peer.is_some()
            || seen.contains("--interval-ms")
        {
            return Err("use --tree or --timeline separately from other modes".into());
        }
        if opt.tree && (opt.packets.out.is_some() || opt.packets.seconds.is_some()) {
            return Err("--tree prints a single snapshot to stdout".into());
        }
        if opt.timeline && (opt.all == opt.pid.is_some() || opt.pid == Some(0)) {
            return Err("--timeline needs --pid N (nonzero) or --all".into());
        }
        return Ok(Some(opt));
    }
    if opt.etw && (opt.name.is_some() || opt.samples == Some(1)) {
        return Err("--etw requires continuous monitoring or at least 2 samples; use --pid instead of --name".into());
    }
    opt.packets.validate()?;
    if opt.packets.active()
        && (opt.etw
            || opt.pid.is_some()
            || opt.name.is_some()
            || opt.changes_only
            || opt.samples.is_some()
            || seen.contains("--interval-ms"))
    {
        return Err("packet mode and process/ETW options must be run separately".into());
    }
    Ok(Some(opt))
}

#[derive(Serialize)]
struct Record<'a> {
    observed_unix_ms: u64,
    sample: u64,
    #[serde(flatten)]
    event: Event<'a>,
}

fn safe_name(p: &Process) -> String {
    p.name
        .chars()
        .map(|c| {
            if c.is_control() || matches!(c, '\u{202a}'..='\u{202e}'|'\u{2066}'..='\u{2069}') {
                '�'
            } else {
                c
            }
        })
        .collect()
}

fn text(w: &mut impl Write, record: &Record) -> io::Result<()> {
    use Event::*;
    let t = record.observed_unix_ms;
    write!(
        w,
        "{:02}:{:02}:{:02}.{:03}Z  ",
        t / 3600000 % 24,
        t / 60000 % 60,
        t / 1000 % 60,
        t % 1000
    )?;
    let process = |w: &mut dyn Write, action: &str, p: &Process| {
        writeln!(
            w,
            "{action:<8} {:>6}  {}  parent={}{}",
            p.pid,
            safe_name(p),
            p.parent_pid,
            if p.birth.is_none() {
                "  [birth unknown]"
            } else {
                ""
            }
        )
    };
    let net = |w: &mut dyn Write, action: &str, s: &Socket, prior: String| {
        let ep = s.endpoint;
        let peer = ep
            .remote
            .map(|addr| format!(" <-> {addr}"))
            .unwrap_or_default();
        let count = if s.info.count > 1 {
            format!(" x{}", s.info.count)
        } else {
            String::new()
        };
        writeln!(
            w,
            "{action:<8} {:>6}  {:<22} {:?}  {}{}{}  {}{}{}",
            ep.pid,
            s.owner
                .map(safe_name)
                .unwrap_or_else(|| format!("[{}]", s.owner_status)),
            ep.protocol,
            prior,
            s.info.state,
            count,
            ep.local,
            peer,
            if ep.local.is_ipv6() { "  [v6]" } else { "" }
        )
    };
    match &record.event {
        Baseline {
            processes,
            endpoints,
            unresolved,
        } => writeln!(
            w,
            "BASELINE  {processes} processes | {endpoints} endpoints | {unresolved} unresolved"
        ),
        ProcessPresent { process: p } => process(w, "PROC =", p),
        ProcessSeen { process: p } => process(w, "PROC +", p),
        ProcessGone { process: p } => process(w, "PROC -", p),
        SocketPresent { socket: s } => net(w, "NET =", s, String::new()),
        SocketSeen { socket: s } => net(w, "NET +", s, String::new()),
        SocketGone { socket: s } => net(w, "NET -", s, String::new()),
        SocketChanged {
            socket: s,
            previous,
        } => net(
            w,
            "NET ~",
            s,
            format!("{} x{} -> ", previous.state, previous.count),
        ),
    }
}

fn run(mut collector: impl Collector, opt: Options) -> io::Result<()> {
    #[cfg(windows)]
    let mut trace = if opt.etw {
        Some(sentineltrace::windows::etw::Session::start(opt.pid)?)
    } else {
        None
    };
    let mut prev: Option<Snapshot> = None;
    let mut stdout = io::stdout().lock();
    if !opt.json {
        eprintln!(
            "SentinelTrace | {} ms samples | UTC | = present  + seen  ~ changed  - gone | Ctrl+C stops",
            opt.period.as_millis()
        );
    }
    for sample in 1u64.. {
        let start = Instant::now();
        let mut now = collector.sample()?;
        let observed_unix_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(io::Error::other)?
            .as_millis() as u64;
        now.filter(opt.pid, opt.name.as_deref());
        for event in changes(prev.as_ref(), &now, opt.changes_only) {
            let record = Record {
                observed_unix_ms,
                sample,
                event,
            };
            if opt.json {
                let line = serde_json::to_string(&record)?;
                writeln!(stdout, "{line}")?;
            } else {
                text(&mut stdout, &record)?;
            }
        }
        stdout.flush()?;
        #[cfg(windows)]
        if let Some(session) = &trace {
            session.drain(&mut stdout, opt.json)?;
            if session.stopping() {
                break;
            }
        }
        if opt.samples == Some(sample) {
            break;
        }
        prev = Some(now);
        let elapsed = start.elapsed();
        if elapsed > opt.period && (sample == 1 || sample % 100 == 0) {
            eprintln!(
                "warning: sample {sample} took {} ms; requested period exceeded",
                elapsed.as_millis()
            );
        }
        #[cfg(windows)]
        if let Some(session) = &trace {
            while start.elapsed() < opt.period && !session.stopping() {
                thread::sleep(
                    Duration::from_millis(50).min(opt.period.saturating_sub(start.elapsed())),
                );
                session.drain(&mut stdout, opt.json)?;
            }
            if session.stopping() {
                break;
            }
            continue;
        }
        thread::sleep(opt.period.saturating_sub(elapsed));
    }
    #[cfg(windows)]
    if let Some(session) = &mut trace {
        session.finish(&mut stdout, opt.json)?;
    }
    Ok(())
}

#[cfg(windows)]
fn monitor(options: Options) -> io::Result<()> {
    if options.tree {
        let mut w = io::stdout().lock();
        for node in sentineltrace::windows::process_tree(options.pid)? {
            if options.json {
                writeln!(w, "{}", serde_json::to_string(&node)?)?;
            } else {
                let p = &node.process;
                let uncertain = if p.parent_pid != 0 && node.parent_birth.is_none() {
                    " (parent unverified)"
                } else {
                    ""
                };
                writeln!(
                    w,
                    "{}{} [{}]  parent={}{}",
                    "  ".repeat(node.depth.min(64)),
                    safe_name(p),
                    p.pid,
                    p.parent_pid,
                    uncertain
                )?;
            }
        }
        return Ok(());
    }
    if options.timeline {
        return sentineltrace::windows::etw::run(
            options.pid,
            options.packets.seconds,
            options.packets.out.as_deref(),
            options.json,
            if options.detect {
                Some(sentineltrace::detection::policy::Policy::load(
                    options.exceptions.as_deref(),
                )?)
            } else {
                None
            },
        );
    }
    run(sentineltrace::windows::WindowsCollector::default(), options)
}

#[cfg(not(windows))]
fn monitor(options: Options) -> io::Result<()> {
    struct Unsupported;
    impl Collector for Unsupported {
        fn sample(&mut self) -> io::Result<Snapshot> {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "v1.1 live monitoring supports Windows only",
            ))
        }
    }
    run(Unsupported, options)
}

fn execute(opt: Options) -> io::Result<()> {
    use sentineltrace::detection::{analyze, catalog::RULES, policy::Policy};
    if opt.rules {
        let mut w = io::stdout().lock();
        for r in RULES {
            if opt.json {
                writeln!(w, "{}", serde_json::to_string(&r)?)?;
            } else {
                writeln!(
                    w,
                    "{}  {}  ({}s)  {} {}\n  {}\n  {}\n  {}\n  {}",
                    r.rule_id,
                    r.title,
                    r.window_s,
                    r.technique_id,
                    r.technique,
                    r.condition,
                    r.benign,
                    r.review,
                    r.reference
                )?;
            }
        }
        Ok(())
    } else if let Some(input) = opt.analyze {
        analyze(
            &input,
            opt.packets.out.as_deref(),
            opt.json,
            Policy::load(opt.exceptions.as_deref())?,
        )
    } else if opt.packets.active() {
        capture::run(opt.packets, opt.json)
    } else {
        monitor(opt)
    }
}

fn main() -> ExitCode {
    match env::args().nth(1).as_deref() {
        Some("--mcp") => return finish(sentineltrace::mcp::run(env::args().skip(2).collect())),
        Some("--webhook") => {
            return finish(sentineltrace::webhook::command(
                env::args().skip(2).collect(),
            ));
        }
        #[cfg(windows)]
        Some("--portable") if env::args().skip(2).eq(["check"]) => {
            return finish(sentineltrace::portable::show_check());
        }
        Some("--portable") if env::args().len() == 2 => {
            return finish(sentineltrace::portable::show());
        }
        _ => {}
    }
    if matches!(
        env::args().nth(1).as_deref(),
        Some("--inspect" | "--inspect-pid")
    ) {
        return finish(archive::inspect(env::args().skip(1).collect()));
    }
    if env::args().nth(1).as_deref() == Some("--intel") {
        return finish(archive::intel(env::args().skip(2).collect()));
    }
    if env::args().nth(1).as_deref() == Some("--db") {
        return finish(archive::command(env::args().skip(2)));
    }
    let opt = match parse(env::args().skip(1)) {
        Ok(Some(options)) => options,
        Ok(None) => return ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}. See --help.");
            return ExitCode::from(2);
        }
    };
    finish(execute(opt))
}
fn finish(result: io::Result<()>) -> ExitCode {
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("sentineltrace: {e}");
            ExitCode::FAILURE
        }
    }
}
