//! Subcommands are deliberately separate from privileged capture arguments.
use sentineltrace::{
    detection::policy::Policy,
    history::{Database, Filter, Pivot, Report, Result},
    intel::Pack,
    reputation, source,
    store::{Store, invalid},
    vault::Passphrase,
};
use serde_json::Value;
use std::{
    collections::BTreeMap,
    io::{self, Write},
    path::Path,
    sync::{Arc, Mutex},
};

const HELP: &str = "SentinelTrace local history     sentineltrace --db FILE COMMAND [OPTIONS]

  Place --passphrase-stdin immediately after FILE to read a private UTF-8 pipe.
  Alternatively use the process environment SENTINELTRACE_DB_PASSPHRASE.
  init           Create a new SQLCipher archive (Windows, password required)
  encrypt        --out NEW   Verified encrypted copy of an old plaintext database
  snapshot       --out NEW   Verified copy of an encrypted database, same password
  import FILE    Validated JSONL / NDJSON / PCAP / PCAPNG, or --demo
                 [--host LABEL] [--dns-port N] [--exceptions FILE]
  observe PID    Windows basic monitor + image assessment --seconds 1..300
                 [--yara FILE] [--expect-sha256 HEX]
                 [--intel PACK.json|IOC.csv|RULE.yml] [--notify matches|always]
  profiles       List process assessments [--sha256 HEX] [--offset N] [--limit N]
  baselines      List enrolled samples with the same filters as profiles
  profile ID     Review one assessment and compare earlier enrolled behavior
  learn ID       Explicitly enroll a reviewed, eligible local session
  unlearn ID     Remove a sample from the baseline and keep its evidence
  sessions       List saved sessions [--offset N] [--limit N]
  search         [--session ID] [--seq N] [--q TEXT] [--category CLASS]
                 [--pid N] [--protocol TCP|UDP] [--port N] [--rule ST-003]
                 [--min-score N] [--disposition active|suppressed]
                 [--pairing matched|ambiguous|unmatched]
                 [--from-us N] [--to-us N] [--kind KEY --value VALUE]
                 [--offset N] [--limit N]
  related        [--sessions 1,2,...] [--kind dns|image|endpoint|file|registry|rule]
                 [--offset N] [--limit N]
  export ID      --out FILE   New PCAPNG or re-evaluated JSONL
  hunt           --sessions 1,2,... --intel PACK.json|IOC.csv|RULE.yml
  report         --sessions 1,2,... --out FILE.html|FILE.json [--title TEXT] [--notes TEXT] [--language en|zh-HK] [--intel FILE]
  verify         Check database integrity, references and recording digests

Use --host only for recordings from the same host and boot with aligned clocks.
Without a host label, imported packet files have no automatic process matches.
Times are Unix microseconds, inclusive. Results are JSON. Page size 1..200.";

fn number<T: std::str::FromStr>(s: &str) -> Result<T> {
    s.parse().map_err(|_| invalid("invalid number").into())
}
fn ids(s: &str) -> Result<Vec<i64>> {
    s.split(',').map(number).collect()
}
fn run(mut args: Vec<String>) -> Result<Value> {
    if args.len() < 2 {
        return Err(invalid(HELP).into());
    }
    let pipe = args[1] == "--passphrase-stdin";
    if pipe {
        args.remove(1);
        if args.len() < 2 {
            return Err(invalid(HELP).into());
        }
    }
    let resolved = sentineltrace::portable::resolve(&args[0])?;
    let db_path = resolved.as_path();
    let action = args[1].as_str();
    let flags = if matches!(
        action,
        "import" | "export" | "observe" | "profile" | "learn" | "unlearn"
    ) {
        if args.len() < 3 {
            return Err(invalid(HELP).into());
        }
        &args[3..]
    } else {
        &args[2..]
    };
    let mut params = BTreeMap::new();
    for pair in flags.chunks(2) {
        if pair.len() != 2
            || pair[1].is_empty()
            || params.insert(pair[0].as_str(), pair[1].as_str()).is_some()
        {
            return Err(invalid("missing argument or duplicate option").into());
        }
    }
    let supported: &[&str] = match action {
        "import" => &["--dns-port", "--host", "--exceptions"],
        "observe" => &[
            "--seconds",
            "--yara",
            "--expect-sha256",
            "--intel",
            "--notify",
        ],
        "hunt" => &["--sessions", "--intel"],
        "profiles" | "baselines" => &["--sha256", "--offset", "--limit"],
        "profile" | "learn" | "unlearn" => &[],
        "sessions" => &["--limit", "--offset"],
        "search" => &[
            "--session",
            "--seq",
            "--q",
            "--category",
            "--protocol",
            "--pid",
            "--port",
            "--from-us",
            "--to-us",
            "--min-score",
            "--rule",
            "--pairing",
            "--disposition",
            "--limit",
            "--offset",
            "--kind",
            "--value",
        ],
        "related" => &["--sessions", "--kind", "--limit", "--offset"],
        "report" => &[
            "--sessions",
            "--out",
            "--title",
            "--notes",
            "--language",
            "--intel",
        ],
        "export" => &["--out"],
        "verify" | "init" => &[],
        "encrypt" | "snapshot" => &["--out"],
        _ => return Err(invalid(HELP).into()),
    };
    if params.keys().any(|key| !supported.contains(key)) {
        return Err(invalid("unsupported option for this database command").into());
    }
    let get = |key: &str| params.get(key).copied();
    let required = |key: &str| get(key).ok_or_else(|| invalid(&format!("missing {key}")));
    let text = |key: &str| get(key).unwrap_or("").to_owned();
    macro_rules! num {
        ($key:expr) => {
            get($key).map(number).transpose()?
        };
    }
    let pack = get("--intel")
        .map(|s| Pack::load(Path::new(s)))
        .transpose()?;
    let offset = num!("--offset").unwrap_or(0);
    let limit = num!("--limit").unwrap_or(75);
    let password = if pipe {
        Some(Passphrase::from_pipe()?)
    } else {
        Passphrase::from_env()?
    };
    let key = password.as_ref();
    let portable = matches!(args[0].as_str(), "@portable" | "@vault");
    if matches!(action, "init" | "encrypt" | "snapshot") {
        #[cfg(not(windows))]
        return Err(invalid("SQLCipher support requires the Windows build.").into());
        #[cfg(windows)]
        {
            let pass = key.ok_or_else(|| {
                invalid("Supply a password via --passphrase-stdin or SENTINELTRACE_DB_PASSPHRASE.")
            })?;
            if action == "init" {
                if portable {
                    sentineltrace::portable::data(true)?;
                }
                return Database::create_encrypted(db_path, pass);
            }
            let out = required("--out")?;
            let dest = sentineltrace::portable::resolve(out)?;
            let mut input =
                Database::open_keyed(db_path, false, (action == "snapshot").then_some(pass))?;
            if matches!(out, "@portable" | "@vault") {
                sentineltrace::portable::data(true)?;
            }
            return input.encrypted_copy(&dest, pass);
        }
    }
    if action == "import" {
        let port: Option<u16> = num!("--dns-port");
        let policy = Policy::load(get("--exceptions"))?;
        let path = Path::new(&args[2]);
        let demo = args[2] == "--demo";
        if port == Some(0) || demo && (port.is_some() || get("--host").is_some()) {
            return Err(invalid("invalid DNS port or demo options").into());
        }
        let name = if demo {
            "Example.ndjson".into()
        } else {
            path.file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .into_owned()
        };
        let mut st = Store::new(if demo { "timeline" } else { "file" }, name, false, 0);
        st.demo = demo;
        let shared = Arc::new(Mutex::new(st));
        if demo {
            source::demo(&shared, policy)?
        } else {
            source::open(path, &shared, policy, port)?
        }
        let mut st = shared.lock().unwrap();
        st.finish(Ok(()));
        let input = st.recordings()?;
        if portable {
            sentineltrace::portable::data(true)?;
        }
        return Database::open_keyed(db_path, true, key)?.save(&input, &text("--host"));
    }
    if action == "observe" {
        #[cfg(not(windows))]
        return Err(invalid("live monitoring requires Windows").into());
        #[cfg(windows)]
        {
            use sentineltrace::webhook::{Endpoint, Mode};
            let notify = match get("--notify") {
                None => None,
                Some("matches") => Some((Endpoint::from_env()?, Mode::Matches)),
                Some("always") => Some((Endpoint::from_env()?, Mode::Always)),
                _ => return Err(invalid("--notify expects matches or always").into()),
            };
            let pid = number(&args[2])?;
            let seconds = number(required("--seconds")?)?;
            let mut cfg = source::Start {
                mode: source::Mode::Basic,
                seconds,
                pid: Some(pid),
                all: false,
                birth: None,
                ip: None,
                peer: None,
                port: None,
                dns_port: None,
            };
            source::bind(&mut cfg)?;
            let rules = get("--yara")
                .map(|s| reputation::Rules::load(Path::new(s)))
                .transpose()?;
            let a = reputation::inspect_pid(
                pid,
                cfg.birth.as_deref(),
                get("--expect-sha256"),
                rules.as_ref(),
            )?;
            let mut st = Store::new("basic", cfg.description(), true, seconds);
            st.inspection = Some(a);
            let st = Arc::new(Mutex::new(st));
            if portable {
                sentineltrace::portable::data(true)?;
            }
            let mut db = Database::open_keyed(db_path, true, key)?;
            source::basic(cfg, &st)?;
            let mut target = st.lock().unwrap();
            target.finish(Ok(()));
            let saved = db.save(&target.recordings()?, "")?;
            drop(target);
            let sid = saved["saved"][0]["id"]
                .as_i64()
                .ok_or_else(|| invalid("save failed"))?;
            let mut profile = db.profile(sid)?;
            if let Some(pack) = &pack {
                profile["intelligence"] = db.hunt(&[sid], pack)?;
            }
            if let Some((endpoint, mode)) = notify {
                profile["webhook"] = db.notification(sid, pack.as_ref(), &endpoint, mode);
            }
            return Ok(profile);
        }
    }
    if matches!(action, "learn" | "unlearn") {
        if !db_path.try_exists()? {
            return Err(invalid("database not found").into());
        }
        return Database::open_keyed(db_path, true, key)?
            .baseline(number(&args[2])?, action == "learn");
    }
    let mut db = Database::open_keyed(db_path, false, key)?;
    match action {
        "profiles" | "baselines" => {
            db.profiles(get("--sha256"), action == "baselines", offset, limit)
        }
        "profile" => db.profile(number(&args[2])?),
        "sessions" => db.sessions(offset, limit),
        "search" => {
            let pivot = if get("--kind").is_some() || get("--value").is_some() {
                Some(Pivot {
                    kind: required("--kind")?.to_owned(),
                    value: required("--value")?.to_owned(),
                })
            } else {
                None
            };
            db.search(&Filter {
                session: num!("--session"),
                sessions: vec![],
                seq: num!("--seq"),
                q: text("--q"),
                category: text("--category"),
                protocol: text("--protocol"),
                pid: num!("--pid"),
                port: num!("--port"),
                from_us: num!("--from-us"),
                to_us: num!("--to-us"),
                min_score: num!("--min-score"),
                rule: text("--rule"),
                pairing: text("--pairing"),
                disposition: text("--disposition"),
                limit: Some(limit),
                offset,
                pivot,
            })
        }
        "related" => db.related(
            &get("--sessions").map(ids).transpose()?.unwrap_or_default(),
            &text("--kind"),
            offset,
            limit,
        ),
        "verify" => db.verify(),
        "hunt" => db.hunt(
            &ids(required("--sessions")?)?,
            pack.as_ref().ok_or_else(|| invalid("missing --intel"))?,
        ),
        "export" => {
            let id: i64 = number(&args[2])?;
            let path = Path::new(required("--out")?);
            let shared = Arc::new(Mutex::new(Store::new("file", String::new(), false, 0)));
            db.restore(id, &shared, Policy::default())?;
            let mut st = shared.lock().unwrap();
            st.finish(Ok(()));
            let export = st.export(None)?;
            if path
                .extension()
                .and_then(|s| s.to_str())
                .map(str::to_ascii_lowercase)
                != export.label.rsplit_once('.').map(|(_, s)| s.to_string())
            {
                return Err(invalid("expected .pcapng for packets or .jsonl for events").into());
            }
            export.save(path)?;
            Ok(serde_json::json!({"exported":id}))
        }
        "report" => {
            let path = Path::new(required("--out")?);
            db.export_with_intel(
                &Report {
                    language: text("--language"),
                    sessions: ids(required("--sessions")?)?,
                    title: text("--title"),
                    notes: text("--notes"),
                    format: path
                        .extension()
                        .unwrap_or_default()
                        .to_string_lossy()
                        .to_ascii_lowercase(),
                },
                path,
                pack.as_ref(),
            )
        }
        _ => unreachable!(),
    }
}

pub fn command(args: impl Iterator<Item = String>) -> io::Result<()> {
    let args: Vec<String> = args.collect();
    if args == ["--help-zh-HK"] {
        print!("{}", include_str!("history/help.zh-HK.txt"));
        return Ok(());
    }
    if args == ["--help"] || args == ["-h"] {
        println!("{HELP}");
        return Ok(());
    }
    let result = run(args).map_err(io::Error::other)?;
    writeln!(io::stdout().lock(), "{result}")
}
pub fn inspect(args: Vec<String>) -> io::Result<()> {
    let mut flags = BTreeMap::new();
    for pair in args[2.min(args.len())..].chunks(2) {
        if pair.len() != 2
            || !matches!(
                pair[0].as_str(),
                "--expect-sha256" | "--yara" | "--out" | "--intel"
            )
            || pair[1].is_empty()
            || flags.insert(pair[0].as_str(), pair[1].as_str()).is_some()
        {
            return Err(invalid("invalid or duplicate inspection option"));
        }
    }
    let target = args
        .get(1)
        .ok_or_else(|| invalid("specify a file or PID"))?;
    let rules = flags
        .get("--yara")
        .map(|s| reputation::Rules::load(Path::new(s)))
        .transpose()?;
    let pack = flags
        .get("--intel")
        .map(|s| Pack::load(Path::new(s)))
        .transpose()?;
    let expected = flags.get("--expect-sha256").copied();
    let result = if args[0] == "--inspect-pid" {
        reputation::inspect_pid(
            target.parse().map_err(|_| invalid("invalid PID"))?,
            None,
            expected,
            rules.as_ref(),
        )?
    } else {
        reputation::inspect_file(Path::new(target), expected, rules.as_ref())?
    };
    let intel = pack.map(|p| p.inspect(&result));
    let mut result = serde_json::to_value(result)?;
    if let Some(intel) = intel {
        result["intelligence"] = intel
    }
    output(&result, flags.get("--out").copied())
}

fn output(result: &Value, file: Option<&str>) -> io::Result<()> {
    if let Some(file) = file {
        let path = Path::new(file);
        if !path
            .extension()
            .is_some_and(|s| s.eq_ignore_ascii_case("json"))
        {
            return Err(invalid("select a new .json file"));
        }
        let mut out = std::fs::File::create_new(path)?;
        serde_json::to_writer_pretty(&mut out, result)?;
        out.sync_all()?;
    }
    writeln!(io::stdout().lock(), "{}", result)
}

pub fn intel(args: Vec<String>) -> io::Result<()> {
    let help = "--intel PACK.json|IOC.csv|RULE.yml [--scan TRACE.jsonl|CAPTURE.pcapng [--dns-port N]] [--out NEW.json]";
    if args.is_empty() || args[0].is_empty() {
        return Err(invalid(help));
    }
    let mut flags = BTreeMap::new();
    for pair in args[1..].chunks(2) {
        if pair.len() != 2
            || !matches!(pair[0].as_str(), "--scan" | "--out" | "--dns-port")
            || pair[1].is_empty()
            || flags.insert(pair[0].as_str(), pair[1].as_str()).is_some()
        {
            return Err(invalid(help));
        }
    }
    let pack = Pack::load(Path::new(&args[0]))?;
    let data = if let Some(path) = flags.get("--scan") {
        let port = flags
            .get("--dns-port")
            .map(|s| {
                s.parse::<u16>()
                    .ok()
                    .filter(|p| *p > 0)
                    .ok_or_else(|| invalid("invalid DNS port"))
            })
            .transpose()?;
        let st = Arc::new(Mutex::new(Store::new("file", String::new(), false, 0)));
        source::open(Path::new(path), &st, Policy::default(), port)?;
        st.lock().unwrap().finish(Ok(()));
        pack.scan_store(&st)?
    } else if flags.contains_key("--dns-port") {
        return Err(invalid(help));
    } else {
        pack.describe(false)
    };
    output(&data, flags.get("--out").copied())
}
