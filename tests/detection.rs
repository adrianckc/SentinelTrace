//! Only synthetic event records are fed into the engine. No OS changes or traffic.
use sentineltrace::detection::{Alert, Engine, catalog::RULES, policy::Policy};
use serde_json::{Value, json};
use std::collections::BTreeSet;

const REMOTE: &str = "192.0.2.5:443";
const RUN: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";

fn actor(pid: u32, name: &str) -> Value {
    json!({"name":name,"pid":pid, "parent_pid":0,"parent_birth":null,
        "birth":format!("seq:{pid}"),"depth":0})
}

fn child(name: &str) -> Value {
    json!({"name":name,"pid":20,"parent_pid":10,"parent_birth":"seq:10",
        "birth":"seq:20","depth":1})
}

fn conn(remote: &str) -> Value {
    json!({"remote":remote,"status":0})
}
fn file(path: &str) -> Value {
    json!({"path":path,"bytes":1})
}
fn reg(key: &str) -> Value {
    json!({"key":key,"status":0,"value_name":"Lab"})
}
fn query(label: usize, typ: u32) -> Value {
    json!({"query":format!("0123456789abcdef0123456789abc{label:03}.app.example."),"qtype":typ})
}

struct Feed {
    engine: Engine,
    who: Value,
    us: i64,
    seq: u64,
    alerts: Vec<Alert>,
}
impl Feed {
    fn with(name: &str, policy: Policy) -> Self {
        let mut f = Self {
            engine: Engine::new(policy),
            who: actor(10, name),
            us: 1_730_000_000_000_000,
            seq: 0,
            alerts: vec![],
        };
        f.event("process_present", json!({}));
        f
    }
    fn new(name: &str) -> Self {
        Self::with(name, Policy::default())
    }
    fn event(&mut self, name: &str, fields: Value) {
        self.seq += 1;
        let category = match name.split('_').next().unwrap() {
            "etw" if name.contains("_dns_") => "dns",
            "etw" => "network",
            other => other,
        };
        let mut row = json!({"sequence":self.seq, "category":category,"event":name,
            "actor":self.who,"event_unix_us":self.us, "pid":self.who["pid"], "late":false});
        row.as_object_mut()
            .unwrap()
            .extend(fields.as_object().unwrap().clone());
        let alerts = self.engine.observe(row).unwrap();
        for a in &alerts {
            assert_eq!(a.trigger_sequence, self.seq);
            assert_eq!(a.event_unix_us, self.us);
            assert_eq!(a.score, a.factors.iter().map(|f| f.points).sum::<u8>());
            let refs: BTreeSet<_> = a
                .factors
                .iter()
                .flat_map(|f| &f.sequences)
                .copied()
                .collect();
            assert!(refs.contains(&self.seq) && refs.first() != Some(&0));
            assert_eq!(refs.into_iter().collect::<Vec<_>>(), a.evidence_sequences);
            assert!(
                a.factors
                    .iter()
                    .all(|f| !f.sequences.is_empty() && !f.reason.is_empty())
            );
        }
        self.alerts.extend(alerts);
    }
    fn start(&mut self, who: Value) {
        self.who = who;
        self.event("process_start", json!({}));
    }
    fn connect(&mut self) {
        self.event("etw_tcp_connect", conn(REMOTE));
    }
    fn pair(&mut self, path: &str) {
        self.event("file_write", file(path));
        self.event("file_rename_request", json!({"path":path}));
    }
    fn rules(&self) -> Vec<(&str, u8)> {
        self.alerts
            .iter()
            .map(|a| (a.rule.rule_id, a.score))
            .collect()
    }
    fn stats(&self) -> Value {
        self.engine.report(false)
    }
}

#[test]
fn office_requires_proven_new_child_and_non_loopback_success_within_window() {
    let mut f = Feed::new("WINWORD.EXE");
    f.start(child("Pwsh.exe"));
    f.event("etw_dns_query", json!({"query":"unit.example","qtype":1}));
    for remote in [
        "127.0.0.2:9",
        "[::1]:80",
        "[::ffff:127.0.0.1]:9",
        "0.0.0.0:5",
        "192.0.2.5:0",
        "[ff02::1]:9",
    ] {
        f.event("etw_tcp_connect", conn(remote));
    }
    f.event("etw_tcp_accept", conn(REMOTE));
    f.event("etw_tcp_connect", json!({"remote":REMOTE,"status":5}));
    assert!(f.alerts.is_empty());
    f.us += 90_000_000;
    f.connect();
    f.us += 1;
    f.event("etw_tcp_connect", conn("192.0.2.7:80"));
    assert_eq!(f.rules(), [("ST-001", 80)]);
    assert_eq!(f.alerts[0].severity, "high");
    assert_eq!(f.alerts[0].evidence_sequences, [1, 2, 3, f.seq - 1]);
    for (attr, val) in [
        ("parent_birth", json!("seq:1")),
        ("birth", json!("seq:9")),
        ("name", json!("reader.exe")),
    ] {
        let mut f = Feed::new("Excel.exe");
        let mut c = child("cmd.exe");
        c[attr] = val;
        f.start(c);
        f.connect();
        assert!(f.alerts.is_empty());
    }
    let mut f = Feed::new("Excel.exe");
    f.who = child("cmd.exe");
    f.event("process_present", json!({}));
    f.connect();
    assert!(f.alerts.is_empty());
}

#[test]
fn autorun_only_matches_named_successful_values_and_recognized_roots() {
    let mut f = Feed::new("setup.exe");
    f.event("registry_set_value", reg(RUN));
    f.event("registry_open", reg(RUN));
    f.event(
        "registry_set_value",
        json!({"key":RUN,"status":5,"value_name":"Lab"}),
    );
    f.event(
        "registry_set_value",
        json!({"key":RUN,"status":0,"value_name":""}),
    );
    f.event("registry_set_value", reg(&format!("{RUN}Once")));
    assert!(f.alerts.is_empty());
    f.event("registry_set_value", reg(RUN));
    f.event(
        "registry_set_value",
        json!({"key":RUN,"status":0,"value_name":"lab"}),
    );
    f.connect();
    f.event("file_write", file("C:/Lab/program.exe"));
    f.event("registry_set_value", reg(RUN));
    assert_eq!(f.rules(), [("ST-002", 55), ("ST-002", 90)]);
    assert_eq!(f.stats()["duplicates"], 1);
    assert_eq!(f.alerts.last().unwrap().severity, "critical");
    assert_eq!(f.alerts[1].evidence_sequences, [3, 9, 10, 11]);
    for (key, allowed) in [
        (
            r"\Registry\User\S-1-5-21-1000\Software\Microsoft\Windows\CurrentVersion\RunOnce",
            true,
        ),
        (
            r"\Registry\Machine\SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Run\",
            true,
        ),
        (r"Software\Microsoft\Windows\CurrentVersion\Run", true),
        (r"Software\Acme\Run", false),
        (
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Sub",
            false,
        ),
        (
            r"HKCU\Software\Lab\Software\Microsoft\Windows\CurrentVersion\Run",
            false,
        ),
    ] {
        let mut f = Feed::new("installer.exe");
        f.event("registry_create", reg(key));
        f.us += 120_000_000;
        f.event("registry_set_value", reg(key));
        assert_eq!(!f.alerts.is_empty(), allowed, "{key}");
        f.us += 1;
        f.event("registry_set_value", reg(key));
        assert_eq!(f.stats()["duplicates"], 0);
    }
}

#[test]
fn rewrite_needs_distinct_pairs_in_same_directory_and_escalates() {
    let mut f = Feed::new("Convert.exe");
    for _ in 0..10 {
        f.pair("C:/Lab/repeated.pdf");
    }
    for i in 0..6 {
        f.pair(&format!("C:/Lab/{i}.txt"));
    }
    f.pair("C:/Other/one.csv");
    f.event("file_rename_request", json!({"path":"C:/Lab/one.csv"}));
    f.event("file_write", json!({"path":"C:/Lab/one.csv","bytes":0}));
    f.event("file_rename_request", json!({"path":"C:/Lab/one.csv"}));
    assert!(f.alerts.is_empty());
    f.us += 15_000_000;
    f.pair("c:/lab/one.csv");
    for i in 6..14 {
        f.pair(&format!("C:/Lab/{i}.txt"));
    }
    assert_eq!(f.rules(), [("ST-003", 65), ("ST-003", 90)]);
    assert_eq!(f.alerts[1].evidence_sequences.len(), 32);
    assert_eq!(f.stats()["duplicates"], 7);
    f.us += 1;
    f.pair("C:/Lab/new.docx");
    assert_eq!(f.stats()["duplicates"], 8);
    f.us += 15_000_001;
    f.pair("C:/Lab/newer.docx");
    assert_eq!(f.stats()["duplicates"], 8);
}

#[test]
fn stage_requires_document_reads_before_archive_and_connect() {
    let mut f = Feed::new("backup.exe");
    f.event("file_write", file("C:/Lab/old.zip"));
    for i in 0..6 {
        f.event("file_read", file(&format!("C:/Lab/{}.docx", i % 5)));
    }
    f.event("file_write", file("C:/Lab/next.zip"));
    f.event("file_read", file("C:/Lab/extra.csv"));
    f.connect();
    f.event("file_write", file("C:/Lab/new.7Z"));
    f.event("etw_tcp_connect", conn("[::1]:90"));
    assert!(f.alerts.is_empty());
    f.connect();
    assert_eq!(f.rules(), [("ST-004", 65)]);
    assert_eq!(f.alerts[0].evidence_sequences, [4, 5, 6, 7, 8, 10, 12, 14]);
    assert_eq!(f.alerts[0].target, r"c:\lab\new.7z -> 192.0.2.5:443");
}

#[test]
fn dns_groups_normalized_unique_labels_and_ignores_results_or_invalid_names() {
    let mut f = Feed::new("client.exe");
    for i in 0..9 {
        f.event("etw_dns_query", query(i, 1));
    }
    f.event("etw_dns_result", query(9, 1));
    f.event("etw_dns_query", query(8, 1));
    for q in [
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.app.example",
        "0123456789abcdef0123456789abc009.mail.example",
        "0123456789abcdef0123456789abc009.app.example..",
        "0123456789abcdef0123456789abc09.app.example",
        "-123456789abcdef0123456789abc009.app.example",
    ] {
        f.event("etw_dns_query", json!({"query":q,"qtype":1}));
    }
    assert!(f.alerts.is_empty());
    f.us += 30_000_000;
    f.event(
        "etw_dns_query",
        json!({"query":"0123456789ABCDEF0123456789ABC009.App.Example","qtype":1}),
    );
    f.event("etw_dns_query", query(10, 16));
    f.us += 1;
    f.event("etw_dns_query", query(11, 16));
    assert_eq!(f.rules(), [("ST-005", 50), ("ST-005", 60)]);
    assert_eq!(f.alerts[1].target, "app.example");
    assert_eq!(f.alerts[1].evidence_sequences.len(), 10);
    assert_eq!(f.stats()["duplicates"], 0);
}

#[test]
fn transfer_requires_exact_directory_and_new_write_within_window() {
    let mut f = Feed::new("curl.exe");
    f.event("file_write", file("C:/Downloads/one.exe"));
    f.connect();
    for path in [
        "C:/DownloadsX/one.ps1",
        "C:/Tmp/book.txt",
        "C:/Temp/art.png",
        "C:/Tmp/one.exe.txt",
    ] {
        f.event("file_write", file(path));
    }
    assert!(f.alerts.is_empty());
    f.us += 90_000_000;
    f.event("file_write", file("C:/Temp/one.ps1"));
    f.us += 1;
    f.event("file_write", file("C:/Downloads/two.exe"));
    assert_eq!(f.rules(), [("ST-006", 60)]);
    assert_eq!(f.alerts[0].evidence_sequences, [3, 8]);
    let mut f = Feed::new("random.exe");
    f.connect();
    f.event("file_write", file("C:/Temp/one.exe"));
    assert!(f.alerts.is_empty());
}

#[test]
fn handoff_matches_parent_write_before_spawn_then_child_read_and_local_context() {
    let mut f = Feed::new("runner.exe");
    f.event("file_write", file(r"C:\lab\Example.PY"));
    f.start(child("python.exe"));
    f.who = actor(10, "runner.exe");
    f.event("process_exit", json!({}));
    f.who = child("python.exe");
    f.event("file_read", file("C:/lab/other.py"));
    f.connect();
    f.event("file_read", file("C:/lab/example.py"));
    f.event("etw_dns_query", json!({"query":"localhost","qtype":1}));
    f.event("etw_tcp_connect", conn("127.0.0.1:80"));
    f.event(
        "registry_set_value",
        json!({"key":"Software/Lab","status":5}),
    );
    f.event("etw_tcp_connect", conn("127.0.0.1:80"));
    assert!(f.alerts.is_empty());
    f.event("registry_set_value", reg("Software/Lab"));
    f.event("etw_tcp_connect", conn("127.0.0.1:80"));
    f.connect();
    assert_eq!(f.rules(), [("ST-007", 35), ("ST-007", 65)]);
    assert_eq!(f.alerts[0].severity, "low");
    assert_eq!(f.alerts[0].actor_sequence, 3);
    assert_eq!(f.alerts[0].evidence_sequences, [2, 3, 7, 8, 12, 13]);
}

#[test]
fn handoff_does_not_link_future_writes_unmatched_parents_or_stale_data() {
    for mode in 0..3 {
        let mut f = Feed::new("runner.exe");
        let path = "C:/lab/marker.py";
        if mode != 0 {
            f.event("file_write", file(path));
        }
        let mut c = child("python.exe");
        if mode == 1 {
            c["parent_birth"] = json!("seq:8");
        }
        f.start(c.clone());
        if mode == 0 {
            f.who = actor(10, "runner.exe");
            f.event("file_write", file(path));
            f.who = c;
        }
        f.event("file_read", file(path));
        if mode == 2 {
            f.us += 90_000_001;
        }
        f.connect();
        assert!(f.alerts.is_empty());
    }
}

fn entry() -> Value {
    json!({"id":"lab-1","rule_id":"ST-003","image":"PYTHON.exe",
         "target":r"c:\LAB","max_score":55,"expires_unix_s":4102444800u64,
         "reason":"已核准的測試資料轉換"})
}
fn policy(entries: &[Value]) -> std::io::Result<Policy> {
    Policy::parse(&json!({"version":1,"entries":entries}).to_string())
}

#[test]
fn exceptions_keep_evidence_and_escalations_or_other_targets_break_through() {
    let mut f = Feed::with("python.exe", policy(&[entry()]).unwrap());
    for i in 0..16 {
        f.pair(&format!("C:/Lab/{i}.txt"));
    }
    for i in 0..8 {
        f.pair(&format!("C:/Other/{i}.txt"));
    }
    assert_eq!(f.rules(), [("ST-003", 55), ("ST-003", 80), ("ST-003", 55)]);
    assert_eq!(f.alerts[0].disposition, "suppressed");
    assert_eq!(f.alerts[0].exception.as_ref().unwrap().id, "lab-1");
    assert_eq!(f.alerts[0].evidence_sequences.len(), 16);
    assert_eq!(f.alerts[1].disposition, "active");
    assert!(f.alerts[1].exception.is_none());
    assert_eq!(f.alerts[2].disposition, "active");
    assert_eq!(f.stats()["suppressed"], 1);
    assert_eq!(f.stats()["active"], 2);
    assert_eq!(f.stats()["duplicates"], 7);
    assert_eq!(f.stats()["max_active_score"], 80);
    assert_eq!(f.stats()["exceptions_loaded"], 1);
}

#[test]
fn exception_requires_exact_scope_and_unexpired_wall_time() {
    let p = policy(&[entry()]).unwrap();
    for (rule, image, target, score, clock, allowed) in [
        ("ST-003", "python.exe", r"C:\lab", 55, 4102444799u64, true),
        ("ST-003", "python.exe", r"C:\lab", 55, 4102444800, false),
        ("ST-003", "python.exe", r"C:\lab", 55, 0, false),
        ("ST-003", "python.exe", r"C:\lab", 56, 1, false),
        ("ST-003", "pythonw.exe", r"C:\lab", 55, 1, false),
        ("ST-003", "python.exe", r"C:\lab\other", 55, 1, false),
        ("ST-004", "python.exe", r"C:\lab", 55, 1, false),
    ] {
        assert_eq!(
            p.matching(rule, image, target, score, clock).is_some(),
            allowed
        );
    }
    let mut expired = entry();
    expired["expires_unix_s"] = json!(1);
    let mut f = Feed::with("python.exe", policy(&[expired]).unwrap());
    for i in 0..8 {
        f.pair(&format!("C:/Lab/{i}.txt"));
    }
    assert_eq!(f.alerts[0].disposition, "active");
}

#[test]
fn malformed_or_overbroad_policies_are_rejected() {
    for (k, v) in [
        ("version", json!(1)),
        ("rule_id", json!("ST-000")),
        ("id", json!("id space")),
        ("image", json!("*.exe")),
        ("target", json!("?")),
        ("image", json!("C:/App.exe")),
        ("reason", json!("  ")),
        ("reason", json!("two\nlines")),
        ("reason", json!("t".repeat(513))),
        ("max_score", json!(101)),
        ("max_score", json!(0)),
        ("expires_unix_s", json!(0)),
    ] {
        let mut e = entry();
        e[k] = v;
        assert!(policy(&[e]).is_err(), "{k}");
    }
    let mut e = entry();
    e["image"] = json!("other.exe");
    assert!(policy(&[e, entry()]).is_err());
    let mut e = entry();
    e["image"] = json!("python.exe");
    e["id"] = json!("two");
    assert!(policy(&[e, entry()]).is_err());
    assert!(Policy::parse(r#"{"version":2,"entries":[]}"#).is_err());
    assert!(Policy::parse(r#"{"version":1,"entries":[],"other":true}"#).is_err());
    assert!(policy(&vec![entry(); 1025]).is_err());
}

#[test]
fn pid_reuse_exit_and_unavailable_identities_cannot_inherit_history() {
    let mut f = Feed::new("curl.exe");
    f.connect();
    let old = f.who.clone();
    let mut new = old.clone();
    new["birth"] = json!("seq:22");
    f.start(new.clone());
    f.event("file_write", file("C:/Temp/file.exe"));
    f.who = old;
    f.connect();
    f.who = new;
    f.event("file_write", file("C:/Temp/other.exe"));
    f.connect();
    f.event("process_exit", json!({}));
    f.event("file_write", file("C:/Temp/third.exe"));
    for missing in [Value::Null, json!("seq:0"), json!("invalid")] {
        f.who["birth"] = missing;
        f.event("process_start", json!({}));
        f.connect();
        f.event("file_write", file("C:/Temp/test.exe"));
    }
    assert!(f.alerts.is_empty());
    assert_eq!(f.stats()["identity_skipped"], 11);
    assert_eq!(f.stats()["coverage_limited"], true);
}

#[test]
fn late_partial_oversized_and_lost_records_are_visible_in_coverage() {
    let mut f = Feed::new("curl.exe");
    assert_eq!(f.stats()["coverage_limited"], false);
    assert_eq!(f.engine.report(true)["coverage_limited"], true);
    f.event(
        "etw_tcp_connect",
        json!({"remote":REMOTE,"status":0,"late":true}),
    );
    f.event("file_write", file("C:/Temp/test.exe"));
    f.connect();
    f.event("file_write", json!({"path":null,"bytes":2}));
    f.event("file_read", json!({"path":null,"bytes":0}));
    f.event("registry_set_value", reg(""));
    f.event(
        "file_write",
        file(&format!("C:/Temp/{}.exe", "x".repeat(4096))),
    );
    assert!(f.alerts.is_empty());
    assert_eq!(f.stats()["oversized_skipped"], 1);
    assert_eq!(f.stats()["unresolved_skipped"], 2);
    assert_eq!(f.stats()["late_skipped"], 1);
    assert_eq!(f.stats()["coverage_limited"], true);
}

#[test]
fn cooldown_restarts_after_sixty_seconds_and_cannot_cross_process_instances() {
    let mut f = Feed::new("curl.exe");
    f.connect();
    let path = "C:/Temp/script.py";
    f.event("file_write", file(path));
    f.us += 59_999_999;
    f.event("file_write", file(path));
    f.us += 1;
    f.event("file_write", file(path));
    f.who["birth"] = json!("seq:11");
    f.event("process_start", json!({}));
    f.connect();
    f.event("file_write", file(path));
    assert_eq!(f.alerts.len(), 3);
    assert_eq!(f.stats()["duplicates"], 1);
    assert_ne!(f.alerts[0].alert_id, f.alerts[1].alert_id);
    assert_ne!(
        f.alerts[1].actor.process.birth,
        f.alerts[2].actor.process.birth
    );
}

#[test]
fn bounded_history_reports_eviction_and_prunes_stale_facts() {
    let mut f = Feed::new("curl.exe");
    f.connect();
    for i in 0..512 {
        f.event("file_read", file(&format!("C:/Lab/{i}.txt")));
    }
    f.event("file_write", file("C:/Temp/test.exe"));
    assert!(f.alerts.is_empty());
    assert_eq!(f.stats()["evictions"], 2);
    f.us += 120_000_001;
    f.connect();
    assert_eq!(f.stats()["evictions"], 2);
    assert_eq!(f.stats()["coverage_limited"], true);
}

#[test]
fn rule_catalog_matches_machine_readable_cli_and_canonical_techniques() {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_sentineltrace"))
        .args(["--rules", "--json"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let rows: Vec<Value> = String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .map(|s| serde_json::from_str(s).unwrap())
        .collect();
    assert_eq!(rows.len(), 7);
    let techniques = [
        "T1059",
        "T1547.001",
        "T1486",
        "T1074.001",
        "T1071.004",
        "T1105",
        "T1059",
    ];
    for (i, rule) in RULES.iter().enumerate() {
        assert_eq!(rule.rule_id, format!("ST-{:03}", i + 1));
        assert_eq!(rule.technique_id, techniques[i]);
        assert_eq!(
            rule.reference,
            format!(
                "https://attack.mitre.org/techniques/{}/",
                rule.technique_id.replace('.', "/")
            )
        );
        assert_eq!(rows[i], serde_json::to_value(rule).unwrap());
    }
}
