use super::{
    app::Request,
    source::{self, Start},
    store::{Lines, Shared, Store},
};
use sentineltrace::detection::policy::Policy;
use serde_json::{Value, json};
use std::{
    io::{ErrorKind, Write},
    sync::{Arc, Mutex},
};

fn store(kind: &'static str) -> Shared {
    Arc::new(Mutex::new(Store::new(kind, "test".into(), false, 0)))
}
fn page(st: &Store, offset: usize) -> Value {
    serde_json::from_str(&st.batch(7, offset)).unwrap()
}

#[test]
fn demo_replay_recomputes_evidence_and_exceptions() {
    let s = store("timeline");
    source::demo(&s, Policy::default()).unwrap();
    let mut st = s.lock().unwrap();
    let v = page(&st, 0);
    let rows = v["rows"].as_array().unwrap();
    assert_eq!(v["size"], 70);
    assert_eq!(rows.iter().filter(|x| x["event"] == "alert").count(), 3);
    let alert = rows.iter().position(|x| x["rule_id"] == "ST-007").unwrap();
    let medium = rows.iter().position(|x| x["score"] == 55).unwrap();
    assert!(st.exception(medium, "review", 7).is_err());
    assert!(!st.evidence(alert).unwrap()["complete"].as_bool().unwrap());
    assert!(st.export(None).is_err());
    st.finish(Ok(()));
    assert!(st.evidence(1).is_err());
    let proof = st.evidence(alert).unwrap();
    assert_eq!(proof["complete"], true);
    assert_eq!(proof["summary"]["events"], 64);
    assert_eq!(
        proof["records"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x["sequence"].as_u64().unwrap())
            .collect::<Vec<_>>(),
        [48, 49, 50, 58, 62, 63]
    );
    let first = rows.iter().position(|x| x["score"] == 80).unwrap();
    let full = st.evidence(first).unwrap();
    assert_eq!(full["records"].as_array().unwrap().len(), 33); // includes process identity
    assert!(st.exception(medium, " ", 7).is_err());
    assert!(st.exception(medium, "reason", 0).is_err());
    assert!(st.exception(medium, "x\ny", 1).is_err());
    let policy = st.exception(medium, "Test marker only", 1).unwrap();
    let raw = st.review_input().unwrap();
    let second = store("timeline");
    source::timeline(
        raw.as_slice(),
        &second,
        Policy::parse(&policy.to_string()).unwrap(),
    )
    .unwrap();
    let mut st = second.lock().unwrap();
    st.finish(Ok(()));
    let p = page(&st, 0);
    let active = p["rows"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["event"] == "detection_stats")
        .unwrap();
    assert_eq!(
        (active["active"].as_u64(), active["suppressed"].as_u64()),
        (Some(2), Some(1))
    );
    assert_eq!(p["rows"][medium]["disposition"], "suppressed");
    assert_eq!(p["rows"][first]["disposition"], "active");
    assert!(st.exception(medium, "again", 7).is_err());
}

#[test]
fn ipc_rejects_unknown_paths_unbounded_or_mixed_scope() {
    for value in [
        json!({"mode":"basic","seconds":0,"pid":42}),
        json!({"mode":"basic","seconds":301,"pid":42}),
        json!({"mode":"basic","seconds":1}),
        json!({"mode":"timeline","seconds":1,"all":true}),
        json!({"mode":"timeline","seconds":1,"pid":0}),
        json!({"mode":"timeline","seconds":1,"pid":3,"birth":"seq:0"}),
        json!({"mode":"timeline","seconds":1,"pid":3,"birth":"-5"}),
        json!({"mode":"packet","seconds":8,"port":80}),
        json!({"mode":"packet","seconds":8,"ip":"127.0.0.1","pid":7}),
        json!({"mode":"packet","seconds":8,"ip":"0.0.0.0"}),
        json!({"mode":"packet","seconds":8,"ip":"127.0.0.1","port":0}),
        json!({"mode":"packet","seconds":8,"ip":"127.0.0.1","peer":"255.255.255.255"}),
        json!({"mode":"basic","seconds":8,"pid":7,"port":123}),
        json!({"mode":"basic","seconds":8,"pid":7,"all":true}),
    ] {
        assert!(
            serde_json::from_value::<Start>(value)
                .unwrap()
                .validate()
                .is_err()
        )
    }
    for value in [
        json!({"mode":"basic","seconds":1,"all":true}),
        json!({"mode":"timeline","seconds":300,"pid":5,"birth":"seq:43"}),
        json!({"mode":"packet","seconds":15,"ip":"127.0.0.1","port":53,"peer":"127.0.0.1"}),
    ] {
        serde_json::from_value::<Start>(value)
            .unwrap()
            .validate()
            .unwrap()
    }
    assert!(serde_json::from_value::<Request>(json!({"op":"open","path":"other.jsonl"})).is_err());
    for task in [
        json!({"kind":"archive","id":1,"host":"lab","path":"other.sqlite3"}),
        json!({"kind":"search","filter":{"sql":"unused"}}),
        json!({"kind":"inspect","path":"file.exe","expected":""}),
        json!({"kind":"inspect","target":{"pid":7,"birth":"seq:1","image":"file.exe"},"expected":""}),
        json!({"kind":"yara","clear":false,"path":"policy.yar"}),
        json!({"kind":"baseline","sid":1,"enable":true,"assessment":{}}),
        json!({"kind":"report","spec":{"sessions":[1],"format":"html","out":"other.html"}}),
    ] {
        assert!(serde_json::from_value::<Request>(json!({"op":"history","task":task})).is_err());
    }
    assert!(
        serde_json::from_value::<Request>(
            json!({"op":"start","config":{"mode":"basic","seconds":1,"pid":3,"command":"unused"}})
        )
        .is_err()
    );
    assert!(
        serde_json::from_value::<Request>(json!({"op":"save","id":1,"path":"other.jsonl"}))
            .is_err()
    );
}

#[test]
fn bounded_batches_do_not_overwrite_earlier_records() {
    let shared = store("basic");
    let mut st = shared.lock().unwrap();
    let data = json!({"event":"test"});
    for _ in 0..50_000 {
        st.row(&data).unwrap()
    }
    let result = st.row(&data);
    assert!(result.is_err());
    st.finish(result);
    let first = page(&st, 0);
    assert_eq!(first["size"], 50000);
    assert_eq!(first["state"], "error");
    assert_eq!(first["rows"].as_array().unwrap().len(), 512);
    assert_eq!(page(&st, 49999)["rows"], json!([data]));
    assert_eq!(page(&st, 50000)["rows"], json!([]));
    assert_eq!(page(&st, usize::MAX)["offset"], 0);
    assert!(st.review_input().is_none());
    assert!(st.export(Some(vec![0])).is_err());
    assert_eq!(st.export(None).unwrap().label, "partial.jsonl");
}

#[test]
fn export_never_replaces_a_preexisting_file() {
    let shared = store("timeline");
    source::demo(&shared, Policy::default()).unwrap();
    let mut st = shared.lock().unwrap();
    st.finish(Ok(()));
    let path = std::env::temp_dir().join(format!("st-desktop-test-{}.jsonl", std::process::id()));
    let mut existing = std::fs::File::create_new(&path).unwrap();
    existing.write_all(b"original").unwrap();
    drop(existing);
    let result = st.export(None).unwrap().save(&path);
    let data = std::fs::read(&path).unwrap();
    std::fs::remove_file(path).unwrap();
    assert_eq!(result.unwrap_err().kind(), ErrorKind::AlreadyExists);
    assert_eq!(data, b"original");
}

#[test]
fn partial_utf8_large_lines_and_incomplete_recording() {
    let mut rows = Vec::new();
    let mut lines = Lines::new(|v| {
        rows.push(v);
        Ok(())
    });
    for b in "{\"value\":\"測試\"}\n{\"x\":3}\n".as_bytes() {
        lines.write_all(&[*b]).unwrap()
    }
    lines.complete().unwrap();
    assert_eq!(rows[0]["value"], "測試");
    assert_eq!(rows[1]["x"], 3);
    let mut lines = Lines::new(|_| Ok(()));
    assert!(lines.write_all(&vec![b' '; 1_048_578]).is_err());
    let mut lines = Lines::new(|_| Ok(()));
    lines.write_all(b"{").unwrap();
    assert!(lines.complete().is_err());
    let s = store("timeline");
    let sample = include_str!("../../Example.ndjson");
    let truncated = sample.lines().take(60).collect::<Vec<_>>().join("\n");
    let result = source::timeline(truncated.as_bytes(), &s, Policy::default());
    assert!(result.is_err());
    let mut st = s.lock().unwrap();
    st.finish(result);
    assert_eq!(page(&st, 0)["state"], "error");
    assert!(st.review_input().is_none());
}

#[test]
fn lost_results_keep_the_summary_and_disallow_exceptions() {
    let shared = store("timeline");
    let sample =
        include_str!("../../Example.ndjson").replace("\"events_lost\": 0", "\"events_lost\": 3");
    let result = source::timeline(sample.as_bytes(), &shared, Policy::default());
    assert!(result.is_err());
    let mut st = shared.lock().unwrap();
    st.finish(result);
    let body = page(&st, 0);
    let rows = body["rows"].as_array().unwrap();
    assert_eq!(rows.last().unwrap()["events_lost"], 3);
    let index = rows.iter().position(|v| v["event"] == "alert").unwrap();
    assert_eq!(
        st.evidence(index).unwrap()["detection"]["source_loss"],
        true
    );
    assert!(st.exception(index, "review", 7).is_err());
}

#[test]
fn selection_cannot_alias_reorder_or_duplicate_packets() {
    let mut st = Store::new("packet", "test".into(), false, 0);
    for n in 0..3 {
        st.packet(
            sentineltrace::pcap::Frame {
                us: 7,
                link: 101,
                original: 10,
                data: &[n; 10],
            },
            None,
        )
        .unwrap();
    }
    st.finish(Ok(()));
    assert!(st.export(Some(vec![0, 2])).is_ok());
    for bad in [vec![], vec![2, 0], vec![1, 1], vec![3]] {
        assert!(st.export(Some(bad)).is_err())
    }
    assert_eq!(st.bytes(1, 2).unwrap()["data"], json!(vec![1; 8]));
}
