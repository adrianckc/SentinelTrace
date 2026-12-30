use super::*;
use crate::store::{Shared, Store};
use std::sync::{Arc, Mutex};

const TS: i64 = 1_798_509_600_000_000;
const DNS: &str = "198.51.100.53:53";
const UDP: &str = "192.0.2.10:52010";
const TCP: &str = "192.0.2.10:51010";

fn empty() -> Shared {
    Arc::new(Mutex::new(Store::new("timeline", "lab".into(), false, 0)))
}
fn packets() -> Recording {
    let mut st = Store::new("packet", "sample.pcapng".into(), false, 0);
    crate::pcap::read(include_bytes!("../../Example.pcapng").as_slice(), |p| {
        st.packet(p, None)
    })
    .unwrap();
    st.finish(Ok(()));
    st.recording().unwrap()
}
fn basic(events: Vec<Value>, until: Option<i64>) -> Recording {
    let mut st = Store::new("basic", "lab".into(), false, 0);
    let pid = 17;
    let actor = json!({"pid":pid,"parent_pid":0,"name":"sample-client.exe","birth":"seq:9"});
    st.row(&json!({"event":"basic_start","pid":pid,"birth":"seq:9","event_unix_us":TS,"network_etw":true})).unwrap();
    st.row(&json!({"event":"process_present","pid":pid,"actor":actor,"category":"process","sequence":1,"event_unix_us":TS})).unwrap();
    let n = events.len() + 1;
    for (i, mut row) in events.into_iter().enumerate() {
        row["category"] = "network".into();
        row["sequence"] = (i + 2).into();
        row["pid"] = pid.into();
        st.row(&row).unwrap();
    }
    st.row(
        &json!({"event":"basic_stats","events":n,"verified_until_us":until,"samples":2,
        "network_etw":{"queue_dropped":0,"events_lost":0,"buffers_lost":0}}),
    )
    .unwrap();
    st.finish(Ok(()));
    st.recording().unwrap()
}
fn flow(event: &str, local: &str, remote: &str, at: i64) -> Value {
    json!({"event":event,"local":local,"remote":remote,"status":0,"event_unix_us":at})
}
fn pair(events: Vec<Value>, until: Option<i64>) -> Vec<Value> {
    let mut db = Database::memory().unwrap();
    db.save(&[basic(events, until), packets()], "A").unwrap();
    db.links(2, 0).unwrap()["items"].as_array().unwrap().clone()
}

#[test]
fn packet_first_and_timeline_first_produce_identical_candidates() {
    let st = empty();
    source::timeline(
        include_bytes!("../../Example.network.ndjson").as_slice(),
        &st,
        Policy::default(),
    )
    .unwrap();
    let mut st = st.lock().unwrap();
    st.finish(Ok(()));
    let timeline = st.recording().unwrap();
    for order in [true, false] {
        let mut db = Database::memory().unwrap();
        let (a, b, packet_id) = if order {
            (packets(), timeline.clone(), 1)
        } else {
            (timeline.clone(), packets(), 2)
        };
        db.save(&[a], "test").unwrap();
        db.save(&[b], "test").unwrap();
        let links = db.links(packet_id, 0).unwrap();
        assert_eq!(links["matched"], 39);
        assert_eq!(links["ambiguous"], 0);
        for link in links["items"].as_array().unwrap() {
            assert_eq!(link["pid"], 3200);
            assert_eq!(link["method"], "timeline_etw");
            assert_eq!(link["peer_sid"], 3 - packet_id);
        }
        assert_eq!(db.verify().unwrap()["sessions_verified"], 2)
    }
}
#[test]
fn missing_scope_or_identity_does_not_assign_a_pid() {
    let mut db = Database::memory().unwrap();
    let event = flow("etw_tcp_connect", TCP, DNS, TS + 23_000);
    db.save(
        &[packets(), basic(vec![event.clone()], Some(TS + 123_000))],
        "",
    )
    .unwrap();
    assert_eq!(db.links(1, 0).unwrap()["items"][2]["reason"], "no_host");
    for until in [None, Some(TS + 22_999), Some(TS + 1_000_000_000)] {
        let l = pair(vec![event.clone()], until);
        assert_eq!(l[2]["reason"], "identity_unverified");
        assert_eq!(l[2]["pid"], Value::Null);
    }
}
#[test]
fn timestamps_are_inclusive_and_udp_direction_is_required() {
    let good = flow("etw_udp_send", UDP, DNS, TS + 7_500 + 250_000);
    let until = Some(TS + 3_000_000);
    let result = pair(vec![good.clone()], until);
    assert_eq!(result[0]["state"], "matched");
    assert_eq!(result[0]["delta_us"], 250_000);
    assert_eq!(result[0]["method"], "bracketed_etw");
    assert_eq!(result[1]["state"], "unmatched");
    let late = flow("etw_udp_send", UDP, DNS, TS + 7_501 + 250_000);
    assert_eq!(pair(vec![late], until)[0]["state"], "unmatched");
    let tcp = flow("etw_tcp_connect", TCP, DNS, TS + 22_500 + 2_000_000);
    let result = pair(vec![tcp], until);
    assert_eq!(result[2]["state"], "matched");
    assert_eq!(result[3]["state"], "matched");
    assert!(
        pair(
            vec![flow("etw_tcp_connect", TCP, DNS, TS + 22_501 + 2_000_000)],
            until
        )[2]["pid"]
            .is_null()
    )
}
#[test]
fn rejects_failed_connections_wildcards_protocol_and_single_endpoint_matches() {
    let until = Some(TS + 400_000);
    let mut failed = flow("etw_tcp_connect", TCP, DNS, TS + 23_000);
    failed["status"] = 5.into();
    let events = vec![
        failed,
        flow("etw_tcp_disconnect", TCP, DNS, TS + 23_000),
        flow("etw_udp_send", TCP, DNS, TS + 23_000),
        flow("etw_tcp_connect", "0.0.0.0:51010", DNS, TS + 23_000),
        flow("etw_tcp_connect", "192.0.2.10:51009", DNS, TS + 23_000),
        flow("etw_tcp_connect", TCP, "198.51.100.54:53", TS + 23_000),
    ];
    assert!(
        pair(events, until)
            .iter()
            .all(|p| p["state"] == "unmatched" && p["pid"].is_null())
    )
}
#[test]
fn verified_socket_snapshot_needs_established_state_both_endpoints_and_a_short_window() {
    let mut v = flow("socket_present", TCP, DNS, TS + 22_500 + 500_000);
    v["protocol"] = "TCP".into();
    v["state"] = "ESTABLISHED".into();
    v["owner_status"] = "matched".into();
    v["owner_birth"] = "seq:9".into();
    v["actor"] = json!({"pid":17,"birth":"seq:9","name":"app.exe"});
    let links = pair(vec![v.clone()], None);
    assert_eq!(links[2]["method"], "snapshot");
    for (field, x) in [
        ("owner_birth", json!("seq:8")),
        ("event_unix_us", json!(TS + 522_501)),
        ("state", json!("TIME_WAIT")),
        ("event", json!("socket_gone")),
        ("remote", Value::Null),
    ] {
        let mut wrong = v.clone();
        wrong[field] = x;
        assert_eq!(pair(vec![wrong], None)[2]["state"], "unmatched")
    }
}
#[test]
fn overflow_never_becomes_a_unique_candidate() {
    let rows = vec![flow("etw_udp_send", UDP, DNS, TS + 8_000); 129];
    let p = pair(rows, Some(TS + 1_000_000));
    assert_eq!(p[0]["state"], "ambiguous");
    assert_eq!(p[0]["reason"], "too_many");
    assert!(p[0]["pid"].is_null())
}
#[test]
fn a_bad_second_recording_rolls_back_the_first_and_its_indexes() {
    let mut db = Database::memory().unwrap();
    let mut bad = basic(vec![flow("etw_udp_send", UDP, DNS, TS + 7_500)], None);
    bad.records[2].json = r#"{"event":"etw_udp_send","sequence":555,"event_unix_us":123}"#.into();
    assert!(db.save(&[packets(), bad], "A").is_err());
    for name in ["sessions", "records", "events", "indicators", "pairings"] {
        let count: i64 = db
            .db
            .query_row(&format!("SELECT count(*) FROM {name}"), [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 0)
    }
    assert_eq!(db.save(&[packets()], "A").unwrap()["saved"][0]["id"], 1)
}
#[test]
fn a_corrupt_last_frame_exposes_no_bytes_on_restore() {
    let mut db = Database::memory().unwrap();
    db.save(&[packets()], "A").unwrap();
    db.db
        .execute("UPDATE records SET frame=x'01' WHERE pos=38", [])
        .unwrap();
    let target = empty();
    assert!(db.restore(1, &target, Policy::default()).is_err());
    assert!(target.lock().unwrap().bytes(0, 0).is_err());
    assert!(db.verify().is_err())
}
#[test]
fn duplicates_and_scope_filters_are_independent_of_filenames() {
    let mut db = Database::memory().unwrap();
    let mut p = packets();
    db.save(&[p.clone()], "A").unwrap();
    p.label = "another.pcapng".into();
    assert_eq!(
        db.save(&[p.clone()], "A").unwrap()["saved"][0]["created"],
        false
    );
    db.save(&[p], "B").unwrap();
    assert_eq!(db.related(&[], "", 0, 75).unwrap()["total"], 0);
    let f = Filter {
        sessions: vec![2],
        port: Some(53),
        protocol: "UDP".into(),
        q: "SENTINEL.TEST".into(),
        ..Default::default()
    };
    let r = db.search(&f).unwrap();
    assert_eq!(r["total"], 6);
    assert!(r["items"].as_array().unwrap().iter().all(|v| v["sid"] == 2));
    assert!(
        db.search(&Filter {
            sessions: vec![2, 2],
            ..Default::default()
        })
        .is_err()
    );
    assert!(db.save(&[packets()], "bad\nlabel").is_err())
}
#[test]
fn packet_must_also_be_inside_the_process_identity_bracket() {
    let rows = pair(
        vec![flow("etw_tcp_connect", TCP, DNS, TS + 22_500)],
        Some(TS + 24_000),
    );
    assert_eq!(rows[2]["state"], "matched");
    assert_eq!(rows[3]["reason"], "outside_lifetime");
    assert!(rows[3]["pid"].is_null());
}
fn reviewed_timeline(start: i64, birth: &str, sha_byte: char) -> Recording {
    use crate::reputation::inspect_file;
    let mut st = Store::new("timeline", "test".into(), true, 6);
    let root = json!({"pid":42,"parent_pid":3,"name":"lab.exe","birth":birth});
    let other = json!({"pid":42,"parent_pid":3,"name":"lab.exe","birth":"seq:900"});
    let child =
        json!({"pid":51,"parent_pid":42,"parent_birth":birth,"name":"child.exe","birth":"seq:77"});
    let mut inspection = inspect_file(Path::new("Example-marker.txt"), None, None).unwrap();
    inspection.process = Some(serde_json::from_value(root.clone()).unwrap());
    inspection.scanned_us = start - 1;
    inspection.sha256 = sha_byte.to_string().repeat(64);
    inspection.signature.state = "unsigned".into();
    inspection.yara.matches.clear();
    st.inspection = Some(inspection);
    st.row(&json!({"event":"timeline_start","root_pid":42,"event_unix_us":start}))
        .unwrap();
    let events = [
        json!({"event":"process_present","category":"process","actor":root}),
        json!({"event":"process_start","category":"process","actor":child}),
        json!({"event":"file_write","category":"file","actor":root,"path":"C:\\Lab\\one.txt"}),
        json!({"event":"registry_set_value","category":"registry","actor":root,"key":"HKCU\\Lab","status":0}),
        json!({"event":"etw_dns_query","category":"dns","actor":root,"query":"One.test."}),
        json!({"event":"etw_tcp_connect","category":"network","actor":root,"status":0,"remote":"127.0.0.1:80"}),
        json!({"event":"etw_udp_send","category":"network","actor":root,"remote":"127.0.0.1:50111"}),
        json!({"event":"file_write","category":"file","actor":other,"path":"C:\\Other\\two.txt"}),
        json!({"event":"file_write","category":"file","actor":child,"path":"C:\\Child\\three.txt"}),
        json!({"event":"etw_dns_query","category":"dns","actor":root,"query":"other.test","late":true}),
    ];
    for (i, mut v) in events.into_iter().enumerate() {
        v["pid"] = v["actor"]["pid"].clone();
        v["sequence"] = (i + 1).into();
        v["event_unix_us"] = (start + i as i64).into();
        st.row(&v).unwrap();
    }
    st.row(&json!({"event":"timeline_stats","events_lost":0,"buffers_lost":0,"queue_dropped":0}))
        .unwrap();
    st.finish(Ok(()));
    let mut r = st.recording().unwrap();
    r.elapsed_ms = 6000;
    r
}
#[test]
fn reviewed_root_features_ignore_children_reused_pid_and_late_events() {
    let r = reviewed_timeline(TS, "seq:9", '1');
    let p =
        behavior::extract(&r, r.inspection.as_ref().unwrap().process.as_ref().unwrap()).unwrap();
    assert!(p.exclusions.is_empty());
    assert_eq!(p.ignored, 3);
    assert_eq!(p.values.len(), 6);
    for key in [
        "child|child.exe",
        "file|c:\\lab",
        "registry|hkcu\\lab",
        "tcp|127.0.0.1 / 80",
        "udp|127.0.0.1 / dynamic",
        "dns|one.test",
    ] {
        assert!(p.values.contains_key(key), "{key}");
    }
}

#[test]
fn history_rejects_bad_attribution_and_imported_inspections_atomically() {
    let mut db = Database::memory().unwrap();
    let mut r = reviewed_timeline(TS, "seq:91", '1');
    for origin in ["import", "sample"] {
        r.origin = origin;
        assert!(db.save(&[r.clone()], "local").is_err());
    }
    r.origin = "live";
    r.inspection
        .as_mut()
        .unwrap()
        .process
        .as_mut()
        .unwrap()
        .birth = Some("seq:100".into());
    assert!(db.save(&[r], "").is_err());
    assert_eq!(db.verify().unwrap()["sessions_verified"], 0);
    assert_eq!(db.profiles(None, false, 0, 10).unwrap()["total"], 0);
}
#[test]
fn enrollment_requires_distinct_earlier_launches_and_same_hash() {
    let mut db = Database::memory().unwrap();
    for (i, start, birth, hash) in [
        (1, 0, 1, '1'),
        (2, 1, 2, '1'),
        (3, 10, 1, '1'),
        (4, 20, 3, '1'),
        (5, 30, 4, '1'),
        (6, 40, 5, '2'),
        (7, 50, 6, '1'),
    ] {
        let rec = reviewed_timeline(TS + start * 1_000_000, &format!("seq:{birth}"), hash);
        let saved = db.save(&[rec], "").unwrap();
        assert_eq!(saved["saved"][0]["id"], i);
        if matches!(i, 1 | 4 | 5) {
            db.baseline(i, true).unwrap();
        }
        if matches!(i, 2 | 3) {
            assert!(db.baseline(i, true).is_err());
        }
    }
    assert_eq!(db.profile(1).unwrap()["behavior"]["samples"], 0);
    let changed = db.profile(6).unwrap();
    assert_eq!(changed["behavior"]["samples"], 0);
    assert_eq!(changed["score"], 15);
    assert_eq!(changed["prior"]["path_changed"], true);
    let control = db.profile(7).unwrap();
    assert_eq!(control["behavior"]["samples"], 3);
    assert_eq!(control["behavior"]["total"], 0);
    assert_eq!(control["behavior"]["state"], "ready");
    db.baseline(4, false).unwrap();
    assert_eq!(db.profile(7).unwrap()["behavior"]["state"], "learning");
    assert_eq!(db.verify().unwrap()["profiles_verified"], 7);
}
#[test]
fn enrollment_rejects_loss_hash_mismatch_and_incomplete_sessions() {
    let mut db = Database::memory().unwrap();
    for n in 0..5 {
        let mut r = reviewed_timeline(TS + n * 10_000_000, &format!("seq:{}", n + 1), 'a');
        match n {
            0=>r.stopped=true,
            1=>r.elapsed_ms=2600,
            2=>r.inspection.as_mut().unwrap().hash_match=Some(false),
            3=>r.inspection.as_mut().unwrap().signature.state="bad_digest".into(),
            _=>r.records.last_mut().unwrap().json=json!({"event":"timeline_stats","queue_dropped":3,"events_lost":0,"buffers_lost":0}).to_string().into(),
        }
        db.save(&[r], "").unwrap();
        assert!(!db.profile(n + 1).unwrap()["can_learn"].as_bool().unwrap());
        assert!(db.baseline(n + 1, true).is_err());
    }
    assert_eq!(db.profiles(None, true, 0, 10).unwrap()["total"], 0);
}

#[cfg(windows)]
#[test]
fn sealed_copy_keeps_reviewed_baselines_packet_bytes_and_history_ids() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("歷史.secure.sqlite3");
    let key = Passphrase::new("only a SQLCipher unit test".into()).unwrap();
    let mut original = Database::memory().unwrap();
    for i in 1..=3 {
        original
            .save(
                &[reviewed_timeline(
                    TS + i * 20_000_000,
                    &format!("seq:{i}"),
                    '1',
                )],
                "",
            )
            .unwrap();
        original.baseline(i, true).unwrap();
    }
    original.save(&[packets()], "lab").unwrap();
    let report = original.encrypted_copy(&path, &key).unwrap();
    assert_eq!(report["sessions_verified"], 4);
    assert_eq!(report["profiles_verified"], 3);
    assert!(Database::open(&path, false).is_err());
    let mut copy = Database::open_keyed(&path, true, Some(&key)).unwrap();
    for id in 1..=3 {
        assert_eq!(original.profile(id).unwrap(), copy.profile(id).unwrap());
    }
    assert_eq!(copy.profiles(None, true, 0, 40).unwrap()["total"], 3);
    let ok = copy.save(&[packets()], "another").unwrap();
    assert_eq!(ok["saved"][0]["id"], 5);
    let journal = path.with_file_name("歷史.secure.sqlite3-journal");
    let tx = copy.db.transaction().unwrap();
    tx.execute("UPDATE sessions SET label='private marker' WHERE id=4", [])
        .unwrap();
    let j = std::fs::read(journal).unwrap();
    assert!(
        !j.is_empty()
            && !j
                .windows(b"sample.pcapng".len())
                .any(|s| s == b"sample.pcapng")
    );
    tx.rollback().unwrap();
    assert_eq!(copy.verify().unwrap()["sessions_verified"], 5);
}
