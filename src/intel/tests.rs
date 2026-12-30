use super::*;
use crate::{detection::policy::Policy, source, store::Store};
use std::sync::{Arc, Mutex};

fn pack(entries: Vec<Value>) -> Pack {
    Pack::from_json(&json!({"schema":SCHEMA,"indicators":entries}).to_string()).unwrap()
}
fn ioc(kind: &str, value: &str, id: &str) -> Value {
    json!({"id":id,"kind":kind,"value":value,"source":"Lab","confidence":87,"level":"medium"})
}
fn query(name: &str) -> Value {
    json!({"event":"etw_dns_query","category":"dns","sequence":5,"query":name,"qtype":28,"pid":99})
}
fn dns_rule(s: &str) -> String {
    format!(
        "title: DNS\nlogsource: {{category: dns_query, product: windows}}\ndetection:\n{s}\nlevel: low\n"
    )
}

#[test]
fn fixtures_match_specific_events_without_changing_them() {
    let p = Pack::example().unwrap();
    let rule = Pack::from_yaml(include_str!("../../Example-sigma.yml")).unwrap();
    assert_eq!(rule.rules[0].sha256, p.rules[0].sha256);
    for (path, total, events) in [("Example.ndjson", 5, 64), ("Example.pcapng", 45, 39)] {
        let st = Arc::new(Mutex::new(Store::new("file", path.into(), false, 0)));
        source::open(Path::new(path), &st, Policy::default(), None).unwrap();
        st.lock().unwrap().finish(Ok(()));
        let before = st.lock().unwrap().batch(1, 0);
        let data = p.scan_store(&st).unwrap();
        assert_eq!(data["total"], total, "{data}");
        assert_eq!(data["stats"]["events"], events);
        if events == 64 {
            let search = |id: &str| {
                data["groups"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|g| g["id"] == id)
                    .unwrap()
            };
            assert_eq!(search("LAB-FILE")["samples"][0]["seq"], 2);
            assert_eq!(search("LAB-DNS")["samples"][0]["seq"], 62);
            assert_eq!(search(&p.rules[1].id)["samples"][0]["seq"], 58);
        }
        assert_eq!(before, st.lock().unwrap().batch(1, 0));
    }
}
#[test]
fn domain_boundaries_and_expiry_are_explicit() {
    let mut parent = ioc("domain", "EXAMPLE.test.", "root");
    parent["include_subdomains"] = true.into();
    let mut exact = ioc("domain", "a.example.test", "exact");
    exact["expires_unix_s"] = 101.into();
    let mut off = ioc("domain", "test", "off");
    off["enabled"] = false.into();
    off["include_subdomains"] = true.into();
    let p = pack(vec![parent, exact, off]);
    for (now, expected) in [(100, 4), (101, 3)] {
        let mut s = Scan::at(&p, now);
        for name in [
            "example.test",
            "A.example.test.",
            "b.a.example.test",
            "notexample.test",
            "example.test..",
            "example.test.invalid",
        ] {
            s.row(None, &query(name))
        }
        let data = s.result();
        assert_eq!(data["total"], expected);
        assert_eq!(data["disabled"], 1);
        assert_eq!(data["expired"], u64::from(now == 101));
    }
}

#[test]
fn cidr_families_direction_and_no_forged_extra_fields() {
    let mut info = json!({"schema":SCHEMA,"indicators":[ioc("ip","::1","local"),ioc("cidr","2001:0db8::/32","net"),ioc("cidr","0.0.0.0/0","v4")]});
    info["rules"] = json!([{"yaml":"title: Incoming\nlogsource: {category: network_connection}\ndetection:\n  a: {SourceIp|cidr: '2001:db8::/32', DestinationPort: 85, Initiated: false}\n  condition: a"}]);
    let p = Pack::from_json(&info.to_string()).unwrap();
    let mut s = Scan::new(&p);
    let mut row = json!({"sequence":3,"event":"etw_tcp_accept","category":"network","local":"[::1]:85","remote":"[2001:db8::1]:1"});
    s.row(None, &row);
    assert_eq!(s.result()["stats"]["sigma_hits"], 1);
    row["event"] = "socket_seen".into();
    s.row(None, &row);
    row["event"] = "etw_udp_send".into();
    row["remote"] = "[::1]:1".into();
    s.row(None, &row);
    let mut q = query("x");
    q["decoded"] = json!({"source":"[::1]:1"});
    s.row(None, &q);
    assert_eq!(s.result()["total"], 6);
    assert_eq!(s.result()["stats"]["sigma_hits"], 1);
}

#[test]
fn absent_identity_remains_unknown_under_not() {
    let p=Pack::from_yaml(&dns_rule("  wanted:\n    QueryName|contains|all: [EXAM, ple]\n  except:\n    Image|endswith: .exe\n  condition: wanted and not except")).unwrap();
    let mut s = Scan::new(&p);
    let mut row = query("Example.test");
    s.row(None, &row);
    assert_eq!(s.result()["total"], 0);
    assert_eq!(s.result()["stats"]["unknown_evaluations"], 1);
    row["actor"] = json!({"name":"test.EXE"});
    s.row(None, &row);
    row["actor"]["name"] = "test.com".into();
    s.row(None, &row);
    assert_eq!(s.result()["total"], 1)
}

#[test]
fn conditions_lists_wildcards_and_escaping() {
    for (field, patt, value, expected) in [
        ("QueryName", "a*b?", "AbC", 1),
        ("QueryName|cased", "a*b?", "AbC", 0),
        ("QueryName", r"x\*y", "x*y", 1),
        ("QueryName", r"x\*y", "xZZy", 0),
        ("QueryName", r"x\\*y", r"x\ZZy", 1),
        ("QueryName|startswith", "a[.]b", "A[.]bc", 1),
        ("QueryName|endswith", "a[.]b", "xaxb", 0),
        ("QueryName|contains", "試驗", "本機試驗.net", 1),
    ] {
        let rule = dns_rule(&format!(
            "  sel:\n    - {field}: '{patt}'\n    - QueryType: [1, 5]\n  condition: 1 of them"
        ));
        let p = Pack::from_yaml(&rule).unwrap();
        let mut s = Scan::new(&p);
        s.row(None, &query(value));
        assert_eq!(s.result()["total"], expected, "{rule}")
    }
}

#[test]
fn rejects_unsupported_instead_of_broadening() {
    let ok = dns_rule("  s: { QueryName: localhost }\n  condition: s");
    for bad in [
        "CommandLine: abc",
        "QueryName|re: abc",
        "QueryName|all: [x]",
        "QueryName|expand: x",
        "QueryName: null",
        "QueryName: test, QueryName: other",
        "QueryName: &ref foo",
        "QueryName: !!str foo",
        "QueryName: *missing",
        "QueryName: []",
        "QueryName: {}",
        "QueryName|contains|endswith: foo",
        "QueryName: [a, null]",
    ] {
        assert!(
            Pack::from_yaml(&ok.replace("QueryName: localhost", bad)).is_err(),
            "{bad}"
        );
    }
    for bad in [
        ok.replace("windows", "linux"),
        ok.replace("windows", "windows, service: dns"),
        ok.replace("dns_query", "process_creation"),
        ok.replace("low", "urgent"),
        format!("{ok}---\n{ok}"),
        format!("{ok}correlation: {{}}"),
        format!("{ok}level: high"),
        ok.replace("localhost", &("[".repeat(20) + "abc" + &"]".repeat(20))),
    ] {
        assert!(Pack::from_yaml(&bad).is_err(), "{bad}");
    }
    assert!(Pack::from_yaml(&"x".repeat(16385)).is_err());
}
#[test]
fn invalid_indicators_and_duplicate_ids_fail_whole_pack() {
    for (k, v) in [
        ("ip", "127.1"),
        ("cidr", "10.1.1.1/8"),
        ("cidr", "::1/129"),
        ("domain", "*.test"),
        ("domain", "127.0.0.1"),
        ("domain", "https://example.test"),
        ("sha256", "deadbeef"),
        ("image", r"c:\test.exe"),
        ("registry", "*"),
    ] {
        let source = json!({"schema":SCHEMA,"indicators":[ioc(k,v,"X")]});
        assert!(Pack::from_json(&source.to_string()).is_err(), "{source}");
    }
    for entries in [
        vec![ioc("domain", "x.test", "Abc"), ioc("ip", "::1", "abc")],
        vec![ioc("ip", "::1", "a"), ioc("ip", "0::1", "b")],
    ] {
        assert!(
            Pack::from_json(&json!({"schema":SCHEMA,"indicators":entries}).to_string()).is_err()
        );
    }
}

#[test]
fn counts_are_not_limited_by_detail_budget() {
    let p = pack(vec![ioc("domain", "abc.test", "ABC")]);
    let mut s = Scan::new(&p);
    for n in 0..100 {
        s.row(Some(1 + n % 2), &query("abc.test"));
    }
    let v = s.result();
    assert_eq!(v["total"], 100);
    assert_eq!(v["groups"][0]["samples"].as_array().unwrap().len(), 6);
    assert_eq!(v["groups"][0]["sessions"]["2"], 50);
}
#[test]
fn csv_and_json_apply_identical_validation() {
    let p = Pack::from_csv(include_str!("../../Example-ioc.csv")).unwrap();
    assert_eq!(p.doc.indicators.len(), 4);
    let minimal = "id,kind,value,source,confidence,level\nid-1,ip,::1,\"one, two\",60,medium\n";
    let p = Pack::from_csv(minimal).unwrap();
    assert_eq!(p.doc.indicators[0].source, "one, two");
    assert!(p.doc.indicators[0].enabled);
    for bad in [
        minimal.replace("one, two", ""),
        minimal.replace(",60,", ",101,"),
        minimal.replace(",medium", ",medium,true"),
        minimal.replace("id,kind", "ID,kind"),
        minimal.replace("::1", "192.0.2.500"),
        format!("{minimal}b,ip,::1,source,50,high"),
    ] {
        assert!(Pack::from_csv(&bad).is_err(), "{bad}")
    }
}

#[test]
fn basename_boundary_is_exact_and_coverage_is_per_rule() {
    let p = Pack::from_yaml(&dns_rule(
        r"  s: {Image|endswith: '\Python.exe'}
  condition: s",
    ))
    .unwrap();
    let mut s = Scan::new(&p);
    for image in [
        Value::Null,
        json!("python.exe"),
        json!("NotPython.exe"),
        json!(r"C:\A\python.exe"),
    ] {
        let mut v = query("test");
        v["actor"] = json!({"name":image});
        s.row(None, &v);
    }
    assert_eq!(
        s.result()["rule_coverage"],
        json!([{"id":p.rules[0].id,"category":"dns_query","rule_sha256":p.rules[0].sha256,
            "enabled":true,"eligible":4,"unknown":1,"hits":2}])
    );
    assert!(
        Pack::from_yaml(&dns_rule(
            r"  s: {Image: 'C:\Python.exe'}
  condition: s"
        ))
        .is_err()
    );
}

#[test]
fn coverage_distinguishes_disabled_inapplicable_and_negative() {
    let mut doc = Pack::example().unwrap().describe(true)["document"].take();
    doc["rules"][1]["enabled"] = false.into();
    let pack = Pack::from_json(&doc.to_string()).unwrap();
    let mut scan = Scan::new(&pack);
    scan.row(None, &query("negative.test"));
    let result = scan.result();
    assert_eq!(result["total"], 0);
    assert_eq!(result["groups"], json!([]));
    let summary = pack.describe(false);
    let coverage = result["rule_coverage"].as_array().unwrap();
    assert_eq!(coverage.len(), 3);
    for (i, item) in coverage.iter().enumerate() {
        let rule = &summary["rules"][i];
        assert_eq!(item["id"], rule["id"]);
        assert_eq!(item["category"], rule["category"]);
        assert_eq!(item["rule_sha256"], rule["sha256"]);
        assert_eq!(item["enabled"], i != 1);
        assert_eq!(item["eligible"], u64::from(i == 0));
        assert_eq!(item["unknown"], 0);
        assert_eq!(item["hits"], 0);
    }
}

#[test]
fn when_details_are_bounded_highest_priority_survives() {
    let mut all = vec![];
    for i in 0..1000 {
        let mut entry = ioc("domain", &format!("d{i}.test"), &format!("e{i}"));
        if i == 999 {
            entry["level"] = "critical".into()
        }
        all.push(entry);
    }
    let p = pack(all);
    let mut scan = Scan::new(&p);
    for i in 0..1000 {
        scan.row(None, &query(&format!("d{i}.test")))
    }
    let v = scan.result();
    assert_eq!(v["total"], 1000);
    assert_eq!(v["group_count"], 1000);
    assert_eq!(v["groups"].as_array().unwrap().len(), 256);
    assert_eq!(v["groups"][0]["id"], "e999");
}

#[test]
fn unsafe_mixed_pack_never_replaces_valid_state() {
    let original = Pack::example().unwrap();
    let fingerprint = original.sha256.clone();
    assert!(original.merged(Pack::example().unwrap()).is_err());
    assert_eq!(original.sha256, fingerprint);
    assert_eq!(original.doc.indicators.len(), 4);
    assert_eq!(original.rules.len(), 3);
    let mut doc = original.describe(true)["document"].take();
    doc["rules"][2]["yaml"] = "not a mapping".into();
    doc["rules"][2]["enabled"] = false.into();
    assert!(Pack::from_json(&doc.to_string()).is_err());
}
