use super::*;

#[test]
fn endpoint_policy_and_redaction() {
    for s in [
        "http://localhost/x",
        "http://0.0.0.0",
        "http://127.1",
        "http://2130706433",
        "http://127.0.0.1.evil.invalid",
        "https://u:p@a.example/",
        "https://@a.example/",
        "https://test.invalid:0",
        "https://a/a#frag",
        "ftp://127.0.0.1",
        "file:///a",
        "https:///path",
        "https://a/\r\nb",
        "https://a\\b",
    ] {
        assert!(Endpoint::new(s, "").is_err(), "{s}");
    }
    let e = Endpoint::new("https://a.example/a/TOKEN?t=PRIVATE", "").unwrap();
    assert_eq!(e.origin(), "https://a.example");
    assert!(!e.signed());
    assert!(Endpoint::new("http://[::1]:7000/a", "").is_ok());
    assert!(Endpoint::new("http://127.0.0.1", "short").is_err());
    assert!(Endpoint::new("https://a.example", "whsec_+!").is_err());
}
#[test]
fn signed_bytes_match_external_vector() {
    for key in ["1234567890abcdef", "whsec_MTIzNDU2Nzg5MGFiY2RlZg=="] {
        let e = Endpoint::new("http://127.0.0.1/", key).unwrap();
        assert_eq!(
            e.signature("msg_1", "1700000000", b"{}").unwrap(),
            "v1,AKeh3sWoGfJMDE56gUbOwWDT8M/t4Ez4WzeOOPBJSp0="
        );
    }
}
#[test]
fn projections_are_counts_only_and_coverage_is_conservative() {
    let mut s = Summary::default();
    s.session(false);
    s.row(&json!({"event":"alert","disposition":"suppressed","score":99,"target":"PRIVATE"}));
    s.row(&json!({"event":"packet","category":"packet","sequence":1,"path":"PRIVATE"}));
    s.row(&json!({"event":"timeline_stats","queue_dropped":1}));
    assert!(!s.matches(Mode::Matches));
    s.row(&json!({"event":"alert","rule_id":"PRIVATE","disposition":"active","score":20}));
    s.row(&json!({"event":"alert","rule_id":"ST-001","disposition":"active","score":60}));
    assert!(s.matches(Mode::Matches));
    assert!(!s.matches(Mode::Off));
    assert!(!s.payload().to_string().contains("PRIVATE"));
    assert_eq!(s.payload()["data"]["active_by_rule"], json!({"ST-001":1}));
    assert_eq!(
        (s.active, s.suppressed, s.packets, s.peak_score),
        (2, 1, 1, 60)
    );
    assert!(s.source_limited);
    let mut hits = Summary::default();
    hits.intel(Some(json!({"stats":{"ioc_hits":1}})));
    assert!(hits.matches(Mode::Matches));
}
