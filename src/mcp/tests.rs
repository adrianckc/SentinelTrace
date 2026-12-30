use super::*;
fn demo() -> Server {
    Server::open(vec!["--demo".into()]).unwrap()
}
fn request(s: &mut Server, name: &str, args: Value) -> Value {
    s.handle(json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":format!("sentineltrace_{name}"),"arguments":args}})).unwrap()
}
fn call(s: &mut Server, name: &str, args: Value) -> Value {
    let v = request(s, name, args);
    assert_eq!(v["result"]["isError"], false, "{v}");
    let data = &v["result"]["structuredContent"];
    assert_eq!(
        serde_json::from_str::<Value>(v["result"]["content"][0]["text"].as_str().unwrap()).unwrap(),
        *data
    );
    data.clone()
}
#[test]
fn legacy_handshake_and_frame_recovery() {
    let mut s = demo();
    let mut buf = vec![b'x'; MAX_FRAME + 44];
    buf.extend_from_slice(br#"
{
[]
{"jsonrpc":"2.0","id":1,"method":"tools/list"}
{"jsonrpc":"2.0","id":2,"method":"initialize","params":{"protocolVersion":"2025-11-25","clientInfo":{"name":"test","version":"1"},"capabilities":{}}}
{"jsonrpc":"2.0","method":"notifications/initialized"}
{"jsonrpc":"2.0","id":"ready","method":"tools/list"}
{"jsonrpc":"2.0","method":"notifications/cancelled"}
{"jsonrpc":"2.0","id":4,"method":"ping"}
"#);
    let mut out = Vec::new();
    s.serve(buf.as_slice(), &mut out).unwrap();
    let frames = std::str::from_utf8(&out)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str::<Value>(l).unwrap())
        .collect::<Vec<_>>();
    assert_eq!(frames.len(), 7);
    for (f, c) in frames.iter().zip([-32600, -32700, -32600, -32002]) {
        assert_eq!(f["error"]["code"], c);
    }
    assert_eq!(frames[4]["result"]["protocolVersion"], LEGACY[0]);
    assert_eq!(frames[5]["id"], "ready");
    assert_eq!(frames[5]["result"]["tools"].as_array().unwrap().len(), 7);
    assert_eq!(frames[6]["result"], json!({}));
}
#[test]
fn discovery_does_not_grant_legacy_session() {
    let mut s = demo();
    let mut req = json!({"jsonrpc":"2.0","id":1,"method":"server/discover","params":{"_meta":{
        "io.modelcontextprotocol/protocolVersion":MODERN,"io.modelcontextprotocol/clientInfo":{"name":"test","version":"1"},
        "io.modelcontextprotocol/clientCapabilities":{}}}});
    let v = s.handle(req.clone()).unwrap();
    assert_eq!(v["result"]["resultType"], "complete");
    assert_eq!(v["result"]["supportedVersions"][0], MODERN);
    assert_eq!(v["result"]["ttlMs"], 60_000);
    assert_eq!(v["result"]["cacheScope"], "private");
    req["method"] = "tools/list".into();
    let v = s.handle(req.clone()).unwrap();
    assert_eq!(v["result"]["tools"][0]["annotations"]["readOnlyHint"], true);
    assert_eq!(v["result"]["ttlMs"], 60_000);
    assert_eq!(v["result"]["cacheScope"], "private");
    req["params"]["_meta"]["io.modelcontextprotocol/protocolVersion"] = "invalid".into();
    assert_eq!(s.handle(req).unwrap()["error"]["code"], -32022);
    assert_eq!(
        request(&mut s, "list_sessions", json!({}))["error"]["code"],
        -32002
    );
}
#[test]
fn verified_tools_work_and_reject_unadvertised_arguments() {
    let mut s = demo();
    s.phase = Phase::Ready;
    assert_eq!(call(&mut s, "list_sessions", json!({}))["total"], 3);
    let alerts = call(
        &mut s,
        "search_events",
        json!({"session":1,"category":"alert"}),
    );
    assert_eq!(alerts["total"], 3);
    for alert in alerts["items"].as_array().unwrap() {
        let e = call(
            &mut s,
            "alert_evidence",
            json!({"session":1,"pos":alert["pos"]}),
        );
        assert!(
            e["evidence"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r["sequence"] == e["alert"]["trigger_sequence"])
        );
        assert_eq!(e["alert"]["rule_id"], alert["rule"]);
    }
    assert_eq!(
        call(&mut s, "inspect_profile", json!({"session":1}))["available"],
        false
    );
    assert!(
        call(&mut s, "hunt", json!({"sessions":[1,2,3]}))["total_hits"]
            .as_u64()
            .unwrap()
            > 0
    );
    assert_eq!(call(&mut s, "list_rules", json!({}))["total"], 7);
    for args in [
        json!({"session":0}),
        json!({"limit":51}),
        json!({"limit":null}),
        json!({"q":false}),
        json!({"pid":1.2}),
        json!({"db":"path"}),
        json!({"pivot":{}}),
    ] {
        assert_eq!(
            request(&mut s, "search_events", args)["error"]["code"],
            -32602
        );
    }
    assert_eq!(
        request(&mut s, "related", json!({"sessions":[1,1]}))["error"]["code"],
        -32602
    );
    assert_eq!(
        request(&mut s, "send_webhook", json!({}))["error"]["code"],
        -32602
    );
}
#[test]
fn session_scope_applies_before_filtering_joined_peers() {
    let mut s = demo();
    s.phase = Phase::Ready;
    let links = call(
        &mut s,
        "search_events",
        json!({"session":3,"pairing":"matched"}),
    );
    let pid = links["items"][0]["peer_pid"].as_u64().unwrap();
    assert_eq!(links["items"][0]["peer_sid"], 2);
    s.scopes = vec![3];
    s.details = false;
    let page = call(&mut s, "list_sessions", json!({}));
    assert!(page["items"][0].get("label").is_none());
    assert_eq!(page["total"], 1);
    assert_eq!(
        call(&mut s, "search_events", json!({"pid":pid}))["total"],
        0
    );
    assert_eq!(
        call(&mut s, "search_events", json!({"pairing":"matched"}))["total"],
        0
    );
    assert_eq!(
        request(&mut s, "search_events", json!({"q":"private"}))["error"]["code"],
        -32602
    );
    assert_eq!(
        request(&mut s, "hunt", json!({"sessions":[1,3]}))["result"]["isError"],
        true
    );
    assert_eq!(
        request(&mut s, "alert_evidence", json!({"session":1,"pos":1}))["result"]["isError"],
        true
    );
    s.scopes = vec![3, 2];
    assert_eq!(
        call(&mut s, "search_events", json!({"pairing":"matched"}))["total"],
        links["total"]
    );
}
