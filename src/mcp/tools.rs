use super::{Server, view};
use crate::{
    detection::catalog::RULES,
    history::{Filter, Result},
    store::invalid,
};
use serde_json::{Value, json};

fn integer(min: i64, max: i64, desc: &str) -> Value {
    json!({"type":"integer","minimum":min,"maximum":max,"description":desc})
}
fn enumeration(options: &[&str]) -> Value {
    json!({"type":"string","enum":options})
}
fn page(mut args: Value) -> Value {
    args["offset"] = integer(0, 100_000_000, "Skip this many results. Defaults to 0.");
    args["limit"] = integer(1, 50, "Page size. Defaults to 20.");
    args
}
fn tool(name: &str, desc: &str, properties: Value, required: &[&str]) -> Value {
    json!({"name":format!("sentineltrace_{name}"),"description":desc,
        "inputSchema":{"type":"object","properties":properties,"required":required,"additionalProperties":false},
        "outputSchema":{"type":"object","additionalProperties":true},
        "annotations":{"readOnlyHint":true,"destructiveHint":false,"idempotentHint":true,"openWorldHint":false}})
}
pub(super) fn failed(message: &str) -> Value {
    json!({"content":[{"type":"text","text":message}],"isError":true})
}
// A deliberately small schema vocabulary. Validation and discovery use the
// same constraints, including for tools which have no arguments.
pub(super) fn valid(value: &Value, schema: &Value) -> bool {
    match schema["type"].as_str() {
        Some("object") => value.as_object().is_some_and(|args| {
            schema["required"]
                .as_array()
                .unwrap()
                .iter()
                .all(|name| args.contains_key(name.as_str().unwrap()))
                && args.iter().all(|(k, v)| valid(v, &schema["properties"][k]))
        }),
        Some("integer") => value.as_i64().is_some_and(|n| {
            n >= schema["minimum"].as_i64().unwrap() && n <= schema["maximum"].as_i64().unwrap()
        }),
        Some("string") => value.as_str().is_some_and(|s| {
            !s.is_empty()
                && !s.chars().any(char::is_control)
                && s.len() <= schema["maxLength"].as_u64().unwrap_or(512) as usize
                && schema["enum"]
                    .as_array()
                    .is_none_or(|options| options.contains(value))
        }),
        Some("array") => value.as_array().is_some_and(|items| {
            items.len() >= schema["minItems"].as_u64().unwrap() as usize
                && items.len() <= 20
                && items
                    .iter()
                    .enumerate()
                    .all(|(i, v)| valid(v, &schema["items"]) && !items[..i].contains(v))
        }),
        _ => false,
    }
}
fn session() -> Value {
    integer(1, 9_007_199_254_740_991, "Session ID from list_sessions")
}
fn sessions(min: usize) -> Value {
    json!({"type":"array","items":session(),"uniqueItems":true,"minItems":min,"maxItems":20})
}
impl Server {
    pub(super) fn catalog(&self) -> Vec<Value> {
        let rule = enumeration(&RULES.iter().map(|r| r.rule_id).collect::<Vec<_>>());
        let mut filters = page(
            json!({"session":session(),"seq":integer(1,u32::MAX.into(),"Original event number, not an alert position"),
            "category":enumeration(&["process","network","dns","file","registry","alert","packet"]),
            "pid":integer(0,u32::MAX.into(),"Process ID or matched peer PID"),"port":integer(1,65535,"Source or destination network port"),
            "protocol":enumeration(&["TCP","UDP"]),"min_score":integer(0,100,"Minimum alert score, inclusive"),
            "rule":rule,"disposition":enumeration(&["active","suppressed"]),"pairing":enumeration(&["matched","ambiguous","unmatched"]),
            "from_us":integer(0,9_007_199_254_740_991,"Earliest Unix microsecond inclusive"),
            "to_us":integer(0,9_007_199_254_740_991,"Latest Unix microsecond inclusive")}),
        );
        if self.details {
            filters["q"] = json!({"type":"string","minLength":1,"maxLength":512,"description":"Plain text substring, up to 512 UTF-8 bytes"});
        }
        let mut tools = vec![
            tool(
                "list_sessions",
                "Page through accessible recordings, newest ID first. Includes event and active alert counts, peak score, coverage limitations and whether an assessment is available. Check details_enabled before requesting text.",
                page(json!({})),
                &[],
            ),
            tool(
                "search_events",
                "Filter archive index rows in descending time order. For alerts use category=alert and pass sid and pos to alert_evidence. For packet links inspect peer_sid, peer_seq and peer_pid. Timestamps are Unix microseconds.",
                filters,
                &[],
            ),
            tool(
                "alert_evidence",
                "Verify a recording and return the original trigger and actor events referenced by an alert. Use the alert row's sid as session and pos as pos, not its sequence.",
                json!({"session":session(),"pos":integer(0,u32::MAX.into(),"Zero-based archive record position")}),
                &["session", "pos"],
            ),
            tool(
                "inspect_profile",
                "Read one saved image assessment after verifying its evidence. Includes signature status, YARA count and file score. Does not inspect a live file or other sessions.",
                json!({"session":session()}),
                &["session"],
            ),
            tool(
                "list_rules",
                "Read built-in correlation rules, ATT&CK hypotheses, benign explanations and investigation guidance. Optionally select one rule ID.",
                json!({"rule":rule}),
                &[],
            ),
            tool(
                "related",
                "Find recurring indicators across 2 to 20 explicit sessions. Identical reimports count as one source. Values are omitted in metadata mode.",
                page(
                    json!({"sessions":sessions(2),"kind":enumeration(&["dns","image","registry","rule","file","endpoint"])}),
                ),
                &["sessions"],
            ),
        ];
        if self.pack.is_some() {
            tools.push(tool("hunt","Verify selected recordings, then apply the pack chosen by the server owner. Counts are global for the selection. Page through up to 256 hit groups, each with up to six references.",page(json!({"sessions":sessions(1)})),&["sessions"]));
        }
        if self.desktop {
            for item in &mut tools {
                item["inputSchema"]["properties"]["source"] = json!({"type":"string","enum":["desktop","demo"],
                  "description":"Default desktop requires the owner to temporarily share selected archived sessions in the local GUI. Use demo only for explicit example requests. Never substitute examples for real data."});
            }
        }
        tools
    }

    pub(super) fn call(&mut self, name: &str, mut args: Value) -> Result<Value> {
        let sid = args["session"].as_i64();
        let ids: Vec<i64> = args["sessions"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_i64)
            .collect();
        if !self.scopes.is_empty() && sid.iter().chain(&ids).any(|id| !self.scopes.contains(id)) {
            return Err(invalid("Outside selected sessions").into());
        }
        let offset = args["offset"].as_u64().unwrap_or_default() as u32;
        let limit = args["limit"].as_u64().unwrap_or(20) as u32;
        let details = self.details;
        match name {
            "sentineltrace_list_sessions" => {
                let mut v = self.db.scoped_sessions(&self.scopes, offset, limit)?;
                v.as_object_mut()
                    .unwrap()
                    .retain(|k, _| matches!(k.as_str(), "total" | "items" | "offset" | "limit"));
                view::page(
                    &mut v,
                    view::SESSION,
                    if details { &["label"] } else { &[] },
                );
                v["details_enabled"] = details.into();
                v["scope_restricted"] = (!self.scopes.is_empty()).into();
                v["hunt_enabled"] = self.pack.is_some().into();
                Ok(v)
            }
            "sentineltrace_search_events" => {
                args["limit"] = limit.into();
                let f: Filter = serde_json::from_value(args)?;
                let mut v = self.db.scoped_search(&f, &self.scopes)?;
                view::page(
                    &mut v,
                    view::EVENT,
                    if details {
                        &["image", "peer_image", "detail"]
                    } else {
                        &[]
                    },
                );
                Ok(v)
            }
            "sentineltrace_alert_evidence" => {
                let sid = sid.unwrap();
                let pos = args["pos"].as_u64().unwrap() as u32;
                let (alert, records) = self.db.alert_evidence(sid, pos)?;
                Ok(view::alert(sid, pos, &alert, &records, details))
            }
            "sentineltrace_inspect_profile" => Ok(view::profile(
                sid.unwrap(),
                self.db.inspection(sid.unwrap())?,
                details,
            )),
            "sentineltrace_list_rules" => {
                let items = RULES
                    .iter()
                    .filter(|r| args["rule"].is_null() || args["rule"] == r.rule_id)
                    .collect::<Vec<_>>();
                Ok(json!({"items":items,"total":items.len()}))
            }
            "sentineltrace_related" => {
                let mut v = self.db.related(
                    &ids,
                    args["kind"].as_str().unwrap_or_default(),
                    offset,
                    limit,
                )?;
                view::page(
                    &mut v,
                    view::RELATED,
                    if details { &["value"] } else { &[] },
                );
                Ok(v)
            }
            "sentineltrace_hunt" => {
                let pack = self
                    .pack
                    .as_ref()
                    .ok_or_else(|| invalid("No pack loaded"))?;
                let v = self.db.hunt(&ids, pack)?;
                Ok(view::hunt(&v, details, offset, limit))
            }
            _ => Err(invalid("Unknown tool").into()),
        }
    }
}
