//! Evidence, not ownership. No IP-only, PID-only, port-only or DNS-name
//! fallback. Only the packet side of an overlapping time range is refreshed.
use super::*;
use std::collections::{BTreeMap, BTreeSet};

const TCP_US: i64 = 2_000_000;
const UDP_US: i64 = 250_000;
const SNAPSHOT_US: i64 = 500_000;
const MAX_CANDIDATES: i64 = 128;

pub(super) fn affected(db: &Connection, id: i64, out: &mut BTreeSet<i64>) -> Result<()> {
    let mut stmt = db.prepare(
        "SELECT p.id FROM sessions p JOIN sessions s ON s.id=?1
         WHERE p.kind='packet' AND (p.id=s.id OR (s.kind!='packet' AND s.scope!=''
          AND p.scope=s.scope AND p.first_us<=s.last_us+?2 AND p.last_us>=s.first_us-?2))",
    )?;
    for row in stmt.query_map(params![id, TCP_US], |r| r.get(0))? {
        out.insert(row?);
    }
    Ok(())
}

#[derive(Debug)]
struct Choice {
    state: &'static str,
    reason: &'static str,
    candidates: usize,
    evidence: Option<(i64, i64, i64)>,
}
impl Choice {
    fn none(reason: &'static str) -> Self {
        Self {
            state: "unmatched",
            reason,
            candidates: 0,
            evidence: None,
        }
    }
}

fn choose(lookup: &mut rusqlite::Statement<'_>, row: &rusqlite::Row<'_>) -> Result<Choice> {
    let ts: i64 = row.get(1)?;
    let proto: String = row.get(2)?;
    let flow: Option<String> = row.get(3)?;
    let source: Option<String> = row.get(4)?;
    let scope: String = row.get(5)?;
    let (Some(flow), Some(source)) = (flow, source) else {
        return Ok(Choice::none("incomplete_flow"));
    };
    if scope.is_empty() {
        return Ok(Choice::none("no_host"));
    }
    if ts <= 0 {
        return Ok(Choice::none("no_time"));
    }
    let window = if proto == "UDP" { UDP_US } else { TCP_US };
    let mut found = lookup.query(params![
        scope,
        flow,
        ts - window,
        ts + window,
        MAX_CANDIDATES + 1
    ])?;
    let mut distinct = BTreeMap::new();
    let (mut seen, mut unknown) = (0, false);
    let mut outside = false;
    while let Some(candidate) = found.next()? {
        seen += 1;
        if seen > MAX_CANDIDATES {
            return Ok(Choice {
                state: "ambiguous",
                reason: "too_many",
                candidates: seen as usize,
                evidence: None,
            });
        }
        let local = candidate.get_ref(0)?.as_str()?;
        let op = candidate.get_ref(1)?.as_str()?;
        let method = candidate.get_ref(2)?.as_str()?;
        let at: i64 = candidate.get(3)?;
        let delta = at - ts;
        if (op == "etw_udp_send" && local != source)
            || (op == "etw_udp_receive" && local == source)
            || (method == "snapshot" && delta.abs() > SNAPSHOT_US)
        {
            continue;
        }
        if method == "unverified" {
            unknown = true;
            continue;
        }
        let lifetime = candidate.get::<_, i64>(9)?..=candidate.get::<_, i64>(10)?;
        if !lifetime.contains(&ts) || !lifetime.contains(&at) {
            outside = true;
            continue;
        }
        let pid: u32 = candidate.get(4)?;
        let birth: String = candidate.get(5)?;
        let image: String = candidate.get(6)?;
        let key = (pid, birth, image.to_lowercase());
        let evidence = (
            method == "snapshot",
            delta.abs(),
            candidate.get::<_, i64>(7)?,
            candidate.get::<_, i64>(8)?,
            delta,
        );
        let best = distinct.entry(key).or_insert(evidence);
        *best = (*best).min(evidence)
    }
    let n = distinct.len();
    if n > 1 || (n == 1 && unknown) {
        return Ok(Choice {
            state: "ambiguous",
            reason: if n > 1 {
                "multiple_identities"
            } else {
                "conflicting_observation"
            },
            candidates: n,
            evidence: None,
        });
    }
    if let Some((_, _, sid, pos, delta)) = distinct.into_values().next() {
        return Ok(Choice {
            state: "matched",
            reason: "exact_flow",
            candidates: 1,
            evidence: Some((sid, pos, delta)),
        });
    }
    Ok(Choice::none(if unknown {
        "identity_unverified"
    } else if outside {
        "outside_lifetime"
    } else {
        "no_observation"
    }))
}

pub(super) fn refresh(db: &Connection, sid: i64) -> Result<()> {
    let mut packets = db.prepare(
        "SELECT e.pos,e.ts,e.proto,e.flow,e.local_ep,s.scope FROM events e
         JOIN sessions s ON s.id=e.sid WHERE e.sid=?1 AND e.category='packet' ORDER BY e.pos",
    )?;
    let mut lookup = db.prepare(
        "SELECT e.local_ep,e.event,e.evidence,e.ts,e.pid,e.birth,e.image,e.sid,e.pos,e.valid_from,e.valid_until
         FROM events e INDEXED BY flows JOIN sessions s ON e.sid=s.id
         WHERE s.scope=?1 AND e.flow=?2 AND e.ts BETWEEN ?3 AND ?4 AND e.evidence IS NOT NULL
         LIMIT ?5",
    )?;
    let mut save=db.prepare(
        "INSERT OR REPLACE INTO pairings(sid,pos,state,reason,peer_sid,peer_pos,delta_us,candidates)
         VALUES(?,?,?,?,?,?,?,?)"
    )?;
    let mut rows = packets.query([sid])?;
    while let Some(r) = rows.next()? {
        let pos: i64 = r.get(0)?;
        let choice = choose(&mut lookup, r)?;
        let peer = choice.evidence;
        save.execute(params![
            sid,
            pos,
            choice.state,
            choice.reason,
            peer.map(|p| p.0),
            peer.map(|p| p.1),
            peer.map(|p| p.2),
            choice.candidates as i64
        ])?;
    }
    Ok(())
}
