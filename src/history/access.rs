//! Read-only projections for local integrations. The caller controls paths
//! and scope at startup. No SQL, file name or endpoint comes from a tool.
use super::*;
use crate::reputation::Assessment;

impl Database {
    pub(crate) fn scoped_sessions(
        &mut self,
        ids: &[i64],
        offset: u32,
        limit: u32,
    ) -> Result<Value> {
        if ids.is_empty() {
            return self.sessions(offset, limit);
        }
        query::ids(ids)?;
        self.deadline()?;
        let tx = self.db.transaction()?;
        let mut rows = Vec::new();
        let mut ordered = ids.to_vec();
        ordered.sort_unstable_by(|a, b| b.cmp(a));
        for id in ordered {
            let mut meta = query::metadata(&tx, id)?;
            meta["inspected"] = review::has(&tx, id)?.into();
            rows.push(meta);
        }
        tx.commit()?;
        let page = rows
            .into_iter()
            .skip(offset as usize)
            .take(limit as usize)
            .collect::<Vec<_>>();
        Ok(json!({"total":ids.len(),"offset":offset,"limit":limit,"items":page}))
    }

    pub(crate) fn scoped_search(&mut self, f: &Filter, ids: &[i64]) -> Result<Value> {
        self.deadline()?;
        let tx = self.db.transaction()?;
        let mut scoped = f.clone();
        scoped.sessions = ids.to_vec();
        let result = query::search(&tx, &scoped, ids)?;
        tx.commit()?;
        Ok(result)
    }

    pub(crate) fn inspection(&mut self, sid: i64) -> Result<Option<Assessment>> {
        self.deadline()?;
        let tx = self.db.transaction()?;
        let m = query::metadata(&tx, sid)?;
        read_rows(&tx, &m, |_, _| Ok(()))?;
        let a = review::has(&tx, sid)?
            .then(|| review::assessment(&tx, sid))
            .transpose()?;
        tx.commit()?;
        Ok(a)
    }

    pub(crate) fn alert_evidence(&mut self, sid: i64, pos: u32) -> Result<(Value, Vec<Value>)> {
        self.deadline()?;
        let tx = self.db.transaction()?;
        let meta = query::metadata(&tx, sid)?;
        let raw: String = tx.query_row(
            "SELECT body FROM records WHERE sid=? AND pos=?",
            params![sid, pos],
            |r| r.get(0),
        )?;
        let alert: Value = serde_json::from_str(&raw)?;
        if alert["event"] != "alert" {
            return Err(invalid("Not an alert").into());
        }
        let mut refs = std::collections::BTreeSet::new();
        for v in alert["evidence_sequences"]
            .as_array()
            .ok_or_else(|| invalid("Missing evidence"))?
            .iter()
            .chain([&alert["actor_sequence"], &alert["trigger_sequence"]])
        {
            refs.insert(
                v.as_u64()
                    .ok_or_else(|| invalid("Missing event sequence"))?,
            );
        }
        if refs.len() > 256 {
            return Err(invalid("Excessive references").into());
        }
        let mut records = Vec::new();
        read_rows(&tx, &meta, |body, _| {
            let v: Value = serde_json::from_str(body)?;
            if v["sequence"].as_u64().is_some_and(|n| refs.remove(&n)) {
                records.push(v);
            }
            Ok(())
        })?;
        if !refs.is_empty() {
            return Err(invalid("Incomplete evidence").into());
        }
        tx.commit()?;
        Ok((alert, records))
    }

    /// Called only after a successful save. Do not retry an observation on a transport error.
    pub fn notification(
        &mut self,
        sid: i64,
        pack: Option<&Pack>,
        endpoint: &crate::webhook::Endpoint,
        mode: crate::webhook::Mode,
    ) -> Value {
        match self.verified_summary(&[sid], pack) {
            Ok(summary) if summary.matches(mode) => endpoint
                .send(&summary)
                .unwrap_or_else(|e| json!({"ok":false,"error":e.to_string()})),
            Ok(_) => json!({"skipped":true,"reason":"no_matches"}),
            Err(_) => json!({"ok":false,"error":"Unable to verify the recording."}),
        }
    }

    pub(crate) fn verified_summary(
        &mut self,
        ids: &[i64],
        pack: Option<&Pack>,
    ) -> Result<crate::webhook::Summary> {
        if ids.is_empty() {
            return Err(invalid("Missing session IDs").into());
        }
        query::ids(ids)?;
        self.deadline()?;
        let tx = self.db.transaction()?;
        let mut summary = crate::webhook::Summary::default();
        let mut scan = pack.map(Scan::new);
        for &id in ids {
            let meta = query::metadata(&tx, id)?;
            summary.session(meta["limited"] == 1);
            read_rows(&tx, &meta, |body, _| {
                let v = serde_json::from_str(body)?;
                summary.row(&v);
                if let Some(s) = scan.as_mut() {
                    s.row(Some(id), &v)
                }
                Ok(())
            })?;
            if let Some(s) = scan.as_mut()
                && review::has(&tx, id)?
            {
                s.assessment(Some(id), &review::assessment(&tx, id)?);
            }
        }
        tx.commit()?;
        summary.intel(scan.as_ref().map(Scan::result));
        Ok(summary)
    }
}
