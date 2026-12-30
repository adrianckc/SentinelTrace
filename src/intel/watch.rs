//! Take short batches of Arc handles. Matching and JSON parsing must not
//! hold the capture mutex. Offline imports are not exposed until validated.
use super::{Pack, Scan};
use crate::store::{Shared, invalid};
use serde_json::{Value, json};
use std::{
    io,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

impl Pack {
    pub fn scan_store(&self, st: &Shared) -> io::Result<Value> {
        let recording = st.lock().unwrap().recording()?;
        let mut scan = Scan::new(self);
        if let Some(a) = recording.inspection.as_ref() {
            scan.assessment(None, a)
        }
        for r in &recording.records {
            scan.row(None, &serde_json::from_str(&r.json)?)
        }
        Ok(scan.result())
    }
}

pub struct Watch {
    pub id: u64,
    pub sha256: String,
    state: Arc<Mutex<Value>>,
    cancel: Arc<AtomicBool>,
}

impl Drop for Watch {
    fn drop(&mut self) {
        self.cancel.store(true, Ordering::Relaxed)
    }
}

impl Watch {
    pub fn start(id: u64, pack: Arc<Pack>, st: Shared) -> io::Result<Self> {
        let state = Arc::new(Mutex::new(json!({"done":false})));
        let cancel = Arc::new(AtomicBool::new(false));
        let watch = Self {
            id,
            sha256: pack.sha256.clone(),
            state: state.clone(),
            cancel: cancel.clone(),
        };
        thread::Builder::new()
            .name("sentinel-intel".into())
            .spawn(move || {
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    run(&pack, st, &state, &cancel)
                }))
                .unwrap_or_else(|_| Err(invalid("情報分析意外中止。")));
                if let Err(e) = result {
                    *state.lock().unwrap_or_else(|e| e.into_inner()) =
                        json!({"done":true,"error":e.to_string()})
                }
            })?;
        Ok(watch)
    }
    pub fn snapshot(&self) -> Value {
        self.state.lock().unwrap().clone()
    }
}

fn run(pack: &Pack, st: Shared, state: &Mutex<Value>, cancel: &AtomicBool) -> io::Result<()> {
    let mut scan = Scan::new(pack);
    let mut offset = 0;
    let mut inspected = false;
    let mut changed = false;
    let mut last = Instant::now();
    while !cancel.load(Ordering::Relaxed) {
        let (rows, a, done, more) = {
            let s = st.lock().unwrap();
            if !s.error.is_empty() {
                return Err(invalid("記錄未完成，已撤回暫時情報結果。"));
            }
            if !s.finished && !s.is_live() {
                drop(s);
                thread::sleep(Duration::from_millis(60));
                continue;
            }
            let end = (offset + 256).min(s.records.len());
            let a = if inspected {
                None
            } else {
                s.inspection.clone()
            };
            (
                s.records[offset..end].to_owned(),
                a,
                s.finished && end == s.records.len(),
                end < s.records.len(),
            )
        };
        if let Some(a) = a {
            scan.assessment(None, &a);
            inspected = true;
            changed = true;
        }
        changed |= !rows.is_empty();
        for r in &rows {
            if cancel.load(Ordering::Relaxed) {
                return Ok(());
            }
            scan.row(None, &serde_json::from_str(&r.json)?);
        }
        offset += rows.len();
        if done || changed && last.elapsed() >= Duration::from_millis(240) {
            let mut result = scan.result();
            result["done"] = done.into();
            *state.lock().unwrap() = result;
            if done {
                return Ok(());
            }
            last = Instant::now();
            changed = false;
        }
        if !more {
            thread::sleep(Duration::from_millis(65))
        }
    }
    Ok(())
}
