//! Window-local credentials and a single outstanding job. A manual send
//! consumes the native snapshot that was previewed for this session.
use crate::{
    library::Library,
    store::{Shared, invalid},
};
use sentineltrace::{
    intel::Pack,
    webhook::{Endpoint, Mode, Summary},
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    io,
    sync::{Arc, Mutex},
    thread,
};

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Action {
    Status,
    Configure {
        url: String,
        secret: String,
        mode: Mode,
    },
    Disconnect,
    Test,
    Preview {
        id: u64,
    },
    Send {
        id: u64,
    },
}

#[derive(Default)]
struct State {
    endpoint: Option<(Arc<Endpoint>, Mode)>,
    preview: Option<(u64, Summary)>,
    busy: bool,
    serial: u64,
    receipt: Value,
}
impl State {
    fn snapshot(&self) -> Value {
        let hook=self.endpoint.as_ref().map(|(endpoint,mode)|json!({"origin":endpoint.origin(),"signed":endpoint.signed(),"mode":mode}));
        let preview = self
            .preview
            .as_ref()
            .map(|(id, s)| json!({"id":id,"payload":s.payload()}));
        json!({"type":"integration","endpoint":hook,"preview":preview,"busy":self.busy,"serial":self.serial,"receipt":self.receipt})
    }
    fn done(&mut self, kind: &str, result: io::Result<Value>) {
        self.busy = false;
        self.serial += 1;
        self.receipt = match result {
            Ok(v) => json!({"kind":kind,"ok":true,"result":v}),
            Err(e) => json!({"kind":kind,"ok":false,"message":e.to_string()}),
        };
    }
}
#[derive(Default, Clone)]
pub struct Manager(Arc<Mutex<State>>);
type Work = Box<dyn FnOnce() -> io::Result<Value> + Send>;

impl Manager {
    pub fn busy(&self) -> bool {
        self.0.lock().unwrap().busy
    }
    pub fn clear_preview(&self) {
        self.0.lock().unwrap().preview = None;
    }
    fn work(
        &self,
        action: Action,
        id: u64,
        current: &Shared,
        library: &Library,
    ) -> io::Result<(&'static str, Work)> {
        let mut state = self.0.lock().unwrap();
        let active = || {
            state
                .endpoint
                .as_ref()
                .map(|(ep, _)| ep.clone())
                .ok_or_else(|| {
                    invalid(crate::locale::label(
                        "請先套用接收端設定。",
                        "Apply receiver settings first.",
                    ))
                })
        };
        match action {
            Action::Configure { url, secret, mode } => {
                let endpoint = Endpoint::new(&url, &secret)?;
                state.endpoint = Some((Arc::new(endpoint), mode));
                state.preview = None;
                Ok(("configure", Box::new(|| Ok(Value::Null))))
            }
            Action::Disconnect => {
                state.endpoint = None;
                state.preview = None;
                Ok(("disconnect", Box::new(|| Ok(Value::Null))))
            }
            Action::Preview { id: expected } if expected == id => {
                state.preview = None;
                let rec = current.lock().unwrap().recording()?;
                let pack = library.intel.get();
                let manager = self.clone();
                Ok((
                    "preview",
                    Box::new(move || {
                        let summary = Summary::recording(&rec, pack.as_deref())?;
                        manager.0.lock().unwrap().preview = Some((id, summary));
                        Ok(Value::Null)
                    }),
                ))
            }
            Action::Test => {
                let endpoint = active()?;
                Ok(("test", Box::new(move || endpoint.test())))
            }
            Action::Send { id: expected } if expected == id => {
                let endpoint = active()?;
                let (_, summary) = state
                    .preview
                    .take()
                    .filter(|(sid, _)| *sid == id)
                    .ok_or_else(|| {
                        invalid(crate::locale::label(
                            "請先預覽目前工作階段的摘要。",
                            "Preview the current session summary first.",
                        ))
                    })?;
                Ok(("send", Box::new(move || endpoint.send(&summary))))
            }
            _ => Err(invalid(crate::locale::label(
                "工作階段已變更，請重新預覽。",
                "Session changed. Please preview again.",
            ))),
        }
    }
    pub fn handle(&self, action: Action, id: u64, current: &Shared, library: &Library) -> String {
        if !matches!(action, Action::Status) && !self.busy() {
            match self.work(action, id, current, library) {
                Ok((kind, job)) => {
                    if matches!(kind, "configure" | "disconnect") {
                        self.0.lock().unwrap().done(kind, job());
                    } else {
                        self.0.lock().unwrap().busy = true;
                        let mgr = self.clone();
                        if thread::Builder::new()
                            .name("sentinel-webhook".into())
                            .spawn(move || mgr.run(kind, job))
                            .is_err()
                        {
                            self.0.lock().unwrap().done(
                                kind,
                                Err(invalid(crate::locale::label(
                                    "無法啟動通知工作。",
                                    "Unable to start notification task.",
                                ))),
                            );
                        }
                    }
                }
                Err(e) => self.0.lock().unwrap().done("settings", Err(e)),
            }
        }
        self.0.lock().unwrap().snapshot().to_string()
    }
    fn run(&self, kind: &str, job: Work) {
        let outcome =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(job)).unwrap_or_else(|_| {
                Err(invalid(crate::locale::label(
                    "通知工作意外中止。",
                    "Notification task terminated unexpectedly.",
                )))
            });
        self.0.lock().unwrap().done(kind, outcome);
    }

    // Called before the capture worker marks the store finished. Hold no
    // mutex during a scan, SQLite I/O or a network operation.
    pub fn prepare_live(&self, pack: Option<Arc<Pack>>) -> Option<Automatic> {
        let mut state = self.0.lock().unwrap();
        let (endpoint, mode) = state.endpoint.clone()?;
        if mode == Mode::Off || state.busy {
            return None;
        }
        state.busy = true;
        Some(Automatic {
            manager: self.clone(),
            endpoint,
            mode,
            pack,
        })
    }
}
pub struct Automatic {
    manager: Manager,
    endpoint: Arc<Endpoint>,
    mode: Mode,
    pack: Option<Arc<Pack>>,
}
impl Automatic {
    pub fn finish(self, current: Shared) {
        self.manager.run(
            "auto",
            Box::new(move || {
                let rec = {
                    let st = current.lock().unwrap_or_else(|e| e.into_inner());
                    if !st.is_live() || st.stopped() || !st.can_archive() {
                        return Ok(json!({"skipped":"incomplete"}));
                    }
                    st.recording()?
                };
                let s = Summary::recording(&rec, self.pack.as_deref())?;
                if !s.matches(self.mode) {
                    return Ok(json!({"skipped":"no_matches"}));
                }
                self.endpoint.send(&s)
            }),
        );
    }
}
