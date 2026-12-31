#[path = "protection.rs"]
mod protection;

use crate::{
    bridge, integrations, library, observer,
    source::{self, Mode, Start},
    store::{Shared, Store, invalid},
};
use rfd::FileDialog;
use sentineltrace::{
    detection::{catalog::RULES, policy::Policy},
    intel::{Pack, Watch},
    windows,
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    fs::File,
    io::{self, Write},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    thread,
};
use tao::window::Window;

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Request {
    Init,
    Security {
        action: protection::Action,
    },
    McpPack,
    Integration {
        action: integrations::Action,
    },
    Poll {
        id: u64,
        offset: usize,
    },
    Sources,
    Start {
        config: Start,
        pair: Option<observer::Target>,
        #[serde(default)]
        persist: bool,
        #[serde(default)]
        inspect: bool,
    },
    History {
        task: library::Task,
    },
    HistoryPoll,
    IntelPoll {
        id: u64,
        hash: String,
        #[serde(default)]
        reset: bool,
    },
    Restore {
        sid: i64,
    },
    Stop {
        id: u64,
    },
    Demo,
    Clear,
    Open {
        dns_port: Option<u16>,
    },
    Save {
        id: u64,
        selection: Option<Vec<usize>>,
    },
    Hex {
        id: u64,
        index: usize,
        start: usize,
    },
    Evidence {
        id: u64,
        index: usize,
    },
    Exception {
        id: u64,
        index: usize,
        reason: String,
        days: u64,
    },
    Policy {
        remove: bool,
    },
}

fn filename(p: &Path) -> String {
    p.file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .into_owned()
}
fn feedback(s: &str) -> String {
    json!({"type":"info","message":s}).to_string()
}

fn save_json(window: &Window, v: &Value, name: &str) -> io::Result<String> {
    let path = FileDialog::new()
        .set_parent(window)
        .set_title(crate::locale::label("另存新檔", "Save As"))
        .set_file_name(name)
        .add_filter("JSON", &["json"])
        .save_file();
    let Some(path) = path else {
        return Ok(feedback(""));
    };
    let mut out = File::create_new(&path)?;
    writeln!(out, "{}", serde_json::to_string_pretty(v)?)?;
    Ok(feedback(&format!(
        "{} {}",
        crate::locale::label("已儲存", "Saved"),
        filename(&path)
    )))
}

pub struct App {
    id: u64,
    current: Shared,
    policy: Option<(String, String)>,
    library: library::Library,
    job: Option<library::Job>,
    watch: Option<Watch>,
    links: integrations::Manager,
    pub portable: Option<PathBuf>,
    safety: protection::Safety,
}
impl App {
    pub fn new(path: PathBuf, portable: Option<PathBuf>) -> Self {
        let mut empty = Store::new(
            "idle",
            crate::locale::label("未有記錄", "No logs").into(),
            false,
            0,
        );
        empty.finish(Ok(()));
        Self {
            id: 1,
            current: Arc::new(Mutex::new(empty)),
            policy: None,
            safety: protection::Safety::new(portable.as_deref(), &path),
            library: library::Library::new(path),
            job: None,
            watch: None,
            links: integrations::Manager::default(),
            portable,
        }
    }
    pub fn busy(&self) -> bool {
        let collecting = {
            let s = self.current.lock().unwrap();
            !s.finished || s.indexing
        };
        collecting || self.library.busy(&self.job) || self.links.busy() || self.safety.busy()
    }
    pub fn begin_close(&mut self) {
        // Revoke immediately, including while a collector is winding down.
        self.safety.revoke();
        self.stop()
    }
    fn stop(&self) {
        self.current.lock().unwrap().stop()
    }
    pub fn load_intel(&self, path: &Path) -> io::Result<()> {
        self.library.intel.replace(Pack::load(path)?);
        Ok(())
    }
    fn check(&self, id: u64) -> io::Result<()> {
        if self.id != id {
            return Err(invalid(crate::locale::label(
                "工作階段已變更，請重新選擇。",
                "The session has changed. Please select again.",
            )));
        }
        Ok(())
    }
    fn idle(&self) -> io::Result<()> {
        if self.safety.job.is_some() {
            return Err(invalid(crate::locale::label(
                "請等候資料保護工作完成。",
                "Please wait for the data protection task to finish.",
            )));
        }
        if self.links.busy() {
            return Err(invalid(crate::locale::label(
                "請稍候，正在處理通知。",
                "Please wait while the notification is processed.",
            )));
        }
        if self.job.is_some() {
            return Err(invalid(crate::locale::label(
                "歷史查詢尚未完成。",
                "The archive query is not complete.",
            )));
        }
        if self.busy() {
            return Err(invalid(crate::locale::label(
                "請先停止目前的收集。",
                "Stop the current capture first.",
            )));
        }
        Ok(())
    }
    fn rules(&self) -> io::Result<Policy> {
        self.policy
            .as_ref()
            .map_or(Ok(Policy::default()), |(_, s)| Policy::parse(s))
    }
    fn launch(
        &mut self,
        store: Store,
        work: impl FnOnce(&Shared) -> io::Result<()> + Send + 'static,
    ) -> io::Result<()> {
        self.idle()?;
        let live = store.is_live();
        let links = self.links.clone();
        let pack = self.library.intel.get();
        let shared = Arc::new(Mutex::new(store));
        let task = shared.clone();
        self.library.clear();
        let library = self.library.clone();
        thread::Builder::new()
            .name("sentinel-capture".into())
            .spawn(move || {
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| work(&task)))
                    .unwrap_or_else(|_| {
                        Err(io::Error::other(crate::locale::label(
                            "收集程序意外中止。",
                            "The collection process aborted unexpectedly.",
                        )))
                    });
                let pending = if live && result.is_ok() {
                    links.prepare_live(pack)
                } else {
                    None
                };
                library.finish(&task, result);
                if let Some(job) = pending {
                    job.finish(task)
                }
            })?;
        self.watch = None;
        self.links.clear_preview();
        self.current = shared;
        self.id += 1;
        Ok(())
    }
    pub fn demo(&mut self) -> io::Result<()> {
        let p = self.rules()?;
        let mut store = Store::new(
            "timeline",
            crate::locale::label(
                "實測示例 · 已代換識別資料",
                "Live sample · Identifiers redacted",
            )
            .into(),
            false,
            0,
        );
        store.demo = true;
        self.launch(store, move |s| source::demo(s, p))
    }
    pub fn open(&mut self, path: PathBuf, dns_port: Option<u16>) -> io::Result<()> {
        if dns_port == Some(0) {
            return Err(invalid(crate::locale::label(
                "DNS 端口不能為 0。",
                "The DNS port cannot be 0.",
            )));
        }
        let p = self.rules()?;
        self.launch(Store::new("file", filename(&path), false, 0), move |s| {
            source::open(&path, s, p, dns_port)
        })
    }
    pub fn load_policy(&mut self, path: Option<&Path>) -> io::Result<()> {
        self.idle()?;
        let new = if let Some(path) = path {
            use std::io::Read;
            let mut s = String::new();
            File::open(path)?.take(1_048_577).read_to_string(&mut s)?;
            if s.len() > 1_048_576 {
                return Err(invalid(crate::locale::label(
                    "例外檔案超過 1 MiB。",
                    "Exception file exceeds 1 MiB.",
                )));
            }
            let body = s.trim_start_matches('\u{feff}');
            Policy::parse(body)?;
            Some((filename(path), body.to_owned()))
        } else {
            None
        };
        self.apply_policy(new)
    }
    fn apply_policy(&mut self, new: Option<(String, String)>) -> io::Result<()> {
        let bytes = self.current.lock().unwrap().review_input();
        let p = new
            .as_ref()
            .map_or(Ok(Policy::default()), |(_, s)| Policy::parse(s))?;
        if let Some(bytes) = bytes {
            let title = self.current.lock().unwrap().label().to_owned();
            let mut st = Store::new("timeline", title, false, 0);
            st.demo = self.current.lock().unwrap().demo;
            st.archive_id = self.current.lock().unwrap().archive_id;
            st.reanalyzed = true;
            st.has_profile = st.archive_id.is_some() && {
                let old = self.current.lock().unwrap();
                old.has_profile || old.inspection.is_some()
            };
            st.profile_summary = self.current.lock().unwrap().profile_summary.clone();
            if st.has_profile {
                st.inspection = self.current.lock().unwrap().inspection.clone();
            }
            st.note =
                crate::locale::label("已按目前例外重新分析", "Reanalyzed with current exceptions")
                    .into();
            self.launch(st, move |s| source::timeline(bytes.as_slice(), s, p))?;
        }
        self.policy = new;
        Ok(())
    }
    pub fn handle(&mut self, req: Request, window: &Window) -> io::Result<String> {
        match req {
            Request::Security { action } => {
                let response = self
                    .protect(action, window)
                    .unwrap_or_else(|e| json!({"type":"security","error":e.to_string()}));
                return Ok(response.to_string());
            }
            Request::McpPack => {
                self.idle()?;
                if let Some(path) = FileDialog::new()
                    .set_parent(window)
                    .set_title(crate::locale::label(
                        "選擇供 MCP 使用的本機情報檔案",
                        "Select a local intelligence file for MCP",
                    ))
                    .add_filter("SentinelTrace", &["json", "csv", "yml", "yaml"])
                    .pick_file()
                {
                    Pack::load(&path)?;
                    return Ok(
                        json!({"type":"mcp_pack","name":filename(&path),"path":path}).to_string(),
                    );
                }
                return Ok(json!({"type":"mcp_pack"}).to_string());
            }
            Request::Integration { action } => {
                if !matches!(action, integrations::Action::Status) {
                    self.idle()?;
                }
                return Ok(self
                    .links
                    .handle(action, self.id, &self.current, &self.library));
            }
            Request::Init => {
                let cli = sentineltrace::portable::home()?.join("sentineltrace.exe");
                return Ok(json!({"type":"init","version":env!("CARGO_PKG_VERSION"),
                 "security":self.protection_status(),
                 "yara":self.library.rules().map(|r|json!({"name":crate::locale::label("本視窗規則","This Window Rules"),"rules":r.info})),
                 "integration":{"portable":self.portable,"cli":cli,"cli_exists":cli.is_file(),"database":self.library.path},
                 "rules":RULES,"policy":self.policy.as_ref().map(|(name,_)|name),"database":filename(&self.library.path),
                 "intel":self.library.intel.get().map(|p|p.describe(true))})
                .to_string());
            }
            Request::IntelPoll { id, hash, reset } => {
                let mut data = Value::Null;
                if let Some(pack) = self.library.intel.get()
                    && id == self.id
                    && hash == pack.sha256
                {
                    if reset
                        || self
                            .watch
                            .as_ref()
                            .is_none_or(|w| w.id != id || w.sha256 != hash)
                    {
                        self.watch = Some(Watch::start(id, pack, self.current.clone())?);
                    }
                    if let Some(w) = &self.watch {
                        data = w.snapshot()
                    }
                }
                return Ok(json!({"type":"intel","id":id,"hash":hash,"data":data}).to_string());
            }
            Request::Poll { id, offset } => {
                return Ok(self
                    .current
                    .lock()
                    .unwrap()
                    .batch(self.id, if id == self.id { offset } else { 0 }));
            }
            Request::Sources => {
                self.idle()?;
                let mut list = windows::process_tree(None)?;
                list.retain(|n| n.process.pid > 0 && n.process.birth.is_some());
                list.sort_unstable_by_key(|n| n.process.name.to_ascii_lowercase());
                let addresses = windows::local_ipv4().unwrap_or_default();
                return Ok(
                    json!({"type":"sources","processes":list,"addresses":addresses}).to_string(),
                );
            }
            Request::History { task } => {
                self.idle()?;
                if matches!(&task, library::Task::Archive { .. }) {
                    self.require_available()?;
                }
                self.job = self
                    .library
                    .launch(task, self.current.clone(), self.id, window)?;
                return library::poll(&mut self.job);
            }
            Request::HistoryPoll => return library::poll(&mut self.job),
            Request::Restore { sid } => {
                self.idle()?;
                let library = self.library.clone();
                let policy = self.rules()?;
                self.launch(Store::new("file", format!("S{sid}"), false, 0), move |st| {
                    let mut db = library.open(false).map_err(io::Error::other)?;
                    db.restore(sid, st, policy).map_err(io::Error::other)?;
                    if st.lock().unwrap().has_profile {
                        library::summary(st, db.profile(sid));
                    }
                    Ok(())
                })?;
            }
            Request::Start {
                mut config,
                pair,
                persist,
                inspect,
            } => {
                self.idle()?;
                if persist {
                    self.require_available()?;
                }
                source::bind(&mut config)?;
                if let Some(t) = &pair {
                    t.check(&config)?;
                }
                if let Some(ip) = config.ip
                    && !windows::local_ipv4()?.contains(&ip)
                {
                    return Err(invalid(crate::locale::label(
                        "本機介面已變更，請重新選擇。",
                        "The local interface has changed. Please reselect.",
                    )));
                }
                let p = self.rules()?;
                let mut store = Store::new(
                    config.mode.label(),
                    config.description(),
                    true,
                    config.seconds,
                );
                store.persist = persist;
                let rules = self.library.rules();
                self.launch(store, move |s| {
                    if inspect && let Some(pid) = config.pid {
                        let result = sentineltrace::reputation::inspect_pid(
                            pid,
                            config.birth.as_deref(),
                            None,
                            rules.as_ref(),
                        );
                        let mut state = s.lock().unwrap();
                        match result {
                            Ok(a) => state.inspection = Some(a),
                            Err(e) => {
                                state.inspection_error = format!(
                                    "{}{e}",
                                    crate::locale::label(
                                        "未能檢查程序檔案，仍會收集事件。",
                                        "Could not inspect the executable. Collection continues. "
                                    )
                                )
                            }
                        }
                        if state.stopped() {
                            return Err(invalid(crate::locale::label("已取消。", "Canceled.")));
                        }
                    }
                    match config.mode {
                        Mode::Basic => source::basic(config, s),
                        Mode::Timeline | Mode::Packet => bridge::collect(config, s, p, pair),
                    }
                })?;
            }
            Request::Stop { id } => {
                self.check(id)?;
                self.stop()
            }
            Request::Demo => self.demo()?,
            Request::Clear => {
                self.idle()?;
                self.library.clear();
                self.links.clear_preview();
                self.watch = None;
                let mut st = Store::new(
                    "idle",
                    crate::locale::label("未有記錄", "No logs").into(),
                    false,
                    0,
                );
                st.finish(Ok(()));
                self.current = Arc::new(Mutex::new(st));
                self.id += 1;
            }
            Request::Open { dns_port } => {
                self.idle()?;
                let path = FileDialog::new()
                    .set_parent(window)
                    .set_title(crate::locale::label(
                        "開啟時間線或封包記錄",
                        "Open Timeline or Packet Capture",
                    ))
                    .add_filter(
                        "SentinelTrace",
                        &["jsonl", "ndjson", "pcapng", "pcap", "cap"],
                    )
                    .pick_file();
                if let Some(path) = path {
                    self.open(path, dns_port)?
                }
            }
            Request::Save { id, selection } => {
                self.check(id)?;
                let full = selection.is_none();
                let data = self.current.lock().unwrap().export(selection)?;
                let ext = data.label.rsplit_once('.').unwrap().1;
                let path = FileDialog::new()
                    .set_parent(window)
                    .set_title(crate::locale::label("儲存為新檔案", "Save as New File"))
                    .add_filter(ext, &[ext])
                    .set_file_name(data.label)
                    .save_file();
                if let Some(path) = path {
                    data.save(&path)?;
                    return Ok(
                        json!({"type":"saved","name":filename(&path),"full":full}).to_string()
                    );
                }
            }
            Request::Hex { id, index, start } => {
                self.check(id)?;
                let mut hex = self.current.lock().unwrap().bytes(index, start)?;
                hex["id"] = id.into();
                return Ok(hex.to_string());
            }
            Request::Evidence { id, index } => {
                self.check(id)?;
                let data = self.current.lock().unwrap().evidence(index)?;
                return save_json(window, &data, "evidence.json");
            }
            Request::Exception {
                id,
                index,
                reason,
                days,
            } => {
                self.check(id)?;
                let data = self
                    .current
                    .lock()
                    .unwrap()
                    .exception(index, &reason, days)?;
                return save_json(window, &data, "exception.json");
            }
            Request::Policy { remove } => {
                if remove {
                    self.load_policy(None)?
                } else if let Some(path) = FileDialog::new()
                    .set_parent(window)
                    .set_title(crate::locale::label(
                        "載入例外並重新分析",
                        "Load Exceptions and Reanalyze",
                    ))
                    .add_filter(
                        crate::locale::label("SentinelTrace 政策", "SentinelTrace Policy"),
                        &["json"],
                    )
                    .pick_file()
                {
                    self.load_policy(Some(&path))?
                }
                return Ok(
                    json!({"type":"policy","name":self.policy.as_ref().map(|(n,_)|n)}).to_string(),
                );
            }
        }
        Ok(json!({"type":"changed","id":self.id}).to_string())
    }
}
