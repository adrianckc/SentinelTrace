//! One user-initiated job per window. Dialogues stay on the Tao thread,
//! SQLite runs on a worker. No DB or report path is accepted from WebView.
use crate::{
    intel,
    store::{Shared, invalid},
};
use rfd::FileDialog;
use sentineltrace::history::{Database, Filter, Report, Result};
use sentineltrace::reputation::{self, Rules};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    io,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    thread,
};
use tao::window::Window;

type Preview = Arc<Mutex<Option<Database>>>;

#[derive(Debug, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Task {
    Archive {
        id: u64,
        host: String,
    },
    Sessions {
        offset: u32,
    },
    Search {
        filter: Box<Filter>,
    },
    Related {
        sessions: Vec<i64>,
        field: String,
        offset: u32,
    },
    Links {
        id: u64,
        offset: u32,
    },
    Report {
        spec: Report,
        #[serde(default)]
        intel: bool,
    },
    Intel {
        action: intel::Action,
    },
    Inspect {
        target: Option<crate::observer::Target>,
        expected: String,
    },
    Yara {
        clear: bool,
    },
    Profiles {
        offset: u32,
        hash: String,
        learned: bool,
    },
    Profile {
        sid: i64,
    },
    CurrentProfile {
        id: u64,
    },
    Baseline {
        sid: i64,
        enable: bool,
    },
    Verify,
}

#[derive(Clone)]
pub struct Library {
    pub path: PathBuf,
    pub key: Option<Arc<sentineltrace::vault::Passphrase>>,
    pub intel: intel::Manager,
    preview: Preview,
    rules: Arc<Mutex<Option<Rules>>>,
}
impl Library {
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            key: None,
            intel: intel::Manager::default(),
            preview: Arc::default(),
            rules: Arc::default(),
        }
    }
    pub fn open(&self, write: bool) -> Result<Database> {
        if write
            && self.key.is_none()
            && self
                .path
                .file_name()
                .is_some_and(|name| name.eq_ignore_ascii_case("history.sqlite3"))
            && let Some(parent) = self.path.parent()
            && sentineltrace::vault::preferred(parent)?
                .file_name()
                .is_some_and(|s| s == sentineltrace::vault::VAULT_NAME)
            && self.path.try_exists()?
        {
            return Err(invalid(crate::locale::label("偵測到新加密庫。請重新開啟程式，避免寫入舊庫。","New encrypted archive detected. Restart the application to avoid writing to the old archive.")).into());
        }
        Database::open_keyed(&self.path, write, self.key.as_deref())
    }
    pub fn replace_rules(&self, rules: Rules) {
        *self.rules.lock().unwrap() = Some(rules);
    }
    pub fn rules(&self) -> Option<Rules> {
        self.rules.lock().unwrap().clone()
    }
    pub fn clear(&self) {
        *self.preview.lock().unwrap() = None
    }
    pub fn busy(&self, job: &Option<Job>) -> bool {
        job.as_ref().is_some_and(|j| !j.is_finished())
    }

    fn store(&self, st: &Shared, host: &str, persist: bool) -> Result<Value> {
        let recordings = st.lock().unwrap().recordings()?;
        let mut db = if persist {
            if let Some(parent) = self.path.parent().filter(|p| !p.as_os_str().is_empty()) {
                std::fs::create_dir_all(parent)?;
            }
            self.open(true)?
        } else {
            Database::memory()?
        };
        let result = db.save(&recordings, host)?;
        if st.lock().unwrap().inspection.is_some() {
            let sid = result["saved"][0]["id"].as_i64().unwrap_or_default();
            let profile = if persist {
                db.profile(sid)
            } else {
                db.transient_profile(&self.path, self.key.as_deref())
            };
            summary(st, profile);
        }
        if persist {
            let mut s = st.lock().unwrap();
            s.archive_id = result["saved"][0]["id"].as_i64();
            s.archive_error.clear();
            drop(s);
            self.clear()
        } else {
            *self.preview.lock().unwrap() = Some(db)
        }
        Ok(result)
    }

    pub fn finish(&self, st: &Shared, outcome: io::Result<()>) {
        let persist = {
            let mut s = st.lock().unwrap_or_else(|e| e.into_inner());
            s.finish(outcome);
            if !s.is_live()
                || (!s.persist && s.companion.is_none() && s.inspection.is_none())
                || !s.can_archive()
            {
                return;
            }
            s.indexing = true;
            s.persist
        };
        let outcome =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.store(st, "", persist)))
                .unwrap_or_else(|_| {
                    Err(invalid(crate::locale::label(
                        "本機處理意外中止。",
                        "Local processing terminated unexpectedly.",
                    ))
                    .into())
                });
        let mut s = st.lock().unwrap_or_else(|e| e.into_inner());
        s.indexing = false;
        if let Err(err) = outcome {
            s.archive_error = if persist {
                format!(
                    "{}{err}",
                    crate::locale::label(
                        "未能存入歷史，記錄仍在記憶體。",
                        "Could not save to history. Records remain in memory. "
                    )
                )
            } else {
                format!(
                    "{}{err}",
                    crate::locale::label(
                        "未能建立暫時分析。",
                        "Could not create a temporary analysis. "
                    )
                )
            };
        }
    }
    fn current_profile(&self, st: &Shared) -> Result<Value> {
        let sid = st.lock().unwrap().archive_id;
        if let Some(sid) = sid {
            self.open(false)?.profile(sid)
        } else {
            self.preview
                .lock()
                .unwrap()
                .as_mut()
                .ok_or_else(|| {
                    invalid(crate::locale::label(
                        "暫時分析已結束。",
                        "Temporary analysis ended.",
                    ))
                })?
                .transient_profile(&self.path, self.key.as_deref())
        }
    }
    fn run(&self, task: Task, st: Shared, output: Option<PathBuf>) -> Result<String> {
        let read = || self.open(false);
        let (key, data) = match task {
            Task::Intel { action } => (
                "intel",
                self.intel.run(action, &st, output.as_deref(), self)?,
            ),
            Task::Archive { host, .. } => ("archive", self.store(&st, &host, true)?),
            Task::Sessions { offset } => {
                let data = if self.path.try_exists()? {
                    read()?.sessions(offset, 50)?
                } else {
                    json!({"total":0,"limit":50,"offset":0,"items":[],"totals":{"sessions":0,"events":0,"active":0,"matched":0}})
                };
                ("sessions", data)
            }
            Task::Search { filter } => ("search", read()?.search(&filter)?),
            Task::Related {
                sessions,
                field,
                offset,
            } => ("related", read()?.related(&sessions, &field, offset, 75)?),
            Task::Inspect { target, expected } => {
                let expected = (!expected.is_empty()).then_some(expected.as_str());
                let rules = self.rules();
                let assessment = if let Some(target) = target {
                    if target.pid == 0 || target.birth.is_empty() || target.birth.len() > 32 {
                        return Err(invalid(crate::locale::label(
                            "請重新選擇程序。",
                            "Please reselect the process.",
                        ))
                        .into());
                    }
                    reputation::inspect_pid(
                        target.pid,
                        Some(&target.birth),
                        expected,
                        rules.as_ref(),
                    )?
                } else {
                    let path = output.ok_or_else(|| {
                        invalid(crate::locale::label(
                            "請選擇檔案。",
                            "Please select a file.",
                        ))
                    })?;
                    reputation::inspect_file(&path, expected, rules.as_ref())?
                };
                let prior = if self.path.try_exists()? {
                    read()?.file_context(&assessment)?
                } else {
                    json!({"same_hash":0,"path_changed":false})
                };
                let change = if prior["path_changed"] == true { 15 } else { 0 };
                (
                    "inspect",
                    json!({"assessment":assessment,"prior":prior,"path_points":change,"score":(assessment.score+change).min(100),
                       "intelligence":self.intel.get().map(|p|p.inspect(&assessment))}),
                )
            }
            Task::Yara { clear } => {
                let new = if clear {
                    None
                } else {
                    let path = output.as_deref().ok_or_else(|| {
                        invalid(crate::locale::label(
                            "請選擇 YARA 規則。",
                            "Please select YARA rules.",
                        ))
                    })?;
                    Some(Rules::load(path)?)
                };
                let data = json!({"name":output.as_deref().map(filename),"rules":new.as_ref().map(|r|&r.info)});
                *self.rules.lock().unwrap() = new;
                ("yara", data)
            }
            Task::Profiles {
                offset,
                hash,
                learned,
            } => {
                let hash = (!hash.is_empty()).then_some(hash.as_str());
                let data = if self.path.try_exists()? {
                    read()?.profiles(hash, learned, offset, 40)?
                } else {
                    Database::memory()?.profiles(hash, learned, offset, 40)?
                };
                ("profiles", data)
            }
            Task::Profile { sid } => ("profile", read()?.profile(sid)?),
            Task::CurrentProfile { .. } => ("current_profile", self.current_profile(&st)?),
            Task::Baseline { sid, enable } => {
                if !self.path.try_exists()? {
                    return Err(invalid(crate::locale::label(
                        "找不到本機歷史庫。",
                        "Local archive not found.",
                    ))
                    .into());
                }
                let mut data = self.open(true)?.baseline(sid, enable)?;
                let inspected = {
                    let s = st.lock().unwrap();
                    s.inspection.is_some() || s.has_profile
                };
                if inspected {
                    summary(&st, self.current_profile(&st));
                    data["current_summary"] = st.lock().unwrap().profile_summary.clone();
                }
                ("baseline", data)
            }
            Task::Verify => ("verify", read()?.verify()?),
            Task::Report { spec, intel } => {
                let output = output.ok_or_else(|| {
                    invalid(crate::locale::label("未選擇檔案。", "No file selected."))
                })?;
                let active = intel.then(|| self.intel.require()).transpose()?;
                let mut data = read()?.export_with_intel(&spec, &output, active.as_deref())?;
                data["name"] = filename(&output).into();
                ("report", data)
            }
            Task::Links { id, offset } => {
                let sid = st.lock().unwrap().archive_id;
                let mut links = if let Some(sid) = sid {
                    read()?.links(sid, offset)?
                } else {
                    self.preview
                        .lock()
                        .unwrap()
                        .as_mut()
                        .ok_or_else(|| {
                            invalid(crate::locale::label(
                                "暫時配對已結束。",
                                "Temporary pairing ended.",
                            ))
                        })?
                        .links(1, offset)?
                };
                links["id"] = id.into();
                links["transient"] = sid.is_none().into();
                ("links", links)
            }
        };
        Ok(json!({"type":"history","kind":key,"data":data}).to_string())
    }
    pub fn launch(
        &self,
        task: Task,
        st: Shared,
        current: u64,
        window: &Window,
    ) -> io::Result<Option<Job>> {
        let mut output = None;
        match &task {
            Task::Links { id, .. } | Task::Archive { id, .. } | Task::CurrentProfile { id }
                if *id != current =>
            {
                return Err(invalid(crate::locale::label(
                    "工作階段已變更。",
                    "Session changed.",
                )));
            }
            Task::Archive { .. } if st.lock().unwrap().archive_id.is_some() => {
                return Err(invalid(crate::locale::label(
                    "目前記錄已在歷史庫。",
                    "Current records are already in the archive.",
                )));
            }
            Task::Inspect { target: None, .. } | Task::Yara { clear: false } => {
                let dialog = FileDialog::new().set_parent(window);
                let dialog = if matches!(task, Task::Yara { .. }) {
                    dialog
                        .set_title(crate::locale::label(
                            "載入本機 YARA 規則",
                            "Load Local YARA Rules",
                        ))
                        .add_filter("YARA", &["yar", "yara"])
                } else {
                    dialog.set_title(crate::locale::label(
                        "選擇要分析的本機檔案",
                        "Select the local file to analyze",
                    ))
                };
                output = dialog.pick_file();
                if output.is_none() {
                    return Ok(None);
                }
            }
            Task::Intel {
                action:
                    action @ (intel::Action::Load { .. }
                    | intel::Action::Save
                    | intel::Action::Export { .. }),
            } => {
                output = intel::dialog(window, action);
                if output.is_none() {
                    return Ok(None);
                }
            }
            Task::Report { spec, .. } => {
                spec.validate().map_err(io::Error::other)?;
                let ext = &spec.format;
                output = FileDialog::new()
                    .set_parent(window)
                    .set_title(crate::locale::label(
                        "匯出調查報告",
                        "Export Investigation Report",
                    ))
                    .set_file_name(format!("Investigation.{ext}"))
                    .add_filter(ext.to_ascii_uppercase(), &[ext])
                    .save_file();
                if output.is_none() {
                    return Ok(None);
                }
            }
            _ => {}
        }
        let db = self.clone();
        Ok(Some(
            thread::Builder::new()
                .name("sentinel-history".into())
                .spawn(move || {
                    db.run(task, st, output).map_err(|e| {
                        if let Some(e) = e.downcast_ref::<io::Error>()
                            && e.kind() == io::ErrorKind::AlreadyExists
                        {
                            return invalid(crate::locale::label(
                                "檔案已存在，原有檔案未被改動。",
                                "File already exists; the original file was left unchanged.",
                            ));
                        }
                        io::Error::other(e)
                    })
                })?,
        ))
    }
}
pub fn summary(st: &Shared, result: Result<Value>) {
    let mut s = st.lock().unwrap();
    match result {
        Ok(p) => {
            s.profile_summary = json!({"score":p["score"],"state":p["behavior"]["state"],"flags":p["behavior"]["total"],"hits":p["assessment"]["yara"]["matches"].as_array().map_or(0,Vec::len)})
        }
        Err(e) => {
            s.inspection_error = format!(
                "{}{e}",
                crate::locale::label(
                    "未能比較行為基線。",
                    "Could not compare behavior against the baseline. "
                )
            )
        }
    }
}
fn filename(p: &Path) -> String {
    p.file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .into_owned()
}
pub type Job = thread::JoinHandle<io::Result<String>>;
pub fn poll(job: &mut Option<Job>) -> io::Result<String> {
    if job.as_ref().is_some_and(|j| !j.is_finished()) {
        return Ok(json!({"type":"history_wait"}).to_string());
    }
    let Some(handle) = job.take() else {
        return Ok(json!({"type":"history","kind":"cancel"}).to_string());
    };
    handle.join().unwrap_or_else(|_| {
        Err(invalid(crate::locale::label(
            "歷史查詢意外中止。",
            "Archive query aborted unexpectedly.",
        )))
    })
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::{source, store::Store};
    use sentineltrace::{detection::policy::Policy, pcap};

    fn packets(persist: bool) -> Shared {
        let net = Arc::new(Mutex::new(Store::new("timeline", "peer".into(), true, 1)));
        source::timeline(
            include_bytes!("../../Example.network.ndjson").as_slice(),
            &net,
            Policy::default(),
        )
        .unwrap();
        let mut peer = net.lock().unwrap();
        peer.finish(Ok(()));
        let mut st = Store::new("packet", "frames".into(), true, 1);
        pcap::read(include_bytes!("../../Example.pcapng").as_slice(), |p| {
            st.packet(p, None)
        })
        .unwrap();
        st.companion = Some(peer.recording().unwrap());
        st.persist = persist;
        Arc::new(Mutex::new(st))
    }

    #[test]
    fn volatile_pairing_is_not_saved_and_is_released_on_clear() {
        // This special name is explicitly rejected by the persistent API.
        let lib = Library::new(":memory:".into());
        let st = packets(false);
        lib.finish(&st, Ok(()));
        assert!(st.lock().unwrap().archive_id.is_none());
        let get = || lib.run(Task::Links { id: 7, offset: 0 }, st.clone(), None);
        let data: Value = serde_json::from_str(&get().unwrap()).unwrap();
        assert_eq!(data["data"]["matched"], 39);
        assert_eq!(data["data"]["transient"], true);
        lib.clear();
        assert!(get().is_err());
    }

    #[test]
    fn failed_save_preserves_recording_and_retry_clears_error() {
        let st = packets(true);
        Library::new(":memory:".into()).finish(&st, Ok(()));
        {
            let s = st.lock().unwrap();
            assert!(!s.indexing && s.can_archive() && s.archive_id.is_none());
            assert!(!s.archive_error.is_empty());
        }
        let path = std::env::temp_dir().join(format!(
            "st-retry-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&path).unwrap();
        let lib = Library::new(path.join("retry.sqlite3"));
        lib.store(&st, "", true).unwrap();
        assert_eq!(st.lock().unwrap().archive_id, Some(1));
        assert!(st.lock().unwrap().archive_error.is_empty());
        assert_eq!(
            Database::open(&lib.path, false).unwrap().verify().unwrap()["sessions_verified"],
            2
        );
        std::fs::remove_file(&lib.path).unwrap();
        std::fs::remove_dir(&path).unwrap();
    }
}
