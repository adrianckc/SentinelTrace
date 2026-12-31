//! Native-only destinations, per-window password lifetime and two-stage restore.
use super::*;
use sentineltrace::{
    history::{Database, Result},
    mcp::desktop::Share,
    settings::{Backup, Preferences, Prepared, Store as PreferencesFile},
    vault::{self, Passphrase},
};

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Action {
    Poll,
    CheckPortable,
    Create {
        password: String,
    },
    Recover {
        password: String,
    },
    Migrate {
        password: String,
    },
    Unlock {
        password: String,
    },
    Lock,
    Share {
        sessions: String,
        intelligence: bool,
    },
    Revoke,
    Snapshot,
    Save {
        preferences: Preferences,
    },
    Undo,
    Backup {
        password: String,
        preferences: Preferences,
        detection: bool,
    },
    Review {
        password: String,
    },
    Apply {
        detection: bool,
    },
    Cancel,
}

pub(super) enum Outcome {
    Open {
        path: PathBuf,
        key: Arc<Passphrase>,
        receipt: Value,
    },
    Written(Value),
    Sharing(Share),
    Ready(Box<Prepared>),
}
pub(super) struct Safety {
    settings: PreferencesFile,
    preview: Option<Prepared>,
    share: Option<Share>,
    pub(super) job: Option<thread::JoinHandle<Result<Outcome>>>,
}
impl Safety {
    pub(super) fn new(portable: Option<&Path>, db: &Path) -> Self {
        let dir = portable
            .map(Path::to_owned)
            .or_else(|| {
                std::env::var_os("LOCALAPPDATA").map(|s| PathBuf::from(s).join("SentinelTrace"))
            })
            .unwrap_or_else(|| db.parent().unwrap_or(Path::new(".")).to_owned());
        Self {
            settings: PreferencesFile::load(dir.join("settings.json")),
            preview: None,
            share: None,
            job: None,
        }
    }
    pub(super) fn revoke(&mut self) {
        self.share = None;
    }
    pub(super) fn busy(&self) -> bool {
        self.job.as_ref().is_some_and(|t| !t.is_finished())
    }
    fn start(
        &mut self,
        task: impl FnOnce() -> Result<Outcome> + Send + 'static,
    ) -> io::Result<Value> {
        self.job = Some(
            thread::Builder::new()
                .name("sentinel-protection".into())
                .spawn(task)?,
        );
        Ok(json!({"type":"security_wait"}))
    }
}
impl App {
    pub fn start_with_demo(&self) -> bool {
        self.safety.settings.current.startup == "demo"
    }
    fn archive_state(&self) -> io::Result<&'static str> {
        vault::state(&self.library.path, self.library.key.is_some())
    }
    pub(super) fn require_available(&self) -> io::Result<()> {
        match self.archive_state()? {
            "locked" => Err(invalid(crate::locale::label(
                "請在「整合設定 → 資料保護」解鎖歷史庫。",
                "Unlock the archive in Integrations → Data Protection.",
            ))),
            "empty" if vault::protected_path(&self.library.path) || self.library.key.is_some() => {
                Err(invalid(crate::locale::label(
                    "請先建立或重新開啟加密歷史庫。",
                    "Create or reopen an encrypted archive first.",
                )))
            }
            _ => Ok(()),
        }
    }
    pub(super) fn protection_status(&self) -> Value {
        let path = &self.library.path;
        let legacy = path.with_file_name("history.sqlite3");
        let state = self.archive_state().unwrap_or("error");
        json!({"type":"security","state":state,"reserved":vault::protected_path(path),
            "path":path,"file":filename(path),"destination":vault::encrypted_sibling(path),
            "previous":path.file_name().is_some_and(|name|name==vault::VAULT_NAME)&&legacy.is_file(),
            "preferences":self.safety.settings.info(),
            "share":self.safety.share.as_ref().and_then(Share::status),
            "preview":self.safety.preview.as_ref().map(Prepared::summary),
            "custom":self.library.intel.get().is_some()||self.library.rules().is_some()||self.policy.is_some()})
    }
    fn receipt(&self, kind: &str, data: Value) -> Value {
        let mut status = self.protection_status();
        status["kind"] = kind.into();
        status["data"] = data;
        status
    }
    pub(super) fn protect(&mut self, action: Action, window: &Window) -> Result<Value> {
        if matches!(action, Action::Poll) {
            if self.safety.busy() {
                return Ok(json!({"type":"security_wait"}));
            }
            let Some(work) = self.safety.job.take() else {
                return Ok(self.protection_status());
            };
            let result = work.join().map_err(|_| {
                invalid(crate::locale::label(
                    "資料保護工作意外中止。",
                    "Data protection task aborted unexpectedly.",
                ))
            })??;
            return Ok(match result {
                Outcome::Open { path, key, receipt } => {
                    self.library.path = path;
                    self.library.key = Some(key);
                    self.receipt("unlocked", receipt)
                }
                Outcome::Sharing(share) => {
                    self.safety.share = Some(share);
                    self.receipt("sharing", Value::Null)
                }
                Outcome::Ready(settings) => {
                    self.safety.preview = Some(*settings);
                    self.receipt("preview", Value::Null)
                }
                Outcome::Written(result) => self.receipt("written", result),
            });
        }
        if matches!(action, Action::Revoke) {
            self.safety.revoke();
            return Ok(self.receipt("revoked", Value::Null));
        }
        self.idle()?;
        if !matches!(action, Action::Apply { .. }) {
            self.safety.preview = None;
        }
        let path = self.library.path.clone();
        let dialog = || FileDialog::new().set_parent(window);
        let cancel = || json!({"type":"security","kind":"cancel"});
        match action {
            Action::CheckPortable => {
                if self.portable.is_none() {
                    return Err(invalid(crate::locale::label(
                        "請以便攜模式開啟程式。",
                        "Open the app in portable mode.",
                    ))
                    .into());
                }
                Ok(self.receipt("portable", sentineltrace::portable::check()?))
            }
            Action::Share {
                sessions,
                intelligence,
            } => {
                let key = self.library.key.clone().ok_or_else(|| {
                    invalid(crate::locale::label(
                        "請先建立或解鎖加密庫。",
                        "Create or unlock an encrypted archive first.",
                    ))
                })?;
                if self.safety.share.as_ref().and_then(Share::status).is_some() {
                    return Err(invalid(crate::locale::label(
                        "請先停止目前的分享。",
                        "Stop the current sharing first.",
                    ))
                    .into());
                }
                self.safety.revoke();
                let pack = intelligence
                    .then(|| self.library.intel.require())
                    .transpose()?;
                Ok(self.safety.start(move || {
                    Ok(Outcome::Sharing(Share::start(
                        &path, &key, &sessions, pack,
                    )?))
                })?)
            }
            Action::Create { password } => {
                let key = Arc::new(Passphrase::new(password)?);
                if self.archive_state()? != "empty" {
                    return Err(invalid(crate::locale::label(
                        "目的地已有檔案。",
                        "A file already exists at the destination.",
                    ))
                    .into());
                }
                if let Some(dir) = path.parent() {
                    std::fs::create_dir_all(dir)?;
                }
                Ok(self.safety.start(move || {
                    let receipt = Database::create_encrypted(&path, &key)?;
                    Ok(Outcome::Open { path, key, receipt })
                })?)
            }
            Action::Recover { password } => {
                let key = Arc::new(Passphrase::new(password)?);
                if self.archive_state()? != "empty" {
                    return Err(invalid(crate::locale::label(
                        "目的地已有檔案，請使用空白資料夾。",
                        "A file already exists at the destination; use an empty folder.",
                    ))
                    .into());
                }
                let Some(source) = dialog()
                    .set_title(crate::locale::label(
                        "還原加密歷史庫",
                        "Restore Encrypted Archive",
                    ))
                    .add_filter("SQLCipher", &["sqlite3"])
                    .pick_file()
                else {
                    return Ok(cancel());
                };
                Ok(self.safety.start(move || {
                    let mut db = Database::open_keyed(&source, false, Some(&key))?;
                    if let Some(dir) = path.parent() {
                        std::fs::create_dir_all(dir)?;
                    }
                    let receipt = db.encrypted_copy(&path, &key)?;
                    Ok(Outcome::Open { path, key, receipt })
                })?)
            }
            Action::Migrate { password } => {
                let key = Arc::new(Passphrase::new(password)?);
                if self.archive_state()? != "plain" {
                    return Err(invalid(crate::locale::label(
                        "請選擇現有未加密的 SentinelTrace 歷史庫。",
                        "Select an existing unencrypted SentinelTrace archive.",
                    ))
                    .into());
                }
                let dest = vault::encrypted_sibling(&path);
                Ok(self.safety.start(move || {
                    let mut db = Database::open(&path, false)?;
                    let receipt = db.encrypted_copy(&dest, &key)?;
                    Ok(Outcome::Open {
                        path: dest,
                        key,
                        receipt,
                    })
                })?)
            }
            Action::Unlock { password } => {
                let key = Arc::new(Passphrase::new(password)?);
                Ok(self.safety.start(move || {
                    let mut db = Database::open_keyed(&path, false, Some(&key))?;
                    let receipt = db.verify()?;
                    Ok(Outcome::Open { path, key, receipt })
                })?)
            }
            Action::Lock => {
                if self.library.key.is_none() {
                    return Err(invalid(crate::locale::label(
                        "歷史庫未解鎖。",
                        "Archive is locked.",
                    ))
                    .into());
                }
                self.handle(Request::Clear, window)?;
                self.safety.revoke();
                self.library.key = None;
                self.links = integrations::Manager::default();
                Ok(self.receipt("locked", Value::Null))
            }
            Action::Snapshot => {
                let key = self.library.key.clone().ok_or_else(|| {
                    invalid(crate::locale::label(
                        "請先解鎖歷史庫。",
                        "Unlock the archive first.",
                    ))
                })?;
                let Some(dest) = dialog()
                    .set_title(crate::locale::label(
                        "儲存加密歷史庫副本",
                        "Save Encrypted Archive Copy",
                    ))
                    .set_file_name("History-backup.secure.sqlite3")
                    .add_filter("SQLCipher", &["sqlite3"])
                    .save_file()
                else {
                    return Ok(cancel());
                };
                Ok(self.safety.start(move || {
                    let mut db = Database::open_keyed(&path, false, Some(&key))?;
                    let mut result = db.encrypted_copy(&dest, &key)?;
                    result["name"] = filename(&dest).into();
                    Ok(Outcome::Written(result))
                })?)
            }
            Action::Save { preferences } => {
                self.safety.settings.save(preferences, false)?;
                Ok(self.receipt("saved", Value::Null))
            }
            Action::Undo => {
                self.safety.settings.undo()?;
                Ok(self.receipt("undo", Value::Null))
            }
            Action::Backup {
                password,
                preferences,
                detection,
            } => {
                let key = Passphrase::new(password)?;
                preferences.validate()?;
                let Some(dest) = dialog()
                    .set_title(crate::locale::label(
                        "儲存加密設定備份",
                        "Save Encrypted Settings Backup",
                    ))
                    .set_file_name("SentinelTrace.stsettings")
                    .add_filter("SentinelTrace", &["stsettings"])
                    .save_file()
                else {
                    return Ok(cancel());
                };
                let mut backup = Backup {
                    version: 1,
                    preferences,
                    exceptions: None,
                    intelligence: None,
                    yara: None,
                };
                if detection {
                    backup.exceptions = self.policy.as_ref().map(|(_, p)| p.clone());
                    backup.intelligence = self
                        .library
                        .intel
                        .get()
                        .map(|pack| pack.describe(true)["document"].take());
                    backup.yara = self.library.rules().map(|r| r.source_text().to_owned());
                }
                Ok(self.safety.start(move || {
                    let mut result = backup.save(&dest, &key)?;
                    result["name"] = filename(&dest).into();
                    Ok(Outcome::Written(result))
                })?)
            }
            Action::Review { password } => {
                let key = Passphrase::new(password)?;
                let Some(source) = dialog()
                    .set_title(crate::locale::label(
                        "檢查加密設定備份",
                        "Check Encrypted Settings Backup",
                    ))
                    .add_filter("SentinelTrace", &["stsettings"])
                    .pick_file()
                else {
                    return Ok(cancel());
                };
                Ok(self.safety.start(move || {
                    Ok(Outcome::Ready(Box::new(
                        Backup::read(&source, &key)?.prepare()?,
                    )))
                })?)
            }
            Action::Apply { detection } => {
                let backup = self.safety.preview.take().ok_or_else(|| {
                    invalid(crate::locale::label(
                        "請先預覽要還原的設定。",
                        "Preview the settings to restore first.",
                    ))
                })?;
                self.safety.settings.save(backup.preferences, true)?;
                if detection {
                    self.safety.revoke();
                    if let Some(policy) = backup.policy
                        && let Err(error) = self.apply_policy(Some((
                            crate::locale::label("備份例外", "Backup Exceptions").into(),
                            policy,
                        )))
                    {
                        self.safety.settings.undo()?;
                        return Err(error.into());
                    }
                    if let Some(pack) = backup.intel {
                        self.library.intel.replace(pack);
                        self.watch = None;
                    }
                    if let Some(rules) = backup.rules {
                        self.library.replace_rules(rules);
                    }
                }
                Ok(self.receipt("restored", json!({"detection":detection})))
            }
            Action::Revoke | Action::Cancel | Action::Poll => {
                Ok(self.receipt("cancel", Value::Null))
            }
        }
    }
}
