//! Portable preferences are a small allowlist. Optional detection material
//! travels only inside an explicitly requested, authenticated SQLCipher file.
use crate::{
    detection::policy::Policy,
    history::Result,
    intel::Pack,
    reputation::Rules,
    store::invalid,
    vault::{self, Passphrase},
};
use rusqlite::{Connection, limits::Limit};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    fs,
    io::{self, Read, Write},
    path::{Path, PathBuf},
    time::Duration,
};
use tempfile::Builder;

const SETTINGS_ID: i64 = 0x53544346;
const MAX_BODY: usize = 4 * 1024 * 1024;
const MAX_PREFS: u64 = 4096;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Preferences {
    pub version: u32,
    pub seconds: u32,
    pub inspect: bool,
    pub dns_port: Option<u16>,
    pub startup: String,
    pub capture: String,
    pub mcp_format: String,
}
impl Default for Preferences {
    fn default() -> Self {
        Self {
            version: 1,
            seconds: 30,
            inspect: true,
            dns_port: None,
            startup: "demo".into(),
            capture: "auto".into(),
            mcp_format: "json".into(),
        }
    }
}
impl Preferences {
    pub fn validate(&self) -> io::Result<()> {
        if self.version != 1
            || !(1..=300).contains(&self.seconds)
            || self.dns_port == Some(0)
            || !matches!(self.startup.as_str(), "demo" | "empty")
            || !matches!(
                self.capture.as_str(),
                "auto" | "basic" | "timeline" | "packet"
            )
            || !matches!(self.mcp_format.as_str(), "json" | "toml")
        {
            return Err(invalid("設定版本不相容或數值超出範圍。"));
        }
        Ok(())
    }
}

fn read(path: &Path) -> io::Result<Option<Vec<u8>>> {
    crate::portable::check_file(path)?;
    match path.symlink_metadata() {
        Ok(m) if m.is_file() && m.len() <= MAX_PREFS => (),
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        _ => return Err(invalid("設定檔路徑或大小不正確。")),
    }
    let mut bytes = Vec::new();
    fs::File::open(path)?
        .take(MAX_PREFS + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_PREFS {
        return Err(invalid("設定檔太大。"));
    }
    Ok(Some(bytes))
}

pub struct Store {
    path: PathBuf,
    pub current: Preferences,
    original: Option<Vec<u8>>,
    pub warning: Option<String>,
    undo: Option<Preferences>,
}
impl Store {
    pub fn load(path: PathBuf) -> Self {
        let mut s = Self {
            path,
            current: Preferences::default(),
            original: None,
            warning: None,
            undo: None,
        };
        match read(&s.path) {
            Ok(Some(b)) => {
                match serde_json::from_slice::<Preferences>(&b) {
                    Ok(value) if value.validate().is_ok() => s.current = value,
                    _ => {
                        s.warning =
                            Some("設定檔格式不相容，使用預設值。儲存前請先另存或移開原檔。".into())
                    }
                }
                s.original = Some(b);
            }
            Ok(None) => {}
            Err(_) => s.warning = Some("無法讀取設定檔。請檢查資料夾及權限。".into()),
        }
        s
    }
    pub fn info(&self) -> Value {
        json!({"path":self.path,"value":self.current,"saved":self.original.is_some()&&self.warning.is_none(),
            "warning":self.warning,"undo":self.undo.is_some()})
    }
    pub fn undo(&mut self) -> io::Result<()> {
        let prev = self
            .undo
            .clone()
            .ok_or_else(|| invalid("沒有可復原的偏好設定。"))?;
        self.save(prev, false)
    }
    pub fn save(&mut self, value: Preferences, restoring: bool) -> io::Result<()> {
        value.validate()?;
        if self.warning.is_some() {
            return Err(invalid("請先保留並移開損壞或不相容的設定檔，再重新啟動。"));
        }
        let dir = self
            .path
            .parent()
            .ok_or_else(|| invalid("找不到設定資料夾。"))?;
        crate::portable::check_file(&self.path)?;
        fs::create_dir_all(dir)?;
        crate::portable::check_file(&self.path)?;
        let body = serde_json::to_vec_pretty(&value)?;
        let mut tmp = Builder::new().prefix(".prefs-").tempfile_in(dir)?;
        tmp.write_all(&body)?;
        tmp.as_file_mut().sync_all()?;
        if read(&self.path)? != self.original {
            return Err(invalid("另一個視窗已修改設定。請先重新啟動，避免覆蓋。"));
        }
        if self.original.is_some() {
            tmp.persist(&self.path).map_err(|e| e.error)?;
        } else {
            tmp.persist_noclobber(&self.path).map_err(|e| e.error)?;
        }
        if read(&self.path)?.as_deref() != Some(body.as_slice()) {
            return Err(invalid("儲存後核對失敗，請檢查設定檔。"));
        }
        self.undo = restoring.then(|| self.current.clone());
        self.original = Some(body);
        self.current = value;
        Ok(())
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Backup {
    pub version: u32,
    pub preferences: Preferences,
    pub exceptions: Option<String>,
    pub intelligence: Option<Value>,
    pub yara: Option<String>,
}

pub struct Prepared {
    pub preferences: Preferences,
    pub policy: Option<String>,
    pub intel: Option<Pack>,
    pub rules: Option<Rules>,
}
impl Prepared {
    pub fn summary(&self) -> Value {
        json!({"preferences":self.preferences,"exceptions":self.policy.is_some(),
         "intel":self.intel.as_ref().map(|p|&p.sha256),
         "yara":self.rules.as_ref().map(|r| &r.info)})
    }
}
impl Backup {
    pub fn prepare(self) -> Result<Prepared> {
        if self.version != 1 {
            return Err(invalid("不支援的備份版本。").into());
        }
        self.preferences.validate()?;
        if let Some(policy) = &self.exceptions {
            if policy.len() > 1_048_576 {
                return Err(invalid("例外設定太大。").into());
            }
            Policy::parse(policy).map_err(|_| invalid("備份的例外設定無效。"))?;
        }
        let intel = self
            .intelligence
            .map(|doc| Pack::from_json(&doc.to_string()))
            .transpose()
            .map_err(|_| invalid("備份的情報包無效。"))?;
        let rules = self
            .yara
            .as_deref()
            .map(Rules::from_text)
            .transpose()
            .map_err(|_| invalid("備份的 YARA 規則無效。"))?;
        Ok(Prepared {
            preferences: self.preferences,
            policy: self.exceptions,
            intel,
            rules,
        })
    }
    pub fn save(&self, path: &Path, key: &Passphrase) -> Result<Value> {
        let text = serde_json::to_string(self)?;
        if text.len() > MAX_BODY {
            return Err(invalid("設定備份超過大小限制。").into());
        }
        vault::publish(path, |tmp| {
            {
                let db = connection(tmp, key, true)?;
                db.execute_batch(
                    "PRAGMA application_id=0x53544346; PRAGMA user_version=1;
                  CREATE TABLE settings(id INTEGER PRIMARY KEY CHECK(id=1), body TEXT NOT NULL);",
                )?;
                db.execute("INSERT INTO settings VALUES(1,?1)", [&text])?;
            }
            let back = Self::read(tmp, key)?;
            if serde_json::to_string(&back)? != text {
                return Err(invalid("備份核對失敗。").into());
            }
            Ok(back.prepare()?.summary())
        })
    }
    pub fn read(path: &Path, key: &Passphrase) -> Result<Self> {
        let meta = path.symlink_metadata()?;
        if !meta.is_file() || !(4096..=8 * 1024 * 1024).contains(&meta.len()) {
            return Err(invalid("設定備份大小或檔案類別不正確。").into());
        }
        vault::no_sidecars(path)?;
        let db = connection(path, key, false)?;
        let id: i64 = db.pragma_query_value(None, "application_id", |r| r.get(0))?;
        let version: i64 = db.pragma_query_value(None, "user_version", |r| r.get(0))?;
        if id != SETTINGS_ID
            || version != 1
            || db.query_row("PRAGMA integrity_check(1)", [], |r| r.get::<_, String>(0))? != "ok"
            || db.query_row("SELECT count(*) FROM settings", [], |r| r.get::<_, i64>(0))? != 1
        {
            return Err(invalid("檔案並非有效的 SentinelTrace 設定備份。").into());
        }
        let body: String =
            db.query_row("SELECT body FROM settings WHERE id=1", [], |r| r.get(0))?;
        if body.len() > MAX_BODY {
            return Err(invalid("設定備份超過大小限制。").into());
        }
        Ok(serde_json::from_str(&body).map_err(|_| invalid("備份設定格式不正確。"))?)
    }
}
fn connection(path: &Path, key: &Passphrase, write: bool) -> Result<Connection> {
    let db = vault::connect(path, write, Some(key))?;
    db.busy_timeout(Duration::from_secs(2))?;
    db.set_limit(Limit::SQLITE_LIMIT_LENGTH, MAX_BODY as i32 + 4096)?;
    db.execute_batch(
        "PRAGMA temp_store=MEMORY; PRAGMA synchronous=FULL; PRAGMA cell_size_check=ON;",
    )?;
    Ok(db)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pass(s: &str) -> Passphrase {
        Passphrase::new(format!("test-only-sealed-settings-{s}")).unwrap()
    }
    #[test]
    fn scope_and_restore_are_validated_before_changing_preferences() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        let mut prefs = Store::load(path.clone());
        let origin = prefs.current.clone();
        let new = Preferences {
            seconds: 111,
            dns_port: Some(5354),
            ..origin.clone()
        };
        prefs.save(new.clone(), false).unwrap();
        let mut moved = Store::load(path.clone());
        assert_eq!(moved.current, new);
        moved.save(origin.clone(), true).unwrap();
        assert_eq!(Store::load(path.clone()).current, origin);
        assert!(prefs.save(new.clone(), false).is_err());
        moved.undo().unwrap();
        assert_eq!(Store::load(path.clone()).current, new);
        assert!(moved.undo().is_err());
        assert!(
            moved
                .save(
                    Preferences {
                        seconds: 301,
                        ..origin.clone()
                    },
                    false
                )
                .is_err()
        );
        assert_eq!(moved.current, new);
        let mut value = json!(origin);
        value["webhook"] = "forbidden".into();
        let bytes = serde_json::to_vec(&value).unwrap();
        fs::write(&path, &bytes).unwrap();
        let mut invalid = Store::load(path.clone());
        assert!(invalid.warning.is_some());
        assert!(invalid.save(origin, true).is_err());
        assert_eq!(fs::read(path).unwrap(), bytes);
    }

    #[test]
    fn authenticated_settings_are_separate_from_history_and_revalidated() {
        let d = tempfile::tempdir().unwrap();
        let dest = d.path().join("secure.stsettings");
        let mut backup = Backup {
            version: 1,
            preferences: Preferences::default(),
            exceptions: Some(include_str!("../exceptions.example.json").into()),
            intelligence: Some(Pack::example().unwrap().describe(true)["document"].take()),
            yara: Some(include_str!("../Example.yar").into()),
        };
        backup.save(&dest, &pass("a")).unwrap();
        let intact = fs::read(&dest).unwrap();
        assert!(Backup::read(&dest, &pass("b")).is_err());
        assert!(backup.save(&dest, &pass("b")).is_err());
        assert_eq!(fs::read(&dest).unwrap(), intact);
        let corrupt = d.path().join("damaged.stsettings");
        let mut bytes = intact;
        bytes[4096 + 100] ^= 1;
        fs::write(&corrupt, bytes).unwrap();
        assert!(Backup::read(&corrupt, &pass("a")).is_err());
        assert!(crate::history::Database::open_keyed(&dest, false, Some(&pass("a"))).is_err());
        let ready = Backup::read(&dest, &pass("a")).unwrap().prepare().unwrap();
        assert_eq!(ready.intel.unwrap().sha256, Pack::example().unwrap().sha256);
        assert_eq!(ready.rules.unwrap().info.count, 1);
        assert_eq!(ready.policy, backup.exceptions);
        backup.yara = Some("bad rule".into());
        let bad = d.path().join("bad.stsettings");
        assert!(backup.save(&bad, &pass("a")).is_err());
        assert!(!bad.exists());
    }
}
