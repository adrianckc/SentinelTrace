//! SQLCipher boundary. The caller supplies a passphrase, never an SQL fragment.
//! No key, derived key or connection is stored in the portable settings.
use crate::{history::Result, store::invalid};
use rusqlite::{Connection, OpenFlags, config::DbConfig, limits::Limit};
use std::{
    fs,
    io::{self, Read},
    path::{Path, PathBuf},
    time::Duration,
};
use zeroize::Zeroizing;

pub const KEY_ENV: &str = "SENTINELTRACE_DB_PASSPHRASE";
pub const VAULT_NAME: &str = "history.secure.sqlite3";

pub struct Passphrase(Zeroizing<String>);
impl Passphrase {
    pub fn new(value: String) -> io::Result<Self> {
        let value = Zeroizing::new(value);
        if value.trim().chars().count() < 12
            || value.len() > 1024
            || value.chars().any(char::is_control)
            || value.starts_with("x'")
            || value.starts_with("X'")
        {
            return Err(invalid(
                "請使用至少 12 個字元、最多 1024 UTF-8 bytes 的密碼，不接受控制字元或原始金鑰格式。",
            ));
        }
        Ok(Self(value))
    }
    pub fn from_env() -> io::Result<Option<Self>> {
        match std::env::var(KEY_ENV) {
            Ok(v) => Self::new(v).map(Some),
            Err(std::env::VarError::NotPresent) => Ok(None),
            Err(_) => Err(invalid("Invalid database passphrase encoding.")),
        }
    }
    pub fn from_pipe() -> io::Result<Self> {
        use std::io::IsTerminal;
        let stdin = io::stdin();
        if stdin.is_terminal() {
            return Err(invalid(
                "Use a private input pipe, or set the password in the process environment. Terminal echo is not allowed.",
            ));
        }
        let mut input = Zeroizing::new(String::new());
        stdin
            .lock()
            .take(1027)
            .read_to_string(&mut input)
            .map_err(|_| invalid("Unable to read a UTF-8 passphrase."))?;
        if input.ends_with('\n') {
            input.pop();
            if input.ends_with('\r') {
                input.pop();
            }
        }
        Self::new(std::mem::take(&mut *input))
    }

    #[cfg(windows)]
    fn apply(&self, db: &Connection) -> Result<()> {
        use rusqlite::ffi;
        let bytes = self.0.as_bytes();
        // SAFETY: db owns the handle. SQLCipher copies the bounded password
        // synchronously. No SQL text, CString or interpolated pragma is used.
        let rc = unsafe {
            ffi::sqlite3_key(
                db.handle(),
                bytes.as_ptr().cast(),
                i32::try_from(bytes.len())?,
            )
        };
        if rc != ffi::SQLITE_OK {
            return Err(invalid("SQLCipher 初始化失敗。").into());
        }
        let active = db.query_row("PRAGMA cipher_status", [], |r| r.get::<_, String>(0));
        if !matches!(active.as_deref(), Ok("1")) {
            return Err(invalid("SQLCipher 未啟用，已拒絕繼續。").into());
        }
        // sqlcipher derives the key lazily. Require a real database read.
        db.query_row("SELECT count(*) FROM sqlite_schema", [], |_| Ok(()))
            .map_err(|_| invalid("無法解鎖。請檢查密碼、資料庫格式或檔案完整性。"))?;
        Ok(())
    }

    #[cfg(not(windows))]
    fn apply(&self, _: &Connection) -> Result<()> {
        let _ = &self.0;
        Err(invalid("SQLCipher support requires the Windows build.").into())
    }
}

pub fn protected_path(path: &Path) -> bool {
    let name = path
        .file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .to_ascii_lowercase();
    name.ends_with(".secure.sqlite3") || name.ends_with(".stsettings")
}

/// Never fall back to the previous plaintext archive when a protected
/// sibling is present, even if its header is damaged.
pub fn preferred(root: &Path) -> io::Result<PathBuf> {
    let encrypted = root.join(VAULT_NAME);
    let legacy = root.join("history.sqlite3");
    if !encrypted.try_exists()? && legacy.try_exists()? {
        safeguard(&encrypted)?;
        no_sidecars(&encrypted)?;
        return Ok(legacy);
    }
    Ok(encrypted)
}

pub fn encrypted_sibling(path: &Path) -> PathBuf {
    if protected_path(path) {
        return path.to_owned();
    }
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    if path.extension().is_some_and(|e| e == "sqlite3") {
        name = path.file_stem().unwrap_or_default().to_os_string();
    }
    name.push(".secure.sqlite3");
    path.with_file_name(name)
}

fn companions(path: &Path) -> impl Iterator<Item = PathBuf> + '_ {
    ["-journal", "-wal", "-shm"].into_iter().map(|suffix| {
        let mut name = path.as_os_str().to_os_string();
        name.push(suffix);
        PathBuf::from(name)
    })
}

pub(crate) fn safeguard(path: &Path) -> io::Result<()> {
    // Recheck storage and its journals on each open, including after moves.
    crate::portable::check_file(path)?;
    for p in companions(path) {
        crate::portable::checked(&p, false)?;
    }
    Ok(())
}

/// An unknown, unreadable or corrupt file is never classified as unencrypted.
pub fn state(path: &Path, unlocked: bool) -> io::Result<&'static str> {
    safeguard(path)?;
    match path.symlink_metadata() {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok("empty"),
        Ok(meta) if meta.is_file() && meta.len() >= 16 => {}
        _ => return Err(invalid("資料庫路徑不正確或檔案不完整。")),
    }
    let mut header = [0; 16];
    fs::File::open(path)?.read_exact(&mut header)?;
    if &header == b"SQLite format 3\0" {
        if protected_path(path) || unlocked {
            return Err(invalid("加密資料庫位置出現未加密檔案。"));
        }
        return Ok("plain");
    }
    Ok(if unlocked { "open" } else { "locked" })
}

// Install limits and disable schema programs before the first schema read.
pub(crate) fn harden(db: &Connection) -> Result<()> {
    db.busy_timeout(Duration::from_secs(3))?;
    db.set_db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true)?;
    db.set_db_config(DbConfig::SQLITE_DBCONFIG_TRUSTED_SCHEMA, false)?;
    db.set_db_config(DbConfig::SQLITE_DBCONFIG_ENABLE_TRIGGER, false)?;
    db.set_db_config(DbConfig::SQLITE_DBCONFIG_ENABLE_VIEW, false)?;
    db.set_limit(Limit::SQLITE_LIMIT_ATTACHED, 0)?;
    db.set_limit(Limit::SQLITE_LIMIT_LENGTH, 8 * 1024 * 1024)?;
    db.set_limit(Limit::SQLITE_LIMIT_SQL_LENGTH, 65536)?;
    Ok(())
}

pub(crate) fn connect(path: &Path, write: bool, key: Option<&Passphrase>) -> Result<Connection> {
    safeguard(path)?;
    let flags = if write {
        OpenFlags::SQLITE_OPEN_READ_WRITE
    } else {
        OpenFlags::SQLITE_OPEN_READ_ONLY
    };
    let db = Connection::open_with_flags(
        path,
        flags | OpenFlags::SQLITE_OPEN_NO_MUTEX | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    harden(&db)?;
    if let Some(password) = key {
        password.apply(&db)?;
    }
    Ok(db)
}

pub(crate) fn no_sidecars(path: &Path) -> io::Result<()> {
    for name in companions(path) {
        match fs::symlink_metadata(name) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            _ => return Err(invalid("目標旁存在 SQLite 暫存檔。請改用其他新檔名。")),
        }
    }
    Ok(())
}

/// Build, close and independently reopen a new file in the destination
/// directory. Publish it only after verification, without replacing anything.
#[cfg(windows)]
pub(crate) fn publish<T>(path: &Path, build: impl FnOnce(&Path) -> Result<T>) -> Result<T> {
    use tempfile::Builder;
    safeguard(path)?;
    if path.as_os_str().is_empty() || path == Path::new(":memory:") || path.try_exists()? {
        return Err(invalid("請選擇不存在的新檔案，原檔不會被取代。").into());
    }
    no_sidecars(path)?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let tmp = Builder::new()
        .prefix(".sentinel-")
        .tempfile_in(parent)?
        .into_temp_path();
    let result = build(&tmp)?;
    no_sidecars(&tmp)?;
    fs::OpenOptions::new().write(true).open(&tmp)?.sync_all()?;
    no_sidecars(path)?;
    tmp.persist_noclobber(path).map_err(|e| e.error)?;
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn key_policy_rejects_short_control_or_raw_keys() {
        for s in [
            "",
            "short",
            "       abcde       ",
            "x'0123456789012345'",
            "123456789012\n",
            "a\0secret-key-for-tests",
        ] {
            assert!(Passphrase::new(s.to_string()).is_err());
        }
        assert!(Passphrase::new("未有密碼不會自動寫入資料庫".into()).is_ok());
        assert!(Passphrase::new("密".repeat(342)).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn a_leftover_encrypted_journal_must_not_select_the_legacy_file() {
        let dir = tempfile::tempdir().unwrap();
        let old = dir.path().join("history.sqlite3");
        fs::write(&old, b"SQLite format 3\0").unwrap();
        let dest = dir.path().join(VAULT_NAME);
        assert_eq!(preferred(dir.path()).unwrap(), old);
        fs::write(dest.with_extension("sqlite3-wal"), b"pending").unwrap();
        assert!(preferred(dir.path()).is_err());
        assert!(safeguard(&dir.path().join("settings.json:stream")).is_err());
        assert_eq!(fs::read(&old).unwrap(), b"SQLite format 3\0");
    }

    #[cfg(windows)]
    #[test]
    fn failed_publish_and_racing_destinations_are_non_destructive() {
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join(VAULT_NAME);
        let old = dir.path().join("history.sqlite3");
        fs::write(&old, b"SQLite format 3\0").unwrap();
        assert_eq!(preferred(dir.path()).unwrap(), old);
        let r: Result<()> = publish(&dest, |p| {
            fs::write(p, b"incomplete")?;
            Err(invalid("simulated validation failure").into())
        });
        assert!(r.is_err() && !dest.exists());
        let result = publish(&dest, |p| {
            fs::write(p, b"testing")?;
            fs::write(&dest, b"race")?;
            Ok(())
        });
        assert!(result.is_err());
        assert_eq!(fs::read(&dest).unwrap(), b"race");
        assert_eq!(preferred(dir.path()).unwrap(), dest);
        assert!(state(&dest, false).is_err());
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 2);
    }
}
