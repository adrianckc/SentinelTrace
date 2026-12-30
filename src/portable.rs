//! Relocatable layout. The marker is a switch, never a source of paths.
use crate::store::invalid;
use serde_json::{Value, json};
use std::{
    env, fs,
    io::{self, Write},
    path::{Path, PathBuf},
};

pub const MARKER: &str = "SentinelTrace.portable";

pub fn home() -> io::Result<PathBuf> {
    env::current_exe()?
        .parent()
        .map(Path::to_owned)
        .ok_or_else(|| invalid("Cannot locate the application directory."))
}

pub fn enabled() -> io::Result<bool> {
    let p = home()?.join(MARKER);
    match p.symlink_metadata() {
        Ok(m) if m.is_file() => Ok(true),
        Ok(_) => Err(invalid("Invalid portable marker.")),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

pub(crate) fn check_file(p: &Path) -> io::Result<()> {
    #[cfg(windows)]
    if p.components().any(|component| {
        matches!(component, std::path::Component::Normal(s) if s.to_string_lossy().contains(':'))
    }) {
        return Err(invalid("不接受 Windows 替代資料串流。"));
    }
    if let Some(parent) = p.parent().filter(|p| !p.as_os_str().is_empty()) {
        checked(parent, true)?;
    }
    checked(p, false)
}

pub(crate) fn checked(p: &Path, directory: bool) -> io::Result<()> {
    match p.symlink_metadata() {
        Ok(m) => {
            #[cfg(windows)]
            {
                use std::os::windows::fs::MetadataExt;
                if m.file_attributes()
                    & windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT
                    != 0
                {
                    return Err(invalid("Portable storage cannot use a reparse point."));
                }
            }
            if m.is_symlink() || (if directory { !m.is_dir() } else { !m.is_file() }) {
                return Err(invalid("Invalid portable storage location."));
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => (),
        Err(e) => return Err(e),
    }
    Ok(())
}

#[cfg(windows)]
fn local_drive(path: &Path) -> bool {
    use std::path::{Component, Prefix};
    use windows_sys::Win32::{
        Storage::FileSystem::GetDriveTypeW,
        System::WindowsProgramming::{DRIVE_FIXED, DRIVE_RAMDISK, DRIVE_REMOVABLE},
    };
    let Some(Component::Prefix(p)) = path.components().next() else {
        return false;
    };
    let (Prefix::Disk(letter) | Prefix::VerbatimDisk(letter)) = p.kind() else {
        return false;
    };
    let root = [u16::from(letter), u16::from(b':'), u16::from(b'\\'), 0];
    // SAFETY: a NUL-terminated drive root, held alive for the whole call.
    matches!(
        unsafe { GetDriveTypeW(root.as_ptr()) },
        DRIVE_FIXED | DRIVE_REMOVABLE | DRIVE_RAMDISK
    )
}

pub fn data(create: bool) -> io::Result<PathBuf> {
    let dir = home()?.join("Data");
    #[cfg(windows)]
    if !local_drive(&dir) {
        return Err(invalid("請先解壓到本機可寫入的資料夾。"));
    }
    checked(&dir, true)?;
    if create {
        fs::create_dir_all(&dir)
            .map_err(|_| invalid("無法建立便攜資料夾。請將程式解壓到可寫入的本機目錄。"))?;
        checked(&dir, true)?;
    }
    for name in [
        "settings.json",
        "history.secure.sqlite3",
        "history.secure.sqlite3-journal",
        "history.secure.sqlite3-wal",
        "history.secure.sqlite3-shm",
        "history.sqlite3",
        "history.sqlite3-journal",
        "history.sqlite3-wal",
        "history.sqlite3-shm",
    ] {
        checked(&dir.join(name), false)?;
    }
    checked(&dir.join("WebView2"), true)?;
    Ok(dir)
}

pub fn resolve(name: &str) -> io::Result<PathBuf> {
    if name == "@portable" {
        crate::vault::preferred(&data(false)?)
    } else if name == "@vault" {
        Ok(data(false)?.join(crate::vault::VAULT_NAME))
    } else {
        Ok(name.into())
    }
}
pub fn paths() -> io::Result<Value> {
    let root = home()?;
    let dir = data(false)?;
    Ok(
        json!({"enabled":enabled()?,"directory":root,"data":dir,"database":crate::vault::preferred(&dir)?,
        "vault":dir.join(crate::vault::VAULT_NAME),"settings":dir.join("settings.json"),
        "webview":dir.join("WebView2"),"version":env!("CARGO_PKG_VERSION")}),
    )
}
pub fn show() -> io::Result<()> {
    writeln!(io::stdout().lock(), "{}", paths()?)
}

/// Explicit only. Leave no probe, history, preference or browser file behind.
#[cfg(windows)]
pub fn check() -> io::Result<Value> {
    use std::io::{Read, Seek};
    let root = home()?;
    for name in ["sentineltrace.exe", "sentineltrace-desktop.exe"] {
        let file = root.join(name);
        checked(&file, false)?;
        if !file.is_file() {
            return Err(invalid("便攜版缺少程式檔案，請將兩個 EXE 一併解壓。"));
        }
    }
    let dir = data(true)?;
    let mut file = tempfile::Builder::new()
        .prefix(".check-")
        .tempfile_in(&dir)?;
    let expected = b"SentinelTrace";
    file.write_all(expected)?;
    file.as_file().sync_all()?;
    file.rewind()?;
    let mut probe = [0; 13];
    file.read_exact(&mut probe)?;
    file.close()?;
    if &probe != expected {
        return Err(invalid("無法核對便攜資料夾，請檢查儲存裝置。"));
    }
    let mut result = paths()?;
    result["cli"] = true.into();
    result["desktop"] = true.into();
    result["writable"] = true.into();
    Ok(result)
}

#[cfg(windows)]
pub fn show_check() -> io::Result<()> {
    writeln!(io::stdout().lock(), "{}", check()?)
}
