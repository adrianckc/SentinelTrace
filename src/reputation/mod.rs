//! Local, on-demand inspection of a single on-disk image. No code is executed.
mod rules;
#[cfg(windows)]
mod windows;
use crate::model::Process;
pub use rules::{Hit, RuleSet, Rules, Yara};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

const FILE_LIMIT: u64 = 128 * 1024 * 1024;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Signature {
    pub state: String,
    pub method: String,
    pub status: Option<String>,
    pub subject: Option<String>,
    pub issuer: Option<String>,
    pub cache_only: bool,
    pub revocation_checked: bool,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Signal {
    pub code: String,
    pub points: u8,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Assessment {
    pub schema: u8,
    pub scanned_us: i64,
    pub process: Option<Process>,
    pub path: String,
    pub size: u64,
    pub sha256: String,
    pub expected: Option<String>,
    pub hash_match: Option<bool>,
    pub pe: bool,
    pub signature: Signature,
    pub yara: Yara,
    pub signals: Vec<Signal>,
    pub score: u8,
}

fn digest(data: &[u8]) -> String {
    format!("{:x}", Sha256::digest(data))
}
pub fn normalize_hash(s: &str) -> io::Result<String> {
    if s.len() != 64 || !s.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err(io::Error::other("expected 64 hexadecimal SHA-256 digits"));
    }
    Ok(s.to_ascii_lowercase())
}

pub(crate) fn read_local(path: &Path, limit: u64) -> io::Result<(PathBuf, File, Vec<u8>)> {
    let path = std::path::absolute(path)?;
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(windows)]
    windows::local(&path, &mut options)?;
    let check = |meta: &fs::Metadata| {
        if !meta.is_file() || meta.len() > limit {
            Err(io::Error::other(format!(
                "select a regular file of at most {limit} bytes"
            )))
        } else {
            Ok(())
        }
    };
    check(&fs::symlink_metadata(&path)?)?;
    let mut file = options.open(&path)?;
    #[cfg(windows)]
    windows::disk(&file)?;
    let before = file.metadata()?;
    check(&before)?;
    let mut bytes = Vec::with_capacity(before.len() as usize);
    Read::by_ref(&mut file)
        .take(limit + 1)
        .read_to_end(&mut bytes)?;
    let after = file.metadata()?;
    if before.len() != bytes.len() as u64
        || before.len() != after.len()
        || before.modified()? != after.modified()?
    {
        return Err(io::Error::other("file changed during inspection"));
    }
    Ok((path, file, bytes))
}

fn is_pe(bytes: &[u8]) -> bool {
    bytes.starts_with(b"MZ")
        && bytes
            .get(60..64)
            .and_then(|a| bytes.get(u32::from_le_bytes(a.try_into().ok()?) as usize..))
            .is_some_and(|s| s.starts_with(b"PE\0\0"))
}
impl Assessment {
    fn evaluate(&mut self) {
        let mut add = |code: &str, points: u8| {
            self.signals.push(Signal {
                code: code.to_owned(),
                points,
            })
        };
        if self.hash_match == Some(false) {
            add("hash_mismatch", 85);
        }
        match self.signature.state.as_str() {
            "bad_digest" => add("bad_digest", 70),
            "revoked" | "distrusted" => add("signature_distrusted", 65),
            "untrusted" | "expired" | "malformed" => add("signature_untrusted", 25),
            "unsigned" if self.pe => add("unsigned_pe", 12),
            "error" | "unsupported" if self.pe => add("signature_unknown", 5),
            _ => {}
        }
        let p = self.path.to_ascii_lowercase().replace('\\', "/");
        if self.pe {
            if p.split('/')
                .any(|c| matches!(c, "downloads" | "temp" | "tmp"))
            {
                add("transient_path", 10);
            }
            let name = p.rsplit('/').next().unwrap_or_default();
            if name.rsplit_once('.').is_some_and(|(stem, _)| {
                [".pdf", ".jpg", ".doc", ".docx", ".txt", ".png"]
                    .iter()
                    .any(|e| stem.ends_with(e))
            }) {
                add("double_extension", 20);
            }
        }
        if self
            .yara
            .matches
            .iter()
            .any(|m| m.source == "builtin" && m.rule != "ST_Test_Marker")
        {
            add("builtin_indicator", 25);
        }
        if self.yara.matches.iter().any(|m| m.source == "custom") {
            add("custom_match", 35);
        }
        self.score = self
            .signals
            .iter()
            .map(|s| u16::from(s.points))
            .sum::<u16>()
            .min(100) as u8;
    }
}

pub fn inspect_file(
    path: &Path,
    expected: Option<&str>,
    rules: Option<&Rules>,
) -> io::Result<Assessment> {
    let expected = expected.map(normalize_hash).transpose()?;
    let (path, file, bytes) = read_local(path, FILE_LIMIT)?;
    let sha256 = digest(&bytes);
    let pe = is_pe(&bytes);
    let yara = rules::scan(&bytes, rules)?;
    #[cfg(windows)]
    let signature = windows::signature(&path, &file, pe);
    #[cfg(not(windows))]
    let signature = Signature {
        state: "unsupported".into(),
        method: "none".into(),
        status: None,
        subject: None,
        issuer: None,
        cache_only: true,
        revocation_checked: false,
    };
    drop(file);
    let mut out = Assessment {
        schema: 1,
        scanned_us: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(io::Error::other)?
            .as_micros() as i64,
        path: path
            .to_str()
            .ok_or_else(|| io::Error::other("invalid Unicode path"))?
            .into(),
        process: None,
        size: bytes.len() as u64,
        pe,
        hash_match: expected.as_ref().map(|s| s == &sha256),
        expected,
        sha256,
        signature,
        yara,
        score: 0,
        signals: Vec::new(),
    };
    out.evaluate();
    Ok(out)
}
#[cfg(windows)]
pub fn inspect_pid(
    pid: u32,
    birth: Option<&str>,
    expected: Option<&str>,
    rules: Option<&Rules>,
) -> io::Result<Assessment> {
    let identity = || {
        crate::windows::process_tree(Some(pid))?
            .into_iter()
            .find(|n| n.process.pid == pid && n.process.birth.is_some())
            .map(|n| n.process)
            .ok_or_else(|| io::Error::other("process identity unavailable"))
    };
    let before = identity()?;
    if birth.is_some() && before.birth.as_deref() != birth {
        return Err(io::Error::other("selected PID has changed"));
    }
    let path = windows::image_path(pid)?;
    let mut result = inspect_file(&path, expected, rules)?;
    if windows::image_path(pid)? != path || identity()? != before {
        return Err(io::Error::other("process changed during inspection"));
    }
    result.process = Some(before);
    Ok(result)
}
#[cfg(not(windows))]
pub fn inspect_pid(
    _: u32,
    _: Option<&str>,
    _: Option<&str>,
    _: Option<&Rules>,
) -> io::Result<Assessment> {
    Err(io::Error::other("live image inspection requires Windows"))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_hash_and_reasons() {
        assert_eq!(
            digest(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        let path = Path::new("Example-marker.txt");
        let a = inspect_file(path, Some(&"0".repeat(64)), None).unwrap();
        assert_eq!(a.hash_match, Some(false));
        assert_eq!(a.score, 85);
        assert_eq!(a.signals[0].code, "hash_mismatch");
        let ok = inspect_file(path, Some(&a.sha256.to_uppercase()), None).unwrap();
        assert_eq!(ok.hash_match, Some(true));
        assert_eq!(ok.score, 0);
        assert!(normalize_hash(&"x".repeat(64)).is_err());
        assert!(inspect_file(Path::new("."), None, None).is_err());
    }
    #[cfg(windows)]
    #[test]
    fn live_identity_rejects_stale_selection() {
        let pid = std::process::id();
        assert!(inspect_pid(pid, Some("seq:0"), None, None).is_err());
        let a = inspect_pid(pid, None, None, None).unwrap();
        assert_eq!(a.process.unwrap().pid, pid);
        assert!(a.pe);
        assert_eq!(a.signature.state, "unsigned");
    }
}
