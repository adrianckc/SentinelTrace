//! Authenticode on the open file with offline trust policy. A catalog member
//! digest is calculated by Windows; it is NOT the whole-file SHA-256.
use super::Signature;
use std::{
    fs::{File, OpenOptions},
    io::{self, Seek},
    os::windows::{
        ffi::OsStrExt,
        fs::{MetadataExt, OpenOptionsExt},
        io::AsRawHandle,
    },
    path::{Component, Path, PathBuf, Prefix},
    ptr::{null, null_mut},
};
use windows_sys::{
    Win32::{
        Foundation::*,
        Security::{
            Cryptography::{Catalog::*, *},
            WinTrust::*,
        },
        Storage::FileSystem::*,
        System::{
            Threading::*,
            WindowsProgramming::{DRIVE_FIXED, DRIVE_REMOVABLE},
        },
    },
    core::w,
};

pub(super) fn local(path: &Path, options: &mut OpenOptions) -> io::Result<()> {
    let reject = || {
        io::Error::other(
            "select a local disk file without links, devices, placeholders or alternate streams",
        )
    };
    let Some(Component::Prefix(p)) = path.components().next() else {
        return Err(reject());
    };
    let Prefix::Disk(letter) = p.kind() else {
        return Err(reject());
    };
    let root = [u16::from(letter), 58, 92, 0];
    // SAFETY: root holds a NUL-terminated drive root.
    if !matches!(
        unsafe { GetDriveTypeW(root.as_ptr()) },
        DRIVE_FIXED | DRIVE_REMOVABLE
    ) {
        return Err(reject());
    }
    for c in path.components() {
        if let Component::Normal(name) = c {
            let s = name.to_string_lossy().to_ascii_uppercase();
            let stem = s.split('.').next().unwrap_or_default().trim_end();
            if s.contains(':')
                || s.ends_with([' ', '.'])
                || matches!(stem, "AUX" | "NUL" | "CON" | "PRN" | "CONIN$" | "CONOUT$")
                || stem
                    .strip_prefix("COM")
                    .or_else(|| stem.strip_prefix("LPT"))
                    .is_some_and(|suffix| {
                        matches!(
                            suffix,
                            "0" | "1"
                                | "2"
                                | "3"
                                | "4"
                                | "5"
                                | "6"
                                | "7"
                                | "8"
                                | "9"
                                | "¹"
                                | "²"
                                | "³"
                        )
                    })
            {
                return Err(reject());
            }
        }
    }
    let mut current = PathBuf::new();
    for c in path.components() {
        current.push(c);
        if matches!(c, Component::Normal(_)) {
            let flags = current.symlink_metadata()?.file_attributes();
            if flags
                & (FILE_ATTRIBUTE_REPARSE_POINT
                    | FILE_ATTRIBUTE_OFFLINE
                    | FILE_ATTRIBUTE_RECALL_ON_OPEN
                    | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS)
                != 0
            {
                return Err(reject());
            }
        }
    }
    options
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    Ok(())
}

pub(super) fn disk(file: &File) -> io::Result<()> {
    // SAFETY: the borrowed file owns its handle throughout.
    if unsafe { GetFileType(file.as_raw_handle()) } != FILE_TYPE_DISK
        || file.metadata()?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
    {
        return Err(io::Error::other("not a regular disk file"));
    }
    Ok(())
}

pub(super) fn image_path(pid: u32) -> io::Result<PathBuf> {
    let mut buf = vec![0u16; 32768];
    let mut len = buf.len() as u32;
    // SAFETY: query-only handle, writable buffer of len UTF-16 code units,
    // and the handle is closed exactly once even on query failure.
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if h.is_null() {
            return Err(io::Error::last_os_error());
        }
        let ok = QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut len);
        let err = io::Error::last_os_error();
        CloseHandle(h);
        if ok == 0 {
            return Err(err);
        }
    }
    Ok(PathBuf::from(
        String::from_utf16(&buf[..len as usize]).map_err(io::Error::other)?,
    ))
}

fn classify(status: i32) -> &'static str {
    match status {
        0 => "trusted",
        TRUST_E_NOSIGNATURE => "unsigned",
        TRUST_E_BAD_DIGEST => "bad_digest",
        TRUST_E_MALFORMED_SIGNATURE => "malformed",
        CERT_E_REVOKED => "revoked",
        TRUST_E_EXPLICIT_DISTRUST => "distrusted",
        CERT_E_EXPIRED => "expired",
        CERT_E_UNTRUSTEDROOT
        | CERT_E_CHAINING
        | CERT_E_UNTRUSTEDCA
        | TRUST_E_SUBJECT_NOT_TRUSTED
        | TRUST_E_CERT_SIGNATURE
        | CERT_E_WRONG_USAGE => "untrusted",
        TRUST_E_SUBJECT_FORM_UNKNOWN | TRUST_E_PROVIDER_UNKNOWN => "unsupported",
        _ => "error",
    }
}

// SAFETY: data and its union members must reference the selected file or
// catalog with all linked data kept alive for VERIFY and CLOSE.
unsafe fn verify(choice: u32, info: WINTRUST_DATA_0, method: &str) -> Signature {
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    let mut data = WINTRUST_DATA {
        cbStruct: size_of::<WINTRUST_DATA>() as u32,
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_NONE,
        dwUnionChoice: choice,
        Anonymous: info,
        dwStateAction: WTD_STATEACTION_VERIFY,
        dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE,
        ..Default::default()
    };
    // SAFETY: provider-owned pointers are used only during the retained
    // trust state and each optional intermediate result is null-checked.
    unsafe {
        let status = WinVerifyTrust(INVALID_HANDLE_VALUE, &mut action, (&raw mut data).cast());
        let mut subject = None;
        let mut issuer = None;
        if !data.hWVTStateData.is_null() {
            let provider = WTHelperProvDataFromStateData(data.hWVTStateData);
            if !provider.is_null() {
                let signer = WTHelperGetProvSignerFromChain(provider, 0, 0, 0);
                if !signer.is_null()
                    && let Some(cert) = WTHelperGetProvCertFromChain(signer, 0).as_ref()
                    && !cert.pCert.is_null()
                {
                    let name = |flags: u32| {
                        let mut buf = [0u16; 512];
                        let n = CertGetNameStringW(
                            cert.pCert,
                            CERT_NAME_SIMPLE_DISPLAY_TYPE,
                            flags,
                            null(),
                            buf.as_mut_ptr(),
                            buf.len() as u32,
                        );
                        (n > 1 && n as usize <= buf.len())
                            .then(|| String::from_utf16_lossy(&buf[..n as usize - 1]))
                    };
                    subject = name(0);
                    issuer = name(CERT_NAME_ISSUER_FLAG);
                }
            }
        }
        data.dwStateAction = WTD_STATEACTION_CLOSE;
        WinVerifyTrust(INVALID_HANDLE_VALUE, &mut action, (&raw mut data).cast());
        Signature {
            state: classify(status).into(),
            method: method.into(),
            status: Some(format!("0x{:08X}", status as u32)),
            subject,
            issuer,
            cache_only: true,
            revocation_checked: false,
        }
    }
}

struct Catalog {
    admin: isize,
    entry: isize,
}
impl Drop for Catalog {
    fn drop(&mut self) {
        // SAFETY: these are acquired handles owned solely by this object.
        unsafe {
            if self.entry != 0 {
                CryptCATAdminReleaseCatalogContext(self.admin, self.entry, 0);
            }
            CryptCATAdminReleaseContext(self.admin, 0);
        }
    }
}
fn catalog(path: &[u16], mut file: &File) -> io::Result<Option<Signature>> {
    file.rewind()?;
    let mut admin = 0;
    let h = file.as_raw_handle();
    // SAFETY: the admin context, member handle, output buffers and UTF-16
    // strings are live until verification completes. No catalog is installed.
    unsafe {
        if CryptCATAdminAcquireContext2(&mut admin, null(), w!("SHA256"), null(), 0) == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut ctx = Catalog { admin, entry: 0 };
        let mut hash = [0u8; 32];
        let mut len = hash.len() as u32;
        if CryptCATAdminCalcHashFromFileHandle2(admin, h, &mut len, hash.as_mut_ptr(), 0) == 0
            || len != 32
        {
            return Err(io::Error::last_os_error());
        }
        SetLastError(0);
        ctx.entry = CryptCATAdminEnumCatalogFromHash(admin, hash.as_ptr(), len, 0, null_mut());
        if ctx.entry == 0 {
            let err = GetLastError();
            if err == 0 || err == ERROR_NOT_FOUND || err == CRYPT_E_NOT_FOUND as u32 {
                return Ok(None);
            }
            return Err(io::Error::from_raw_os_error(err as i32));
        }
        let mut info = CATALOG_INFO {
            cbStruct: size_of::<CATALOG_INFO>() as u32,
            ..Default::default()
        };
        if CryptCATCatalogInfoFromContext(ctx.entry, &mut info, 0) == 0 {
            return Err(io::Error::last_os_error());
        }
        let tag: String = hash.iter().map(|b| format!("{b:02X}")).collect();
        let tag: Vec<_> = tag.encode_utf16().chain([0]).collect();
        file.rewind()?;
        let mut member = WINTRUST_CATALOG_INFO {
            cbStruct: size_of::<WINTRUST_CATALOG_INFO>() as u32,
            pcwszCatalogFilePath: info.wszCatalogFile.as_ptr(),
            pcwszMemberTag: tag.as_ptr(),
            pcwszMemberFilePath: path.as_ptr(),
            hMemberFile: h,
            pbCalculatedFileHash: hash.as_mut_ptr(),
            cbCalculatedFileHash: len,
            hCatAdmin: admin,
            ..Default::default()
        };
        Ok(Some(verify(
            WTD_CHOICE_CATALOG,
            WINTRUST_DATA_0 {
                pCatalog: &mut member,
            },
            "catalog_sha256",
        )))
    }
}

pub(super) fn signature(path: &Path, mut file: &File, pe: bool) -> Signature {
    let path: Vec<_> = path.as_os_str().encode_wide().chain([0]).collect();
    let mut info = WINTRUST_FILE_INFO {
        cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: path.as_ptr(),
        hFile: file.as_raw_handle(),
        ..Default::default()
    };
    if file.rewind().is_err() {
        return Signature {
            state: "error".into(),
            method: "file".into(),
            status: None,
            subject: None,
            issuer: None,
            cache_only: true,
            revocation_checked: false,
        };
    }
    // SAFETY: info, file and its NUL-terminated path live through both calls.
    let mut result = unsafe {
        verify(
            WTD_CHOICE_FILE,
            WINTRUST_DATA_0 { pFile: &mut info },
            "embedded",
        )
    };
    if matches!(result.state.as_str(), "unsupported" | "error") {
        result.method = "file".into();
    }
    if result.state == "unsigned" {
        result.method = "none".into();
        if pe {
            match catalog(&path, file) {
                Ok(Some(s)) => return s,
                Ok(None) => {}
                Err(e) => {
                    result.method = "catalog_sha256".into();
                    result.state = "error".into();
                    result.status = e.raw_os_error().map(|n| format!("0x{:08X}", n as u32));
                }
            }
        }
    }
    result
}
