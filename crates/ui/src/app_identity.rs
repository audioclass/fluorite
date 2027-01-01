//! On-demand, ordinary-user selected-executable metadata.
//! This is display information, never a policy or historical identity source.
//! No process is launched, no hostname is resolved, and WinTrust is cache-only.
use std::{
    collections::BTreeSet,
    fs::{File, OpenOptions},
    mem::size_of,
    os::windows::{
        fs::{MetadataExt, OpenOptionsExt},
        io::AsRawHandle,
    },
    path::PathBuf,
    ptr::{null, null_mut},
};
use windows_sys::Win32::{
    Foundation::{
        CloseHandle, ERROR_NO_MORE_FILES, FILETIME, GetLastError, HANDLE, INVALID_HANDLE_VALUE,
        TRUST_E_BAD_DIGEST, TRUST_E_NOSIGNATURE, WAIT_TIMEOUT,
    },
    Security::{
        Cryptography::{CERT_NAME_SIMPLE_DISPLAY_TYPE, Catalog::*, CertGetNameStringW},
        WinTrust::*,
    },
    Storage::FileSystem::*,
    System::{
        Diagnostics::ToolHelp::*,
        SystemInformation::GetSystemTimePreciseAsFileTime,
        Threading::{
            GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
            QueryFullProcessImageNameW, WaitForSingleObject,
        },
    },
};

#[derive(Debug, Clone)]
pub(super) struct Details {
    pub(super) publisher: String,
    pub(super) signature: String,
    pub(super) started_by: String,
}

impl Default for Details {
    fn default() -> Self {
        Self {
            publisher: "Unknown".into(),
            signature: "Not verified".into(),
            started_by: "Unknown (current parent unavailable)".into(),
        }
    }
}

fn valid_local_file_syntax(path: &str, suffix: &str) -> bool {
    let b = path.as_bytes();
    if b.len() < 7
        || b.len() > 4096
        || !b[0].is_ascii_alphabetic()
        || &b[1..3] != b":\\"
        || !path.to_ascii_lowercase().ends_with(suffix)
        || path[3..].contains([':', '/', '*', '?', '"', '<', '>', '|'])
        || path.chars().any(char::is_control)
    {
        return false;
    }
    path[3..].split('\\').all(|part| {
        if part.is_empty() || part.ends_with(['.', ' ']) {
            return false;
        }
        let stem = part
            .split('.')
            .next()
            .unwrap_or_default()
            .trim_end()
            .to_ascii_uppercase();
        let reserved_prefix = stem
            .strip_prefix("COM")
            .or_else(|| stem.strip_prefix("LPT"));
        !matches!(
            stem.as_str(),
            "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$" | "CLOCK$"
        ) && !reserved_prefix.is_some_and(|n| {
            matches!(
                n,
                "0" | "1"
                    | "2"
                    | "3"
                    | "4"
                    | "5"
                    | "6"
                    | "7"
                    | "8"
                    | "9"
                    | "\u{00b9}"
                    | "\u{00b2}"
                    | "\u{00b3}"
            )
        })
    })
}

fn exact_path(a: &str, b: &str) -> bool {
    // Preserve the collector's exact-case path identity, apart from drive letter.
    // In particular don't conflate separate files in a case-sensitive directory.
    a.as_bytes().get(1) == Some(&b':')
        && b.as_bytes().get(1) == Some(&b':')
        && a.get(..1)
            .zip(b.get(..1))
            .is_some_and(|(x, y)| x.eq_ignore_ascii_case(y))
        && a.get(1..) == b.get(1..)
}

fn final_name(file: &File) -> Option<String> {
    let mut buf = [0u16; 4096];
    let n = unsafe {
        GetFinalPathNameByHandleW(
            file.as_raw_handle(),
            buf.as_mut_ptr(),
            buf.len() as u32,
            FILE_NAME_NORMALIZED | VOLUME_NAME_DOS,
        )
    } as usize;
    if n == 0 || n >= buf.len() {
        return None;
    }
    let s = String::from_utf16(&buf[..n]).ok()?;
    Some(s.strip_prefix(r"\\?\")?.to_owned())
}

/// Check each path component as a non-followed directory and retain the
/// ancestor handles with no write/delete sharing through verification.
/// The file is held open read-only and its final resolved local name is checked.
fn open_local_file(path: &str, suffix: &str) -> Option<(Vec<File>, File)> {
    if !valid_local_file_syntax(path, suffix) {
        return None;
    }
    let root = [path.as_bytes()[0] as u16, b':' as u16, b'\\' as u16, 0];
    if unsafe { GetDriveTypeW(root.as_ptr()) } != 3 {
        return None;
    }
    let mut dirs = Vec::new();
    let mut cur = PathBuf::from(&path[..3]);
    let mut components = path[3..].split('\\').peekable();
    while let Some(part) = components.next() {
        cur.push(part);
        if components.peek().is_none() {
            break;
        }
        let dir = OpenOptions::new()
            .access_mode(FILE_READ_ATTRIBUTES)
            .share_mode(FILE_SHARE_READ)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
            .open(&cur)
            .ok()?;
        let meta = dir.metadata().ok()?;
        if !meta.is_dir() || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return None;
        }
        dirs.push(dir);
    }
    let file = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(&cur)
        .ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file()
        || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || meta.len() > 512 * 1024 * 1024
        || unsafe { GetFileType(file.as_raw_handle()) } != FILE_TYPE_DISK
        || !(if suffix == ".cat" {
            final_name(&file)?.eq_ignore_ascii_case(path)
        } else {
            exact_path(&final_name(&file)?, path)
        })
    {
        return None;
    }
    Some((dirs, file))
}

fn clean_display(value: &str) -> String {
    value
        .chars()
        .filter(|c| {
            !c.is_control()
                && !matches!(c,
        '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        })
        .take(256)
        .collect::<String>()
        .trim()
        .to_owned()
}

// Extract the first actual signer, not a file-version company string,
// and only from state belonging to a successful WinVerifyTrust call.
unsafe fn verified_signer(state: HANDLE) -> Option<String> {
    if state.is_null() {
        return None;
    }
    unsafe {
        let provider = WTHelperProvDataFromStateData(state);
        if provider.is_null() {
            return None;
        }
        let signer = WTHelperGetProvSignerFromChain(provider, 0, 0, 0);
        if signer.is_null() || (*signer).dwError != 0 {
            return None;
        }
        let cert = WTHelperGetProvCertFromChain(signer, 0);
        if cert.is_null() || (*cert).pCert.is_null() {
            return None;
        }
        let ptr = (*cert).pCert;
        let n = CertGetNameStringW(ptr, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, null(), null_mut(), 0);
        if !(2..=1024).contains(&n) {
            return None;
        }
        let mut name = vec![0u16; n as usize];
        if CertGetNameStringW(
            ptr,
            CERT_NAME_SIMPLE_DISPLAY_TYPE,
            0,
            null(),
            name.as_mut_ptr(),
            n,
        ) != n
        {
            return None;
        }
        let value = clean_display(&String::from_utf16(&name[..n as usize - 1]).ok()?);
        (!value.is_empty()).then_some(value)
    }
}

fn verify_data(choice: WINTRUST_DATA_UNION_CHOICE, info: WINTRUST_DATA_0) -> (i32, Option<String>) {
    // Microsoft documents CACHE_ONLY_URL_RETRIEVAL as necessary for offline
    // code-signature verification. Do not attempt online revocation checks.
    let mut data = WINTRUST_DATA {
        cbStruct: size_of::<WINTRUST_DATA>() as u32,
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_NONE,
        dwUnionChoice: choice,
        Anonymous: info,
        dwStateAction: WTD_STATEACTION_VERIFY,
        dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE | WTD_DISABLE_MD2_MD4,
        dwUIContext: WTD_UICONTEXT_EXECUTE,
        ..Default::default()
    };
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    let status = unsafe {
        WinVerifyTrust(
            INVALID_HANDLE_VALUE,
            &mut action,
            (&mut data as *mut WINTRUST_DATA).cast(),
        )
    };
    let publisher = if status == 0 {
        unsafe { verified_signer(data.hWVTStateData) }
    } else {
        None
    };
    data.dwStateAction = WTD_STATEACTION_CLOSE;
    // Always release the provider state even on a failed trust decision.
    unsafe {
        WinVerifyTrust(
            INVALID_HANDLE_VALUE,
            &mut action,
            (&mut data as *mut WINTRUST_DATA).cast(),
        );
    }
    (status, publisher)
}

struct CatalogAdmin(isize);
impl Drop for CatalogAdmin {
    fn drop(&mut self) {
        unsafe {
            CryptCATAdminReleaseContext(self.0, 0);
        }
    }
}
struct CatalogContext<'a>(&'a CatalogAdmin, isize);
impl Drop for CatalogContext<'_> {
    fn drop(&mut self) {
        unsafe {
            CryptCATAdminReleaseCatalogContext(self.0.0, self.1, 0);
        }
    }
}

// Windows components can be signed through a separate installed system
// catalog. A matching SHA-256 hash alone does not establish a publisher;
// verify membership AND trust using the Authenticode provider.
fn catalog_signer(path: &[u16], file: &File) -> Option<String> {
    let algorithm: Vec<u16> = "SHA256".encode_utf16().chain([0]).collect();
    let mut raw = 0isize;
    if unsafe {
        CryptCATAdminAcquireContext2(
            &mut raw,
            &DRIVER_ACTION_VERIFY,
            algorithm.as_ptr(),
            null(),
            0,
        )
    } == 0
        || raw == 0
    {
        return None;
    }
    let admin = CatalogAdmin(raw);
    let mut hash = [0u8; 32];
    let mut len = hash.len() as u32;
    if unsafe {
        CryptCATAdminCalcHashFromFileHandle2(
            admin.0,
            file.as_raw_handle(),
            &mut len,
            hash.as_mut_ptr(),
            0,
        )
    } == 0
        || len != 32
    {
        return None;
    }
    let raw =
        unsafe { CryptCATAdminEnumCatalogFromHash(admin.0, hash.as_ptr(), len, 0, null_mut()) };
    if raw == 0 {
        return None;
    }
    // Deliberately bound work to the first discovered SHA-256 catalog.
    // If its signature cannot be verified, report Unknown rather than guess.
    let cat = CatalogContext(&admin, raw);
    let mut catalog = CATALOG_INFO {
        cbStruct: size_of::<CATALOG_INFO>() as u32,
        ..Default::default()
    };
    if unsafe { CryptCATCatalogInfoFromContext(cat.1, &mut catalog, 0) } == 0 {
        return None;
    }
    let end = catalog.wszCatalogFile.iter().position(|c| *c == 0)?;
    let catalog_path = String::from_utf16(&catalog.wszCatalogFile[..end]).ok()?;
    // Validate and hold this system-provided catalog path too: no remote
    // or reparse targets. The provider opens this already validated file.
    let (_dirs, catalog_file) = open_local_file(&catalog_path, ".cat")?;
    let canonical: Vec<u16> = final_name(&catalog_file)?
        .encode_utf16()
        .chain([0])
        .collect();
    use std::fmt::Write;
    let mut tag = String::with_capacity(64);
    for b in hash {
        write!(&mut tag, "{b:02X}").ok()?;
    }
    let tag: Vec<u16> = tag.encode_utf16().chain([0]).collect();
    let mut info = WINTRUST_CATALOG_INFO {
        cbStruct: size_of::<WINTRUST_CATALOG_INFO>() as u32,
        pcwszCatalogFilePath: canonical.as_ptr(),
        pcwszMemberTag: tag.as_ptr(),
        pcwszMemberFilePath: path.as_ptr(),
        hMemberFile: file.as_raw_handle(),
        pbCalculatedFileHash: hash.as_mut_ptr(),
        cbCalculatedFileHash: len,
        hCatAdmin: admin.0,
        ..Default::default()
    };
    let (status, name) = verify_data(
        WTD_CHOICE_CATALOG,
        WINTRUST_DATA_0 {
            pCatalog: &mut info,
        },
    );
    if status == 0 { name } else { None }
}

fn signature(path: &str, file: &File) -> (String, String) {
    let wide: Vec<u16> = path.encode_utf16().chain([0]).collect();
    let mut info = WINTRUST_FILE_INFO {
        cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: wide.as_ptr(),
        hFile: file.as_raw_handle(),
        ..Default::default()
    };
    let (status, publisher) = verify_data(WTD_CHOICE_FILE, WINTRUST_DATA_0 { pFile: &mut info });
    match (status, publisher) {
        (0, Some(name)) => (name, "Verified locally (revocation not checked)".into()),
        (0, None) => (
            "Unknown".into(),
            "Locally verified; signer name unavailable".into(),
        ),
        (TRUST_E_NOSIGNATURE, _) => match catalog_signer(&wide, file) {
            Some(name) => (
                name,
                "Verified locally (system catalog; revocation not checked)".into(),
            ),
            None => (
                "Unknown".into(),
                "No verified embedded or SHA-256 catalog signature".into(),
            ),
        },
        (TRUST_E_BAD_DIGEST, _) => (
            "Unknown".into(),
            "Signature verification failed (file digest mismatch)".into(),
        ),
        _ => (
            "Unknown".into(),
            "Not verified using cached trust data".into(),
        ),
    }
}

struct Handle(HANDLE);
impl Handle {
    fn new(h: HANDLE) -> Option<Self> {
        (!h.is_null() && h != INVALID_HANDLE_VALUE).then(|| Self(h))
    }
}
impl Drop for Handle {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.0);
        }
    }
}
fn ticks(t: FILETIME) -> u64 {
    (u64::from(t.dwHighDateTime) << 32) | u64::from(t.dwLowDateTime)
}
fn now_ticks() -> u64 {
    let mut t = FILETIME::default();
    unsafe {
        GetSystemTimePreciseAsFileTime(&mut t);
    }
    ticks(t)
}

struct Process {
    handle: Handle,
    image: String,
    created: u64,
}
impl Process {
    fn alive(&self) -> bool {
        unsafe { WaitForSingleObject(self.handle.0, 0) == WAIT_TIMEOUT }
    }
    fn query(pid: u32) -> Option<Self> {
        if pid == 0 {
            return None;
        }
        let handle = Handle::new(unsafe {
            OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
                0,
                pid,
            )
        })?;
        let mut times = [FILETIME::default(); 4];
        let [created, exited, kernel, user] = &mut times;
        if unsafe { GetProcessTimes(handle.0, created, exited, kernel, user) } == 0 {
            return None;
        }
        let mut buf = [0u16; 4096];
        let mut len = buf.len() as u32;
        if unsafe { QueryFullProcessImageNameW(handle.0, 0, buf.as_mut_ptr(), &mut len) } == 0 {
            return None;
        }
        let image = String::from_utf16(buf.get(..len as usize)?).ok()?;
        let p = Self {
            handle,
            image,
            created: ticks(*created),
        };
        (p.created != 0 && p.alive()).then_some(p)
    }
}

struct Entry {
    pid: u32,
    parent: u32,
    basename: String,
}

fn snapshot() -> Option<(u64, Vec<Entry>)> {
    // A process created after this pre-snapshot timestamp cannot identify a
    // snapshot entry. This conservatively rejects rapid PID reuse.
    let before = now_ticks();
    let handle = Handle::new(unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) })?;
    let mut e = PROCESSENTRY32W {
        dwSize: size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };
    if unsafe { Process32FirstW(handle.0, &mut e) } == 0 {
        return None;
    }
    let mut result = Vec::new();
    loop {
        if result.len() >= 8192 {
            return None;
        }
        let n = e
            .szExeFile
            .iter()
            .position(|c| *c == 0)
            .unwrap_or(e.szExeFile.len());
        result.push(Entry {
            pid: e.th32ProcessID,
            parent: e.th32ParentProcessID,
            basename: String::from_utf16_lossy(&e.szExeFile[..n]),
        });
        if unsafe { Process32NextW(handle.0, &mut e) } == 0 {
            if unsafe { GetLastError() } != ERROR_NO_MORE_FILES {
                return None;
            }
            return Some((before, result));
        }
    }
}
// Only paths obtained from a live process handle with lifetime checked against
// the snapshot can seed setup. Inaccessible processes are not guessed.
pub(super) fn verified_running_paths() -> std::io::Result<Vec<String>> {
    let (before, entries) = snapshot()
        .ok_or_else(|| std::io::Error::other("Running application inventory is unavailable"))?;
    let mut paths = BTreeSet::new();
    for entry in entries {
        if let Some(process) = Process::query(entry.pid)
            && process.created <= before
            && entry.basename.eq_ignore_ascii_case(base(&process.image))
            && process.alive()
        {
            paths.insert(process.image);
        }
    }
    Ok(paths.into_iter().collect())
}

fn base(path: &str) -> &str {
    path.rsplit('\\').next().unwrap_or(path)
}
fn lifetime_valid(parent: u64, child: u64, before: u64) -> bool {
    parent > 0 && parent < child && child <= before
}

fn started_by(path: &str) -> String {
    let Some((before, entries)) = snapshot() else {
        return "Unknown (process list unavailable)".into();
    };
    let mut found = 0usize;
    let mut unknown = false;
    let mut parents = BTreeSet::new();
    let mut candidates = 0usize;
    for e in entries
        .iter()
        .filter(|e| e.basename.eq_ignore_ascii_case(base(path)))
    {
        candidates += 1;
        if candidates > 64 {
            unknown = true;
            break;
        }
        let Some(child) = Process::query(e.pid) else {
            unknown = true;
            continue;
        };
        // Directory paths, not a shared executable basename, identify matches.
        if !exact_path(&child.image, path) {
            continue;
        }
        found += 1;
        if child.created > before || e.parent == e.pid {
            unknown = true;
            continue;
        }
        let Some(parent_entry) = entries.iter().find(|p| p.pid == e.parent) else {
            unknown = true;
            continue;
        };
        let Some(parent) = Process::query(e.parent) else {
            unknown = true;
            continue;
        };
        if !lifetime_valid(parent.created, child.created, before)
            || !base(&parent.image).eq_ignore_ascii_case(&parent_entry.basename)
            || !child.alive()
            || !parent.alive()
        {
            unknown = true;
            continue;
        }
        parents.insert(parent.image);
    }
    if unknown {
        return "Unknown (one or more current parents unavailable)".into();
    }
    match parents.len() {
        0 if found == 0 => "No matching live process (history unavailable)".into(),
        0 => "Unknown (current parent unavailable)".into(),
        1 => {
            let name = clean_display(base(parents.first().expect("nonempty")));
            if name.is_empty() {
                "Unknown (current parent unavailable)".into()
            } else {
                format!("{name} (current parent)")
            }
        }
        _ => "Multiple current parents".into(),
    }
}

pub(super) fn inspect(path: &str) -> Details {
    let Some((_dirs, file)) = open_local_file(path, ".exe") else {
        return Details {
            signature: "Unavailable (local file not safely readable)".into(),
            ..Default::default()
        };
    };
    let (publisher, signature) = signature(path, &file);
    // Drop all verification handles before taking the process snapshot.
    drop(file);
    drop(_dirs);
    let started_by = started_by(path);
    Details {
        publisher,
        signature,
        started_by,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_remote_devices_streams_and_traversal() {
        for path in [
            r"\\server\share\a.exe",
            r"\\?\C:\a.exe",
            r"C:\foo\..\a.exe",
            r"C:\foo\.\a.exe",
            r"C:\foo\bad.exe:other",
            r"C:\foo\con.exe",
            r"C:\aux\thing.exe",
            r"C:\foo.\thing.exe",
            r"C:\foo \thing.exe",
            r"C:/foo/a.exe",
            r"C:\foo\*.exe",
            r"C:\foo\\a.exe",
        ] {
            assert!(!valid_local_file_syntax(path, ".exe"), "{path}");
            assert!(inspect(path).signature.starts_with("Unavailable"));
        }
        assert!(valid_local_file_syntax(
            r"C:\Program Files\Example\app.exe",
            ".exe"
        ));
        assert!(exact_path(
            r"c:\Program Files\app.exe",
            r"C:\Program Files\app.exe"
        ));
        assert!(!exact_path(r"C:\Apps\A.exe", r"C:\Apps\a.exe"));
    }

    #[test]
    fn parent_lifetime_check_is_conservative() {
        assert!(lifetime_valid(100, 101, 101));
        assert!(!lifetime_valid(100, 100, 101));
        assert!(!lifetime_valid(102, 101, 105));
        assert!(!lifetime_valid(100, 105, 101));
    }

    #[test]
    #[ignore = "explicit local signed executable fixture; read-only cached trust"]
    fn verify_signed_local_fixture() {
        let path = std::env::var("FLUORITE_IDENTITY_SIGNED_FIXTURE").unwrap();
        let info = inspect(&path);
        println!("Signature result: {}", info.signature);
        assert!(info.signature.starts_with("Verified locally"));
        assert_ne!(info.publisher, "Unknown");
    }

    #[test]
    fn read_only_current_executable() {
        let path = std::env::current_exe()
            .ok()
            .and_then(|p| p.to_str().map(str::to_owned))
            .unwrap();
        let (_dirs, file) = open_local_file(&path, ".exe").expect("local test binary");
        let (publisher, status) = signature(&path, &file);
        assert!(status.starts_with("Verified locally") || publisher == "Unknown");
        let live = started_by(&path);
        assert!(!live.is_empty());
        assert!(!live.contains("No matching live process"));
    }
}
