//! Fail-closed preflight for the service's identity and installer-owned data.
//! This code changes only the service process token's default owner. It
//! never grants privileges/groups, installs a service, or changes ACLs.
use std::{
    ffi::OsString,
    io,
    os::windows::{ffi::OsStringExt, fs::MetadataExt},
    path::{Path, PathBuf},
    ptr,
};
use windows_sys::Win32::{
    Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE, LocalFree},
    Security::{
        self, ACCESS_ALLOWED_ACE, ACE_HEADER, ACL,
        Authorization::{
            ConvertSidToStringSidW, ConvertStringSidToSidW, GetNamedSecurityInfoW, SE_FILE_OBJECT,
        },
        PSID, TOKEN_OWNER,
    },
    Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, CreateFileW, FILE_ATTRIBUTE_REPARSE_POINT,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ,
        FILE_SHARE_WRITE, GetFileInformationByHandle, OPEN_EXISTING,
    },
    System::{
        Com::CoTaskMemFree,
        Threading::{GetCurrentProcess, OpenProcessToken},
    },
    UI::Shell::{FOLDERID_ProgramData, FOLDERID_ProgramFiles, SHGetKnownFolderPath},
};
const SERVICE_ACCOUNT: &str = r"NT SERVICE\fluorite";
const SYSTEM: &str = "S-1-5-18";
const ADMINS: &str = "S-1-5-32-544";
const LOCAL_SERVICE: &str = "S-1-5-19";

struct Local(*mut core::ffi::c_void);
impl Drop for Local {
    fn drop(&mut self) {
        unsafe {
            LocalFree(self.0);
        }
    }
}
struct Kernel(HANDLE);
impl Drop for Kernel {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.0);
        }
    }
}
fn wide(s: &std::ffi::OsStr) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    s.encode_wide().chain(Some(0)).collect()
}
fn check(ok: i32) -> io::Result<()> {
    if ok == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}
fn sid_text(sid: PSID) -> io::Result<String> {
    if sid.is_null() || unsafe { Security::IsValidSid(sid) } == 0 {
        return Err(io::Error::other("Invalid SID"));
    }
    let mut text = ptr::null_mut();
    check(unsafe { ConvertSidToStringSidW(sid, &mut text) })?;
    let _guard = Local(text.cast());
    let mut len = 0;
    while len < 256 && unsafe { *text.add(len) } != 0 {
        len += 1;
    }
    if len == 256 {
        return Err(io::Error::other("SID too long"));
    }
    String::from_utf16(unsafe { std::slice::from_raw_parts(text, len) }).map_err(io::Error::other)
}
pub fn operator_sid(s: &str) -> io::Result<String> {
    // A single local/domain/MS account SID, never Everyone, Administrators,
    // a service principal, an arbitrary SDDL string, or a pipe-supplied SID.
    if s.len() > 184
        || !(s.starts_with("S-1-5-21-") || s.starts_with("S-1-12-1-"))
        || !s
            .bytes()
            .all(|c| c.is_ascii_digit() || c == b'S' || c == b'-')
    {
        return Err(io::Error::other(
            "Operator must be one exact user account SID",
        ));
    }
    let mut sid = ptr::null_mut();
    check(unsafe { ConvertStringSidToSidW(wide(s.as_ref()).as_ptr(), &mut sid) })?;
    let _guard = Local(sid.cast());
    let canonical = sid_text(sid)?;
    if canonical != s || s.split('-').count() != 8 {
        return Err(io::Error::other("Noncanonical or incomplete operator SID"));
    }
    Ok(canonical)
}
fn account_sid(account: &str) -> io::Result<Vec<usize>> {
    let account = wide(account.as_ref());
    let (mut bytes, mut chars, mut kind) = (0u32, 0u32, 0i32);
    unsafe {
        Security::LookupAccountNameW(
            ptr::null(),
            account.as_ptr(),
            ptr::null_mut(),
            &mut bytes,
            ptr::null_mut(),
            &mut chars,
            &mut kind,
        );
    }
    if bytes == 0 || bytes > 1024 || chars > 1024 {
        return Err(io::Error::other("Service SID lookup unavailable"));
    }
    let mut sid = vec![0usize; (bytes as usize).div_ceil(size_of::<usize>())];
    let mut domain = vec![0u16; chars as usize];
    check(unsafe {
        Security::LookupAccountNameW(
            ptr::null(),
            account.as_ptr(),
            sid.as_mut_ptr().cast(),
            &mut bytes,
            domain.as_mut_ptr(),
            &mut chars,
            &mut kind,
        )
    })?;
    Ok(sid)
}
pub fn service_identity() -> io::Result<String> {
    identity_for(SERVICE_ACCOUNT, LOCAL_SERVICE, true)
}
pub fn firewall_identity() -> io::Result<String> {
    identity_for(r"NT SERVICE\fluorite-firewall", SYSTEM, false)
}
fn identity_for(account: &str, expected: &str, restricted: bool) -> io::Result<String> {
    if crate::pipe::own_sid()? != expected {
        return Err(io::Error::other(
            "Service is not running under its configured principal",
        ));
    }
    let mut sid = account_sid(account)?;
    let raw = sid.as_mut_ptr().cast();
    let service = sid_text(raw)?;
    if !service.starts_with("S-1-5-80-") {
        return Err(io::Error::other("Unexpected service identity"));
    }
    let mut member = 0;
    check(unsafe { Security::CheckTokenMembership(ptr::null_mut(), raw, &mut member) })?;
    if member == 0 {
        return Err(io::Error::other(
            "Required unique service SID absent from token",
        ));
    }
    // Use the service SID as owner of newly created history objects rather
    // than the shared LocalService SID, which otherwise has implicit owner rights.
    let mut token = ptr::null_mut();
    check(unsafe {
        OpenProcessToken(
            GetCurrentProcess(),
            Security::TOKEN_QUERY | Security::TOKEN_ADJUST_DEFAULT,
            &mut token,
        )
    })?;
    let token = Kernel(token);
    if (unsafe { Security::IsTokenRestricted(token.0) } != 0) != restricted {
        return Err(io::Error::other(
            "Unexpected service token restriction mode",
        ));
    }
    let owner = TOKEN_OWNER { Owner: raw };
    check(unsafe {
        Security::SetTokenInformation(
            token.0,
            Security::TokenOwner,
            (&raw const owner).cast(),
            size_of::<TOKEN_OWNER>() as u32,
        )
    })?;
    Ok(service)
}
/// Allow the configured operator to pin *this process* across SCM/PID
/// queries. Grant limited information and synchronize only, not read memory,
/// terminate, duplicate handles, write DACL or any service control right.
pub fn grant_process_pin(operator: &str) -> io::Result<()> {
    use windows_sys::Win32::Security::Authorization::{
        EXPLICIT_ACCESS_W, GRANT_ACCESS, GetSecurityInfo, SE_KERNEL_OBJECT, SetEntriesInAclW,
        SetSecurityInfo, TRUSTEE_IS_SID, TRUSTEE_IS_USER, TRUSTEE_W,
    };
    use windows_sys::Win32::System::Threading::{
        PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
    };
    const MASK: u32 = PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE;
    let operator = operator_sid(operator)?;
    let mut raw = ptr::null_mut();
    check(unsafe { ConvertStringSidToSidW(wide(operator.as_ref()).as_ptr(), &mut raw) })?;
    let _sid = Local(raw.cast());
    let process = unsafe { GetCurrentProcess() };
    let mut dacl: *mut ACL = ptr::null_mut();
    let mut sd = ptr::null_mut();
    let r = unsafe {
        GetSecurityInfo(
            process,
            SE_KERNEL_OBJECT,
            Security::DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            &mut dacl,
            ptr::null_mut(),
            &mut sd,
        )
    };
    if r != 0 {
        return Err(io::Error::from_raw_os_error(r as i32));
    }
    let _sd = Local(sd.cast());
    if dacl.is_null() {
        return Err(io::Error::other("Process has no protected DACL"));
    }
    // Refuse to normalize or enlarge any preexisting operator access.
    let check_operator = |acl: *mut ACL, required: bool| -> io::Result<()> {
        let count = unsafe { (*acl).AceCount };
        if count == 0 || count > 128 {
            return Err(io::Error::other("Unexpected process DACL size"));
        }
        let mut found = 0;
        for i in 0..u32::from(count) {
            let mut entry = ptr::null_mut();
            check(unsafe { Security::GetAce(acl, i, &mut entry) })?;
            let head = unsafe { &*entry.cast::<ACE_HEADER>() };
            if head.AceType != 0 || usize::from(head.AceSize) < size_of::<ACCESS_ALLOWED_ACE>() {
                continue;
            }
            let entry = entry.cast::<ACCESS_ALLOWED_ACE>();
            if sid_text(unsafe { (&raw mut (*entry).SidStart).cast() })? == operator {
                found += 1;
                if unsafe { (*entry).Mask } & !MASK != 0 {
                    return Err(io::Error::other(
                        "Operator process ACE exceeds limited pin rights",
                    ));
                }
                if required && unsafe { (*entry).Mask } != MASK {
                    return Err(io::Error::other("Missing exact process pin rights"));
                }
            }
        }
        if required && found != 1 {
            return Err(io::Error::other("Expected one exact operator process ACE"));
        }
        Ok(())
    };
    check_operator(dacl, false)?;
    let entry = EXPLICIT_ACCESS_W {
        grfAccessPermissions: MASK,
        grfAccessMode: GRANT_ACCESS,
        grfInheritance: 0,
        Trustee: TRUSTEE_W {
            pMultipleTrustee: ptr::null_mut(),
            MultipleTrusteeOperation: 0,
            TrusteeForm: TRUSTEE_IS_SID,
            TrusteeType: TRUSTEE_IS_USER,
            ptstrName: raw.cast(),
        },
    };
    let mut new_acl = ptr::null_mut();
    let r = unsafe { SetEntriesInAclW(1, &entry, dacl, &mut new_acl) };
    if r != 0 {
        return Err(io::Error::from_raw_os_error(r as i32));
    }
    let _new = Local(new_acl.cast());
    if new_acl.is_null() {
        return Err(io::Error::other("Process ACL construction returned null"));
    }
    check_operator(new_acl, true)?;
    let r = unsafe {
        SetSecurityInfo(
            process,
            SE_KERNEL_OBJECT,
            Security::DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            new_acl,
            ptr::null(),
        )
    };
    if r != 0 {
        return Err(io::Error::from_raw_os_error(r as i32));
    }
    // Read back the actual descriptor, not just the staged ACL.
    let mut actual = ptr::null_mut();
    let mut descriptor = ptr::null_mut();
    let r = unsafe {
        GetSecurityInfo(
            process,
            SE_KERNEL_OBJECT,
            Security::DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            &mut actual,
            ptr::null_mut(),
            &mut descriptor,
        )
    };
    if r != 0 {
        return Err(io::Error::from_raw_os_error(r as i32));
    }
    let _descriptor = Local(descriptor.cast());
    if actual.is_null() {
        return Err(io::Error::other("No process DACL after update"));
    }
    check_operator(actual, true)
}

fn known_folder(id: &windows_sys::core::GUID) -> io::Result<PathBuf> {
    let mut text = ptr::null_mut();
    let hr = unsafe { SHGetKnownFolderPath(id, 0, ptr::null_mut(), &mut text) };
    if hr < 0 || text.is_null() {
        return Err(io::Error::other(
            "Required Windows known folder unavailable",
        ));
    }
    struct TaskMem(*mut u16);
    impl Drop for TaskMem {
        fn drop(&mut self) {
            unsafe {
                CoTaskMemFree(self.0.cast());
            }
        }
    }
    let _guard = TaskMem(text);
    let mut n = 0;
    while n < 32768 && unsafe { *text.add(n) } != 0 {
        n += 1;
    }
    if n == 32768 {
        return Err(io::Error::other("Known folder path too long"));
    }
    let path = PathBuf::from(OsString::from_wide(unsafe {
        std::slice::from_raw_parts(text, n)
    }));
    if !path.is_absolute() {
        return Err(io::Error::other("Known folder path not absolute"));
    }
    Ok(path)
}
fn not_reparse(path: &Path) -> io::Result<std::fs::Metadata> {
    let meta = std::fs::symlink_metadata(path)?;
    if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(io::Error::other("Reparse point in service data path"));
    }
    Ok(meta)
}
fn secure_acl(path: &Path, service: &str, root: bool, operator: Option<&str>) -> io::Result<()> {
    let mut owner = ptr::null_mut();
    let mut acl: *mut ACL = ptr::null_mut();
    let mut descriptor = ptr::null_mut();
    let result = unsafe {
        GetNamedSecurityInfoW(
            wide(path.as_os_str()).as_ptr(),
            SE_FILE_OBJECT,
            Security::OWNER_SECURITY_INFORMATION | Security::DACL_SECURITY_INFORMATION,
            &mut owner,
            ptr::null_mut(),
            &mut acl,
            ptr::null_mut(),
            &mut descriptor,
        )
    };
    if result != 0 {
        return Err(io::Error::from_raw_os_error(result as i32));
    }
    let _guard = Local(descriptor.cast());
    let allowed = |s: &str| s == SYSTEM || s == ADMINS || s == service;
    let owner = sid_text(owner)?;
    if !allowed(&owner) || (operator.is_some() && owner == service) || acl.is_null() {
        return Err(io::Error::other("Untrusted service data owner or null ACL"));
    }
    let (mut control, mut revision) = (0, 0);
    check(unsafe {
        Security::GetSecurityDescriptorControl(descriptor, &mut control, &mut revision)
    })?;
    if root && control & Security::SE_DACL_PROTECTED == 0 {
        return Err(io::Error::other("Service root ACL must be protected"));
    }
    let count = unsafe { (*acl).AceCount };
    if count == 0 || count > 16 {
        return Err(io::Error::other("Unexpected service data ACL"));
    }
    let mut has_service = false;
    for i in 0..u32::from(count) {
        let mut ace = ptr::null_mut();
        check(unsafe { Security::GetAce(acl, i, &mut ace) })?;
        let header = unsafe { &*ace.cast::<ACE_HEADER>() };
        if header.AceType != 0 || usize::from(header.AceSize) < size_of::<ACCESS_ALLOWED_ACE>() {
            return Err(io::Error::other("Unsupported service data ACE"));
        }
        let entry = ace.cast::<ACCESS_ALLOWED_ACE>();
        let principal = sid_text(unsafe { (&raw mut (*entry).SidStart).cast() })?;
        if !allowed(&principal) && !operator.is_some_and(|o| o == principal) {
            return Err(io::Error::other("Unexpected service data ACL principal"));
        }
        if operator.is_some()
            && (principal == service || operator.is_some_and(|o| o == principal))
            && !code_read_only(unsafe { (*entry).Mask })
        {
            return Err(io::Error::other(
                "Service or operator can modify installed code",
            ));
        }
        if principal == service {
            has_service = true;
        }
    }
    if !has_service {
        return Err(io::Error::other("No unique service SID in data ACL"));
    }
    Ok(())
}
fn single_link(path: &Path) -> io::Result<()> {
    let file = unsafe {
        CreateFileW(
            wide(path.as_os_str()).as_ptr(),
            FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT,
            ptr::null_mut(),
        )
    };
    if file == INVALID_HANDLE_VALUE || file.is_null() {
        return Err(io::Error::last_os_error());
    }
    let file = Kernel(file);
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    check(unsafe { GetFileInformationByHandle(file.0, &mut info) })?;
    if info.nNumberOfLinks != 1 || info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(io::Error::other(
            "Service history must be an ordinary single-link file",
        ));
    }
    Ok(())
}
// Generic read/execute and their mapped file access bits only. WRITE_DAC,
// WRITE_OWNER, DELETE and every create/write/append right are disallowed.
fn code_read_only(mask: u32) -> bool {
    mask & !(0x8000_0000 | 0x2000_0000 | 0x0012_00a9) == 0
}
pub fn installed_binary(service: &str, operator: &str) -> io::Result<()> {
    installed_binary_in(service, operator, "fluorite", "fluorite-collector.exe")
}
pub fn firewall_binary(service: &str, operator: &str) -> io::Result<()> {
    installed_binary_in(
        service,
        operator,
        "fluorite-firewall",
        "fluorite-firewall.exe",
    )
}
fn installed_binary_in(
    service: &str,
    operator: &str,
    folder: &str,
    filename: &str,
) -> io::Result<()> {
    let dir = known_folder(&FOLDERID_ProgramFiles)?.join(folder);
    let expected = dir.join(filename);
    for part in dir.ancestors() {
        if !not_reparse(part)?.is_dir() {
            return Err(io::Error::other(
                "Service binary ancestor is not a directory",
            ));
        }
    }
    let exe = std::env::current_exe()?;
    if !not_reparse(&expected)?.is_file()
        || std::fs::canonicalize(exe)? != std::fs::canonicalize(&expected)?
    {
        return Err(io::Error::other(
            "Service binary is not in its fixed protected install path",
        ));
    }
    secure_acl(&dir, service, true, Some(operator))?;
    secure_acl(&expected, service, false, Some(operator))?;
    single_link(&expected)?;
    Ok(())
}
pub fn data_directory(service: &str) -> io::Result<PathBuf> {
    let data = known_folder(&FOLDERID_ProgramData)?.join("fluorite");
    for part in data.ancestors() {
        if !not_reparse(part)?.is_dir() {
            return Err(io::Error::other("Service data ancestor is not a directory"));
        }
    }
    secure_acl(&data, service, true, None)?;
    for name in [
        "owner.lock",
        "timeline.sqlite",
        "timeline.sqlite-wal",
        "timeline.sqlite-shm",
        "trace-owner.bin",
        "last-error.txt",
        "dns-state.txt",
        "dns-state.tmp",
    ] {
        let path = data.join(name);
        match not_reparse(&path) {
            Ok(m) => {
                if !m.is_file() {
                    return Err(io::Error::other("Unexpected service data object"));
                }
                secure_acl(&path, service, false, None)?;
                single_link(&path)?;
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    Ok(data)
}
// SQLite may spill statement journals, sorts and transient indexes to disk.
// The restricted service cannot write to the account's default temp folder.
// This directory is created by the installer with the same protected ACL as
// the history root; a missing, reparse or untrusted directory fails closed.
pub fn sqlite_scratch(data: &Path, service: &str) -> io::Result<PathBuf> {
    let scratch = data.join("sqlite-scratch");
    if !not_reparse(&scratch)?.is_dir() {
        return Err(io::Error::other("SQLite scratch is not a directory"));
    }
    secure_acl(&scratch, service, true, None)?;
    Ok(scratch)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn installed_code_read_mask_excludes_mutation_and_ownership() {
        assert!(code_read_only(0x0012_00a9));
        for unexpected in [
            2,
            4,
            0x100,
            0x1_0000,
            0x4_0000,
            0x8_0000,
            0x4000_0000,
            0x1000_0000,
        ] {
            assert!(!code_read_only(0x0012_00a9 | unexpected));
        }
    }
    #[test]
    fn reject_broad_or_injected_operator_sids() {
        for s in [
            "S-1-1-0",
            "S-1-5-18",
            "S-1-5-32-544",
            "S-1-5-21-1-2-3-4)(A;;GA;;;WD",
            "S-1-5-21-1-2-3",
            "S-1-5-21-01-2-3-4",
        ] {
            assert!(operator_sid(s).is_err());
        }
        assert_eq!(
            operator_sid("S-1-5-21-1-2-3-1001").unwrap(),
            "S-1-5-21-1-2-3-1001"
        );
    }
}
