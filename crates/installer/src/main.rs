//! Native installation engine. No shell scripts, driver, firewall-wide
//! changes, user/group changes or policy relaxation. A packaged UI can call
//! this narrowly scoped engine after elevation. No graphical launch as admin.
mod upgrade;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    ffi::OsStr,
    fs,
    io::{self, Read},
    os::windows::ffi::OsStrExt,
    os::windows::fs::MetadataExt,
    path::{Path, PathBuf},
    ptr,
    time::{Duration, Instant},
};
use windows_sys::{
    Win32::{
        Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SERVICE_DOES_NOT_EXIST, LocalFree},
        Security::{Authorization::*, *},
        Storage::FileSystem::{CreateDirectoryW, FILE_ATTRIBUTE_REPARSE_POINT},
        System::{
            Com::{CoCreateGuid, CoTaskMemFree},
            Diagnostics::Etw::{EventAccessControl, EventAccessQuery, EventAccessRemove},
            Registry::*,
            Services::*,
        },
        UI::Shell::{FOLDERID_ProgramData, FOLDERID_ProgramFiles, SHGetKnownFolderPath},
    },
    core::GUID,
};
const COLLECTOR: &str = "fluorite";
const BROKER: &str = "fluorite-firewall";
const FILES: [&str; 3] = [
    "fluorite-collector.exe",
    "fluorite-ui.exe",
    "fluorite-tray.exe",
];
const SQLITE_SCRATCH: &str = "sqlite-scratch";
const HISTORY: [&str; 8] = [
    "last-error.txt",
    "owner.lock",
    "timeline.sqlite",
    "timeline.sqlite-shm",
    "timeline.sqlite-wal",
    "trace-owner.bin",
    "dns-state.txt",
    "dns-state.tmp",
];
type Result<T> = io::Result<T>;
fn err(s: impl Into<String>) -> io::Error {
    io::Error::other(s.into())
}
fn ok(v: i32) -> Result<()> {
    if v == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}
fn wide(s: impl AsRef<OsStr>) -> Vec<u16> {
    s.as_ref().encode_wide().chain([0]).collect()
}
unsafe fn wstr(p: *const u16) -> Result<String> {
    if p.is_null() {
        return Err(err("Missing Windows string"));
    }
    let mut n = 0;
    while n < 32768 && unsafe { *p.add(n) } != 0 {
        n += 1;
    }
    if n == 32768 {
        return Err(err("Oversize Windows string"));
    }
    String::from_utf16(unsafe { std::slice::from_raw_parts(p, n) }).map_err(err_utf)
}
fn err_utf(e: std::string::FromUtf16Error) -> io::Error {
    err(e.to_string())
}
struct Local(*mut core::ffi::c_void);
impl Drop for Local {
    fn drop(&mut self) {
        unsafe {
            LocalFree(self.0);
        }
    }
}
struct Sc(SC_HANDLE);
impl Drop for Sc {
    fn drop(&mut self) {
        unsafe {
            CloseServiceHandle(self.0);
        }
    }
}
fn sc(h: SC_HANDLE) -> Result<Sc> {
    if h.is_null() {
        Err(io::Error::last_os_error())
    } else {
        Ok(Sc(h))
    }
}
fn admin() -> Result<()> {
    let sid = sid_ptr("S-1-5-32-544")?;
    let mut yes = 0;
    ok(unsafe { CheckTokenMembership(ptr::null_mut(), sid.0, &mut yes) })?;
    if yes == 0 {
        return Err(err("Administrator elevation required"));
    }
    Ok(())
}
fn sid_ptr(s: &str) -> Result<Local> {
    let mut p = ptr::null_mut();
    ok(unsafe { ConvertStringSidToSidW(wide(s).as_ptr(), &mut p) })?;
    Ok(Local(p))
}
fn sid_string(p: PSID) -> Result<String> {
    let mut out = ptr::null_mut();
    ok(unsafe { ConvertSidToStringSidW(p, &mut out) })?;
    let _guard = Local(out.cast());
    unsafe { wstr(out) }
}
fn account_sid(account: &str) -> Result<(Vec<usize>, i32)> {
    let a = wide(account);
    let (mut n, mut chars, mut kind) = (0, 0, 0);
    unsafe {
        LookupAccountNameW(
            ptr::null(),
            a.as_ptr(),
            ptr::null_mut(),
            &mut n,
            ptr::null_mut(),
            &mut chars,
            &mut kind,
        );
    }
    if n == 0 || n > 1024 || chars > 1024 {
        return Err(err("Account SID unavailable"));
    }
    let mut sid = vec![0usize; (n as usize).div_ceil(size_of::<usize>())];
    let mut domain = vec![0u16; chars as usize];
    ok(unsafe {
        LookupAccountNameW(
            ptr::null(),
            a.as_ptr(),
            sid.as_mut_ptr().cast(),
            &mut n,
            domain.as_mut_ptr(),
            &mut chars,
            &mut kind,
        )
    })?;
    Ok((sid, kind))
}
fn service_sid(name: &str) -> Result<String> {
    let (mut s, _) = account_sid(&format!("NT SERVICE\\{name}"))?;
    let value = sid_string(s.as_mut_ptr().cast())?;
    if !value.starts_with("S-1-5-80-") {
        return Err(err("Invalid service SID"));
    }
    Ok(value)
}
fn user_sid(s: &str) -> Result<String> {
    if s.len() > 184
        || !(s.starts_with("S-1-5-21-") || s.starts_with("S-1-12-1-"))
        || !s
            .bytes()
            .all(|x| x == b'S' || x == b'-' || x.is_ascii_digit())
    {
        return Err(err("Specify one exact Windows user SID"));
    }
    let p = sid_ptr(s)?;
    if sid_string(p.0)? != s {
        return Err(err("Noncanonical user SID"));
    }
    let (mut n, mut d, mut kind) = (0, 0, 0);
    unsafe {
        LookupAccountSidW(
            ptr::null(),
            p.0,
            ptr::null_mut(),
            &mut n,
            ptr::null_mut(),
            &mut d,
            &mut kind,
        );
    }
    if n == 0 || n > 1024 || d > 1024 {
        return Err(err("Could not resolve operator account"));
    }
    let mut name = vec![0u16; n as usize];
    let mut domain = vec![0u16; d as usize];
    ok(unsafe {
        LookupAccountSidW(
            ptr::null(),
            p.0,
            name.as_mut_ptr(),
            &mut n,
            domain.as_mut_ptr(),
            &mut d,
            &mut kind,
        )
    })?;
    if kind != SidTypeUser {
        return Err(err("Operator must be an individual user"));
    }
    Ok(s.into())
}
fn known(id: &GUID) -> Result<PathBuf> {
    let mut out = ptr::null_mut();
    let hr = unsafe { SHGetKnownFolderPath(id, 0, ptr::null_mut(), &mut out) };
    if hr < 0 || out.is_null() {
        return Err(err("Windows known folder unavailable"));
    }
    let s = unsafe { wstr(out) };
    unsafe {
        CoTaskMemFree(out.cast());
    }
    Ok(PathBuf::from(s?))
}
#[derive(Clone)]
struct Paths {
    collector: PathBuf,
    broker: PathBuf,
    data: PathBuf,
    meta: PathBuf,
}
impl Paths {
    fn get() -> Result<Self> {
        let pf = known(&FOLDERID_ProgramFiles)?;
        let pd = known(&FOLDERID_ProgramData)?;
        Ok(Self {
            collector: pf.join("fluorite"),
            broker: pf.join("fluorite-firewall"),
            data: pd.join("fluorite"),
            meta: pd.join("fluorite-install"),
        })
    }
    fn dirs(&self) -> [&Path; 4] {
        [&self.collector, &self.broker, &self.data, &self.meta]
    }
    fn exe(&self) -> PathBuf {
        self.collector.join(FILES[0])
    }
    fn fw(&self) -> PathBuf {
        self.broker.join("fluorite-firewall.exe")
    }
}
fn no_reparse(p: &Path) -> Result<()> {
    if !p.is_absolute() {
        return Err(err("Expected absolute path"));
    }
    for a in p.ancestors() {
        match fs::symlink_metadata(a) {
            Ok(m) if m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 => {
                return Err(err(format!("Reparse point refused: {}", a.display())));
            }
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}
fn descriptor(s: &str) -> Result<Local> {
    let mut d = ptr::null_mut();
    ok(unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            wide(s).as_ptr(),
            1,
            &mut d,
            ptr::null_mut(),
        )
    })?;
    Ok(Local(d))
}
fn mkdir(p: &Path, s: &str) -> Result<()> {
    no_reparse(p)?;
    let d = descriptor(s)?;
    let sa = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: d.0,
        bInheritHandle: 0,
    };
    ok(unsafe { CreateDirectoryW(wide(p).as_ptr(), &sa) })
}
fn acl(p: &Path, s: &str) -> Result<()> {
    no_reparse(p)?;
    let d = descriptor(s)?;
    ok(unsafe {
        SetFileSecurityW(
            wide(p).as_ptr(),
            OWNER_SECURITY_INFORMATION
                | GROUP_SECURITY_INFORMATION
                | DACL_SECURITY_INFORMATION
                | PROTECTED_DACL_SECURITY_INFORMATION,
            d.0,
        )
    })
}
fn code_sddl(sid: &str, op: &str, dir: bool) -> String {
    let flags = if dir { "OICI" } else { "" };
    format!(
        "O:BAG:BAD:P(A;{flags};FA;;;SY)(A;{flags};FA;;;BA)(A;{flags};0x1200a9;;;{sid})(A;{flags};0x1200a9;;;{op})"
    )
}
fn data_sddl(sid: &str) -> String {
    format!("O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{sid})")
}
const META_SDDL: &str = "O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
fn hash(p: &Path) -> Result<String> {
    no_reparse(p)?;
    if !p.is_file() {
        return Err(err("Expected package file"));
    }
    let mut f = fs::File::open(p)?;
    let mut h = Sha256::new();
    let mut buf = [0u8; 65536];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(format!("{:x}", h.finalize()))
}
fn bounded_text(p: &Path) -> Result<String> {
    no_reparse(p)?;
    let m = fs::metadata(p)?;
    if !m.is_file() || m.len() > 8192 {
        return Err(err("Invalid manifest size"));
    }
    fs::read_to_string(p)
}
fn fields(s: &str) -> Result<BTreeMap<String, String>> {
    let mut m = BTreeMap::new();
    for line in s.lines() {
        let (k, v) = line
            .split_once('=')
            .ok_or_else(|| err("Malformed manifest"))?;
        if k.is_empty() || v.is_empty() || m.insert(k.to_owned(), v.to_owned()).is_some() {
            return Err(err("Ambiguous manifest"));
        }
    }
    Ok(m)
}
fn exact_hash(p: &Path, expected: &str) -> Result<()> {
    if expected.len() != 64
        || !expected.bytes().all(|x| x.is_ascii_hexdigit())
        || !hash(p)?.eq_ignore_ascii_case(expected)
    {
        return Err(err(format!("Hash mismatch {}", p.display())));
    }
    Ok(())
}
fn val<'a>(m: &'a BTreeMap<String, String>, key: &str) -> Result<&'a str> {
    m.get(key)
        .map(String::as_str)
        .ok_or_else(|| err("Missing manifest field"))
}
fn package(dir: &Path) -> Result<BTreeMap<String, String>> {
    let m = fields(&bounded_text(&dir.join("package.sha256"))?)?;
    if m.len() != 3 {
        return Err(err("Unexpected package fields"));
    }
    for f in FILES {
        exact_hash(&dir.join(f), val(&m, f)?)?;
    }
    Ok(m)
}
fn guid() -> Result<GUID> {
    let mut g = GUID::from_u128(0);
    let hr = unsafe { CoCreateGuid(&mut g) };
    if hr < 0 {
        return Err(err("GUID creation failed"));
    }
    Ok(g)
}
fn guid_text(g: &GUID) -> String {
    format!(
        "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        g.data1,
        g.data2,
        g.data3,
        g.data4[0],
        g.data4[1],
        g.data4[2],
        g.data4[3],
        g.data4[4],
        g.data4[5],
        g.data4[6],
        g.data4[7]
    )
}
fn guid_parse(s: &str) -> Result<GUID> {
    let x = s.replace('-', "");
    let n = u128::from_str_radix(&x, 16).map_err(|_| err("Invalid installation GUID"))?;
    let g = GUID::from_u128(n);
    if n == 0 || guid_text(&g) != s {
        return Err(err("Noncanonical GUID"));
    }
    Ok(g)
}
fn trace_exists(g: &GUID) -> Result<bool> {
    let mut key = ptr::null_mut();
    let r = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            wide("SYSTEM\\CurrentControlSet\\Control\\WMI\\Security").as_ptr(),
            0,
            KEY_READ,
            &mut key,
        )
    };
    if r == ERROR_FILE_NOT_FOUND {
        return Ok(false);
    }
    if r != 0 {
        return Err(io::Error::from_raw_os_error(r as i32));
    }
    let mut found = false;
    for name in [guid_text(g), format!("{{{}}}", guid_text(g))] {
        let mut len = 0;
        let r = unsafe {
            RegQueryValueExW(
                key,
                wide(name).as_ptr(),
                ptr::null(),
                ptr::null_mut(),
                ptr::null_mut(),
                &mut len,
            )
        };
        if r == 0 {
            found = true;
        } else if r != ERROR_FILE_NOT_FOUND {
            unsafe {
                RegCloseKey(key);
            }
            return Err(io::Error::from_raw_os_error(r as i32));
        }
    }
    unsafe {
        RegCloseKey(key);
    }
    Ok(found)
}
fn verify_trace(g: &GUID, sid: &str) -> Result<()> {
    if !trace_exists(g)? {
        return Err(err("Expected exact trace grant missing"));
    }
    let expected = sid_ptr(sid)?;
    let mut n = 0;
    let r = unsafe { EventAccessQuery(g, ptr::null_mut(), &mut n) };
    if !matches!(r, 122 | 234) || !(20..=16384).contains(&n) {
        return Err(err("Invalid trace ACL size"));
    }
    let mut buf = vec![0usize; (n as usize).div_ceil(size_of::<usize>())];
    let raw = buf.as_mut_ptr().cast();
    if unsafe { EventAccessQuery(g, raw, &mut n) } != 0 {
        return Err(err("Trace ACL query failed"));
    }
    let mut d = ptr::null_mut();
    let mut present = 0;
    let mut defaulted = 0;
    ok(unsafe { GetSecurityDescriptorDacl(raw, &mut present, &mut d, &mut defaulted) })?;
    if present == 0 || d.is_null() {
        return Err(err("Missing trace DACL"));
    }
    let mut matches = 0;
    for i in 0..unsafe { (*d).AceCount } as u32 {
        let mut ace = ptr::null_mut();
        ok(unsafe { GetAce(d, i, &mut ace) })?;
        let header = unsafe { &*(ace.cast::<ACE_HEADER>()) };
        if header.AceType == 0 {
            // ACCESS_ALLOWED_ACE_TYPE
            let a = unsafe { &*(ace.cast::<ACCESS_ALLOWED_ACE>()) };
            if unsafe { EqualSid((&a.SidStart as *const u32).cast_mut().cast(), expected.0) } != 0
                && a.Mask == 0x421
            {
                matches += 1;
            }
        }
    }
    if matches != 1 {
        return Err(err("Exact trace grant verification failed"));
    }
    Ok(())
}
fn grant_trace(g: &GUID, sid: &str) -> Result<()> {
    if trace_exists(g)? {
        return Err(err("Trace GUID collision"));
    }
    let p = sid_ptr(sid)?;
    let r = unsafe { EventAccessControl(g, 2, p.0, 0x421, true) };
    if r != 0 {
        return Err(io::Error::from_raw_os_error(r as i32));
    }
    verify_trace(g, sid)
}
fn remove_trace(g: &GUID, sid: &str) -> Result<()> {
    verify_trace(g, sid)?;
    let r = unsafe { EventAccessRemove(g) };
    if r != 0 || trace_exists(g)? {
        return Err(err("Exact trace grant removal failed"));
    }
    Ok(())
}
fn manager() -> Result<Sc> {
    sc(unsafe {
        OpenSCManagerW(
            ptr::null(),
            ptr::null(),
            SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE,
        )
    })
}
fn open_service(m: &Sc, name: &str, rights: u32) -> Result<Sc> {
    sc(unsafe { OpenServiceW(m.0, wide(name).as_ptr(), rights) })
}
fn absent(m: &Sc, name: &str) -> Result<()> {
    match open_service(m, name, SERVICE_QUERY_STATUS) {
        Ok(_) => Err(err(format!("Existing service {name}"))),
        Err(e) if e.raw_os_error() == Some(ERROR_SERVICE_DOES_NOT_EXIST as i32) => Ok(()),
        Err(e) => Err(e),
    }
}
fn command(p: &Path, mode: &str, op: &str, g: &GUID) -> String {
    format!("\"{}\" {mode} {op} {}", p.display(), guid_text(g))
}
fn create(m: &Sc, name: &str, cmd: &str, account: &str) -> Result<Sc> {
    sc(unsafe {
        CreateServiceW(
            m.0,
            wide(name).as_ptr(),
            wide(name).as_ptr(),
            SERVICE_ALL_ACCESS,
            SERVICE_WIN32_OWN_PROCESS,
            SERVICE_DEMAND_START,
            SERVICE_ERROR_NORMAL,
            wide(cmd).as_ptr(),
            ptr::null(),
            ptr::null_mut(),
            ptr::null(),
            wide(account).as_ptr(),
            ptr::null(),
        )
    })
}
fn configure(s: &Sc, restricted: bool, op: &str) -> Result<()> {
    let sid = SERVICE_SID_INFO {
        dwServiceSidType: if restricted {
            3 // SERVICE_SID_TYPE_RESTRICTED
        } else {
            SERVICE_SID_TYPE_UNRESTRICTED
        },
    };
    ok(unsafe {
        ChangeServiceConfig2W(
            s.0,
            SERVICE_CONFIG_SERVICE_SID_INFO,
            (&sid as *const SERVICE_SID_INFO).cast(),
        )
    })?;
    let mut p = wide("SeChangeNotifyPrivilege");
    p.push(0);
    let privs = SERVICE_REQUIRED_PRIVILEGES_INFOW {
        pmszRequiredPrivileges: p.as_mut_ptr(),
    };
    ok(unsafe {
        ChangeServiceConfig2W(
            s.0,
            SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO,
            (&privs as *const SERVICE_REQUIRED_PRIVILEGES_INFOW).cast(),
        )
    })?;
    let d = descriptor(&format!(
        "D:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;LC;;;{op})"
    ))?;
    ok(unsafe { SetServiceObjectSecurity(s.0, DACL_SECURITY_INFORMATION, d.0) })
}
fn verify_service(s: &Sc, cmd: &str, account: &str) -> Result<()> {
    let mut n = 0;
    unsafe {
        QueryServiceConfigW(s.0, ptr::null_mut(), 0, &mut n);
    }
    if !(64..=65536).contains(&n) {
        return Err(err("Invalid SCM configuration size"));
    }
    let mut buf = vec![0usize; (n as usize).div_ceil(size_of::<usize>())];
    let q = buf.as_mut_ptr().cast::<QUERY_SERVICE_CONFIGW>();
    ok(unsafe { QueryServiceConfigW(s.0, q, n, &mut n) })?;
    let q = unsafe { &*q };
    if q.dwServiceType != SERVICE_WIN32_OWN_PROCESS
        || unsafe { wstr(q.lpBinaryPathName) }? != cmd
        || !unsafe { wstr(q.lpServiceStartName) }?.eq_ignore_ascii_case(account)
    {
        return Err(err("Service identity or binary command changed"));
    }
    Ok(())
}
fn state(s: &Sc) -> Result<u32> {
    let mut st = SERVICE_STATUS_PROCESS::default();
    let mut n = 0;
    ok(unsafe {
        QueryServiceStatusEx(
            s.0,
            SC_STATUS_PROCESS_INFO,
            (&mut st as *mut SERVICE_STATUS_PROCESS).cast(),
            size_of::<SERVICE_STATUS_PROCESS>() as u32,
            &mut n,
        )
    })?;
    Ok(st.dwCurrentState)
}
fn wait_state(s: &Sc, wanted: u32) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let now = state(s)?;
        if now == wanted {
            return Ok(());
        }
        if now == SERVICE_STOPPED && wanted == SERVICE_RUNNING {
            return Err(err("Service failed to start"));
        }
        if Instant::now() >= deadline {
            return Err(err("Service state transition timed out"));
        }
        std::thread::sleep(Duration::from_millis(150));
    }
}
fn start(s: &Sc) -> Result<()> {
    ok(unsafe { StartServiceW(s.0, 0, ptr::null()) })?;
    wait_state(s, SERVICE_RUNNING)
}
fn stop(s: &Sc) -> Result<()> {
    if state(s)? == SERVICE_STOPPED {
        return Ok(());
    }
    let mut status = SERVICE_STATUS::default();
    ok(unsafe { ControlService(s.0, SERVICE_CONTROL_STOP, &mut status) })?;
    wait_state(s, SERVICE_STOPPED)
}
fn auto(s: &Sc) -> Result<()> {
    ok(unsafe {
        ChangeServiceConfigW(
            s.0,
            SERVICE_NO_CHANGE,
            SERVICE_AUTO_START,
            SERVICE_NO_CHANGE,
            ptr::null(),
            ptr::null(),
            ptr::null_mut(),
            ptr::null(),
            ptr::null(),
            ptr::null(),
            ptr::null(),
        )
    })
}
fn copy(src: &Path, dst: &Path, h: &str, sddl: &str) -> Result<()> {
    no_reparse(dst)?;
    if dst.exists() {
        return Err(err("Unexpected existing destination"));
    }
    fs::copy(src, dst)?;
    acl(dst, sddl)?;
    exact_hash(dst, h)
}
fn preflight(p: &Paths, m: &Sc) -> Result<()> {
    absent(m, COLLECTOR)?;
    absent(m, BROKER)?;
    for d in p.dirs() {
        no_reparse(d)?;
        if d.exists() {
            return Err(err(format!(
                "Existing path {}. No changes made.",
                d.display()
            )));
        }
    }
    Ok(())
}

fn demand(s: &Sc) -> Result<()> {
    ok(unsafe {
        ChangeServiceConfigW(
            s.0,
            SERVICE_NO_CHANGE,
            SERVICE_DEMAND_START,
            SERVICE_NO_CHANGE,
            ptr::null(),
            ptr::null(),
            ptr::null_mut(),
            ptr::null(),
            ptr::null(),
            ptr::null(),
            ptr::null(),
        )
    })
}
fn rollback_fresh(p: &Paths, c: &Sc, f: &Sc, trace: &GUID, created: &[PathBuf]) -> Result<()> {
    // Never delete a path not successfully created by this invocation. If a
    // service/trace cannot be stopped and proven owned, stop here and leave
    // the exact protected state for repair rather than remove unknown assets.
    demand(c)?;
    demand(f)?;
    stop(f)?;
    stop(c)?;
    if p.data.join("trace-owner.bin").exists() {
        return Err(err("Trace lease remains"));
    }
    if trace_exists(trace)? {
        remove_trace(trace, &service_sid(COLLECTOR)?)?;
    }
    ok(unsafe { DeleteService(f.0) })?;
    ok(unsafe { DeleteService(c.0) })?;
    for d in created.iter().rev() {
        let names: &[&str] = if d == &p.collector {
            &FILES
        } else if d == &p.broker {
            &["fluorite-firewall.exe"]
        } else if d == &p.data {
            remove_empty_scratch(d)?;
            &HISTORY
        } else if d == &p.meta {
            &["install.txt"]
        } else {
            return Err(err("Unexpected rollback directory"));
        };
        delete_dir(d, names)?;
    }
    Ok(())
}

fn install(dir: &Path, p: &Paths, op: &str, automatic: bool, validate: bool) -> Result<()> {
    let op = user_sid(op)?;
    let hashes = package(dir)?;
    let m = manager()?;
    preflight(p, &m)?;
    if validate {
        println!("Package and fresh targets verified; no changes made.");
        return Ok(());
    }
    let trace = guid()?;
    let id = guid()?;
    let ccmd = command(&p.exe(), "service-manifest", &op, &trace);
    let fcmd = command(&p.fw(), "firewall-service", &op, &id);
    let c = create(&m, COLLECTOR, &ccmd, "NT AUTHORITY\\LocalService")?;
    let f = match create(&m, BROKER, &fcmd, "LocalSystem") {
        Ok(v) => v,
        Err(e) => {
            unsafe {
                DeleteService(c.0);
            }
            return Err(e);
        }
    };
    let mut created = Vec::new();
    let result = (|| {
        configure(&c, true, &op)?;
        configure(&f, false, &op)?;
        let cs = service_sid(COLLECTOR)?;
        let fsid = service_sid(BROKER)?;
        mkdir(&p.collector, &code_sddl(&cs, &op, true))?;
        created.push(p.collector.clone());
        mkdir(&p.broker, &code_sddl(&fsid, &op, true))?;
        created.push(p.broker.clone());
        for name in FILES {
            copy(
                &dir.join(name),
                &p.collector.join(name),
                val(&hashes, name)?,
                &code_sddl(&cs, &op, false),
            )?;
        }
        copy(
            &dir.join(FILES[0]),
            &p.fw(),
            val(&hashes, FILES[0])?,
            &code_sddl(&fsid, &op, false),
        )?;
        mkdir(&p.data, &data_sddl(&cs))?;
        created.push(p.data.clone());
        prepare_sqlite_scratch(&p.data, &cs)?;
        mkdir(&p.meta, META_SDDL)?;
        created.push(p.meta.clone());
        grant_trace(&trace, &cs)?;
        let mut record = hashes.clone();
        record.insert("operator".into(), op.clone());
        record.insert("collector_sid".into(), cs);
        record.insert("broker_sid".into(), fsid);
        record.insert("trace".into(), guid_text(&trace));
        record.insert("installation".into(), guid_text(&id));
        let contents = record
            .iter()
            .map(|(k, v)| format!("{k}={v}\n"))
            .collect::<String>();
        fs::write(p.meta.join("install.txt"), contents)?;
        verify_service(&c, &ccmd, "NT AUTHORITY\\LocalService")?;
        verify_service(&f, &fcmd, "LocalSystem")?;
        start(&c)?;
        start(&f)?;
        if automatic {
            auto(&c)?;
            auto(&f)?;
        }
        Ok(())
    })();
    if let Err(e) = result {
        match rollback_fresh(p, &c, &f, &trace, &created) {
            Ok(()) => eprintln!("Fresh install failed; the exact new resources were rolled back."),
            Err(recovery) => eprintln!(
                "Fresh install failed and rollback stopped safely: {recovery}. Inspect protected state before retry."
            ),
        }
        return Err(e);
    }
    println!("Installed. Start the tray as the configured user, not as the elevated installer.");
    Ok(())
}

fn owned_scope(
    rule: &windows::Win32::NetworkManagement::WindowsFirewall::INetFwRule,
    group: &str,
) -> Result<String> {
    use windows::Win32::{Foundation::VARIANT_FALSE, NetworkManagement::WindowsFirewall::*};
    let map = |e: windows::core::Error| err(e.to_string());
    let name = unsafe { rule.Name() }.map_err(map)?.to_string();
    let path = unsafe { rule.ApplicationName() }.map_err(map)?.to_string();
    let direction = unsafe { rule.Direction() }.map_err(map)?;
    let suffix = if direction == NET_FW_RULE_DIR_IN {
        "in"
    } else if direction == NET_FW_RULE_DIR_OUT {
        "out"
    } else {
        return Err(err("Unknown owned rule direction"));
    };
    let digest = format!("{:x}", Sha256::digest(path.to_ascii_lowercase().as_bytes()));
    let expected = format!("{group}-{digest}-{suffix}");
    if path.len() > 1020
        || !path.to_ascii_lowercase().ends_with(".exe")
        || name != expected
        || unsafe { rule.Grouping() }.map_err(map)? != group
        || unsafe { rule.Description() }.map_err(map)? != "fluorite managed application block v1"
        || unsafe { rule.Action() }.map_err(map)? != NET_FW_ACTION_BLOCK
        || unsafe { rule.Protocol() }.map_err(map)? != NET_FW_IP_PROTOCOL_ANY.0
        || !matches!(unsafe { rule.Profiles() }.map_err(map)?, 7 | 2147483647)
        || unsafe { rule.EdgeTraversal() }.map_err(map)? != VARIANT_FALSE
        || !unsafe { rule.ServiceName() }.map_err(map)?.is_empty()
        || unsafe { rule.LocalAddresses() }.map_err(map)? != "*"
        || unsafe { rule.RemoteAddresses() }.map_err(map)? != "*"
        || !unsafe { rule.InterfaceTypes() }
            .map_err(map)?
            .to_string()
            .eq_ignore_ascii_case("All")
    {
        return Err(err(
            "An apparent fluorite rule has altered identity/scope. Review it before uninstall; nothing was removed.",
        ));
    }
    Ok(name)
}
fn owned_rules(installation: &str, remove: bool) -> Result<usize> {
    use windows::{
        Win32::{
            NetworkManagement::WindowsFirewall::*,
            System::{
                Com::{
                    CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx,
                    CoUninitialize,
                },
                Ole::IEnumVARIANT,
                Variant::{VARIANT, VT_DISPATCH},
            },
        },
        core::{BSTR, Interface},
    };
    unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) }
        .ok()
        .map_err(|e| err(e.to_string()))?;
    struct Apt;
    impl Drop for Apt {
        fn drop(&mut self) {
            unsafe {
                CoUninitialize();
            }
        }
    }
    let _a = Apt;
    let policy: INetFwPolicy2 =
        unsafe { CoCreateInstance(&NetFwPolicy2, None, CLSCTX_INPROC_SERVER) }
            .map_err(|e| err(e.to_string()))?;
    let rules = unsafe { policy.Rules() }.map_err(|e| err(e.to_string()))?;
    let e: IEnumVARIANT = unsafe { rules._NewEnum() }
        .map_err(|e| err(e.to_string()))?
        .cast()
        .map_err(|e| err(e.to_string()))?;
    let group = format!("fluorite-managed-{installation}");
    let mut names = std::collections::HashSet::new();
    let mut all_names = std::collections::HashMap::<String, usize>::new();
    let mut complete = false;
    for _ in 0..16384 {
        let mut v = [VARIANT::default()];
        let mut n = 0;
        unsafe { e.Next(&mut v, &mut n) }
            .ok()
            .map_err(|e| err(e.to_string()))?;
        if n == 0 {
            complete = true;
            break;
        }
        if n != 1 || v[0].vt() != VT_DISPATCH {
            return Err(err("Unexpected firewall enumeration"));
        }
        let rule: INetFwRule = unsafe {
            v[0].Anonymous
                .Anonymous
                .Anonymous
                .pdispVal
                .as_ref()
                .ok_or_else(|| err("Invalid firewall rule"))?
        }
        .cast()
        .map_err(|e| err(e.to_string()))?;
        let name = unsafe { rule.Name() }
            .map_err(|e| err(e.to_string()))?
            .to_string();
        let grouping = unsafe { rule.Grouping() }
            .map_err(|e| err(e.to_string()))?
            .to_string();
        *all_names.entry(name.clone()).or_insert(0) += 1;
        if (grouping == group || name.starts_with(&format!("{group}-")))
            && !names.insert(owned_scope(&rule, &group)?)
        {
            return Err(err("Duplicate owned firewall rule; refusing cleanup"));
        }
    }
    if !complete {
        return Err(err("Firewall inventory exceeds bound"));
    }
    if names.iter().any(|n| all_names.get(n) != Some(&1)) {
        return Err(err("Ambiguous firewall rule name"));
    }
    if remove && !names.is_empty() {
        if unsafe { policy.LocalPolicyModifyState() }.map_err(|e| err(e.to_string()))?
            != NET_FW_MODIFY_STATE_OK
        {
            return Err(err("Local firewall policy is not modifiable"));
        }
        // Full preflight before mutation, plus exact per-rule readback.
        for name in &names {
            let b = BSTR::from(name);
            let rule = unsafe { rules.Item(&b) }.map_err(|e| err(e.to_string()))?;
            if owned_scope(&rule, &group)? != *name {
                return Err(err("Owned rule changed; retry review"));
            }
        }
        for name in &names {
            let b = BSTR::from(name);
            let rule = unsafe { rules.Item(&b) }.map_err(|e| err(e.to_string()))?;
            if owned_scope(&rule, &group)? != *name {
                return Err(err("Owned rule changed; retry review"));
            }
            unsafe { rules.Remove(&b) }.map_err(|e| err(e.to_string()))?;
            match unsafe { rules.Item(&b) } {
                Err(e) if e.code().0 as u32 == 0x80070002 => {}
                _ => return Err(err("Owned rule removal could not be verified")),
            }
        }
    }
    Ok(names.len())
}

fn exact_contents(p: &Path, allowed: &[&str]) -> Result<()> {
    no_reparse(p)?;
    for e in fs::read_dir(p)? {
        let e = e?;
        let path = e.path();
        no_reparse(&path)?;
        if !e.file_type()?.is_file() || !allowed.iter().any(|n| e.file_name() == OsStr::new(n)) {
            return Err(err(format!("Unexpected installed file {}", path.display())));
        }
    }
    Ok(())
}
// History accepts exactly the known regular files plus one optional private
// scratch directory (absent on older builds). Do not traverse or delete
// SQLite's transient files while the collector is running.
fn exact_history_contents(data: &Path) -> Result<()> {
    no_reparse(data)?;
    for entry in fs::read_dir(data)? {
        let entry = entry?;
        let path = entry.path();
        no_reparse(&path)?;
        let ty = entry.file_type()?;
        let name = entry.file_name();
        if name == OsStr::new(SQLITE_SCRATCH) && ty.is_dir() {
            continue;
        }
        if !ty.is_file() || !HISTORY.iter().any(|n| name == OsStr::new(n)) {
            return Err(err(format!("Unexpected history object {}", path.display())));
        }
    }
    Ok(())
}
fn prepare_sqlite_scratch(data: &Path, sid: &str) -> Result<()> {
    let scratch = data.join(SQLITE_SCRATCH);
    no_reparse(&scratch)?;
    if !scratch.exists() {
        mkdir(&scratch, &data_sddl(sid))?;
    }
    ensure_empty_scratch(data)
}
fn ensure_empty_scratch(data: &Path) -> Result<()> {
    let scratch = data.join(SQLITE_SCRATCH);
    no_reparse(&scratch)?;
    if !scratch.exists() {
        return Ok(());
    }
    if !scratch.is_dir() || fs::read_dir(&scratch)?.next().is_some() {
        return Err(err(
            "SQLite scratch has unexpected contents; no files removed",
        ));
    }
    Ok(())
}
fn remove_empty_scratch(data: &Path) -> Result<()> {
    ensure_empty_scratch(data)?;
    let scratch = data.join(SQLITE_SCRATCH);
    if scratch.exists() {
        fs::remove_dir(scratch)?;
    }
    Ok(())
}

fn delete_dir(p: &Path, allowed: &[&str]) -> Result<()> {
    exact_contents(p, allowed)?;
    for n in allowed {
        let path = p.join(n);
        if path.exists() {
            no_reparse(&path)?;
            fs::remove_file(path)?;
        }
    }
    fs::remove_dir(p)
}

fn ensure_no_frontend() -> Result<()> {
    use windows_sys::Win32::{
        Foundation::{CloseHandle, ERROR_NO_MORE_FILES, INVALID_HANDLE_VALUE},
        System::Diagnostics::ToolHelp::*,
    };
    let h = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if h == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    struct Snapshot(windows_sys::Win32::Foundation::HANDLE);
    impl Drop for Snapshot {
        fn drop(&mut self) {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
    let _s = Snapshot(h);
    let mut p = PROCESSENTRY32W {
        dwSize: size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };
    let mut exists = unsafe { Process32FirstW(h, &mut p) };
    while exists != 0 {
        let len = p
            .szExeFile
            .iter()
            .position(|x| *x == 0)
            .unwrap_or(p.szExeFile.len());
        let name = String::from_utf16_lossy(&p.szExeFile[..len]);
        if name.eq_ignore_ascii_case("fluorite-ui.exe")
            || name.eq_ignore_ascii_case("fluorite-tray.exe")
        {
            return Err(err(
                "Close the fluorite window and exit the tray before uninstall. No changes made.",
            ));
        }
        exists = unsafe { Process32NextW(h, &mut p) };
    }
    let e = io::Error::last_os_error();
    if e.raw_os_error() != Some(ERROR_NO_MORE_FILES as i32) {
        return Err(e);
    }
    Ok(())
}

fn uninstall(p: &Paths, remove_history: bool, validate: bool) -> Result<()> {
    ensure_no_frontend()?;
    for d in p.dirs() {
        no_reparse(d)?;
        if !d.is_dir() {
            return Err(err("Incomplete installation"));
        }
    }
    let r = fields(&bounded_text(&p.meta.join("install.txt"))?)?;
    if r.len() != 8 {
        return Err(err("Unexpected installation metadata"));
    }
    let op = user_sid(val(&r, "operator")?)?;
    let trace = guid_parse(val(&r, "trace")?)?;
    let id = guid_parse(val(&r, "installation")?)?;
    let cs = service_sid(COLLECTOR)?;
    if cs != val(&r, "collector_sid")? || service_sid(BROKER)? != val(&r, "broker_sid")? {
        return Err(err("Service SID mismatch"));
    }
    for name in FILES {
        exact_hash(&p.collector.join(name), val(&r, name)?)?;
    }
    exact_hash(&p.fw(), val(&r, FILES[0])?)?;
    exact_contents(&p.collector, &FILES)?;
    exact_contents(&p.broker, &["fluorite-firewall.exe"])?;
    exact_contents(&p.meta, &["install.txt"])?;
    exact_history_contents(&p.data)?;
    let m = manager()?;
    let c = open_service(&m, COLLECTOR, SERVICE_ALL_ACCESS)?;
    let f = open_service(&m, BROKER, SERVICE_ALL_ACCESS)?;
    verify_service(
        &c,
        &command(&p.exe(), "service-manifest", &op, &trace),
        "NT AUTHORITY\\LocalService",
    )?;
    verify_service(
        &f,
        &command(&p.fw(), "firewall-service", &op, &id),
        "LocalSystem",
    )?;
    verify_trace(&trace, &cs)?;
    let gate_install = fluorite_gate::Installation::parse(&guid_text(&id))?;
    let gate_snapshot = fluorite_gate::snapshot(&gate_install)?;
    let owned = owned_rules(&guid_text(&id), false)?;
    if validate {
        println!(
            "Ask gate active: {}; exact app identities: {}",
            gate_snapshot.active(),
            gate_snapshot.allowed().len()
        );
        println!(
            "Exact installation verified; {owned} owned block rules would be removed. No changes made."
        );
        return Ok(());
    }
    stop(&f)?;
    stop(&c)?;
    if p.data.join("trace-owner.bin").exists() {
        return Err(err("Trace lease remains; no grant or service removal"));
    }
    // SQLite uses delete-on-close scratch files. Refuse unknown leftovers
    // before uninstall removes rules or service registrations.
    remove_empty_scratch(&p.data)?;
    // Disable only this installation's exact reviewed persistent desktop
    // gate; independently configured Windows Firewall denies remain in force.
    if gate_snapshot.active() && fluorite_gate::disable(&gate_install, &gate_snapshot)?.active() {
        return Err(err("Ask to Connect gate removal was not verified"));
    }
    let removed = owned_rules(&guid_text(&id), true)?;
    println!("Removed {removed} exact owned block rules.");
    remove_trace(&trace, &cs)?;
    ok(unsafe { DeleteService(f.0) })?;
    ok(unsafe { DeleteService(c.0) })?;
    drop(f);
    drop(c);
    delete_dir(&p.broker, &["fluorite-firewall.exe"])?;
    delete_dir(&p.collector, &FILES)?;
    delete_dir(&p.meta, &["install.txt"])?;
    if remove_history {
        delete_dir(&p.data, &HISTORY)?;
    } else {
        println!("History retained at {}", p.data.display());
    }
    println!("Uninstalled exact installation. Other Windows Firewall rules unchanged.");
    Ok(())
}
fn run() -> Result<()> {
    admin()?;
    let p = Paths::get()?;
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    let dir = std::env::current_exe()?
        .parent()
        .ok_or_else(|| err("Missing package directory"))?
        .to_owned();
    match args.as_slice() {
        [mode, op] if mode == "validate-install" => install(&dir, &p, op, false, true),
        [mode, op] if mode == "install" => install(&dir, &p, op, false, false),
        [mode, op, flag] if mode == "install" && flag == "--automatic" => {
            install(&dir, &p, op, true, false)
        }
        [mode] if mode == "validate-upgrade" => upgrade::run(&dir, &p, true),
        [mode] if mode == "upgrade" => upgrade::run(&dir, &p, false),
        [mode] if mode == "recover-upgrade" => upgrade::recover(&p),
        [mode] if mode == "disable-ask" => upgrade::recover_ask(&p),
        [mode] if mode == "validate-uninstall" => uninstall(&p, false, true),
        [mode] if mode == "uninstall" => uninstall(&p, false, false),
        [mode, flag] if mode == "uninstall" && flag == "--remove-history" => {
            uninstall(&p, true, false)
        }
        _ => Err(err(
            "Usage: fluorite-install validate-install <operator SID> | install <operator SID> [--automatic] | validate-upgrade | upgrade | recover-upgrade | disable-ask | validate-uninstall | uninstall [--remove-history]",
        )),
    }
}
fn main() {
    if let Err(e) = run() {
        eprintln!("{e}");
        std::process::exit(1);
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn manifests_reject_duplicate_or_malformed_fields() {
        assert!(fields("a=1\na=2").is_err());
        assert!(fields("a").is_err());
        assert_eq!(fields("a=1\n").unwrap()["a"], "1");
    }
    #[test]
    fn guid_roundtrip() {
        let g = GUID::from_u128(0x123456781234123412341234567890ab);
        assert_eq!(
            guid_text(&guid_parse(&guid_text(&g)).unwrap()),
            guid_text(&g)
        );
        assert!(guid_parse("00000000-0000-0000-0000-000000000000").is_err());
    }
}

#[cfg(test)]
#[test]
fn scratch_directory_is_optional_and_never_recursively_deleted() -> Result<()> {
    let root = std::env::temp_dir().join(format!(
        "fluorite-installer-scratch-test-{}",
        guid_text(&guid()?)
    ));
    fs::create_dir(&root)?;
    let scratch = root.join(SQLITE_SCRATCH);
    let file = scratch.join("unexpected");
    let result = (|| {
        exact_history_contents(&root)?;
        fs::write(&scratch, b"not a directory")?;
        assert!(exact_history_contents(&root).is_err());
        fs::remove_file(&scratch)?;
        fs::create_dir(&scratch)?;
        exact_history_contents(&root)?;
        fs::write(&file, b"do not delete")?;
        // An active service may hold transient files; preflight never touches them.
        exact_history_contents(&root)?;
        assert!(remove_empty_scratch(&root).is_err());
        assert_eq!(fs::read(&file)?, b"do not delete");
        fs::remove_file(&file)?;
        remove_empty_scratch(&root)?;
        assert!(!scratch.exists());
        exact_history_contents(&root)?;
        Ok(())
    })();
    // Only clean our exact scratch test paths, even on failure.
    if file.is_file() {
        fs::remove_file(&file)?;
    }
    if scratch.is_dir() {
        fs::remove_dir(&scratch)?;
    }
    if scratch.is_file() {
        fs::remove_file(&scratch)?;
    }
    fs::remove_dir(&root)?;
    result
}
