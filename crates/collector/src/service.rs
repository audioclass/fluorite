//! Native SCM entry point. This module cannot install/change a service,
//! alter firewall rules or grant privileges. The first install is a VM test.
use std::{
    io,
    path::PathBuf,
    ptr,
    sync::{
        OnceLock,
        atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering},
    },
    thread,
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::{
        CloseHandle, ERROR_CALL_NOT_IMPLEMENTED, ERROR_SERVICE_SPECIFIC_ERROR, HANDLE, WAIT_TIMEOUT,
    },
    System::{
        Services::*,
        Threading::{
            GetProcessId, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
            WaitForSingleObject,
        },
    },
};
pub const SERVICE_NAME: &str = "fluorite";
pub const PIPE_NAME: &str = r"\\.\pipe\fluorite-read-v1";
use windows_sys::core::GUID;

static OPERATOR: OnceLock<String> = OnceLock::new();
static MANIFEST_GUID: OnceLock<Option<GUID>> = OnceLock::new();
static CONTROL: OnceLock<Control> = OnceLock::new();
static EXIT: AtomicU32 = AtomicU32::new(0);

pub struct Config {
    pub operator: String,
    pub sid: String,
    pub(crate) dir: PathBuf,
    pub(crate) manifest_guid: Option<GUID>,
}
#[derive(Default)]
pub struct Control {
    stop: AtomicBool,
    suspended: AtomicBool,
    generation: AtomicU64,
    ready: AtomicBool,
}
impl Control {
    pub fn interrupted(&self, generation: u64) -> bool {
        self.stop.load(Ordering::Acquire)
            || self.suspended.load(Ordering::Acquire)
            || self.generation.load(Ordering::Acquire) != generation
    }
    pub fn mark_ready(&self) {
        self.ready.store(true, Ordering::Release);
    }
    fn request_stop(&self) {
        self.stop.store(true, Ordering::Release);
    }
    fn power(&self, event: u32) {
        match event {
            4 => {
                self.suspended.store(true, Ordering::Release);
                self.generation.fetch_add(1, Ordering::AcqRel);
            }
            7 | 18 => {
                self.suspended.store(false, Ordering::Release);
                self.generation.fetch_add(1, Ordering::AcqRel);
            }
            _ => {}
        }
    }
    fn stopping(&self) -> bool {
        self.stop.load(Ordering::Acquire)
    }
}
fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}
fn check(ok: i32) -> io::Result<()> {
    if ok == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}
unsafe extern "system" fn handler(
    control: u32,
    event: u32,
    _data: *mut core::ffi::c_void,
    _ctx: *mut core::ffi::c_void,
) -> u32 {
    let Some(c) = CONTROL.get() else {
        return ERROR_CALL_NOT_IMPLEMENTED;
    };
    match control {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => c.request_stop(),
        SERVICE_CONTROL_POWEREVENT => c.power(event),
        SERVICE_CONTROL_INTERROGATE => {}
        _ => return ERROR_CALL_NOT_IMPLEMENTED,
    }
    0
}
struct Status(SERVICE_STATUS_HANDLE);
impl Status {
    fn report(&self, state: u32, code: u32, checkpoint: u32, wait: u32) -> io::Result<()> {
        let status = SERVICE_STATUS {
            dwServiceType: SERVICE_WIN32_OWN_PROCESS,
            dwCurrentState: state,
            dwControlsAccepted: if state == SERVICE_RUNNING {
                SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN | SERVICE_ACCEPT_POWEREVENT
            } else {
                0
            },
            dwWin32ExitCode: if code == 0 {
                0
            } else {
                ERROR_SERVICE_SPECIFIC_ERROR
            },
            dwServiceSpecificExitCode: code,
            dwCheckPoint: checkpoint,
            dwWaitHint: wait,
        };
        check(unsafe { SetServiceStatus(self.0, &status) })
    }
}
fn preflight(operator: &str, manifest_guid: Option<GUID>) -> Result<Config, u32> {
    let operator = crate::service_security::operator_sid(operator).map_err(|_| 10u32)?;
    let sid = crate::service_security::service_identity().map_err(|_| 11u32)?;
    crate::service_security::installed_binary(&sid, &operator).map_err(|_| 12u32)?;
    let dir = crate::service_security::data_directory(&sid).map_err(|_| 13u32)?;
    crate::service_security::grant_process_pin(&operator).map_err(|_| 14u32)?;
    Ok(Config {
        operator,
        sid,
        dir,
        manifest_guid,
    })
}
fn wait_interruptible(control: &Control, duration: Duration) {
    let deadline = Instant::now() + duration;
    while !control.stopping() && Instant::now() < deadline {
        thread::sleep(
            Duration::from_millis(100).min(deadline.saturating_duration_since(Instant::now())),
        );
    }
}
fn supervise(config: Config, control: &Control) -> Result<(), Box<dyn std::error::Error>> {
    let mut owner = crate::lifecycle::Owner::acquire(&config.dir)?;
    supervise_loop(
        control,
        |generation| crate::stream::service_epoch(&mut owner, &config, control, generation),
        |d| wait_interruptible(control, d),
    )
}
fn supervise_loop(
    control: &Control,
    mut epoch: impl FnMut(u64) -> Result<(), Box<dyn std::error::Error>>,
    mut wait: impl FnMut(Duration),
) -> Result<(), Box<dyn std::error::Error>> {
    let mut retries = 0u32;
    while !control.stopping() {
        if control.suspended.load(Ordering::Acquire) {
            wait(Duration::from_millis(250));
            continue;
        }
        let generation = control.generation.load(Ordering::Acquire);
        if control.interrupted(generation) {
            continue;
        }
        let start = Instant::now();
        let result = epoch(generation);
        if control.stopping() {
            return result;
        }
        // No fallback to elevated identity or unprotected data. If the
        // initial session cannot start, SCM reports startup failure.
        if !control.ready.load(Ordering::Acquire) {
            return result.and_then(|_| {
                Err(io::Error::other("Service never reached capture readiness").into())
            });
        }
        if result.is_ok() || control.interrupted(generation) {
            retries = 0;
            continue;
        }
        if start.elapsed() >= Duration::from_secs(60) {
            retries = 0;
        }
        retries += 1;
        if retries >= 3 {
            return result;
        }
        wait(Duration::from_secs(1 << retries));
    }
    Ok(())
}
struct OwnedSupervisor {
    control: &'static Control,
    join: Option<thread::JoinHandle<Result<(), String>>>,
}
impl Drop for OwnedSupervisor {
    fn drop(&mut self) {
        if let Some(j) = self.join.take() {
            self.control.request_stop();
            let _ = j.join();
        }
    }
}
fn run_status(
    status: &Status,
    control: &'static Control,
    operator: &str,
    manifest_guid: Option<GUID>,
) -> Result<(), u32> {
    status
        .report(SERVICE_START_PENDING, 0, 1, 15_000)
        .map_err(|_| 1u32)?;
    let config = preflight(operator, manifest_guid)?;
    status
        .report(SERVICE_START_PENDING, 0, 2, 15_000)
        .map_err(|_| 1u32)?;
    let error_file = config.dir.join("last-error.txt");
    let worker = thread::Builder::new()
        .name("fluorite-service-supervisor".into())
        .spawn(move || supervise(config, control).map_err(|e| e.to_string()))
        .map_err(|_| 20u32)?;
    let mut worker = OwnedSupervisor {
        control,
        join: Some(worker),
    };
    let mut running = false;
    let mut stopping = false;
    let mut status_error = None;
    while worker.join.as_ref().is_some_and(|j| !j.is_finished()) {
        if control.ready.load(Ordering::Acquire) && !running && !stopping {
            match status.report(SERVICE_RUNNING, 0, 0, 0) {
                Ok(()) => running = true,
                Err(e) => {
                    status_error = Some(e);
                    control.request_stop();
                }
            }
        }
        if control.stopping() && !stopping {
            if let Err(e) = status.report(SERVICE_STOP_PENDING, 0, 1, 15_000) {
                status_error = Some(e);
            }
            stopping = true;
        }
        thread::sleep(Duration::from_millis(100));
    }
    let result = worker
        .join
        .take()
        .expect("Service supervisor exists")
        .join()
        .map_err(|_| 21u32)?
        .map_err(io::Error::other);
    if let Err(e) = &result {
        // At most one bounded record, under the already validated data ACL.
        let line = e.to_string().chars().take(1500).collect::<String>();
        let _ = std::fs::write(error_file, line);
    }
    if status_error.is_some() {
        return Err(1);
    }
    result.map_err(|_| if running { 21 } else { 20 })
}
unsafe extern "system" fn service_main(_argc: u32, _argv: *mut *mut u16) {
    let Some(c) = CONTROL.get() else {
        return;
    };
    let Some(operator) = OPERATOR.get() else {
        return;
    };
    let handle = unsafe {
        RegisterServiceCtrlHandlerExW(wide(SERVICE_NAME).as_ptr(), Some(handler), ptr::null())
    };
    if handle.is_null() {
        EXIT.store(1, Ordering::Release);
        return;
    }
    let status = Status(handle);
    let result = std::panic::catch_unwind(|| {
        run_status(&status, c, operator, MANIFEST_GUID.get().copied().flatten())
    });
    let code = match result {
        Ok(Ok(())) => 0,
        Ok(Err(code)) => code,
        Err(_) => 1,
    };
    EXIT.store(code, Ordering::Release);
    // No work after reporting STOPPED. All owned workers have joined.
    let _ = status.report(SERVICE_STOPPED, code, 0, 0);
}
/// Require an installer-generated random UUID v4 in canonical form.
/// Never accept a known system provider GUID, empty or ambiguous identity.
pub(crate) fn parse_manifest_guid(value: &str) -> io::Result<GUID> {
    if value.len() != 36
        || !value.bytes().enumerate().all(|(i, b)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        })
        || value.as_bytes()[14] != b'4'
        || !matches!(
            value.as_bytes()[19].to_ascii_lowercase(),
            b'8' | b'9' | b'a' | b'b'
        )
    {
        return Err(io::Error::other("Invalid manifest installer GUID"));
    }
    let raw = u128::from_str_radix(&value.replace('-', ""), 16)
        .map_err(|_| io::Error::other("Invalid manifest installer GUID"))?;
    Ok(GUID::from_u128(raw))
}

pub fn dispatch(operator: &str, manifest_guid: Option<GUID>) -> io::Result<()> {
    MANIFEST_GUID
        .set(manifest_guid)
        .map_err(|_| io::Error::other("Service backend already initialized"))?;
    let operator = crate::service_security::operator_sid(operator)?;
    OPERATOR
        .set(operator)
        .map_err(|_| io::Error::other("Service already initialized"))?;
    CONTROL
        .set(Control::default())
        .map_err(|_| io::Error::other("Service controls already initialized"))?;
    let mut name = wide(SERVICE_NAME);
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: name.as_mut_ptr(),
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW {
            lpServiceName: ptr::null_mut(),
            lpServiceProc: None,
        },
    ];
    check(unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) })?;
    if EXIT.load(Ordering::Acquire) != 0 {
        return Err(io::Error::other("Service preflight or capture failed"));
    }
    Ok(())
}
struct Sc(SC_HANDLE);
impl Sc {
    fn new(h: SC_HANDLE) -> io::Result<Self> {
        if h.is_null() {
            Err(io::Error::last_os_error())
        } else {
            Ok(Self(h))
        }
    }
}
impl Drop for Sc {
    fn drop(&mut self) {
        unsafe {
            CloseServiceHandle(self.0);
        }
    }
}
struct Process(HANDLE);
impl Drop for Process {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.0);
        }
    }
}
fn running_pid(service: &Sc) -> io::Result<u32> {
    let mut state: SERVICE_STATUS_PROCESS = unsafe { std::mem::zeroed() };
    let mut written = 0;
    check(unsafe {
        QueryServiceStatusEx(
            service.0,
            SC_STATUS_PROCESS_INFO,
            (&raw mut state).cast(),
            size_of::<SERVICE_STATUS_PROCESS>() as u32,
            &mut written,
        )
    })?;
    if state.dwCurrentState != SERVICE_RUNNING
        || state.dwServiceType != SERVICE_WIN32_OWN_PROCESS
        || state.dwProcessId == 0
    {
        return Err(io::Error::new(
            io::ErrorKind::WouldBlock,
            "Service is not running",
        ));
    }
    Ok(state.dwProcessId)
}
pub fn pinned_server<T>(
    name: &str,
    work: impl FnOnce(u32, &dyn Fn() -> io::Result<()>) -> io::Result<T>,
) -> io::Result<T> {
    let manager = Sc::new(unsafe { OpenSCManagerW(ptr::null(), ptr::null(), SC_MANAGER_CONNECT) })?;
    let service =
        Sc::new(unsafe { OpenServiceW(manager.0, wide(name).as_ptr(), SERVICE_QUERY_STATUS) })?;
    let pid = running_pid(&service)?;
    let process = unsafe {
        OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
            0,
            pid,
        )
    };
    if process.is_null() {
        return Err(io::Error::last_os_error());
    }
    let process = Process(process);
    let verify = || {
        if unsafe { GetProcessId(process.0) } != pid
            || unsafe { WaitForSingleObject(process.0, 0) } != WAIT_TIMEOUT
            || running_pid(&service)? != pid
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "SCM server identity changed",
            ));
        }
        Ok(())
    };
    verify()?;
    work(pid, &verify)
}

pub fn read_test() -> io::Result<()> {
    pinned_server(SERVICE_NAME, |pid, verify| {
        let state = crate::pipe::service_query(pid, verify, 5, &[])?;
        if state.len() != 9 || state[0] > 2 {
            return Err(io::Error::other("Unexpected service state response"));
        }
        println!(
            "Authenticated service read: state {} (0 warming, 1 available, 2 unavailable).",
            state[0]
        );
        if state[0] == 1 {
            crate::pipe::verify_peer_queries(|kind, body| {
                crate::pipe::service_query(pid, verify, kind, body)
            })?;
            println!("Authenticated service peer and graph totals match exactly.");
        }
        Ok(())
    })
}
pub fn path_test(path: &str, expected: u64) -> io::Result<()> {
    let path = crate::identity::normalize_dos(path)
        .ok_or_else(|| io::Error::other("Invalid diagnostic app path"))?;
    pinned_server(SERVICE_NAME, |pid, verify| {
        let (_, totals) = crate::pipe::verify_peer_queries_for(
            |kind, body| crate::pipe::service_query(pid, verify, kind, body),
            Some(&path),
        )?;
        println!(
            "Verified app peer/history TX/RX {}/{}; expected each way {expected}; events {}",
            totals[0], totals[1], totals[2]
        );
        if totals[0] != expected || totals[1] != expected || totals[2] == 0 {
            return Err(io::Error::other("App fixture totals differ"));
        }
        Ok(())
    })
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn supervisor_does_not_retry_failed_initial_privilege_check() {
        let c = Control::default();
        let mut calls = 0;
        let r = supervise_loop(
            &c,
            |_| {
                calls += 1;
                Err(io::Error::other("Denied").into())
            },
            |_| panic!("Initial denial must not retry"),
        );
        assert!(r.is_err());
        assert_eq!(calls, 1);
    }
    #[test]
    fn supervisor_resumes_fresh_epoch_and_stops_without_backoff() {
        let c = Control::default();
        let mut generations = Vec::new();
        let r = supervise_loop(
            &c,
            |g| {
                generations.push(g);
                c.mark_ready();
                if g == 0 {
                    c.power(4);
                    c.power(18);
                    Err(io::Error::other("Suspend").into())
                } else {
                    c.request_stop();
                    Ok(())
                }
            },
            |_| panic!("No fault backoff on explicit power transition"),
        );
        assert!(r.is_ok());
        assert_eq!(generations, [0, 2]);
    }
    #[test]
    fn supervisor_retries_bounded_faults_without_elevated_fallback() {
        let c = Control::default();
        let mut calls = 0;
        let mut delays = Vec::new();
        let r = supervise_loop(
            &c,
            |_| {
                calls += 1;
                c.mark_ready();
                Err(io::Error::other("Capture error").into())
            },
            |d| delays.push(d.as_secs()),
        );
        assert!(r.is_err());
        assert_eq!(calls, 3);
        assert_eq!(delays, [2, 4]);
    }
    #[test]
    fn stop_and_power_signals_distinguish_fresh_epoch() {
        let c = Control::default();
        assert!(!c.interrupted(0));
        c.power(4);
        assert!(c.interrupted(0));
        c.power(18);
        assert!(c.interrupted(0));
        assert!(!c.interrupted(2));
        c.request_stop();
        assert!(c.interrupted(2));
        c.power(18);
        assert!(c.interrupted(3));
    }
    #[test]
    fn manifest_install_identity_requires_uuid_v4() {
        let g = parse_manifest_guid("3d604f1a-fda4-4440-9abb-2354b14e3da2").unwrap();
        assert_eq!(g.data1, 0x3d604f1a);
        assert_eq!(g.data3, 0x4440);
        assert_eq!(g.data4, [0x9a, 0xbb, 0x23, 0x54, 0xb1, 0x4e, 0x3d, 0xa2]);
        for bad in [
            "00000000-0000-0000-0000-000000000000",
            "{3d604f1a-fda4-4440-9abb-2354b14e3da2}",
            "3d604f1a-fda4-4440-1abb-2354b14e3da2",
            "3d604f1a-fda4-2440-9abb-2354b14e3da2",
            "abc",
        ] {
            assert!(parse_manifest_guid(bad).is_err());
        }
    }
}
