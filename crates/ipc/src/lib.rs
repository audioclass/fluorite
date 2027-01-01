//! Shared bounded Windows pipe framing and authenticated client transport.
use std::{
    io, ptr,
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::{
        CloseHandle, ERROR_IO_PENDING, ERROR_PIPE_CONNECTED, HANDLE, INVALID_HANDLE_VALUE,
        WAIT_OBJECT_0, WAIT_TIMEOUT,
    },
    Storage::FileSystem::{
        CreateFileW, FILE_FLAG_OVERLAPPED, FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_WRITE_DATA,
        OPEN_EXISTING, ReadFile, SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT, SYNCHRONIZE,
        WriteFile,
    },
    System::{
        IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED},
        Pipes::GetNamedPipeServerProcessId,
        Services::*,
        Threading::{
            CreateEventW, GetProcessId, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
            PROCESS_SYNCHRONIZE, WaitForSingleObject,
        },
    },
};
pub const REQUEST_MAX: usize = 1050;
pub const RESPONSE_MAX: usize = 24 + 4096 * 64;
pub const HEADER: usize = 9;
const MAGIC: [u8; 4] = *b"FLU1";
pub const COLLECTOR: &str = "fluorite";
pub const BROKER: &str = "fluorite-firewall";
pub const READ_PIPE: &str = r"\\.\pipe\fluorite-read-v1";
pub const FIREWALL_PIPE: &str = r"\\.\pipe\fluorite-firewall-v1";
fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "Invalid fluorite request")
}
pub fn header(input: &[u8], limit: usize) -> io::Result<(u8, usize)> {
    if input.len() != HEADER || input[..4] != MAGIC {
        return Err(invalid());
    }
    let len = u32::from_le_bytes(input[5..9].try_into().unwrap()) as usize;
    if len > limit {
        return Err(invalid());
    }
    Ok((input[4], len))
}
pub fn frame(kind: u8, body: &[u8], limit: usize) -> io::Result<Vec<u8>> {
    if body.len() > limit {
        return Err(invalid());
    }
    let mut out = Vec::with_capacity(HEADER + body.len());
    out.extend(MAGIC);
    out.push(kind);
    out.extend((body.len() as u32).to_le_bytes());
    out.extend(body);
    Ok(out)
}
pub const ACCESS: u32 = FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE;
pub const DEADLINE: Duration = Duration::from_secs(4);
pub struct Handle(pub HANDLE);
impl Handle {
    pub fn new(h: HANDLE) -> io::Result<Self> {
        if h.is_null() || h == INVALID_HANDLE_VALUE {
            Err(io::Error::last_os_error())
        } else {
            Ok(Self(h))
        }
    }
}
impl Drop for Handle {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.0);
        }
    }
}
pub fn check(ok: i32) -> io::Result<()> {
    if ok == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}
pub fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}
fn pending(h: HANDLE, over: &OVERLAPPED, deadline: Instant) -> io::Result<u32> {
    let ms = deadline
        .saturating_duration_since(Instant::now())
        .as_millis()
        .min(u32::MAX as u128) as u32;
    let wait = unsafe { WaitForSingleObject(over.hEvent, ms) };
    if wait != WAIT_OBJECT_0 {
        let error = if wait == WAIT_TIMEOUT {
            io::Error::new(io::ErrorKind::TimedOut, "Pipe deadline")
        } else {
            io::Error::last_os_error()
        };
        // Cancellation is asynchronous. Drain the operation before releasing
        // its stack OVERLAPPED, event handle or borrowed byte buffer.
        unsafe {
            CancelIoEx(h, over);
            let mut ignored = 0;
            GetOverlappedResult(h, over, &mut ignored, 1);
        }
        return Err(error);
    }
    let mut done = 0;
    check(unsafe { GetOverlappedResult(h, over, &mut done, 0) })?;
    Ok(done)
}
pub fn operation(
    h: HANDLE,
    deadline: Instant,
    invoke: impl FnOnce(*mut OVERLAPPED, *mut u32) -> i32,
    connect: bool,
) -> io::Result<u32> {
    if Instant::now() >= deadline {
        return Err(io::Error::new(io::ErrorKind::TimedOut, "Pipe deadline"));
    }
    let ev = Handle::new(unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) })?;
    let mut over: OVERLAPPED = unsafe { std::mem::zeroed() };
    over.hEvent = ev.0;
    let mut done = 0;
    if invoke(&mut over, &mut done) != 0 {
        return Ok(done);
    }
    let error = io::Error::last_os_error();
    match error.raw_os_error().map(|v| v as u32) {
        Some(ERROR_IO_PENDING) => pending(h, &over, deadline),
        Some(ERROR_PIPE_CONNECTED) if connect => Ok(0),
        _ => Err(error),
    }
}
pub fn read(h: &Handle, buf: &mut [u8], deadline: Instant) -> io::Result<()> {
    let mut offset = 0;
    while offset < buf.len() {
        let b = &mut buf[offset..];
        let n = operation(
            h.0,
            deadline,
            |ov, d| unsafe { ReadFile(h.0, b.as_mut_ptr(), b.len() as u32, d, ov) },
            false,
        )? as usize;
        if n == 0 || n > b.len() {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "Pipe closed"));
        }
        offset += n;
    }
    Ok(())
}
pub fn write(h: &Handle, buf: &[u8], deadline: Instant) -> io::Result<()> {
    let mut offset = 0;
    while offset < buf.len() {
        let b = &buf[offset..];
        let n = operation(
            h.0,
            deadline,
            |ov, d| unsafe { WriteFile(h.0, b.as_ptr(), b.len() as u32, d, ov) },
            false,
        )? as usize;
        if n == 0 || n > b.len() {
            return Err(io::Error::new(io::ErrorKind::WriteZero, "Pipe closed"));
        }
        offset += n;
    }
    Ok(())
}
pub fn receive(h: &Handle, limit: usize, deadline: Instant) -> io::Result<(u8, Vec<u8>)> {
    let mut head = [0; HEADER];
    read(h, &mut head, deadline)?;
    let (kind, len) = header(&head, limit)?;
    let mut body = vec![0; len];
    read(h, &mut body, deadline)?;
    Ok((kind, body))
}
pub fn open(name: &str, expected_pid: u32) -> io::Result<Handle> {
    let h = Handle::new(unsafe {
        CreateFileW(
            wide(name).as_ptr(),
            ACCESS,
            0,
            ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
            ptr::null_mut(),
        )
    })?;
    let mut pid = 0;
    check(unsafe { GetNamedPipeServerProcessId(h.0, &mut pid) })?;
    if pid != expected_pid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Unexpected pipe server",
        ));
    }
    Ok(h)
}
pub fn query_named(
    name: &str,
    pid: u32,
    verify: impl FnOnce() -> io::Result<()>,
    kind: u8,
    body: &[u8],
) -> io::Result<Vec<u8>> {
    // The server retains one protected pipe instance. Its acknowledgement may
    // arrive just before it disconnects the previous client; wait only for busy,
    // not permission failures or an unexpected server identity.
    let deadline = Instant::now() + Duration::from_secs(3);
    let h = loop {
        match open(name, pid) {
            Ok(h) => break h,
            Err(e) if e.raw_os_error() == Some(231) && Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(e) => return Err(e),
        }
    };
    verify()?;
    let (code, response) = exchange(&h, &frame(kind, body, REQUEST_MAX)?)?;
    if code != 0 {
        return Err(io::Error::new(
            io::ErrorKind::WouldBlock,
            if name == READ_PIPE {
                "Service data unavailable".to_owned()
            } else {
                String::from_utf8(response)
                    .unwrap_or_else(|_| "Firewall operation unavailable".to_owned())
            },
        ));
    }
    Ok(response)
}
pub fn exchange(h: &Handle, request: &[u8]) -> io::Result<(u8, Vec<u8>)> {
    let deadline = Instant::now() + DEADLINE;
    write(h, request, deadline)?;
    let response = receive(h, RESPONSE_MAX, deadline)?;
    write(h, &[0xAC], deadline)?;
    Ok(response)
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

#[derive(Clone, Copy)]
pub enum Endpoint {
    Collector,
    Firewall,
}
pub fn request(endpoint: Endpoint, kind: u8, body: &[u8]) -> io::Result<Vec<u8>> {
    let (service, pipe) = match endpoint {
        Endpoint::Collector => (COLLECTOR, READ_PIPE),
        Endpoint::Firewall => (BROKER, FIREWALL_PIPE),
    };
    pinned_server(service, |pid, verify| {
        query_named(pipe, pid, verify, kind, body)
    })
}
pub mod model;
pub mod preview;

pub mod ask;
