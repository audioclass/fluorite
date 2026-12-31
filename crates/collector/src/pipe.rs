//! Isolated named-pipe transport qualification. No service is registered.
//! The installed client must independently resolve and pin its SCM server.
use crate::protocol;
use std::{
    io, ptr,
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::{
        CloseHandle, ERROR_IO_PENDING, ERROR_PIPE_CONNECTED, HANDLE, INVALID_HANDLE_VALUE,
        LocalFree, WAIT_OBJECT_0, WAIT_TIMEOUT,
    },
    Security::{
        Authorization::{
            ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
        },
        GetTokenInformation, RevertToSelf, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER, TokenUser,
    },
    Storage::FileSystem::{
        CreateFileW, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, FILE_READ_ATTRIBUTES,
        FILE_READ_DATA, FILE_WRITE_DATA, OPEN_EXISTING, PIPE_ACCESS_DUPLEX, ReadFile,
        SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT, SYNCHRONIZE, WriteFile,
    },
    System::{
        IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED},
        Pipes::{
            ConnectNamedPipe, CreateNamedPipeW, GetNamedPipeServerProcessId,
            ImpersonateNamedPipeClient, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS,
            PIPE_TYPE_BYTE, PIPE_WAIT,
        },
        Threading::{
            CreateEventW, GetCurrentProcess, GetCurrentThread, OpenProcessToken, OpenThreadToken,
            WaitForSingleObject,
        },
    },
};
const ACCESS: u32 = FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE;
const DEADLINE: Duration = Duration::from_secs(4);
struct Handle(HANDLE);
impl Handle {
    fn new(h: HANDLE) -> io::Result<Self> {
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
struct Local(*mut core::ffi::c_void);
impl Drop for Local {
    fn drop(&mut self) {
        unsafe {
            LocalFree(self.0);
        }
    }
}
fn check(ok: i32) -> io::Result<()> {
    if ok == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}
fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}
fn sid(token: HANDLE) -> io::Result<String> {
    let mut len = 0;
    unsafe {
        GetTokenInformation(token, TokenUser, ptr::null_mut(), 0, &mut len);
    }
    if len == 0 || len > 16384 {
        return Err(io::Error::other("Invalid token size"));
    }
    // Aligned backing allocation for TOKEN_USER; SID pointer is into it.
    let mut buf = vec![0usize; (len as usize).div_ceil(size_of::<usize>())];
    check(unsafe {
        GetTokenInformation(token, TokenUser, buf.as_mut_ptr().cast(), len, &mut len)
    })?;
    let user = unsafe { &*buf.as_ptr().cast::<TOKEN_USER>() };
    let mut s = ptr::null_mut();
    check(unsafe { ConvertSidToStringSidW(user.User.Sid, &mut s) })?;
    let _guard = Local(s.cast());
    let mut n = 0;
    while n < 256 && unsafe { *s.add(n) } != 0 {
        n += 1;
    }
    if n == 256 {
        return Err(io::Error::other("SID too long"));
    }
    String::from_utf16(unsafe { std::slice::from_raw_parts(s, n) }).map_err(io::Error::other)
}
fn own_sid() -> io::Result<String> {
    let mut token = ptr::null_mut();
    check(unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) })?;
    sid(Handle::new(token)?.0)
}
struct Impersonation;
impl Drop for Impersonation {
    fn drop(&mut self) {
        // Continuing privileged work under an unexpected token is unsafe.
        if unsafe { RevertToSelf() } == 0 {
            std::process::abort();
        }
    }
}
fn authenticate(pipe: HANDLE, allowed: &str) -> io::Result<()> {
    check(unsafe { ImpersonateNamedPipeClient(pipe) })?;
    let guard = Impersonation;
    let mut token = ptr::null_mut();
    check(unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut token) })?;
    let actual = sid(Handle::new(token)?.0)?;
    drop(guard);
    if actual != allowed {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Unauthorized pipe peer",
        ));
    }
    Ok(())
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
fn operation(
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
fn read(h: HANDLE, buf: &mut [u8], deadline: Instant) -> io::Result<()> {
    let mut offset = 0;
    while offset < buf.len() {
        let b = &mut buf[offset..];
        let n = operation(
            h,
            deadline,
            |ov, d| unsafe { ReadFile(h, b.as_mut_ptr(), b.len() as u32, d, ov) },
            false,
        )? as usize;
        if n == 0 || n > b.len() {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "Pipe closed"));
        }
        offset += n;
    }
    Ok(())
}
fn write(h: HANDLE, buf: &[u8], deadline: Instant) -> io::Result<()> {
    let mut offset = 0;
    while offset < buf.len() {
        let b = &buf[offset..];
        let n = operation(
            h,
            deadline,
            |ov, d| unsafe { WriteFile(h, b.as_ptr(), b.len() as u32, d, ov) },
            false,
        )? as usize;
        if n == 0 || n > b.len() {
            return Err(io::Error::new(io::ErrorKind::WriteZero, "Pipe closed"));
        }
        offset += n;
    }
    Ok(())
}
fn receive(h: HANDLE, limit: usize, deadline: Instant) -> io::Result<(u8, Vec<u8>)> {
    let mut head = [0; protocol::HEADER];
    read(h, &mut head, deadline)?;
    let (kind, len) = protocol::header(&head, limit)?;
    let mut body = vec![0; len];
    read(h, &mut body, deadline)?;
    Ok((kind, body))
}
fn create(name: &str, allowed: &str) -> io::Result<Handle> {
    // Do not grant GENERIC_WRITE to the UI: FILE_APPEND_DATA aliases
    // FILE_CREATE_PIPE_INSTANCE. Production service owns the server object.
    if !allowed.starts_with("S-1-")
        || !allowed
            .bytes()
            .all(|c| c.is_ascii_digit() || c == b'S' || c == b'-')
    {
        return Err(io::Error::other("Invalid allowed SID"));
    }
    let sddl = wide(&format!("D:P(A;;GA;;;SY)(A;;0x{ACCESS:X};;;{allowed})"));
    let mut sd = ptr::null_mut();
    check(unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            1,
            &mut sd,
            ptr::null_mut(),
        )
    })?;
    let _guard = Local(sd.cast());
    let attr = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd,
        bInheritHandle: 0,
    };
    Handle::new(unsafe {
        CreateNamedPipeW(
            wide(name).as_ptr(),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            1,
            16384,
            4096,
            0,
            &attr,
        )
    })
}
fn server(
    h: &Handle,
    allowed: &str,
    worker: &fluorite_history::timeline::worker::Worker,
    recent: Option<&crate::destination::Recent>,
) -> io::Result<()> {
    let deadline = Instant::now() + DEADLINE;
    operation(
        h.0,
        deadline,
        |ov, _| unsafe { ConnectNamedPipe(h.0, ov) },
        true,
    )?;
    let (kind, body) = receive(h.0, protocol::REQUEST_MAX, deadline)?;
    authenticate(h.0, allowed)?;
    let req = protocol::parse(kind, &body)?;
    let reply = protocol::dispatch(worker, recent, req)?;
    write(h.0, &reply, deadline)?;
    // Do not discard unread bytes by closing immediately; bounded ACK.
    let mut ack = [0];
    read(h.0, &mut ack, deadline)?;
    if ack != [0xAC] {
        return Err(io::Error::other("Invalid reply acknowledgement"));
    }
    Ok(())
}
fn open(name: &str, expected_pid: u32) -> io::Result<Handle> {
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
fn exchange(h: &Handle, request: &[u8]) -> io::Result<(u8, Vec<u8>)> {
    let deadline = Instant::now() + DEADLINE;
    write(h.0, request, deadline)?;
    let response = receive(h.0, protocol::RESPONSE_MAX, deadline)?;
    write(h.0, &[0xAC], deadline)?;
    Ok(response)
}
// Disposable two-process test of the actual framed transport. The expected
// peer PID is passed by the launching parent; installed clients must use SCM.
pub fn selftest() -> Result<(), Box<dyn std::error::Error>> {
    use fluorite_history::{
        AppId,
        timeline::{AppSecond, Policy, Second, TimelineBatch, worker::Worker},
    };
    use std::os::windows::process::CommandExt;
    use std::process::{Command, Stdio};
    struct Scratch(std::path::PathBuf);
    impl Drop for Scratch {
        fn drop(&mut self) {
            for suffix in ["", "-wal", "-shm"] {
                let _ = std::fs::remove_file(format!("{}{suffix}", self.0.display()));
            }
        }
    }
    let pid = std::process::id();
    let path = std::env::temp_dir().join(format!(
        "fluorite-ipc-{pid}-{}.sqlite",
        crate::identity::qpc()?
    ));
    let scratch = Scratch(path);
    let epoch = [0x42; 16];
    let (worker, _) = Worker::start(scratch.0.clone(), Policy::default(), epoch, false)?;
    let batch = TimelineBatch::new(
        epoch,
        1,
        [0x43; 16],
        4096,
        vec![
            Second {
                at: 4091,
                complete: true,
                apps: vec![
                    AppSecond {
                        app: AppId::verified(r"C:\synthetic.exe")?,
                        sent: 62_500_000,
                        received: 7,
                        events: 3,
                    },
                    AppSecond {
                        app: AppId::verified(r"C:\overflow.exe")?,
                        sent: 513,
                        received: 0,
                        events: 513,
                    },
                ],
            },
            Second {
                at: 4092,
                complete: true,
                apps: vec![],
            },
            Second {
                at: 4093,
                complete: true,
                apps: vec![],
            },
            Second {
                at: 4094,
                complete: true,
                apps: vec![],
            },
        ],
    )?;
    let receipt = worker
        .try_write(batch)
        .map_err(|_| io::Error::other("Cannot submit IPC fixture"))?
        .recv_timeout(Duration::from_secs(2))?;
    receipt.outcome.map_err(io::Error::other)?;
    let mut recent = crate::destination::Recent::default();
    recent.advance(4091);
    let peer = crate::destination::Peer {
        transport: crate::net::Protocol::Tcp,
        address: "192.0.2.1:443".parse()?,
    };
    for (direction, bytes) in [
        (crate::net::Direction::Send, 31_250_000),
        (crate::net::Direction::Send, 31_250_000),
        (crate::net::Direction::Receive, 7),
    ] {
        recent.observe(
            Some(r"C:\synthetic.exe"),
            crate::destination::Net {
                peer,
                network: crate::attribution::Network {
                    pid: 1,
                    time: 0,
                    direction,
                    bytes,
                },
            },
        );
    }
    for port in 1..=513 {
        recent.observe(
            Some(r"C:\overflow.exe"),
            crate::destination::Net {
                peer: crate::destination::Peer {
                    transport: crate::net::Protocol::Udp,
                    address: std::net::SocketAddr::from(([192, 0, 2, 2], port)),
                },
                network: crate::attribution::Network {
                    pid: 2,
                    time: 0,
                    direction: crate::net::Direction::Send,
                    bytes: 1,
                },
            },
        );
    }
    for second in 4092..4095 {
        recent.advance(second);
    }
    let allowed = own_sid()?;
    for op in [1, 2, 3, 4] {
        let name = diagnostic_name(pid, op);
        let pipe = create(&name, &allowed)?;
        let child = Command::new(std::env::current_exe()?)
            .args(["ipc-client-test", &pid.to_string(), &op.to_string()])
            .stdin(Stdio::null())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .creation_flags(0x08000000)
            .spawn()?;
        let mut child = child;
        let served = server(&pipe, &allowed, &worker, Some(&recent));
        drop(pipe);
        let deadline = Instant::now() + DEADLINE;
        let status = loop {
            if let Some(s) = child.try_wait()? {
                break s;
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                return Err(io::Error::other("IPC child deadline").into());
            }
            std::thread::sleep(Duration::from_millis(10));
        };
        served?;
        if !status.success() {
            return Err(io::Error::other("IPC child verification failed").into());
        }
    }
    let stopped = worker.shutdown()?;
    if !stopped.clean || !stopped.checkpoint_complete {
        return Err(io::Error::other("IPC fixture shutdown incomplete").into());
    }
    println!(
        "Separate client process verified bounded framed status, 3600-point graph and per-app destination; no service or firewall changes."
    );
    Ok(())
}
fn diagnostic_name(pid: u32, op: u8) -> String {
    format!(r"\\.\pipe\fluorite-ipc-fixture-{pid}-{op}")
}
pub fn client_test(pid: u32, op: u8) -> io::Result<()> {
    if pid == 0 || ![1, 2, 3, 4].contains(&op) {
        return Err(io::Error::other("Invalid diagnostic selector"));
    }
    let h = open(&diagnostic_name(pid, op), pid)?;
    let mut body = Vec::new();
    if op == 2 {
        for n in [496i64, 4096, 1] {
            body.extend(n.to_le_bytes());
        }
        body.push(2);
        body.extend(br"C:\synthetic.exe");
    } else if op == 3 {
        body.push(2);
        body.extend(br"C:\synthetic.exe");
    } else if op == 4 {
        body.push(2);
        body.extend(br"C:\overflow.exe");
    }
    let (code, reply) = exchange(
        &h,
        &protocol::frame(if op == 4 { 3 } else { op }, &body, protocol::REQUEST_MAX)?,
    )?;
    if code != 0 {
        return Err(io::Error::other("Read-only query failed"));
    }
    if op == 1 {
        if reply.len() != 160 {
            return Err(io::Error::other("Incorrect status length"));
        }
    } else if op == 2 {
        if reply.len() != 20 + 3600 * 64 {
            return Err(io::Error::other("Incorrect graph length"));
        }
        let value = |at| u64::from_le_bytes(reply[at..at + 8].try_into().unwrap());
        let point = |idx: usize, field: usize| value(20 + idx * 64 + field * 8);
        if value(0) != 1
            || value(8) != 1
            || u32::from_le_bytes(reply[16..20].try_into().unwrap()) != 3600
            || point(3595, 0) != 4091
            || point(3595, 1) != 62_500_000
            || point(3595, 2) != 7
            || point(3595, 3) != 3
            || point(3595, 4) != 62_500_000
            || point(3595, 6) != 1
            || point(3595, 7) != 1
            || point(3599, 6) != 0
            || point(3599, 7) != 0
            || (3596..3599).any(|i| point(i, 1) != 0 || point(i, 6) != 1 || point(i, 7) != 1)
        {
            return Err(io::Error::other(
                "Graph fixture does not preserve exact values and gaps",
            ));
        }
    } else if op == 3 {
        let v = |at| u64::from_le_bytes(reply[at..at + 8].try_into().unwrap());
        if reply.len() != 128
            || v(0) != 4091
            || v(8) != 4095
            || v(16) != 4
            || v(24) != 4
            || v(32) != 62_500_000
            || v(40) != 7
            || v(48) != 3
            || v(56) != 0
            || v(64) != 0
            || v(72) != 0
            || u32::from_le_bytes(reply[80..84].try_into().unwrap()) != 1
            || reply[84..90] != [6, 4, 192, 0, 2, 1]
            || u16::from_le_bytes(reply[102..104].try_into().unwrap()) != 443
            || v(104) != 62_500_000
            || v(112) != 7
            || v(120) != 3
        {
            return Err(io::Error::other(
                "Destination reply failed exact verification",
            ));
        }
    } else {
        let v = |at| u64::from_le_bytes(reply[at..at + 8].try_into().unwrap());
        if reply.len() != 84 + 511 * 44
            || v(0) != 4091
            || v(8) != 4095
            || v(16) != 4
            || v(24) != 4
            || v(32) != 513
            || v(40) != 0
            || v(48) != 513
            || v(56) != 2
            || v(64) != 0
            || v(72) != 2
            || u32::from_le_bytes(reply[80..84].try_into().unwrap()) != 511
            || (0..511).any(|i| {
                let at = 84 + 44 * i;
                reply[at..at + 6] != [17, 4, 192, 0, 2, 2]
                    || v(at + 20) != 1
                    || v(at + 28) != 0
                    || v(at + 36) != 1
            })
        {
            return Err(io::Error::other(
                "Destination overflow reply failed exact verification",
            ));
        }
    }
    println!(
        "IPC operation {op}: verified {} response bytes",
        reply.len()
    );
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    use fluorite_history::timeline::{Policy, worker::Worker};
    use std::sync::atomic::{AtomicU32, Ordering};
    static NEXT: AtomicU32 = AtomicU32::new(0);
    fn name() -> String {
        format!(
            r"\\.\pipe\fluorite-test-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        )
    }
    struct Scratch(std::path::PathBuf);
    impl Drop for Scratch {
        fn drop(&mut self) {
            for suffix in ["", "-wal", "-shm"] {
                let _ = std::fs::remove_file(format!("{}{suffix}", self.0.display()));
            }
        }
    }
    fn with_worker(test: impl FnOnce(&Worker)) {
        let path = std::env::temp_dir().join(format!(
            "fluorite-pipe-{}-{}.sqlite",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let scratch = Scratch(path);
        let (worker, _) =
            Worker::start(scratch.0.clone(), Policy::default(), [9; 16], false).unwrap();
        test(&worker);
        assert!(worker.shutdown().unwrap().clean);
    }
    #[test]
    fn real_pipe_status_and_graph() {
        with_worker(|worker| {
            let allowed = own_sid().unwrap();
            for op in [1, 2] {
                let name = name();
                let mut body = vec![];
                if op == 2 {
                    for n in [0i64, 5, 1] {
                        body.extend(n.to_le_bytes());
                    }
                    body.push(0);
                }
                let request = protocol::frame(op, &body, protocol::REQUEST_MAX).unwrap();
                std::thread::scope(|s| {
                    let (tx, rx) = std::sync::mpsc::channel();
                    let name2 = name.clone();
                    let allowed2 = allowed.clone();
                    let join = s.spawn(move || {
                        let h = create(&name2, &allowed2).unwrap();
                        tx.send(()).unwrap();
                        server(&h, &allowed2, worker, None)
                    });
                    rx.recv().unwrap();
                    let h = open(&name, std::process::id()).unwrap();
                    let (code, result) = exchange(&h, &request).unwrap();
                    assert_eq!(code, 0);
                    assert_eq!(result.len(), if op == 1 { 160 } else { 20 + 5 * 64 });
                    join.join().unwrap().unwrap();
                });
            }
        })
    }
    #[test]
    fn reject_peer_mismatch_oversize_stall_and_squatting() {
        with_worker(|worker| {
            let allowed = own_sid().unwrap();
            for mode in 0..4 {
                let name = name();
                std::thread::scope(|s| {
                    let (tx, rx) = std::sync::mpsc::channel();
                    let name2 = name.clone();
                    let allowed2 = allowed.clone();
                    let join = s.spawn(move || {
                        let h = create(&name2, &allowed2).unwrap();
                        assert!(create(&name2, &allowed2).is_err());
                        tx.send(()).unwrap();
                        server(
                            &h,
                            if mode == 0 { "S-1-0-0" } else { &allowed2 },
                            worker,
                            None,
                        )
                    });
                    rx.recv().unwrap();
                    if mode == 3 {
                        assert!(open(&name, std::process::id().wrapping_add(1)).is_err());
                    } else {
                        let h = open(&name, std::process::id()).unwrap();
                        if mode == 0 {
                            assert!(
                                exchange(
                                    &h,
                                    &protocol::frame(1, &[], protocol::REQUEST_MAX).unwrap()
                                )
                                .is_err()
                            );
                        }
                        if mode == 1 {
                            let mut head = protocol::frame(1, &[], protocol::REQUEST_MAX).unwrap();
                            head[5..9].copy_from_slice(&u32::MAX.to_le_bytes());
                            write(h.0, &head, Instant::now() + DEADLINE).unwrap();
                            assert!(
                                receive(h.0, protocol::RESPONSE_MAX, Instant::now() + DEADLINE)
                                    .is_err()
                            );
                        }
                        if mode == 2 {
                            let result = join.join().unwrap();
                            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
                            return;
                        }
                    }
                    assert!(join.join().unwrap().is_err());
                });
            }
        })
    }
}
