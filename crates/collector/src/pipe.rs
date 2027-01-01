//! Isolated named-pipe transport qualification. No service is registered.
//! The installed client must independently resolve and pin its SCM server.
use crate::protocol;
pub(crate) use fluorite_ipc::query_named;
use fluorite_ipc::{
    ACCESS, DEADLINE, Handle, check, exchange, open, operation, read, receive, wide, write,
};
use std::{
    io, ptr,
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::{
        ERROR_IO_PENDING, ERROR_PIPE_CONNECTED, HANDLE, LocalFree, WAIT_OBJECT_0, WAIT_TIMEOUT,
    },
    Security::{
        Authorization::{
            ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
        },
        GetTokenInformation, RevertToSelf, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER, TokenUser,
    },
    Storage::FileSystem::{
        FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, PIPE_ACCESS_DUPLEX,
    },
    System::{
        IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED},
        Pipes::{
            ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, ImpersonateNamedPipeClient,
            PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
        },
        Threading::{
            CreateEventW, GetCurrentProcess, GetCurrentThread, OpenProcessToken, OpenThreadToken,
            WaitForSingleObject,
        },
    },
};
struct Local(*mut core::ffi::c_void);
impl Drop for Local {
    fn drop(&mut self) {
        unsafe {
            LocalFree(self.0);
        }
    }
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
pub(crate) fn own_sid() -> io::Result<String> {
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
fn create(name: &str, allowed: &str) -> io::Result<Handle> {
    create_for(name, allowed, None)
}
fn create_for(name: &str, allowed: &str, owner: Option<&str>) -> io::Result<Handle> {
    // Do not grant GENERIC_WRITE to the UI: FILE_APPEND_DATA aliases
    // FILE_CREATE_PIPE_INSTANCE. Production service owns the server object.
    if !allowed.starts_with("S-1-")
        || !allowed
            .bytes()
            .all(|c| c.is_ascii_digit() || c == b'S' || c == b'-')
    {
        return Err(io::Error::other("Invalid allowed SID"));
    }
    let sddl = if let Some(service) = owner {
        if !service.starts_with("S-1-5-80-")
            || !service
                .bytes()
                .all(|c| c.is_ascii_digit() || c == b'S' || c == b'-')
        {
            return Err(io::Error::other("Invalid service owner SID"));
        }
        wide(&format!(
            "O:{service}D:P(A;;GA;;;SY)(A;;GA;;;{service})(A;;0x{ACCESS:X};;;{allowed})"
        ))
    } else {
        wide(&format!("D:P(A;;GA;;;SY)(A;;0x{ACCESS:X};;;{allowed})"))
    };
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
    let reader = worker
        .reader()
        .map_err(|_| io::Error::other("Reader unavailable"))?;
    serve_connected(h, allowed, deadline, |req| {
        protocol::dispatch(&reader, recent, recent.map(|r| r.range().1), false, req)
    })
}
fn serve_connected(
    h: &Handle,
    allowed: &str,
    deadline: Instant,
    dispatch: impl FnOnce(protocol::Request) -> io::Result<Vec<u8>>,
) -> io::Result<()> {
    let (kind, body) = receive(h, protocol::REQUEST_MAX, deadline)?;
    authenticate(h.0, allowed)?;
    let req = protocol::parse(kind, &body)?;
    let reply = dispatch(req)?;
    write(h, &reply, deadline)?;
    let mut ack = [0];
    read(h, &mut ack, deadline)?;
    if ack != [0xAC] {
        return Err(io::Error::other("Invalid reply acknowledgement"));
    }
    Ok(())
}
pub(crate) fn service_query(
    pid: u32,
    verify: impl FnOnce() -> io::Result<()>,
    kind: u8,
    body: &[u8],
) -> io::Result<Vec<u8>> {
    query_named(crate::service::PIPE_NAME, pid, verify, kind, body)
}
// One stable pipe instance; reconnect on the same handle rather than
// surrendering its name between sessions. Only the dedicated transport thread
// performs I/O or queries. The capture thread publishes immutable snapshots.
use crate::destination::Recent;
use fluorite_history::timeline::worker::Reader;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};

#[derive(Default, Debug, Clone, Copy)]
pub struct LiveStats {
    pub completed: u64,
    pub rejected: u64,
    pub timed_out: u64,
}
#[derive(Default)]
struct Published {
    snapshot: Option<Arc<Recent>>,
    preview: Option<Arc<crate::preview::Snapshot>>,
    last_end: Option<i64>,
    unavailable: bool,
    generation: u64,
}
pub struct LivePipe {
    shared: Arc<Mutex<Published>>,
    stop: Arc<AtomicBool>,
    join: Option<std::thread::JoinHandle<io::Result<LiveStats>>>,
}
// Keep the same pending connect outstanding while idle. Poll only the
// completion event plus stop flag; cancel/drain once on actual shutdown.
fn accept_live(h: HANDLE, stop: &AtomicBool) -> io::Result<bool> {
    let ev = Handle::new(unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) })?;
    let mut over: OVERLAPPED = unsafe { std::mem::zeroed() };
    over.hEvent = ev.0;
    if unsafe { ConnectNamedPipe(h, &mut over) } != 0 {
        return Ok(true);
    }
    let error = io::Error::last_os_error();
    match error.raw_os_error().map(|v| v as u32) {
        Some(ERROR_PIPE_CONNECTED) => return Ok(true),
        Some(ERROR_IO_PENDING) => {}
        _ => return Err(error),
    }
    loop {
        let wait = unsafe { WaitForSingleObject(over.hEvent, 100) };
        if wait == WAIT_OBJECT_0 {
            let mut done = 0;
            check(unsafe { GetOverlappedResult(h, &over, &mut done, 0) })?;
            return Ok(true);
        }
        if wait != WAIT_TIMEOUT || stop.load(Ordering::Acquire) {
            let err = if wait != WAIT_TIMEOUT {
                Some(io::Error::last_os_error())
            } else {
                None
            };
            unsafe {
                CancelIoEx(h, &over);
                let mut ignored = 0;
                GetOverlappedResult(h, &over, &mut ignored, 1);
            }
            return match err {
                Some(e) => Err(e),
                None => Ok(false),
            };
        }
    }
}
/// Separate firewall-only transport. The collector protocol
/// never interprets these operations. Authenticate before dispatch and
/// close every bounded transaction before accepting the next client.
pub(crate) fn firewall_serve(
    name: &str,
    allowed: &str,
    owner: &str,
    stop: &AtomicBool,
    ready: impl FnOnce() -> io::Result<()>,
    mut dispatch: impl FnMut(u8, &[u8]) -> io::Result<Vec<u8>>,
) -> io::Result<()> {
    let h = create_for(name, allowed, Some(owner))?;
    ready()?;
    while !stop.load(Ordering::Acquire) {
        match accept_live(h.0, stop) {
            Ok(true) => {}
            Ok(false) => break,
            Err(e) if matches!(e.raw_os_error(), Some(232 | 233)) => {
                unsafe {
                    DisconnectNamedPipe(h.0);
                };
                continue;
            }
            Err(e) => return Err(e),
        }
        if stop.load(Ordering::Acquire) {
            break;
        }
        let deadline = Instant::now() + DEADLINE;
        let result = (|| -> io::Result<()> {
            let (kind, body) = receive(&h, protocol::REQUEST_MAX, deadline)?;
            authenticate(h.0, allowed)?;
            if stop.load(Ordering::Acquire) {
                return Err(io::Error::other("Firewall broker stopping"));
            }
            // Operation errors are scoped and bounded. No client command or
            // arbitrary query or method is accepted. Exact reviewed local rule IDs are validated by the provider.
            let reply = match dispatch(kind, &body) {
                Ok(b) => protocol::frame(0, &b, protocol::RESPONSE_MAX)?,
                Err(e) => {
                    let msg = e.to_string();
                    let bytes = msg.as_bytes();
                    protocol::frame(1, &bytes[..bytes.len().min(512)], protocol::RESPONSE_MAX)?
                }
            };
            write(&h, &reply, deadline)?;
            let mut ack = [0];
            read(&h, &mut ack, deadline)?;
            if ack != [0xAC] {
                return Err(io::Error::other("Invalid reply acknowledgement"));
            }
            Ok(())
        })();
        let _ = result;
        unsafe {
            DisconnectNamedPipe(h.0);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    Ok(())
}

impl LivePipe {
    pub fn start(name: String, reader: Reader) -> io::Result<Self> {
        Self::start_with(name, reader, own_sid()?, None, None, None)
    }
    pub fn start_service(
        name: String,
        reader: Reader,
        operator: String,
        service_sid: String,
        settings: fluorite_history::timeline::worker::Settings,
        dns_store: Arc<crate::dns_store::Store>,
    ) -> io::Result<Self> {
        Self::start_with(
            name,
            reader,
            operator,
            Some(service_sid),
            Some(settings),
            Some(dns_store),
        )
    }
    fn start_with(
        name: String,
        reader: Reader,
        allowed: String,
        owner: Option<String>,
        settings: Option<fluorite_history::timeline::worker::Settings>,
        dns_store: Option<Arc<crate::dns_store::Store>>,
    ) -> io::Result<Self> {
        let shared = Arc::new(Mutex::new(Published::default()));
        let stop = Arc::new(AtomicBool::new(false));
        let snapshots = Arc::clone(&shared);
        let stopping = Arc::clone(&stop);
        let (ready, wait) = std::sync::mpsc::sync_channel(1);
        let join = std::thread::Builder::new()
            .name("fluorite-local-read-interface".into())
            .spawn(move || {
                let h = match create_for(&name, &allowed, owner.as_deref()) {
                    Ok(h) => {
                        let _ = ready.send(Ok(()));
                        h
                    }
                    Err(e) => {
                        let _ = ready.send(Err(e.to_string()));
                        return Err(e);
                    }
                };
                let mut stats = LiveStats::default();
                while !stopping.load(Ordering::Acquire) {
                    match accept_live(h.0, &stopping) {
                        Ok(true) => {}
                        Ok(false) => break,
                        Err(e) if matches!(e.raw_os_error(), Some(232 | 233)) => {
                            unsafe {
                                DisconnectNamedPipe(h.0);
                            }
                            continue;
                        }
                        Err(e) => return Err(e),
                    }
                    if stopping.load(Ordering::Acquire) {
                        break;
                    }
                    let result = serve_connected(&h, &allowed, Instant::now() + DEADLINE, |req| {
                        if stopping.load(Ordering::Acquire) {
                            return Err(io::Error::other("Publisher stopping"));
                        }
                        if let Some(reply) =
                            protocol::dispatch_dns_settings(dns_store.as_deref(), &req)
                        {
                            return reply;
                        }
                        if let Some(reply) = protocol::dispatch_settings(settings.as_ref(), &req) {
                            return reply;
                        }
                        let (snapshot, preview, last_end, unavailable, generation) = {
                            let published = snapshots
                                .lock()
                                .map_err(|_| io::Error::other("Publisher unavailable"))?;
                            (
                                published.snapshot.clone(),
                                published.preview.clone(),
                                published.last_end,
                                published.unavailable,
                                published.generation,
                            )
                        };
                        if stopping.load(Ordering::Acquire) {
                            return Err(io::Error::other("Publisher stopping"));
                        }
                        let reply = if matches!(
                            req,
                            protocol::Request::ObservedTraffic | protocol::Request::ObservedNetwork
                        ) {
                            let body = preview.as_ref().filter(|_| !unavailable).and_then(|p| {
                                if matches!(req, protocol::Request::ObservedNetwork) {
                                    p.body_scoped(last_end, true).ok()
                                } else {
                                    p.body(last_end).ok()
                                }
                            });
                            match body {
                                Some(body) => protocol::frame(0, &body, protocol::RESPONSE_MAX)?,
                                None => protocol::frame(1, &[], protocol::RESPONSE_MAX)?,
                            }
                        } else {
                            protocol::dispatch_with_dns(
                                &reader,
                                snapshot.as_deref(),
                                last_end,
                                unavailable,
                                req,
                                dns_store.as_deref(),
                            )?
                        };
                        if snapshots
                            .lock()
                            .map_err(|_| io::Error::other("Publisher unavailable"))?
                            .generation
                            != generation
                        {
                            return protocol::frame(1, &[], protocol::RESPONSE_MAX);
                        }
                        Ok(reply)
                    });
                    match result {
                        Ok(()) => stats.completed += 1,
                        Err(e) => {
                            stats.rejected += 1;
                            if e.kind() == io::ErrorKind::TimedOut {
                                stats.timed_out += 1;
                            }
                        }
                    }
                    unsafe {
                        DisconnectNamedPipe(h.0);
                    }
                    // Bound successful/failing client churn as well as concurrent
                    // read admission; a single external client cannot flood DB.
                    std::thread::sleep(Duration::from_millis(50));
                }
                Ok(stats)
            })?;
        match wait.recv_timeout(Duration::from_secs(2)) {
            Ok(Ok(())) => Ok(Self {
                shared,
                stop,
                join: Some(join),
            }),
            outcome => {
                stop.store(true, Ordering::Release);
                let _ = join.join();
                Err(io::Error::other(format!(
                    "Local read interface startup: {outcome:?}"
                )))
            }
        }
    }
    pub fn invalidate(&self) -> io::Result<()> {
        let mut p = self
            .shared
            .lock()
            .map_err(|_| io::Error::other("Publisher unavailable"))?;
        p.snapshot = None;
        p.preview = None;
        p.unavailable = true;
        p.generation = p
            .generation
            .checked_add(1)
            .ok_or_else(|| io::Error::other("Publisher generation overflow"))?;
        Ok(())
    }
    pub fn publish_preview(&self, snapshot: crate::preview::Snapshot) -> io::Result<()> {
        if self.join.as_ref().is_none_or(|j| j.is_finished()) {
            return Err(io::Error::other("Local read interface stopped"));
        }
        let mut p = self
            .shared
            .lock()
            .map_err(|_| io::Error::other("Publisher unavailable"))?;
        if !p.unavailable {
            p.preview = Some(Arc::new(snapshot));
        }
        Ok(())
    }
    pub fn publish(&self, recent: &Recent) -> io::Result<()> {
        if self.join.as_ref().is_none_or(|j| j.is_finished()) {
            return Err(io::Error::other("Local read interface stopped"));
        }
        let (start, end) = recent.range();
        if end <= start {
            return Err(io::Error::other("Empty live snapshot"));
        }
        let copy = Arc::new(recent.clone());
        let mut published = self
            .shared
            .lock()
            .map_err(|_| io::Error::other("Publisher unavailable"))?;
        if published
            .last_end
            .is_some_and(|prev| end < prev || (published.unavailable && end == prev))
        {
            return Err(io::Error::other("Live snapshot moved backwards"));
        }
        published.last_end = Some(end);
        published.unavailable = false;
        published.snapshot = Some(copy);
        Ok(())
    }
    pub fn finish(mut self) -> io::Result<LiveStats> {
        self.stop.store(true, Ordering::Release);
        self.join
            .take()
            .ok_or_else(|| io::Error::other("Interface not running"))?
            .join()
            .map_err(|_| io::Error::other("Interface panicked"))?
    }
}
impl Drop for LivePipe {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}
pub fn live_name(pid: u32) -> String {
    format!(r"\\.\pipe\fluorite-live-fixture-{pid}")
}
fn connect_live(pid: u32) -> io::Result<Handle> {
    let name = live_name(pid);
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        match open(&name, pid) {
            Ok(h) => return Ok(h),
            Err(e) if e.kind() != io::ErrorKind::PermissionDenied && Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(30))
            }
            Err(e) => return Err(e),
        }
    }
}
/// Used only by the finite lifecycle diagnostic; hold an incomplete request
/// while the owner stops, without sending commands or changing configuration.
pub fn lifecycle_stall() -> io::Result<()> {
    let h = connect_live(std::process::id())?;
    write(&h, b"F", Instant::now() + Duration::from_secs(1))?;
    std::thread::sleep(Duration::from_millis(4750));
    Ok(())
}
fn live_query(pid: u32, kind: u8, body: &[u8]) -> io::Result<Vec<u8>> {
    let h = connect_live(pid)?;
    let (code, reply) = exchange(&h, &protocol::frame(kind, body, protocol::REQUEST_MAX)?)?;
    if code != 0 {
        return Err(io::Error::new(
            io::ErrorKind::WouldBlock,
            "Live view unavailable",
        ));
    }
    Ok(reply)
}
fn u64_at(bytes: &[u8], at: usize) -> io::Result<u64> {
    Ok(u64::from_le_bytes(
        bytes
            .get(at..at + 8)
            .ok_or_else(|| io::Error::other("Short live reply"))?
            .try_into()
            .unwrap(),
    ))
}
fn live_window(pid: u32) -> io::Result<(i64, i64)> {
    let b = live_query(pid, 4, &[])?;
    if b.len() != 16 {
        return Err(io::Error::other("Invalid live window"));
    }
    let (start, end) = (u64_at(&b, 0)? as i64, u64_at(&b, 8)? as i64);
    if start < 0 || end <= start || end - start > 300 {
        return Err(io::Error::other("Invalid live window bounds"));
    }
    Ok((start, end))
}
fn verify_live_peers(pid: u32) -> io::Result<i64> {
    verify_peer_queries(|kind, body| live_query(pid, kind, body))
}
pub(crate) fn verify_peer_queries(
    query: impl FnMut(u8, &[u8]) -> io::Result<Vec<u8>>,
) -> io::Result<i64> {
    verify_peer_queries_for(query, None).map(|(end, _)| end)
}
pub(crate) fn verify_peer_queries_for(
    mut query: impl FnMut(u8, &[u8]) -> io::Result<Vec<u8>>,
    app: Option<&str>,
) -> io::Result<(i64, [u64; 3])> {
    let selector = match app {
        None => vec![0],
        Some(p) => {
            fluorite_history::AppId::verified(p)
                .map_err(|_| io::Error::other("Invalid app path"))?;
            let mut b = vec![2];
            b.extend_from_slice(p.as_bytes());
            b
        }
    };
    let b = query(3, &selector)?;
    if b.len() < 84 {
        return Err(io::Error::other("Short peer reply"));
    }
    let (start, end) = (u64_at(&b, 0)? as i64, u64_at(&b, 8)? as i64);
    if start < 0 || end <= start || end - start > 300 {
        return Err(io::Error::other("Invalid peer window"));
    }
    let count = u32::from_le_bytes(b[80..84].try_into().unwrap()) as usize;
    if count > 2560 || b.len() != 84 + 44 * count {
        return Err(io::Error::other("Peer response count mismatch"));
    }
    let mut sums = [u64_at(&b, 56)?, u64_at(&b, 64)?, u64_at(&b, 72)?];
    for i in 0..count {
        let at = 84 + 44 * i;
        if ![6, 17].contains(&b[at]) || ![4, 6].contains(&b[at + 1]) {
            return Err(io::Error::other("Invalid peer protocol"));
        }
        for (j, sum) in sums.iter_mut().enumerate() {
            *sum = sum
                .checked_add(u64_at(&b, at + 20 + j * 8)?)
                .ok_or_else(|| io::Error::other("Peer byte overflow"))?;
        }
    }
    let mut req = Vec::new();
    for n in [start, end, 1] {
        req.extend(n.to_le_bytes());
    }
    req.extend_from_slice(&selector);
    let g = query(2, &req)?;
    let points = (end - start) as usize;
    if g.len() != 20 + 64 * points
        || u64_at(&g, 0)? != 1
        || u64_at(&g, 8)? != 1
        || u32::from_le_bytes(g[16..20].try_into().unwrap()) as usize != points
    {
        return Err(io::Error::other("Invalid graph response"));
    }
    let mut totals = [0u64; 3];
    let mut observed = 0u64;
    let mut complete = 0u64;
    for i in 0..points {
        let at = 20 + i * 64;
        if u64_at(&g, at)? != (start + i as i64) as u64 {
            return Err(io::Error::other("Graph ordering mismatch"));
        }
        for (j, sum) in totals.iter_mut().enumerate() {
            *sum = sum
                .checked_add(u64_at(&g, at + 8 + j * 8)?)
                .ok_or_else(|| io::Error::other("Graph byte overflow"))?;
        }
        observed += u64_at(&g, at + 48)?;
        complete += u64_at(&g, at + 56)?;
    }
    if totals != sums
        || totals != [u64_at(&b, 32)?, u64_at(&b, 40)?, u64_at(&b, 48)?]
        || observed != u64_at(&b, 16)?
        || complete != u64_at(&b, 24)?
    {
        return Err(io::Error::other(
            "Concurrent published peer/graph totals disagree",
        ));
    }
    Ok((end, totals))
}
pub fn live_client(pid: u32, seconds: u64) -> io::Result<()> {
    if pid == 0 || !(15..=110).contains(&seconds) {
        return Err(io::Error::other("Invalid diagnostic client parameters"));
    }
    let started = Instant::now();
    let first = loop {
        match live_window(pid) {
            Ok((_, end)) => break end,
            Err(e)
                if e.kind() == io::ErrorKind::WouldBlock
                    && started.elapsed() < Duration::from_secs(15) =>
            {
                std::thread::sleep(Duration::from_millis(300))
            }
            Err(e) => return Err(e),
        }
    };
    // Hold a partially transmitted request longer than the server deadline.
    // The independent collector must continue to finalize and commit.
    let stall = connect_live(pid)?;
    write(&stall, b"F", Instant::now() + Duration::from_secs(1))?;
    std::thread::sleep(Duration::from_millis(4750));
    drop(stall);
    let mut verified = 0u64;
    let mut advances = 0u64;
    let mut last = first;
    let mut max_ms = 0f64;
    while started.elapsed() < Duration::from_secs(seconds) {
        let t = Instant::now();
        match verify_live_peers(pid) {
            Ok(end) => {
                if end < last {
                    return Err(io::Error::other("Published watermark moved backwards"));
                }
                if end > last {
                    advances += 1;
                    last = end;
                }
                verified += 1;
                max_ms = max_ms.max(t.elapsed().as_secs_f64() * 1000.);
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
            Err(e) => return Err(e),
        }
        std::thread::sleep(Duration::from_millis(400));
    }
    if verified < 5 || advances < 2 || last - first < 5 {
        return Err(io::Error::other(
            "Live reader did not observe ongoing capture",
        ));
    }
    println!(
        "Independent live reader: {verified} matched peer/graph replies, {advances} advancing committed windows spanning {}s; stalled client recovered; worst query pair {:.1}ms",
        last - first,
        max_ms
    );
    Ok(())
}
pub struct LiveClient(std::process::Child);
impl LiveClient {
    pub fn start(seconds: u64) -> io::Result<Self> {
        use std::os::windows::process::CommandExt;
        use std::process::{Command, Stdio};
        Ok(Self(
            Command::new(std::env::current_exe()?)
                .args([
                    "ipc-live-client",
                    &std::process::id().to_string(),
                    &seconds.to_string(),
                ])
                .stdin(Stdio::null())
                .stdout(Stdio::inherit())
                .stderr(Stdio::inherit())
                .creation_flags(0x08000000)
                .spawn()?,
        ))
    }
    pub fn finish(mut self) -> io::Result<()> {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Some(s) = self.0.try_wait()? {
                return if s.success() {
                    Ok(())
                } else {
                    Err(io::Error::other("Independent reader failed"))
                };
            }
            if Instant::now() >= deadline {
                return Err(io::Error::other("Independent reader deadline"));
            }
            std::thread::sleep(Duration::from_millis(25));
        }
    }
}
impl Drop for LiveClient {
    fn drop(&mut self) {
        if self.0.try_wait().ok().flatten().is_none() {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

// Actual separate process exercising reconnects against a continuously
// committed synthetic fixture without elevation or real-user traffic.
pub fn live_selftest() -> Result<(), Box<dyn std::error::Error>> {
    use fluorite_history::{
        AppId,
        timeline::{AppSecond, Policy, Second, TimelineBatch, worker::Worker},
    };
    struct Scratch(std::path::PathBuf);
    impl Drop for Scratch {
        fn drop(&mut self) {
            for suffix in ["", "-wal", "-shm"] {
                let _ = std::fs::remove_file(format!("{}{suffix}", self.0.display()));
            }
        }
    }
    let pid = std::process::id();
    let scratch = Scratch(std::env::temp_dir().join(format!(
        "fluorite-live-{pid}-{}.sqlite",
        crate::identity::qpc()?
    )));
    let epoch = [0x61; 16];
    let (worker, _) = Worker::start(scratch.0.clone(), Policy::default(), epoch, false)?;
    let pipe = LivePipe::start(live_name(pid), worker.reader()?)?;
    let mut recent = Recent::default();
    let app = AppId::verified(r"C:\synthetic.exe")?;
    let client = LiveClient::start(20)?;
    let started = Instant::now();
    for seq in 1..=22u64 {
        let at = 10_000 + seq as i64;
        let bytes = 100 + seq as u32;
        let peer = crate::destination::Peer {
            transport: crate::net::Protocol::Tcp,
            address: "192.0.2.1:443".parse()?,
        };
        recent.advance(at);
        recent.observe(
            Some(r"C:\synthetic.exe"),
            crate::destination::Net {
                peer,
                network: crate::attribution::Network {
                    pid: 1,
                    time: 0,
                    direction: crate::net::Direction::Send,
                    bytes,
                },
            },
        );
        let mut id = [0; 16];
        id[..8].copy_from_slice(&seq.to_le_bytes());
        let batch = TimelineBatch::new(
            epoch,
            seq,
            id,
            at + 1,
            vec![Second {
                network_apps: None,
                at,
                complete: true,
                apps: vec![AppSecond {
                    app: app.clone(),
                    sent: bytes.into(),
                    received: 0,
                    events: 1,
                }],
            }],
        )?;
        worker
            .try_write(batch)
            .map_err(|_| io::Error::other("Synthetic live write admission"))?
            .recv_timeout(Duration::from_secs(2))?
            .outcome
            .map_err(io::Error::other)?;
        pipe.publish(&recent)?;
        std::thread::sleep(
            (started + Duration::from_secs(seq)).saturating_duration_since(Instant::now()),
        );
    }
    client.finish()?;
    let stats = pipe.finish()?;
    if stats.completed < 10 || stats.timed_out != 1 {
        return Err(io::Error::other("Unexpected live interface recovery counts").into());
    }
    let done = worker.shutdown()?;
    if !done.clean || !done.checkpoint_complete {
        return Err(io::Error::other("Synthetic writer shutdown incomplete").into());
    }
    println!(
        "Synthetic continuous transport: {} completed requests, {} rejected, {} timeouts, clean shutdown.",
        stats.completed, stats.rejected, stats.timed_out
    );
    Ok(())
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
                network_apps: None,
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
                network_apps: None,
                at: 4092,
                complete: true,
                apps: vec![],
            },
            Second {
                network_apps: None,
                at: 4093,
                complete: true,
                apps: vec![],
            },
            Second {
                network_apps: None,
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
    fn stable_live_pipe_reconnects_after_stall_while_writer_commits() {
        use fluorite_history::timeline::{Second, TimelineBatch};
        with_worker(|worker| {
            let name = name();
            let pipe = LivePipe::start(name.clone(), worker.reader().unwrap()).unwrap();
            let connect = || {
                let deadline = Instant::now() + Duration::from_secs(2);
                loop {
                    match open(&name, std::process::id()) {
                        Ok(h) => break h,
                        Err(e) if Instant::now() < deadline => {
                            assert_ne!(e.kind(), io::ErrorKind::PermissionDenied);
                            std::thread::sleep(Duration::from_millis(20));
                        }
                        Err(e) => panic!("Reconnect failed: {e}"),
                    }
                }
            };
            let query = |kind, body: &[u8]| {
                let h = connect();
                exchange(
                    &h,
                    &protocol::frame(kind, body, protocol::REQUEST_MAX).unwrap(),
                )
                .unwrap()
            };
            assert_eq!(query(4, &[]).0, 1);
            assert_eq!(
                query(5, &[]).1,
                [vec![0], (-1i64).to_le_bytes().to_vec()].concat()
            );
            let stalled = connect();
            write(&stalled, b"F", Instant::now() + DEADLINE).unwrap();
            let now = Instant::now();
            let batch = TimelineBatch::new(
                [9; 16],
                1,
                [8; 16],
                10,
                vec![Second {
                    network_apps: None,
                    at: 9,
                    complete: true,
                    apps: vec![],
                }],
            )
            .unwrap();
            let receipt = worker
                .try_write(batch)
                .ok()
                .unwrap()
                .recv_timeout(Duration::from_secs(2))
                .unwrap();
            assert!(receipt.outcome.is_ok());
            assert!(now.elapsed() < Duration::from_secs(2));
            let mut recent = Recent::default();
            recent.advance(9);
            pipe.publish(&recent).unwrap();
            std::thread::sleep(Duration::from_millis(4500));
            drop(stalled);
            let (code, window) = query(4, &[]);
            assert_eq!(code, 0);
            assert_eq!(window, [9i64.to_le_bytes(), 10i64.to_le_bytes()].concat());
            assert_eq!(query(3, &[0]).1.len(), 84);
            assert_eq!(
                query(5, &[]).1,
                [vec![1], 10i64.to_le_bytes().to_vec()].concat()
            );
            pipe.invalidate().unwrap();
            assert_eq!(query(4, &[]).0, 1);
            assert_eq!(
                query(5, &[]).1,
                [vec![2], 10i64.to_le_bytes().to_vec()].concat()
            );
            assert!(pipe.publish(&recent).is_err());
            let next = TimelineBatch::new(
                [9; 16],
                2,
                [7; 16],
                11,
                vec![Second {
                    network_apps: None,
                    at: 10,
                    complete: true,
                    apps: vec![],
                }],
            )
            .unwrap();
            worker
                .try_write(next)
                .ok()
                .unwrap()
                .recv_timeout(Duration::from_secs(2))
                .unwrap()
                .outcome
                .unwrap();
            recent.advance(10);
            pipe.publish(&recent).unwrap();
            assert_eq!(
                query(5, &[]).1,
                [vec![1], 11i64.to_le_bytes().to_vec()].concat()
            );
            assert_eq!(query(1, &[]).1.len(), 160);
            // The pipe name has remained owned across every reconnection.
            assert!(create(&name, &own_sid().unwrap()).is_err());
            let start = Instant::now();
            let stats = pipe.finish().unwrap();
            assert!(start.elapsed() < Duration::from_secs(1));
            assert!(stats.completed >= 4 && stats.timed_out == 1);
        });
    }
    #[test]
    fn scoped_real_pipe_conserves_all_network_and_peer_measurements() {
        use crate::{
            attribution::Network,
            destination::{Net, Peer},
            net::{Direction, Protocol},
            preview::Ring,
        };
        use fluorite_history::{
            AppId,
            timeline::{AppSecond, Second, TimelineBatch},
        };
        use fluorite_ipc::model::{self, APPS_NETWORK_OP, GRAPH_NETWORK_OP, PEERS_NETWORK_OP};
        with_worker(|worker| {
            let name = name();
            let pipe = LivePipe::start(name.clone(), worker.reader().unwrap()).unwrap();
            let query = |kind, body: &[u8]| {
                let deadline = Instant::now() + Duration::from_secs(2);
                let h = loop {
                    match open(&name, std::process::id()) {
                        Ok(h) => break h,
                        Err(e)
                            if Instant::now() < deadline
                                && e.kind() != io::ErrorKind::PermissionDenied =>
                        {
                            std::thread::sleep(Duration::from_millis(20))
                        }
                        Err(e) => panic!("scope pipe error: {e}"),
                    }
                };
                let (code, b) = exchange(
                    &h,
                    &protocol::frame(kind, body, protocol::REQUEST_MAX).unwrap(),
                )
                .unwrap();
                assert_eq!(code, 0);
                b
            };
            let a = AppId::verified("synthetic-app").unwrap();
            let all = AppSecond {
                app: a.clone(),
                sent: 140,
                received: 30,
                events: 3,
            };
            let net = AppSecond {
                app: a,
                sent: 40,
                received: 30,
                events: 2,
            };
            let batch = TimelineBatch::new(
                [9; 16],
                1,
                [6; 16],
                10,
                vec![Second {
                    at: 9,
                    complete: true,
                    apps: vec![all],
                    network_apps: Some(vec![net]),
                }],
            )
            .unwrap();
            worker
                .try_write(batch)
                .ok()
                .unwrap()
                .recv_timeout(Duration::from_secs(2))
                .unwrap()
                .outcome
                .unwrap();
            let mut recent = Recent::default();
            recent.advance(9);
            for (address, direction, bytes) in [
                ("127.0.0.1:55", Direction::Send, 100),
                ("192.0.2.1:55", Direction::Send, 40),
                ("192.0.2.1:55", Direction::Receive, 30),
            ] {
                recent.observe(
                    Some("synthetic-app"),
                    Net {
                        network: Network {
                            pid: 1,
                            time: 0,
                            direction,
                            bytes,
                        },
                        peer: Peer {
                            transport: Protocol::Tcp,
                            address: address.parse().unwrap(),
                        },
                    },
                );
            }
            pipe.publish(&recent).unwrap();
            let mut g = Vec::new();
            for n in [9i64, 10, 1] {
                g.extend(n.to_le_bytes());
            }
            g.push(0);
            for (op, bytes) in [(2, 140), (GRAPH_NETWORK_OP, 40)] {
                let g = model::decode_graph(&query(op, &g), 9, 10, 1).unwrap();
                assert_eq!(
                    (g.points[0].tx, g.points[0].rx, g.points[0].complete),
                    (bytes, 30, 1)
                );
            }
            let p = model::decode_peers(&query(PEERS_NETWORK_OP, &[0])).unwrap();
            assert_eq!(p.total, [40, 30, 2]);
            assert_eq!(p.other, [0, 0, 0]);
            assert_eq!(p.rows.len(), 1);
            let p = model::decode_peers(&query(3, &[0])).unwrap();
            assert_eq!(p.total, [140, 30, 3]);
            assert_eq!(p.rows.len(), 2);
            let a = model::decode_apps(&query(APPS_NETWORK_OP, &g[..24]), 9, 10, 1).unwrap();
            assert_eq!(a.total, [40, 30, 2]);
            assert_eq!(a.rows.len(), 1);
            let mut ring = Ring::default();
            ring.observe_scoped(
                10010,
                Network {
                    pid: 1,
                    time: 0,
                    direction: Direction::Send,
                    bytes: 5,
                },
                true,
            );
            ring.observe_scoped(
                10020,
                Network {
                    pid: 1,
                    time: 0,
                    direction: Direction::Send,
                    bytes: 7,
                },
                false,
            );
            pipe.publish_preview(ring.snapshot(10250)).unwrap();
            let p = fluorite_ipc::preview::decode(&query(fluorite_ipc::preview::NETWORK_OP, &[]))
                .unwrap();
            assert_eq!(p.bins[0].tx, 5);
            let p = fluorite_ipc::preview::decode(&query(fluorite_ipc::preview::OP, &[])).unwrap();
            assert_eq!(p.bins[0].tx, 12);
            pipe.finish().unwrap();
        })
    }
    #[test]
    fn provisional_pipe_clips_verified_boundary_and_invalidates_on_loss() {
        use crate::{attribution::Network, net::Direction, preview::Ring};
        use fluorite_ipc::preview::{self, OP};
        with_worker(|worker| {
            let name = name();
            let pipe = LivePipe::start(name.clone(), worker.reader().unwrap()).unwrap();
            let query = || {
                let deadline = Instant::now() + Duration::from_secs(2);
                let h = loop {
                    match open(&name, std::process::id()) {
                        Ok(h) => break h,
                        Err(e) if Instant::now() < deadline => {
                            assert_ne!(e.kind(), io::ErrorKind::PermissionDenied);
                            std::thread::sleep(Duration::from_millis(20));
                        }
                        Err(e) => panic!("Reconnect failed: {e}"),
                    }
                };
                exchange(
                    &h,
                    &protocol::frame(OP, &[], protocol::REQUEST_MAX).unwrap(),
                )
                .unwrap()
            };
            assert_eq!(query().0, 1);
            let mut r = Ring::default();
            for (time, bytes) in [(2750, 3), (3001, 7), (4001, 11)] {
                r.observe(
                    time,
                    Network {
                        pid: 1,
                        time: 0,
                        direction: Direction::Send,
                        bytes,
                    },
                );
            }
            pipe.publish_preview(r.snapshot(4250)).unwrap();
            let (code, reply) = query();
            assert_eq!(code, 0);
            assert_eq!(preview::decode(&reply).unwrap().bins.len(), 3);
            let mut recent = Recent::default();
            recent.advance(2);
            pipe.publish(&recent).unwrap();
            let (code, reply) = query();
            assert_eq!(code, 0);
            let observed = preview::decode(&reply).unwrap();
            assert_eq!(observed.verified_through_ms, Some(3000));
            assert_eq!(
                observed.bins.iter().map(|p| p.tx).collect::<Vec<_>>(),
                vec![7, 11]
            );
            pipe.invalidate().unwrap();
            assert_eq!(query().0, 1);
            pipe.publish_preview(r.snapshot(4250)).unwrap();
            assert_eq!(query().0, 1);
            recent.advance(3);
            pipe.publish(&recent).unwrap();
            assert_eq!(query().0, 1);
            pipe.publish_preview(r.snapshot(4250)).unwrap();
            let (code, reply) = query();
            assert_eq!(code, 0);
            let observed = preview::decode(&reply).unwrap();
            assert_eq!(observed.verified_through_ms, Some(4000));
            assert_eq!(observed.bins.len(), 1);
            assert_eq!(observed.bins[0].tx, 11);
            pipe.finish().unwrap();
        });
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
                            write(&h, &head, Instant::now() + DEADLINE).unwrap();
                            assert!(
                                receive(&h, protocol::RESPONSE_MAX, Instant::now() + DEADLINE)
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
