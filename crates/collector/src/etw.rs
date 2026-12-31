//! Time-bounded capture in an explicitly owned real-time system logger.
//! No file logging or changes to shared trace sessions.
use crate::{
    attribution::{Audit, Network},
    identity,
    net::{Decode, Protocol, Stats, decode},
    process_etw, stream,
};
use std::{
    ffi::c_void,
    io,
    io::{Read, Write},
    mem::{offset_of, size_of},
    path::{Path, PathBuf},
    ptr, slice,
    sync::mpsc,
    thread,
    time::Duration,
};
use windows_sys::{
    Win32::{
        Foundation::{ERROR_WMI_INSTANCE_NOT_FOUND, GetLastError},
        System::{Com::CoCreateGuid, Diagnostics::Etw::*},
    },
    core::GUID,
};

const MANIFEST_NETWORK: GUID = GUID::from_u128(0x7dd42a49_5329_4832_8dfd_43d979153a88);
const MANIFEST_NETWORK_KEYWORDS: u64 = 0x30;
const TCP: GUID = GUID::from_u128(0x9a280ac0_c8e0_11d1_84e2_00c04fb998a2);
const UDP: GUID = GUID::from_u128(0xbf3a50c5_a9c9_4988_a005_2df0b7c80f80);
const MAX_FLOWS: usize = 16_384;
const PROCESS: GUID = GUID::from_u128(0x3d6fa8d0_fe05_11d0_9dda_00c04fd7ba7c);

fn same_guid(a: &GUID, b: &GUID) -> bool {
    a.data1 == b.data1 && a.data2 == b.data2 && a.data3 == b.data3 && a.data4 == b.data4
}

#[repr(C)]
struct Properties {
    header: EVENT_TRACE_PROPERTIES,
    name: [u16; 128],
}

impl Properties {
    fn new(name: &[u16], guid: GUID, audit: bool) -> Self {
        // SAFETY: EVENT_TRACE_PROPERTIES and its unions contain integer and
        // nullable pointer fields. All-zero is the documented initialization.
        let mut result: Self = unsafe { std::mem::zeroed() };
        result.header.Wnode.BufferSize = size_of::<Self>() as u32;
        result.header.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        result.header.Wnode.Guid = guid;
        result.header.Wnode.ClientContext = 1; // QPC
        result.header.LoggerNameOffset = offset_of!(Self, name) as u32;
        result.header.BufferSize = 64; // KiB
        result.header.MinimumBuffers = 16;
        result.header.MaximumBuffers = 64;
        result.header.FlushTimer = 1;
        result.header.LogFileMode = EVENT_TRACE_REAL_TIME_MODE | EVENT_TRACE_SYSTEM_LOGGER_MODE;
        result.header.EnableFlags =
            EVENT_TRACE_FLAG_NETWORK_TCPIP | if audit { EVENT_TRACE_FLAG_PROCESS } else { 0 };
        result.name[..name.len()].copy_from_slice(name);
        result
    }
}

fn win_error(operation: &str, status: u32) -> io::Error {
    io::Error::other(format!(
        "{operation}: Windows error {status} ({})",
        io::Error::from_raw_os_error(status as i32)
    ))
}

// Persist only our random identity before starting an owned service trace.
// The service's locked, ACL-checked directory is the only caller. No list of
// other logger sessions is ever enumerated or stopped by prefix.
const TRACE_LEASE: &str = "trace-owner.bin";
fn guid_bytes(g: &GUID) -> [u8; 16] {
    let mut b = [0; 16];
    b[..4].copy_from_slice(&g.data1.to_le_bytes());
    b[4..6].copy_from_slice(&g.data2.to_le_bytes());
    b[6..8].copy_from_slice(&g.data3.to_le_bytes());
    b[8..].copy_from_slice(&g.data4);
    b
}
fn service_logger(g: &GUID) -> Vec<u16> {
    let encoded = guid_bytes(g)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    format!("fluorite-service-{encoded}")
        .encode_utf16()
        .chain(Some(0))
        .collect()
}
fn parse_lease(b: &[u8]) -> io::Result<GUID> {
    if b.len() != 20 || &b[..4] != b"FTR1" || b[4..] == [0; 16] {
        return Err(io::Error::other(
            "Malformed trace ownership record; refusing recovery",
        ));
    }
    Ok(guid_from_bytes(&b[4..20]))
}

fn guid_from_bytes(b: &[u8]) -> GUID {
    GUID {
        data1: u32::from_le_bytes(b[..4].try_into().unwrap()),
        data2: u16::from_le_bytes(b[4..6].try_into().unwrap()),
        data3: u16::from_le_bytes(b[6..8].try_into().unwrap()),
        data4: b[8..16].try_into().unwrap(),
    }
}

fn new_guid() -> io::Result<GUID> {
    let mut guid = GUID::from_u128(0);
    // SAFETY: valid output pointer.
    let hr = unsafe { CoCreateGuid(&mut guid) };
    if hr < 0 || guid_bytes(&guid) == [0; 16] {
        return Err(io::Error::other(format!("CoCreateGuid failed: {hr:#x}")));
    }
    Ok(guid)
}

/// The ACL is scoped to one installer-generated GUID. Each capture epoch
/// uses a different random logger name so even a collision on the GUID
/// cannot make us claim an unrelated existing session.
fn parse_manifest_lease(b: &[u8], expected: &GUID) -> io::Result<GUID> {
    if b.len() != 36
        || &b[..4] != b"FTR2"
        || b[4..20] != guid_bytes(expected)
        || b[20..36] == [0; 16]
        || b[20..36] == b[4..20]
    {
        return Err(io::Error::other(
            "Invalid manifest trace ownership record; refusing recovery",
        ));
    }
    Ok(guid_from_bytes(&b[20..36]))
}
struct TraceLease(PathBuf);
impl TraceLease {
    fn prepare(dir: &Path, g: &GUID, nonce: Option<&GUID>) -> io::Result<Self> {
        let path = dir.join(TRACE_LEASE);
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)?;
        f.write_all(if nonce.is_some() { b"FTR2" } else { b"FTR1" })?;
        f.write_all(&guid_bytes(g))?;
        if let Some(nonce) = nonce {
            f.write_all(&guid_bytes(nonce))?;
        }
        f.sync_all()?;
        Ok(Self(path))
    }
    fn clear(self) -> io::Result<()> {
        std::fs::remove_file(self.0)
    }
}
fn recovery_handle(
    expected: &GUID,
    p: &EVENT_TRACE_PROPERTIES,
    manifest: bool,
) -> io::Result<CONTROLTRACE_HANDLE> {
    let handle = unsafe { p.Wnode.Anonymous1.HistoricalContext };
    let mode = EVENT_TRACE_REAL_TIME_MODE
        | EVENT_TRACE_STOP_ON_HYBRID_SHUTDOWN
        | if manifest {
            0
        } else {
            EVENT_TRACE_SYSTEM_LOGGER_MODE
        };
    let flags = if manifest {
        0
    } else {
        EVENT_TRACE_FLAG_NETWORK_TCPIP | EVENT_TRACE_FLAG_PROCESS
    };
    if !same_guid(expected, &p.Wnode.Guid)
        || handle == 0
        || p.LogFileMode != mode
        || p.EnableFlags != flags
        || p.LogFileNameOffset != 0
    {
        return Err(io::Error::other(format!(
            "Trace ownership mismatch; refusing to stop session (GUID exact {}, handle nonzero {}, mode 0x{:X} expected 0x{:X}, flags 0x{:X} expected 0x{:X}, logfile offset {})",
            same_guid(expected, &p.Wnode.Guid),
            handle != 0,
            p.LogFileMode,
            mode,
            p.EnableFlags,
            flags,
            p.LogFileNameOffset
        )));
    }
    Ok(CONTROLTRACE_HANDLE { Value: handle })
}
fn recover_service_trace(dir: &Path, manifest_guid: Option<GUID>) -> io::Result<()> {
    let path = dir.join(TRACE_LEASE);
    let mut file = match std::fs::File::open(&path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    let mut bytes = Vec::new();
    (&mut file).take(37).read_to_end(&mut bytes)?;
    drop(file);
    let manifest = manifest_guid.is_some();
    let (guid, nonce) = match manifest_guid {
        Some(g) => (g, parse_manifest_lease(&bytes, &g)?),
        None => {
            let g = parse_lease(&bytes)?;
            (g, g)
        }
    };
    let name = service_logger(&nonce);
    // Query with ZERO input GUID; compare returned identity and recover
    // only the returned session handle. Do not issue any stop by name.
    let mut properties = Properties::new(&name, GUID::from_u128(0), false);
    let status = unsafe {
        ControlTraceW(
            CONTROLTRACE_HANDLE { Value: 0 },
            name.as_ptr(),
            &mut properties.header,
            EVENT_TRACE_CONTROL_QUERY,
        )
    };
    if status == ERROR_WMI_INSTANCE_NOT_FOUND {
        return TraceLease(path).clear();
    }
    if status != 0 {
        return Err(win_error("Query previously owned service trace", status));
    }
    let handle = recovery_handle(&guid, &properties.header, manifest)?;
    let mut stop = Properties::new(&name, guid, true);
    if manifest {
        stop.header.LogFileMode = EVENT_TRACE_REAL_TIME_MODE | EVENT_TRACE_STOP_ON_HYBRID_SHUTDOWN;
        stop.header.EnableFlags = 0;
    }
    let status = unsafe {
        ControlTraceW(
            handle,
            ptr::null(),
            &mut stop.header,
            EVENT_TRACE_CONTROL_STOP,
        )
    };
    if status != 0 {
        return Err(win_error("Stop previously owned service trace", status));
    }
    TraceLease(path).clear()
}
struct Session {
    handle: CONTROLTRACE_HANDLE,
    name: Vec<u16>,
    guid: GUID,
    stopped: bool,
    lease: Option<TraceLease>,
    audit: bool,
    manifest: bool,
}

impl Session {
    fn start_backend(
        audit: bool,
        paths: bool,
        service_dir: Option<&Path>,
        manifest: bool,
        manifest_guid: Option<GUID>,
    ) -> io::Result<Self> {
        if manifest_guid.is_some() != (manifest && service_dir.is_some()) {
            return Err(io::Error::other(
                "Invalid manifest service identity configuration",
            ));
        }
        let nonce = new_guid()?;
        let guid = manifest_guid.unwrap_or(nonce);
        if manifest_guid.is_some() && same_guid(&nonce, &guid) {
            return Err(io::Error::other("Trace epoch identity collision"));
        }
        let name: Vec<u16> = if service_dir.is_some() {
            service_logger(&nonce)
        } else {
            format!(
                "fluorite-probe-{}-{:08x}{:04x}{:04x}",
                std::process::id(),
                guid.data1,
                guid.data2,
                guid.data3
            )
            .encode_utf16()
            .chain(Some(0))
            .collect()
        };
        let lease = service_dir
            .map(|dir| TraceLease::prepare(dir, &guid, manifest_guid.as_ref().map(|_| &nonce)))
            .transpose()?;
        let mut props = Properties::new(&name, guid, audit);
        if manifest {
            props.header.LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
            props.header.EnableFlags = 0;
        }
        if service_dir.is_some() {
            props.header.LogFileMode |= EVENT_TRACE_STOP_ON_HYBRID_SHUTDOWN;
        }
        let mut handle = CONTROLTRACE_HANDLE { Value: 0 };
        // SAFETY: properties owns enough storage for the NUL-terminated name.
        let status = unsafe { StartTraceW(&mut handle, name.as_ptr(), &mut props.header) };
        if status != 0 {
            // A rejected StartTraceW did not establish ownership. Never
            // retain a journal that would claim the rejected session.
            let error = win_error(
                "StartTraceW (own logger; no existing sessions changed)",
                status,
            );
            if let Some(lease) = lease {
                lease.clear().map_err(|e| {
                    io::Error::other(format!("{error}; clear unstarted lease: {e}"))
                })?;
            }
            return Err(error);
        }
        let session = Self {
            handle,
            name,
            guid,
            stopped: false,
            lease,
            audit,
            manifest,
        };
        if manifest {
            let status = unsafe {
                EnableTraceEx2(
                    session.handle,
                    &MANIFEST_NETWORK,
                    EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                    TRACE_LEVEL_INFORMATION as u8,
                    MANIFEST_NETWORK_KEYWORDS,
                    0,
                    0,
                    ptr::null(),
                )
            };
            if status != 0 {
                return Err(win_error("EnableTraceEx2 (manifest network)", status));
            }
        }
        if paths {
            let status = unsafe {
                EnableTraceEx2(
                    session.handle,
                    &identity::PROVIDER,
                    EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                    TRACE_LEVEL_INFORMATION as u8,
                    identity::PROCESS_KEYWORD,
                    0,
                    0,
                    ptr::null(),
                )
            };
            if status != 0 {
                return Err(win_error(
                    "EnableTraceEx2 (Unicode process provider)",
                    status,
                ));
            }
        }
        if manifest && service_dir.is_some() {
            let id = EVENT_FILTER_EVENT_ID {
                FilterIn: true,
                Reserved: 0,
                Count: 1,
                Events: [crate::dns::EVENT_ID],
            };
            let mut desc = EVENT_FILTER_DESCRIPTOR {
                Ptr: (&raw const id) as u64,
                Size: std::mem::size_of::<EVENT_FILTER_EVENT_ID>() as u32,
                Type: EVENT_FILTER_TYPE_EVENT_ID,
            };
            let params = ENABLE_TRACE_PARAMETERS {
                Version: ENABLE_TRACE_PARAMETERS_VERSION_2,
                SourceId: session.guid,
                EnableFilterDesc: &mut desc,
                FilterDescCount: 1,
                ..Default::default()
            };
            // DNS is not a requirement for service startup; unsupported
            // providers leave endpoints IP-only with no new privileges.
            let _ = unsafe {
                EnableTraceEx2(
                    session.handle,
                    &crate::dns::PROVIDER,
                    EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                    TRACE_LEVEL_INFORMATION as u8,
                    0,
                    0,
                    1000,
                    &params,
                )
            };
        }
        Ok(session)
    }

    fn request_rundown(&self) -> io::Result<()> {
        let status = unsafe {
            EnableTraceEx2(
                self.handle,
                &identity::PROVIDER,
                EVENT_CONTROL_CODE_CAPTURE_STATE,
                TRACE_LEVEL_INFORMATION as u8,
                identity::PROCESS_KEYWORD,
                0,
                0,
                ptr::null(),
            )
        };
        if status != 0 {
            return Err(win_error(
                "EnableTraceEx2 (manifest process rundown)",
                status,
            ));
        }
        Ok(())
    }

    fn control(&self, code: u32) -> io::Result<EVENT_TRACE_PROPERTIES> {
        let mut props = Properties::new(&self.name, self.guid, self.audit);
        if self.manifest {
            props.header.LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
            props.header.EnableFlags = 0;
        }
        // SAFETY: valid owned session handle and writable properties storage.
        let status = unsafe { ControlTraceW(self.handle, ptr::null(), &mut props.header, code) };
        if status == 0 {
            Ok(props.header)
        } else {
            Err(win_error("ControlTraceW", status))
        }
    }

    fn stop(&mut self) -> io::Result<EVENT_TRACE_PROPERTIES> {
        let result = self.control(EVENT_TRACE_CONTROL_STOP);
        if result.is_ok() {
            self.stopped = true;
            if let Some(lease) = self.lease.take() {
                lease.clear()?;
            }
        }
        result
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        if !self.stopped
            && let Err(error) = self.stop()
        {
            eprintln!("Could not stop fluorite's own ETW session: {error}");
        }
    }
}

struct Consumer {
    manifest: bool,
    stats: Stats,
    audit: Option<Audit>,
    metadata_error: Option<String>,
    identity: Option<identity::Evidence>,
    stream: Option<stream::Ingress>,
}

unsafe extern "system" fn callback(record: *mut EVENT_RECORD) {
    // SAFETY: Windows calls this with a valid EVENT_RECORD for the duration
    // of the callback. The Box<Consumer> belongs exclusively to ProcessTrace's
    // thread and remains alive until that function returns.
    let Some(record) = (unsafe { record.as_ref() }) else {
        return;
    };
    let Some(consumer) = (unsafe { record.UserContext.cast::<Consumer>().as_mut() }) else {
        return;
    };
    if same_guid(&record.EventHeader.ProviderId, &crate::dns::PROVIDER) {
        if let Some(ingress) = consumer.stream.as_mut() {
            ingress.dns(record);
        }
        return;
    }
    if same_guid(&record.EventHeader.ProviderId, &identity::PROVIDER) {
        if let Some(ingress) = consumer.stream.as_mut() {
            if consumer.manifest {
                ingress.manifest(record);
            } else {
                ingress.modern(record);
            }
        } else if let Some(evidence) = consumer.identity.as_mut() {
            evidence.modern_event(record);
        }
        return;
    }
    if same_guid(&record.EventHeader.ProviderId, &PROCESS) {
        if let Some(ingress) = consumer.stream.as_mut() {
            ingress.classic(record);
            return;
        }
        if let Some(audit) = consumer.audit.as_mut() {
            match process_etw::decode(record) {
                Ok(Some(event)) => {
                    if let Some(evidence) = consumer.identity.as_mut() {
                        evidence.observe_classic(&event);
                    }
                    audit.process(event);
                }
                Ok(None) => {}
                Err(error) => {
                    audit.metadata_errors += 1;
                    if consumer.metadata_error.is_none() {
                        consumer.metadata_error = Some(format!(
                            "process opcode={}, version={}: {error}",
                            record.EventHeader.EventDescriptor.Opcode,
                            record.EventHeader.EventDescriptor.Version
                        ));
                    }
                }
            }
        }
        return;
    }
    let provider = &record.EventHeader.ProviderId;
    let manifest_network = consumer.manifest && same_guid(provider, &MANIFEST_NETWORK);
    let protocol = if !consumer.manifest && same_guid(provider, &TCP) {
        Some(Protocol::Tcp)
    } else if !consumer.manifest && same_guid(provider, &UDP) {
        Some(Protocol::Udp)
    } else if manifest_network {
        None
    } else {
        return;
    };

    let data = if record.UserData.is_null() || record.UserDataLength == 0 {
        &[]
    } else {
        // SAFETY: ETW's buffer is valid for UserDataLength bytes in this callback.
        unsafe {
            slice::from_raw_parts(
                record.UserData.cast::<u8>(),
                usize::from(record.UserDataLength),
            )
        }
    };
    let d = record.EventHeader.EventDescriptor;
    let decoded = if let Some(protocol) = protocol {
        decode(protocol, d.Version, d.Opcode, data)
    } else {
        crate::net::decode_manifest(d.Version, d.Id, data)
    };
    if let (Some(ingress), Decode::Data(event)) = (consumer.stream.as_mut(), &decoded) {
        ingress.network(crate::destination::Net {
            network: Network {
                pid: event.flow.pid,
                time: record.EventHeader.TimeStamp,
                direction: event.flow.direction,
                bytes: event.bytes,
            },
            peer: crate::destination::Peer::from_flow(event.flow),
        });
    }
    if let (Some(audit), Decode::Data(event)) = (consumer.audit.as_mut(), &decoded) {
        audit.network(Network {
            pid: event.flow.pid,
            time: record.EventHeader.TimeStamp,
            direction: event.flow.direction,
            bytes: event.bytes,
        });
    }
    if let Some(ingress) = consumer.stream.as_mut()
        && matches!(&decoded, Decode::UnsupportedVersion | Decode::Truncated)
    {
        ingress.unsupported();
    }
    consumer.stats.observe(decoded);
}

pub struct Capture {
    pub stats: Stats,
    pub audit: Option<Audit>,
    pub process_metadata_error: Option<String>,
    pub identity: Option<identity::Evidence>,
    pub streaming: Option<stream::IngressSummary>,
    pub events_lost: u32,
    pub realtime_buffers_lost: u32,
    pub buffers_allocated: u32,
    pub buffer_size_kib: u32,
}

/// Run work while collecting. Stop and join before returning any work error.
pub fn capture<T>(work: impl FnOnce() -> io::Result<T>) -> io::Result<(Capture, T)> {
    capture_inner(false, false, None, None, work)
}

/// Attribution diagnostics retain a bounded timestamped window; ordinary
/// captures do not allocate this additional buffer.
pub fn capture_attribution<T>(work: impl FnOnce() -> io::Result<T>) -> io::Result<(Capture, T)> {
    capture_inner(true, false, None, None, work)
}

pub fn capture_identity<T>(work: impl FnOnce() -> io::Result<T>) -> io::Result<(Capture, T)> {
    capture_inner(true, true, None, None, work)
}
pub fn capture_stream<T>(
    ingress: stream::Ingress,
    work: impl FnOnce() -> io::Result<T>,
) -> io::Result<(Capture, T)> {
    capture_inner(true, true, Some(ingress), None, work)
}
/// The finite manifest candidate allocates no installed-session ACL.
pub fn capture_stream_backend<T>(
    ingress: stream::Ingress,
    manifest: bool,
    work: impl FnOnce() -> io::Result<T>,
) -> io::Result<(Capture, T)> {
    if manifest {
        capture_inner_backend(true, true, Some(ingress), None, true, None, work)
    } else {
        capture_stream(ingress, work)
    }
}

pub fn capture_service_stream<T>(
    ingress: stream::Ingress,
    dir: &Path,
    manifest_guid: Option<GUID>,
    work: impl FnOnce() -> io::Result<T>,
) -> io::Result<(Capture, T)> {
    recover_service_trace(dir, manifest_guid)?;
    capture_inner_backend(
        true,
        true,
        Some(ingress),
        Some(dir),
        manifest_guid.is_some(),
        manifest_guid,
        work,
    )
}
fn capture_inner<T>(
    audit: bool,
    paths: bool,
    stream: Option<stream::Ingress>,
    service_dir: Option<&Path>,
    work: impl FnOnce() -> io::Result<T>,
) -> io::Result<(Capture, T)> {
    capture_inner_backend(audit, paths, stream, service_dir, false, None, work)
}

fn capture_inner_backend<T>(
    audit: bool,
    paths: bool,
    stream: Option<stream::Ingress>,
    service_dir: Option<&Path>,
    manifest: bool,
    manifest_guid: Option<GUID>,
    work: impl FnOnce() -> io::Result<T>,
) -> io::Result<(Capture, T)> {
    let health = stream.as_ref().map(stream::Ingress::health_signal);
    let start_before = identity::qpc()?;
    let mut session = Session::start_backend(audit, paths, service_dir, manifest, manifest_guid)?;
    if let Some(ref signal) = health {
        signal.begin(start_before, identity::qpc()?)?;
    }

    let mut logger_name = session.name.clone();
    let (tx, rx) = mpsc::sync_channel(1);
    let consumer = thread::spawn(move || -> io::Result<Consumer> {
        let mut state = Box::new(Consumer {
            manifest,
            stats: if stream.is_some() {
                Stats::totals_only()
            } else {
                Stats::new(MAX_FLOWS)
            },
            audit: if audit && stream.is_none() {
                Some(Audit::new())
            } else {
                None
            },
            metadata_error: None,
            identity: (paths && stream.is_none()).then(identity::Evidence::new),
            stream,
        });
        // SAFETY: this POD structure is documented as zero-initialized before
        // setting logger name, callback, mode, and context.
        let mut logfile: EVENT_TRACE_LOGFILEW = unsafe { std::mem::zeroed() };
        logfile.LoggerName = logger_name.as_mut_ptr();
        logfile.Anonymous1.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME
            | PROCESS_TRACE_MODE_EVENT_RECORD
            | if audit {
                PROCESS_TRACE_MODE_RAW_TIMESTAMP
            } else {
                0
            };
        logfile.Anonymous2.EventRecordCallback = Some(callback);
        logfile.Context = (&raw mut *state).cast::<c_void>();
        // SAFETY: logfile, logger name and callback context live on this thread
        // until ProcessTrace returns.
        let handle = unsafe { OpenTraceW(&mut logfile) };
        if handle.Value == u64::MAX {
            let error = win_error("OpenTraceW", unsafe { GetLastError() });
            let _ = tx.send(Err(error.to_string()));
            return Err(error);
        }
        if tx.send(Ok(handle.Value)).is_err() {
            unsafe {
                CloseTrace(handle);
            }
            return Err(io::Error::other("Capture controller disconnected"));
        }
        let result = unsafe { ProcessTrace(&handle, 1, ptr::null(), ptr::null()) };
        let close = unsafe { CloseTrace(handle) };
        if result != 0 {
            return Err(win_error("ProcessTrace", result));
        }
        if close != 0 {
            return Err(win_error("CloseTrace", close));
        }
        Ok(*state)
    });
    let handle = match rx.recv_timeout(Duration::from_secs(5)) {
        Ok(Ok(handle)) => PROCESSTRACE_HANDLE { Value: handle },
        other => {
            let _ = session.stop();
            let _ = consumer.join();
            return Err(io::Error::other(format!(
                "ETW consumer startup failed: {other:?}"
            )));
        }
    };
    // Give the consumer a scheduling opportunity before starting test traffic.
    thread::sleep(Duration::from_millis(250));
    if manifest {
        if let Err(error) = session.request_rundown() {
            if session.stop().is_err() {
                unsafe {
                    CloseTrace(handle);
                }
            }
            let _ = consumer.join();
            return Err(error);
        }
        // The provider emits enumeration records after capture-state; permit
        // the regular ETW flush before generating a controlled workload.
        thread::sleep(Duration::from_millis(1000));
    }
    let result = if let Some(signal) = health {
        // Query only our own trace periodically. No callback is blocked by
        // database work or a health checkpoint.
        thread::scope(|scope| {
            let (stop_tx, stop_rx) = mpsc::sync_channel::<()>(1);
            let owned = &session;
            let monitor = scope.spawn(move || {
                while let Err(mpsc::RecvTimeoutError::Timeout) =
                    stop_rx.recv_timeout(Duration::from_secs(1))
                {
                    if let Ok(at) = identity::qpc() {
                        let healthy = owned
                            .control(EVENT_TRACE_CONTROL_QUERY)
                            .is_ok_and(|p| p.EventsLost == 0 && p.RealTimeBuffersLost == 0);
                        signal.checkpoint(at, healthy);
                    } else {
                        break;
                    }
                }
            });
            let result = work();
            let _ = stop_tx.send(());
            let _ = monitor.join();
            result
        })
    } else {
        work()
    };
    let flush = session.control(EVENT_TRACE_CONTROL_FLUSH);
    thread::sleep(Duration::from_millis(250));
    let stop_before = identity::qpc()?;
    let stop = session.stop();
    if stop.is_err() {
        // CloseTrace can unblock a real-time ProcessTrace call on another thread.
        // The Session guard separately retries stopping only our owned session.
        unsafe {
            CloseTrace(handle);
        }
    }
    let end_qpc = identity::qpc();
    let mut state = consumer
        .join()
        .map_err(|_| io::Error::other("ETW consumer panicked"))??;
    flush?;
    let properties = stop?;
    let streaming = match state.stream.take() {
        Some(ingress) => Some(ingress.finish(
            end_qpc?,
            stop_before,
            properties.EventsLost == 0
                && properties.RealTimeBuffersLost == 0
                && state.stats.unsupported == 0
                && state.stats.truncated == 0
                && result.is_ok(),
        )),
        None => None,
    };
    Ok((
        Capture {
            stats: state.stats,
            audit: state.audit,
            process_metadata_error: state.metadata_error,
            identity: state.identity,
            streaming,
            events_lost: properties.EventsLost,
            realtime_buffers_lost: properties.RealTimeBuffersLost,
            buffers_allocated: properties.NumberOfBuffers,
            buffer_size_kib: properties.BufferSize,
        },
        result?,
    ))
}

// Elevated diagnostic with a unique scratch journal and only its own trace.
// Keep the original Session guard alive: if recovery fails, its original
// handle still stops that exact trace on drop.
pub fn test_service_trace_lease(manifest: bool) -> io::Result<()> {
    struct Scratch(PathBuf);
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(self.0.join(TRACE_LEASE));
            let _ = std::fs::remove_dir(&self.0);
        }
    }
    let dir = Scratch(std::env::temp_dir().join(format!(
        "fluorite-trace-lease-{}-{}",
        std::process::id(),
        identity::qpc()?
    )));
    std::fs::create_dir(&dir.0)?;
    let configured = if manifest { Some(new_guid()?) } else { None };
    let mut session = Session::start_backend(true, true, Some(&dir.0), manifest, configured)?;
    let bytes = std::fs::read(dir.0.join(TRACE_LEASE))?;
    let name_key = match configured {
        Some(g) => parse_manifest_lease(&bytes, &g)?,
        None => parse_lease(&bytes)?,
    };
    if service_logger(&name_key) != session.name {
        return Err(io::Error::other("Diagnostic trace lease mismatch"));
    }
    let direct = session.control(EVENT_TRACE_CONTROL_QUERY)?;
    println!(
        "Owned-handle query: GUID exact {}, handle exact {}, mode 0x{:X}, flags 0x{:X}, logfile offset {}",
        same_guid(&session.guid, &direct.Wnode.Guid),
        unsafe { direct.Wnode.Anonymous1.HistoricalContext } == session.handle.Value,
        direct.LogFileMode,
        direct.EnableFlags,
        direct.LogFileNameOffset
    );
    let mut by_name = Properties::new(&session.name, GUID::from_u128(0), false);
    let status = unsafe {
        ControlTraceW(
            CONTROLTRACE_HANDLE { Value: 0 },
            session.name.as_ptr(),
            &mut by_name.header,
            EVENT_TRACE_CONTROL_QUERY,
        )
    };
    if status != 0 {
        return Err(win_error("Compare owned logger query", status));
    }
    println!(
        "Zero-input-GUID name query: GUID exact {}, GUID zero {}, handle exact {}, mode 0x{:X}, flags 0x{:X}, logfile offset {}",
        same_guid(&session.guid, &by_name.header.Wnode.Guid),
        same_guid(&GUID::from_u128(0), &by_name.header.Wnode.Guid),
        unsafe { by_name.header.Wnode.Anonymous1.HistoricalContext } == session.handle.Value,
        by_name.header.LogFileMode,
        by_name.header.EnableFlags,
        by_name.header.LogFileNameOffset
    );
    recover_service_trace(&dir.0, configured)?;
    session.stopped = true;
    session.lease.take();
    let mut query = Properties::new(&session.name, GUID::from_u128(0), false);
    let absent = unsafe {
        ControlTraceW(
            CONTROLTRACE_HANDLE { Value: 0 },
            session.name.as_ptr(),
            &mut query.header,
            EVENT_TRACE_CONTROL_QUERY,
        )
    };
    if absent != ERROR_WMI_INSTANCE_NOT_FOUND || dir.0.join(TRACE_LEASE).exists() {
        return Err(io::Error::other("Owned trace was not fully recovered"));
    }
    println!(
        "Recovered exactly the owned, journaled ETW session; confirmed absent and ownership record cleared."
    );
    Ok(())
}
#[cfg(test)]
mod lease_tests {
    use super::*;
    #[test]
    fn malformed_or_unrelated_trace_identity_cannot_be_recovered() {
        let guid = GUID::from_u128(0x3d604f1a_fda4_4440_9abb_2354b14e3da2);
        let bytes = [b"FTR1".as_slice(), &guid_bytes(&guid)].concat();
        assert!(same_guid(&parse_lease(&bytes).unwrap(), &guid));
        assert!(parse_lease(&bytes[..19]).is_err());
        assert!(parse_lease(&[b"FTR1".as_slice(), &[0; 16]].concat()).is_err());
        let name = service_logger(&guid);
        let mut p = Properties::new(&name, guid, true);
        p.header.Wnode.Anonymous1.HistoricalContext = 42;
        p.header.LogFileMode |= EVENT_TRACE_STOP_ON_HYBRID_SHUTDOWN;
        assert_eq!(recovery_handle(&guid, &p.header, false).unwrap().Value, 42);
        p.header.LogFileMode ^=
            EVENT_TRACE_STOP_ON_HYBRID_SHUTDOWN | EVENT_TRACE_PERSIST_ON_HYBRID_SHUTDOWN;
        assert!(recovery_handle(&guid, &p.header, false).is_err());
        p.header.LogFileMode ^=
            EVENT_TRACE_STOP_ON_HYBRID_SHUTDOWN | EVENT_TRACE_PERSIST_ON_HYBRID_SHUTDOWN;
        p.header.Wnode.Guid = GUID::from_u128(1);
        assert!(recovery_handle(&guid, &p.header, false).is_err());
        p.header.Wnode.Guid = guid;
        p.header.EnableFlags = 0;
        assert!(recovery_handle(&guid, &p.header, false).is_err());
    }
    #[test]
    fn manifest_lease_requires_exact_configured_guid_and_distinct_epoch() {
        let g = GUID::from_u128(0x3d604f1a_fda4_4440_9abb_2354b14e3da2);
        let epoch = GUID::from_u128(0x7683e9e4_fd24_4e64_986c_597691afaa9b);
        let b = [b"FTR2".as_slice(), &guid_bytes(&g), &guid_bytes(&epoch)].concat();
        assert!(same_guid(&parse_manifest_lease(&b, &g).unwrap(), &epoch));
        assert!(parse_manifest_lease(&b, &epoch).is_err());
        assert!(parse_manifest_lease(&b[..35], &g).is_err());
        assert!(parse_lease(&b).is_err());
        let repeat = [b"FTR2".as_slice(), &guid_bytes(&g), &guid_bytes(&g)].concat();
        assert!(parse_manifest_lease(&repeat, &g).is_err());
        let name = service_logger(&epoch);
        let mut p = Properties::new(&name, g, true);
        p.header.Wnode.Anonymous1.HistoricalContext = 42;
        p.header.LogFileMode = EVENT_TRACE_REAL_TIME_MODE | EVENT_TRACE_STOP_ON_HYBRID_SHUTDOWN;
        p.header.EnableFlags = 0;
        assert_eq!(recovery_handle(&g, &p.header, true).unwrap().Value, 42);
        assert!(recovery_handle(&g, &p.header, false).is_err());
        assert!(recovery_handle(&epoch, &p.header, true).is_err());
        p.header.LogFileNameOffset = 1;
        assert!(recovery_handle(&g, &p.header, true).is_err());
    }
}
