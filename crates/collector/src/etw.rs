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
    mem::{offset_of, size_of},
    ptr, slice,
    sync::mpsc,
    thread,
    time::Duration,
};
use windows_sys::{
    Win32::{
        Foundation::GetLastError,
        System::{Com::CoCreateGuid, Diagnostics::Etw::*},
    },
    core::GUID,
};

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

struct Session {
    handle: CONTROLTRACE_HANDLE,
    name: Vec<u16>,
    guid: GUID,
    stopped: bool,
    audit: bool,
}

impl Session {
    fn start(audit: bool, paths: bool) -> io::Result<Self> {
        let mut guid = GUID::from_u128(0);
        // SAFETY: valid output pointer to GUID.
        let hr = unsafe { CoCreateGuid(&mut guid) };
        if hr < 0 {
            return Err(io::Error::other(format!("CoCreateGuid failed: {hr:#x}")));
        }
        let name: Vec<u16> = format!(
            "fluorite-probe-{}-{:08x}{:04x}{:04x}",
            std::process::id(),
            guid.data1,
            guid.data2,
            guid.data3
        )
        .encode_utf16()
        .chain(Some(0))
        .collect();
        let mut props = Properties::new(&name, guid, audit);
        let mut handle = CONTROLTRACE_HANDLE { Value: 0 };
        // SAFETY: properties owns enough storage for the NUL-terminated name.
        let status = unsafe { StartTraceW(&mut handle, name.as_ptr(), &mut props.header) };
        if status != 0 {
            return Err(win_error(
                "StartTraceW (own logger; no existing sessions changed)",
                status,
            ));
        }
        let session = Self {
            handle,
            name,
            guid,
            stopped: false,
            audit,
        };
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
        Ok(session)
    }

    fn control(&self, code: u32) -> io::Result<EVENT_TRACE_PROPERTIES> {
        let mut props = Properties::new(&self.name, self.guid, self.audit);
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
    if same_guid(&record.EventHeader.ProviderId, &identity::PROVIDER) {
        if let Some(ingress) = consumer.stream.as_mut() {
            ingress.modern(record);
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
    let protocol = if same_guid(&record.EventHeader.ProviderId, &TCP) {
        Protocol::Tcp
    } else if same_guid(&record.EventHeader.ProviderId, &UDP) {
        Protocol::Udp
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
    let decoded = decode(
        protocol,
        record.EventHeader.EventDescriptor.Version,
        record.EventHeader.EventDescriptor.Opcode,
        data,
    );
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
    capture_inner(false, false, None, work)
}

/// Attribution diagnostics retain a bounded timestamped window; ordinary
/// captures do not allocate this additional buffer.
pub fn capture_attribution<T>(work: impl FnOnce() -> io::Result<T>) -> io::Result<(Capture, T)> {
    capture_inner(true, false, None, work)
}

pub fn capture_identity<T>(work: impl FnOnce() -> io::Result<T>) -> io::Result<(Capture, T)> {
    capture_inner(true, true, None, work)
}
pub fn capture_stream<T>(
    ingress: stream::Ingress,
    work: impl FnOnce() -> io::Result<T>,
) -> io::Result<(Capture, T)> {
    capture_inner(true, true, Some(ingress), work)
}
fn capture_inner<T>(
    audit: bool,
    paths: bool,
    stream: Option<stream::Ingress>,
    work: impl FnOnce() -> io::Result<T>,
) -> io::Result<(Capture, T)> {
    let health = stream.as_ref().map(stream::Ingress::health_signal);
    let start_before = identity::qpc()?;
    let mut session = Session::start(audit, paths)?;
    if let Some(ref signal) = health {
        signal.begin(start_before, identity::qpc()?)?;
    }

    let mut logger_name = session.name.clone();
    let (tx, rx) = mpsc::sync_channel(1);
    let consumer = thread::spawn(move || -> io::Result<Consumer> {
        let mut state = Box::new(Consumer {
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
    let result = if let Some(signal) = health {
        // Query only our own trace periodically. No callback is blocked by
        // database work or a health checkpoint.
        thread::scope(|scope| {
            let (stop_tx, stop_rx) = mpsc::sync_channel::<()>(1);
            let owned = &session;
            let monitor = scope.spawn(move || {
                while let Err(mpsc::RecvTimeoutError::Timeout) =
                    stop_rx.recv_timeout(Duration::from_secs(5))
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
