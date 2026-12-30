//! Time-bounded capture in an explicitly owned real-time system logger.
//! No file logging or changes to shared trace sessions.
use crate::net::{Protocol, Stats, decode};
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

fn same_guid(a: &GUID, b: &GUID) -> bool {
    a.data1 == b.data1 && a.data2 == b.data2 && a.data3 == b.data3 && a.data4 == b.data4
}

#[repr(C)]
struct Properties {
    header: EVENT_TRACE_PROPERTIES,
    name: [u16; 128],
}

impl Properties {
    fn new(name: &[u16], guid: GUID) -> Self {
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
        result.header.EnableFlags = EVENT_TRACE_FLAG_NETWORK_TCPIP;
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
}

impl Session {
    fn start() -> io::Result<Self> {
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
        let mut props = Properties::new(&name, guid);
        let mut handle = CONTROLTRACE_HANDLE { Value: 0 };
        // SAFETY: properties owns enough storage for the NUL-terminated name.
        let status = unsafe { StartTraceW(&mut handle, name.as_ptr(), &mut props.header) };
        if status != 0 {
            return Err(win_error(
                "StartTraceW (own logger; no existing sessions changed)",
                status,
            ));
        }
        Ok(Self {
            handle,
            name,
            guid,
            stopped: false,
        })
    }

    fn control(&self, code: u32) -> io::Result<EVENT_TRACE_PROPERTIES> {
        let mut props = Properties::new(&self.name, self.guid);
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
        if !self.stopped {
            if let Err(error) = self.stop() {
                eprintln!("Could not stop fluorite's own ETW session: {error}");
            }
        }
    }
}

unsafe extern "system" fn callback(record: *mut EVENT_RECORD) {
    // SAFETY: Windows calls this with a valid EVENT_RECORD for the duration
    // of the callback. The Box<Stats> belongs exclusively to ProcessTrace's
    // thread and remains alive until that function returns.
    let Some(record) = (unsafe { record.as_ref() }) else {
        return;
    };
    let protocol = if same_guid(&record.EventHeader.ProviderId, &TCP) {
        Protocol::Tcp
    } else if same_guid(&record.EventHeader.ProviderId, &UDP) {
        Protocol::Udp
    } else {
        return;
    };
    let Some(stats) = (unsafe { record.UserContext.cast::<Stats>().as_mut() }) else {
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
    stats.observe(decode(
        protocol,
        record.EventHeader.EventDescriptor.Version,
        record.EventHeader.EventDescriptor.Opcode,
        data,
    ));
}

pub struct Capture {
    pub stats: Stats,
    pub events_lost: u32,
    pub realtime_buffers_lost: u32,
    pub buffers_allocated: u32,
    pub buffer_size_kib: u32,
}

/// Run work while collecting. Stop and join before returning any work error.
pub fn capture<T>(work: impl FnOnce() -> io::Result<T>) -> io::Result<(Capture, T)> {
    let mut session = Session::start()?;
    let mut logger_name = session.name.clone();
    let (tx, rx) = mpsc::sync_channel(1);
    let consumer = thread::spawn(move || -> io::Result<Stats> {
        let mut stats = Box::new(Stats::new(MAX_FLOWS));
        // SAFETY: this POD structure is documented as zero-initialized before
        // setting logger name, callback, mode, and context.
        let mut logfile: EVENT_TRACE_LOGFILEW = unsafe { std::mem::zeroed() };
        logfile.LoggerName = logger_name.as_mut_ptr();
        logfile.Anonymous1.ProcessTraceMode =
            PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
        logfile.Anonymous2.EventRecordCallback = Some(callback);
        logfile.Context = (&raw mut *stats).cast::<c_void>();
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
        Ok(*stats)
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
    let result = work();
    let flush = session.control(EVENT_TRACE_CONTROL_FLUSH);
    thread::sleep(Duration::from_millis(250));
    let stop = session.stop();
    if stop.is_err() {
        // CloseTrace can unblock a real-time ProcessTrace call on another thread.
        // The Session guard separately retries stopping only our owned session.
        unsafe {
            CloseTrace(handle);
        }
    }
    let stats = consumer
        .join()
        .map_err(|_| io::Error::other("ETW consumer panicked"))??;
    flush?;
    let properties = stop?;
    Ok((
        Capture {
            stats,
            events_lost: properties.EventsLost,
            realtime_buffers_lost: properties.RealTimeBuffersLost,
            buffers_allocated: properties.NumberOfBuffers,
            buffer_size_kib: properties.BufferSize,
        },
        result?,
    ))
}
