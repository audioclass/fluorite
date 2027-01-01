//! WFP classify-drop observation. No event option is changed and no filter
//! is installed here. Only exact currently verified gate filter IDs enter
//! the bounded local queue. The callback never blocks or queries the DB.
use fluorite_gate::{AppId, MAX_APP_ID_BYTES};
use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    ptr, slice,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc::{self, Receiver, SyncSender, TrySendError},
    },
};
use windows_sys::Win32::{Foundation::HANDLE, NetworkManagement::WindowsFilteringPlatform::*};
#[derive(Clone, Debug)]
pub struct DropSample {
    pub filter: u64,
    pub app: AppId,
    pub remote: Option<IpAddr>,
    pub port: Option<u16>,
    pub protocol: Option<u8>,
    pub timestamp: i64,
}
const MAX_EVENTS: usize = 256;
struct Context {
    ids: [AtomicU64; 2],
    sender: SyncSender<DropSample>,
    overflow: AtomicBool,
}
fn check(code: u32) -> io::Result<()> {
    if code == 0 {
        Ok(())
    } else {
        Err(io::Error::other(format!("WFP event error 0x{code:08x}")))
    }
}
fn timestamp(high: u32, low: u32) -> Option<i64> {
    let ticks = (u64::from(high) << 32) | u64::from(low);
    i64::try_from(ticks / 10_000_000)
        .ok()?
        .checked_sub(11_644_473_600)
        .filter(|t| *t >= 0)
}
fn take_event(ctx: &Context, event: &FWPM_NET_EVENT1) -> Option<DropSample> {
    if event.r#type != FWPM_NET_EVENT_TYPE_CLASSIFY_DROP {
        return None;
    }
    let d = unsafe { event.Anonymous.classifyDrop.as_ref() }?;
    let filter = d.filterId;
    if filter == 0
        || !ctx
            .ids
            .iter()
            .any(|id| id.load(Ordering::Acquire) == filter)
    {
        return None;
    }
    let h = &event.header;
    if h.flags & FWPM_NET_EVENT_FLAG_APP_ID_SET == 0
        || h.appId.data.is_null()
        || !(4..=MAX_APP_ID_BYTES).contains(&(h.appId.size as usize))
    {
        return None;
    }
    let app = AppId::from_event_blob(unsafe {
        slice::from_raw_parts(h.appId.data, h.appId.size as usize)
    })
    .ok()?;
    let remote = if h.flags & FWPM_NET_EVENT_FLAG_REMOTE_ADDR_SET != 0
        && h.flags & FWPM_NET_EVENT_FLAG_IP_VERSION_SET != 0
    {
        match h.ipVersion {
            FWP_IP_VERSION_V4 => Some(Ipv4Addr::from(unsafe { h.Anonymous2.remoteAddrV4 }).into()),
            FWP_IP_VERSION_V6 => {
                Some(Ipv6Addr::from(unsafe { h.Anonymous2.remoteAddrV6.byteArray16 }).into())
            }
            _ => None,
        }
    } else {
        None
    };
    Some(DropSample {
        filter,
        app,
        remote,
        port: (h.flags & FWPM_NET_EVENT_FLAG_REMOTE_PORT_SET != 0).then_some(h.remotePort),
        protocol: (h.flags & FWPM_NET_EVENT_FLAG_IP_PROTOCOL_SET != 0).then_some(h.ipProtocol),
        timestamp: timestamp(h.timeStamp.dwHighDateTime, h.timeStamp.dwLowDateTime)?,
    })
}
unsafe extern "system" fn receive(ctx: *mut core::ffi::c_void, event: *const FWPM_NET_EVENT1) {
    let Some(ctx) = (unsafe { ctx.cast::<Context>().as_ref() }) else {
        return;
    };
    let Some(event) = (unsafe { event.as_ref() }) else {
        return;
    };
    let _ = std::panic::catch_unwind(|| {
        if let Some(sample) = take_event(ctx, event)
            && matches!(ctx.sender.try_send(sample), Err(TrySendError::Full(_)))
        {
            ctx.overflow.store(true, Ordering::Release);
        }
    });
}
pub struct NetEvents {
    engine: HANDLE,
    subscription: HANDLE,
    context: Option<Box<Context>>,
    receiver: Receiver<DropSample>,
}
impl NetEvents {
    pub fn open() -> io::Result<Self> {
        let mut engine = ptr::null_mut();
        let session = FWPM_SESSION0 {
            txnWaitTimeoutInMSec: 1000,
            ..Default::default()
        };
        check(unsafe { FwpmEngineOpen0(ptr::null(), 10, ptr::null(), &session, &mut engine) })?;
        let (sender, receiver) = mpsc::sync_channel(MAX_EVENTS);
        let mut context = Box::new(Context {
            ids: [AtomicU64::new(0), AtomicU64::new(0)],
            sender,
            overflow: AtomicBool::new(false),
        });
        let mut subscription = ptr::null_mut();
        let options = FWPM_NET_EVENT_SUBSCRIPTION0::default();
        let result = check(unsafe {
            FwpmNetEventSubscribe0(
                engine,
                &options,
                Some(receive),
                (&mut *context as *mut Context).cast(),
                &mut subscription,
            )
        });
        if let Err(e) = result {
            unsafe {
                FwpmEngineClose0(engine);
            }
            return Err(e);
        }
        Ok(Self {
            engine,
            subscription,
            context: Some(context),
            receiver,
        })
    }
    pub fn set_ids(&self, ids: Option<[u64; 2]>) {
        if let Some(ctx) = &self.context {
            for (target, id) in ctx.ids.iter().zip(ids.unwrap_or([0; 2])) {
                target.store(id, Ordering::Release);
            }
        }
    }
    pub fn take(&self) -> Vec<DropSample> {
        self.receiver.try_iter().take(MAX_EVENTS).collect()
    }
    pub fn overflowed(&self) -> bool {
        self.context
            .as_ref()
            .is_some_and(|c| c.overflow.swap(false, Ordering::AcqRel))
    }
}
impl Drop for NetEvents {
    fn drop(&mut self) {
        // Microsoft documents Unsubscribe waits for currently active callbacks.
        // No locks held here. On failure, never free a context potentially
        // still referenced by WFP; the owning service can report/restart.
        self.set_ids(None);
        let code = unsafe { FwpmNetEventUnsubscribe0(self.engine, self.subscription) };
        unsafe {
            FwpmEngineClose0(self.engine);
        }
        if code != 0
            && let Some(ctx) = self.context.take()
        {
            let _ = Box::leak(ctx);
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn own_filter_only_and_missing_fields() {
        let (sender, _) = mpsc::sync_channel(1);
        let context = Context {
            ids: [AtomicU64::new(10), AtomicU64::new(20)],
            sender,
            overflow: AtomicBool::new(false),
        };
        let mut bytes = r"\device\harddiskvolume1\fixture.exe"
            .encode_utf16()
            .chain(Some(0))
            .flat_map(u16::to_le_bytes)
            .collect::<Vec<_>>();
        let mut drop = FWPM_NET_EVENT_CLASSIFY_DROP1 {
            filterId: 99,
            ..Default::default()
        };
        let ticks = 11_644_473_700u64 * 10_000_000;
        let mut e = FWPM_NET_EVENT1 {
            r#type: FWPM_NET_EVENT_TYPE_CLASSIFY_DROP,
            ..Default::default()
        };
        e.Anonymous.classifyDrop = &mut drop;
        e.header.flags = FWPM_NET_EVENT_FLAG_APP_ID_SET;
        e.header.appId = FWP_BYTE_BLOB {
            size: bytes.len() as u32,
            data: bytes.as_mut_ptr(),
        };
        e.header.timeStamp.dwHighDateTime = (ticks >> 32) as u32;
        e.header.timeStamp.dwLowDateTime = ticks as u32;
        assert!(take_event(&context, &e).is_none());
        drop.filterId = 10;
        e.Anonymous.classifyDrop = &mut drop;
        let r = take_event(&context, &e).unwrap();
        assert_eq!(r.timestamp, 100);
        assert_eq!(r.remote, None);
        assert_eq!(r.port, None);
        assert_eq!(r.protocol, None);
        e.header.flags |= FWPM_NET_EVENT_FLAG_REMOTE_ADDR_SET
            | FWPM_NET_EVENT_FLAG_IP_VERSION_SET
            | FWPM_NET_EVENT_FLAG_REMOTE_PORT_SET;
        e.header.ipVersion = FWP_IP_VERSION_V4;
        e.header.Anonymous2.remoteAddrV4 = 0x7f000001;
        e.header.remotePort = 53231;
        let r = take_event(&context, &e).unwrap();
        assert_eq!(r.remote, Some("127.0.0.1".parse().unwrap()));
        assert_eq!(r.port, Some(53231));
    }
}
