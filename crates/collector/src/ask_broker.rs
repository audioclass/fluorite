//! The optional gate is additional outbound desktop-app authorization,
//! never a replacement for Windows Firewall. Pending rows originate only
//! from the exact verified gate drops and carry opaque per-queue tokens.
use crate::{
    ask_events::{DropSample, NetEvents},
    firewall,
    identity::DeviceMap,
};
use fluorite_gate::{self as gate, AppId, Installation, Snapshot};
use fluorite_ipc::ask::{self, Decision, MAX_PENDING, Mode, PendingConnection, Status};
use std::{
    collections::{BTreeSet, VecDeque},
    io,
    sync::mpsc::{self, Receiver, TryRecvError},
    time::{Duration, Instant},
};
use windows_sys::{Win32::System::Com::CoCreateGuid, core::GUID};
const REFRESH: Duration = Duration::from_secs(30);
fn token() -> io::Result<[u8; 16]> {
    let mut g = GUID::from_u128(0);
    if unsafe { CoCreateGuid(&mut g) } < 0 {
        return Err(io::Error::other("Could not generate request token"));
    }
    let mut out = [0; 16];
    out[..4].copy_from_slice(&g.data1.to_le_bytes());
    out[4..6].copy_from_slice(&g.data2.to_le_bytes());
    out[6..8].copy_from_slice(&g.data3.to_le_bytes());
    out[8..].copy_from_slice(&g.data4);
    if out == [0; 16] {
        return Err(io::Error::other("Empty request token"));
    }
    Ok(out)
}
struct Entry {
    app: AppId,
    row: PendingConnection,
}
#[derive(Default)]
struct Queue {
    items: VecDeque<Entry>,
    notification: [u8; 16],
    overflowed: bool,
}
impl Queue {
    fn admit(&mut self, sample: DropSample, path: Option<String>) -> io::Result<()> {
        if let Some(e) = self.items.iter_mut().find(|e| e.app == sample.app) {
            e.row.attempts = e.row.attempts.saturating_add(1);
            if sample.timestamp >= e.row.last_seen {
                e.row.last_seen = sample.timestamp;
                e.row.remote = sample.remote;
                e.row.port = sample.port;
                e.row.protocol = sample.protocol;
            }
            // No notification change for additional attempts.
            return Ok(());
        }
        if self.items.len() >= MAX_PENDING {
            self.overflowed = true;
            return Ok(());
        }
        let identity = sample.app.device_path();
        if identity.len() > 1024 {
            self.overflowed = true;
            return Ok(());
        }
        let id = token()?;
        self.notification = id;
        self.items.push_back(Entry {
            app: sample.app,
            row: PendingConnection {
                id,
                path: path.clone(),
                app_identity: identity,
                remote: sample.remote,
                port: sample.port,
                protocol: sample.protocol,
                attempts: 1,
                last_seen: sample.timestamp,
                hostname: None,
                can_allow: true,
                can_block: path.is_some(),
            },
        });
        Ok(())
    }
    fn status(&self) -> Status {
        Status {
            mode: Mode::Active,
            pending_count: self.items.len() as u16,
            notification: self.notification,
            overflowed: self.overflowed,
        }
    }
    fn retain(&mut self, snapshot: &Snapshot) {
        self.items.retain(|p| !snapshot.allowed().contains(&p.app));
    }
    fn find(&self, id: [u8; 16]) -> io::Result<&Entry> {
        self.items.iter().find(|p| p.row.id == id).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                "Pending connection changed; refresh",
            )
        })
    }
}
fn verified_dos_path(id: &AppId) -> Option<String> {
    // Map a native kernel device identity using the current drive mapping.
    // Never open a client-supplied path from the privileged broker.
    let p = DeviceMap::load().normalize(&id.device_path())?;
    let p = firewall::path(&p).ok()?;
    let root = [p.as_bytes()[0] as u16, b':' as u16, b'\\' as u16, 0];
    if unsafe { windows_sys::Win32::Storage::FileSystem::GetDriveTypeW(root.as_ptr()) } != 3 {
        return None;
    }
    Some(p)
}
struct Preparation {
    token: [u8; 16],
    expires: Instant,
    canceled: bool,
    native: Receiver<io::Result<Vec<AppId>>>,
    native_result: Option<io::Result<Vec<AppId>>>,
    staged: BTreeSet<AppId>,
    reviewed: Option<(Vec<AppId>, Vec<AppId>, ask::Review)>,
}
struct Operation {
    token: [u8; 16],
    receiver: Receiver<io::Result<Snapshot>>,
    result: Option<bool>,
}
pub struct AskBroker {
    install: Installation,
    install_id: String,
    snapshot: Option<Snapshot>,
    events: Option<NetEvents>,
    queue: Queue,
    checked: Option<Instant>,
    preparation: Option<Preparation>,
    operation: Option<Operation>,
}
impl AskBroker {
    pub fn new(install: &str) -> io::Result<Self> {
        Ok(Self {
            install: Installation::parse(install)?,
            install_id: install.into(),
            snapshot: None,
            events: None,
            queue: Queue::default(),
            checked: None,
            preparation: None,
            operation: None,
        })
    }
    fn invalidate(&mut self) {
        self.snapshot = None;
        self.checked = None;
        if let Some(events) = &self.events {
            events.set_ids(None);
        }
    }
    fn accept_snapshot(&mut self, s: Snapshot) -> io::Result<()> {
        let old = self.snapshot.as_ref().and_then(Snapshot::default_drop_ids);
        let next = s.default_drop_ids();
        if next != old {
            self.queue = Queue::default();
        }
        if s.active() {
            if self.events.is_none() {
                self.events = Some(NetEvents::open()?);
            }
            if let Some(e) = &self.events {
                e.set_ids(next);
            }
            self.queue.retain(&s);
        } else {
            self.events = None;
            self.queue = Queue::default();
        }
        self.snapshot = Some(s);
        self.checked = Some(Instant::now());
        Ok(())
    }
    fn refresh(&mut self, force: bool) -> io::Result<()> {
        if force || self.checked.is_none_or(|t| t.elapsed() >= REFRESH) {
            let result = gate::snapshot(&self.install).and_then(|s| {
                // If Windows event collection is externally disabled, the
                // persistent default deny may still enforce. Surface
                // Unavailable rather than claim prompts can still be delivered.
                if s.active() && !gate::events_enabled()? {
                    return Err(io::Error::other("Native drop observation unavailable"));
                }
                self.accept_snapshot(s)
            });
            if let Err(e) = result {
                self.invalidate();
                self.checked = Some(Instant::now());
                return Err(e);
            }
        }
        if let (Some(s), Some(events)) = (&self.snapshot, &self.events) {
            if events.overflowed() {
                self.queue.overflowed = true;
            }
            for sample in events.take() {
                if !s.owns_drop(sample.filter) || s.allowed().contains(&sample.app) {
                    continue;
                }
                let path = if self.queue.items.iter().any(|x| x.app == sample.app) {
                    None
                } else {
                    verified_dos_path(&sample.app)
                };
                self.queue.admit(sample, path)?;
            }
        }
        Ok(())
    }
    fn collect_operation(&mut self) {
        let result = self.operation.as_mut().and_then(|o| {
            if o.result.is_some() {
                return None;
            }
            match o.receiver.try_recv() {
                Ok(r) => Some(r),
                Err(TryRecvError::Disconnected) => {
                    Some(Err(io::Error::other("Gate operation ended")))
                }
                Err(TryRecvError::Empty) => None,
            }
        });
        if let Some(result) = result {
            let success = result.and_then(|s| self.accept_snapshot(s)).is_ok();
            if !success {
                self.invalidate();
            }
            self.operation.as_mut().unwrap().result = Some(success);
        }
    }
    fn operation_active(&self) -> bool {
        self.operation.as_ref().is_some_and(|o| o.result.is_none())
    }
    fn preparation(&mut self, id: [u8; 16]) -> io::Result<&mut Preparation> {
        let p = self
            .preparation
            .as_mut()
            .ok_or_else(|| io::Error::other("No prepared gate baseline"))?;
        if p.token != id || p.canceled || Instant::now() >= p.expires {
            return Err(io::Error::other("Prepared gate baseline expired"));
        }
        Ok(p)
    }
    fn begin_prepare(&mut self) -> io::Result<Vec<u8>> {
        self.refresh(true)?;
        if self.snapshot.as_ref().is_none_or(Snapshot::active) {
            return Err(io::Error::other(
                "Ask to Connect must be off before preparation",
            ));
        }
        if let Some(p) = &mut self.preparation {
            if !p.canceled && Instant::now() < p.expires {
                return Err(io::Error::other(
                    "Another baseline review is already active",
                ));
            }
            // Retain the native worker slot when canceled/expired, until it
            // exits. Repeated cancel/start cannot create unbounded WFP reads.
            if p.native_result.is_none() {
                match p.native.try_recv() {
                    Ok(r) => p.native_result = Some(r),
                    Err(TryRecvError::Disconnected) => {
                        p.native_result = Some(Err(io::Error::other("Baseline worker ended")))
                    }
                    Err(TryRecvError::Empty) => {
                        return Err(io::Error::new(
                            io::ErrorKind::WouldBlock,
                            "Previous native baseline read is finishing",
                        ));
                    }
                }
            }
        }
        let id = token()?;
        let (tx, rx) = mpsc::sync_channel(1);
        std::thread::Builder::new()
            .name("ask-baseline-native".into())
            .spawn(move || {
                let r = gate::existing_ale_app_ids().and_then(|native| {
                    if !native
                        .iter()
                        .any(|a| a.device_path().eq_ignore_ascii_case("system"))
                    {
                        return Err(io::Error::other(
                            "Cannot verify System's native app identity; refusing activation",
                        ));
                    }
                    if !gate::events_enabled()? {
                        return Err(io::Error::other("Native drop events unavailable"));
                    }
                    Ok(native)
                });
                let _ = tx.send(r);
            })?;
        self.preparation = Some(Preparation {
            token: id,
            expires: Instant::now() + Duration::from_secs(300),
            canceled: false,
            native: rx,
            native_result: None,
            staged: BTreeSet::new(),
            reviewed: None,
        });
        Ok(id.to_vec())
    }
    fn stage_app(&mut self, body: &[u8]) -> io::Result<Vec<u8>> {
        if body.len() <= 16 {
            return Err(io::Error::other("Missing baseline identity"));
        }
        let id = ask::token_from(&body[..16])?;
        let name = std::str::from_utf8(&body[16..])
            .map_err(|_| io::Error::other("Invalid baseline identity"))?;
        if !ask::identity_text(name) {
            return Err(io::Error::other("Invalid baseline identity"));
        }
        let app = AppId::from_event_blob(
            &name
                .encode_utf16()
                .chain(Some(0))
                .flat_map(u16::to_le_bytes)
                .collect::<Vec<_>>(),
        )?;
        let p = self.preparation(id)?;
        if p.reviewed.is_some() {
            return Err(io::Error::other("Baseline already reviewed"));
        }
        if p.staged.len() >= ask::MAX_BASELINE && !p.staged.contains(&app) {
            return Err(io::Error::other("Baseline exceeds supported capacity"));
        }
        p.staged.insert(app);
        Ok(vec![0])
    }
    fn review(&mut self, body: &[u8]) -> io::Result<Vec<u8>> {
        if body.len() != 18 {
            return Err(io::Error::other("Invalid baseline review"));
        }
        let id = ask::token_from(&body[..16])?;
        let omitted = u16::from_le_bytes(body[16..].try_into().unwrap());
        let p = self.preparation(id)?;
        if let Some((_, _, r)) = &p.reviewed {
            if r.omitted != omitted {
                return Err(io::Error::other("Baseline review changed"));
            }
            let mut b = vec![1];
            b.extend(r.encode()?);
            return Ok(b);
        }
        if p.native_result.is_none() {
            match p.native.try_recv() {
                Ok(r) => p.native_result = Some(r),
                Err(TryRecvError::Empty) => return Ok(vec![0]),
                Err(TryRecvError::Disconnected) => {
                    return Err(io::Error::other("Native baseline worker ended"));
                }
            }
        }
        let native = p
            .native_result
            .as_ref()
            .unwrap()
            .as_ref()
            .map_err(|_| io::Error::other("Native baseline unavailable; refusing activation"))?
            .clone();
        let desired = p
            .staged
            .iter()
            .cloned()
            .chain(native.iter().cloned())
            .collect::<BTreeSet<_>>();
        if desired.len() > ask::MAX_BASELINE {
            return Err(io::Error::other(
                "Combined baseline exceeds supported capacity",
            ));
        }
        let r = ask::Review {
            known_count: desired.len() as u16,
            windows_count: native.len() as u16,
            omitted,
        };
        let mut b = vec![1];
        b.extend(r.encode()?);
        p.reviewed = Some((native, desired.into_iter().collect(), r));
        Ok(b)
    }
    fn start_enable(&mut self, body: &[u8]) -> io::Result<Vec<u8>> {
        let id = ask::token_from(body)?;
        self.refresh(true)?;
        if self.snapshot.as_ref().is_none_or(Snapshot::active) {
            return Err(io::Error::other("Gate state changed; refresh"));
        }
        let (native, desired, _) = self
            .preparation(id)?
            .reviewed
            .clone()
            .ok_or_else(|| io::Error::other("Explicit baseline review required"))?;
        // Subscribe before creating blocking filters. If the observer cannot
        // start, no gate is installed. The engine option remains untouched.
        self.events = Some(NetEvents::open()?);
        let i = self.install.clone();
        let id = token()?;
        let (tx, rx) = mpsc::sync_channel(1);
        std::thread::Builder::new()
            .name("ask-enable".into())
            .spawn(move || {
                let r = gate::enable_reviewed(&i, &desired, &native);
                let _ = tx.send(r);
            })?;
        self.preparation = None;
        self.operation = Some(Operation {
            token: id,
            receiver: rx,
            result: None,
        });
        Ok(id.to_vec())
    }
    fn start_disable(&mut self) -> io::Result<Vec<u8>> {
        // Emergency Off must not depend on a successful event subscription.
        // Native identity/scope is still independently verified before any
        // deletion. It remains possible to recover an unobservable gate.
        let s = gate::snapshot(&self.install)?;
        let i = self.install.clone();
        let id = token()?;
        let (tx, rx) = mpsc::sync_channel(1);
        std::thread::Builder::new()
            .name("ask-disable".into())
            .spawn(move || {
                let r = if s.active() {
                    gate::disable(&i, &s)
                } else {
                    Ok(s)
                };
                let _ = tx.send(r);
            })?;
        if let Some(p) = &mut self.preparation {
            p.canceled = true;
            p.staged.clear();
            p.reviewed = None;
            if p.native_result.is_some() {
                self.preparation = None;
            }
        }
        self.operation = Some(Operation {
            token: id,
            receiver: rx,
            result: None,
        });
        Ok(id.to_vec())
    }
    pub fn busy(&mut self) -> bool {
        self.collect_operation();
        self.operation_active()
    }
    pub fn handle(&mut self, kind: u8, body: &[u8]) -> io::Result<Vec<u8>> {
        self.collect_operation();
        if kind == ask::POLL_OPERATION_OP {
            let id = ask::token_from(body)?;
            let o = self
                .operation
                .as_ref()
                .filter(|o| o.token == id)
                .ok_or_else(|| io::Error::other("Operation token is stale; refresh policy"))?;
            if let Some(success) = o.result {
                self.operation = None;
                return Ok(vec![if success { 1 } else { 2 }]);
            }
            return Ok(vec![0]);
        }
        if self.operation_active() {
            if kind == ask::STATUS_OP && body.is_empty() {
                return Status {
                    mode: Mode::Unavailable,
                    pending_count: 0,
                    notification: [0; 16],
                    overflowed: false,
                }
                .encode();
            }
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "Ask gate policy change is active",
            ));
        }
        match kind {
            ask::PREPARE_START_OP if body.is_empty() => return self.begin_prepare(),
            ask::PREPARE_ADD_OP => return self.stage_app(body),
            ask::PREPARE_REVIEW_OP => return self.review(body),
            ask::PREPARE_CANCEL_OP => {
                let p = self.preparation(ask::token_from(body)?)?;
                p.canceled = true;
                p.staged.clear();
                p.reviewed = None;
                if p.native_result.is_some() {
                    self.preparation = None;
                }
                return Ok(vec![0]);
            }
            ask::ENABLE_OP => return self.start_enable(body),
            ask::DISABLE_OP if body.is_empty() => return self.start_disable(),
            _ => {}
        }

        match kind {
            ask::STATUS_OP if body.is_empty() => {
                let ok = self.refresh(false).is_ok();
                let mode = if !ok || self.snapshot.is_none() {
                    Mode::Unavailable
                } else if self.snapshot.as_ref().is_some_and(Snapshot::active) {
                    Mode::Active
                } else {
                    Mode::Off
                };
                let status = if mode == Mode::Active {
                    self.queue.status()
                } else {
                    Status {
                        mode,
                        pending_count: 0,
                        notification: [0; 16],
                        overflowed: false,
                    }
                };
                status.encode()
            }
            ask::PENDING_OP if body.is_empty() => {
                self.refresh(false)?;
                if self.snapshot.is_none() {
                    return Err(io::Error::other("Ask to Connect policy unavailable"));
                }
                ask::encode_pending(
                    &self
                        .queue
                        .items
                        .iter()
                        .map(|v| v.row.clone())
                        .collect::<Vec<_>>(),
                )
            }
            ask::DECIDE_OP => {
                let (id, decision) = ask::decode_decision(body)?;
                // Native policy is always revalidated at the mutation boundary.
                self.refresh(true)?;
                let s = self
                    .snapshot
                    .as_ref()
                    .filter(|s| s.active())
                    .ok_or_else(|| io::Error::other("Ask to Connect is not active"))?;
                let e = self.queue.find(id)?;
                let app = e.app.clone();
                if decision == Decision::Block {
                    let path = e.row.path.as_deref().ok_or_else(|| {
                        io::Error::other("No verified local app path; remains denied")
                    })?;
                    // Persist the real outbound block FIRST, so a subsequent
                    // error can never turn a rejected app into an allowed one.
                    let mask = firewall::apply_direction(&self.install_id, 19, path.as_bytes())?;
                    if mask & 2 == 0 {
                        return Err(io::Error::other("Outbound block not verified"));
                    }
                }
                // A soft permit marks the app known to the gate. It cannot
                // supersede a Windows deny, including the explicit block above.
                match gate::allow(&self.install, s, &app) {
                    Ok(next) => {
                        self.accept_snapshot(next)?;
                        Ok(vec![0])
                    }
                    Err(e) => {
                        self.invalidate();
                        Err(e)
                    }
                }
            }
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Invalid Ask to Connect request",
            )),
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn sample(n: usize) -> DropSample {
        let app = AppId::from_event_blob(
            &format!(r"\device\harddiskvolume1\fixture-{n}.exe")
                .encode_utf16()
                .chain(Some(0))
                .flat_map(u16::to_le_bytes)
                .collect::<Vec<_>>(),
        )
        .unwrap();
        DropSample {
            filter: 1,
            app,
            remote: Some("127.0.0.1".parse().unwrap()),
            port: Some(443),
            protocol: Some(6),
            timestamp: 100,
        }
    }
    #[test]
    fn coalescing_does_not_reopen_dismissed_prompt() {
        let mut q = Queue::default();
        q.admit(sample(1), Some(r"c:\fixture.exe".into())).unwrap();
        let first = q.status();
        q.admit(sample(1), None).unwrap();
        assert_eq!(q.status(), first);
        assert_eq!(q.items[0].row.attempts, 2);
        q.admit(sample(2), None).unwrap();
        assert_ne!(q.status().notification, first.notification);
        assert_eq!(q.items.len(), 2);
        assert!(!q.items[1].row.can_block);
        assert!(q.find([0; 16]).is_err());
    }
    #[test]
    fn bounded_queue_never_evicts_pending_decision() {
        let mut q = Queue::default();
        for n in 0..MAX_PENDING {
            q.admit(sample(n), None).unwrap();
        }
        let old = q.status();
        let head = q.items.front().unwrap().row.id;
        q.admit(sample(999), None).unwrap();
        assert_eq!(
            q.status(),
            Status {
                overflowed: true,
                ..old
            }
        );
        assert!(q.find(head).is_ok());
        assert!(q.overflowed);
    }
    fn fake_preparation() -> (
        AskBroker,
        [u8; 16],
        mpsc::SyncSender<io::Result<Vec<AppId>>>,
    ) {
        let mut broker = AskBroker::new("dce07b79-184b-4a7f-8a34-c1819f298092").unwrap();
        let id = [9; 16];
        let (tx, rx) = mpsc::sync_channel(1);
        broker.preparation = Some(Preparation {
            token: id,
            expires: Instant::now() + Duration::from_secs(30),
            canceled: false,
            native: rx,
            native_result: None,
            staged: BTreeSet::new(),
            reviewed: None,
        });
        (broker, id, tx)
    }
    #[test]
    fn baseline_review_freezes_exact_identity_union() {
        let (mut broker, id, tx) = fake_preparation();
        tx.send(Ok(vec![sample(1).app])).unwrap();
        let mut body = id.to_vec();
        body.extend(sample(2).app.device_path().as_bytes());
        broker.stage_app(&body).unwrap();
        let mut review = id.to_vec();
        review.extend(3u16.to_le_bytes());
        let response = broker.review(&review).unwrap();
        assert_eq!(response[0], 1);
        assert_eq!(
            ask::Review::decode(&response[1..]).unwrap(),
            ask::Review {
                known_count: 2,
                windows_count: 1,
                omitted: 3
            }
        );
        assert!(broker.stage_app(&body).is_err());
        review[16] = 4;
        assert!(broker.review(&review).is_err());
        assert!(broker.preparation([8; 16]).is_err());
    }
    #[test]
    fn cancel_keeps_inflight_native_worker_slot_and_rejects_token() {
        let (mut broker, id, _tx) = fake_preparation();
        assert_eq!(broker.handle(ask::PREPARE_CANCEL_OP, &id).unwrap(), vec![0]);
        assert!(broker.preparation(id).is_err());
        assert!(
            broker
                .preparation
                .as_ref()
                .is_some_and(|p| p.canceled && p.native_result.is_none())
        );
    }
}
