//! Bounded event-time collection and disposable end-to-end timeline audit.
//! One owned ETW session; the callback never waits for history I/O.
//! A finite test with late/lost data is explicitly unqualified. Persistent
//! production gap invalidation is required before installing the service.
use crate::{
    attribution::{Action, Totals, Transition, intervals, lookup_interval},
    destination::{Net, Recent},
    identity::{self, Choice, DeviceMap, Observation, Resolver, lifetimes},
};
use fluorite_history::{
    AppId,
    timeline::{
        AppSecond, Policy, Second, Timeline, TimelineBatch, TimelineCommit,
        health::{Gap, Reason},
        worker::{QueueError, Receipt, Worker},
    },
};
use std::{
    collections::{BTreeMap, HashMap, VecDeque},
    io,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, SyncSender, TrySendError},
    },
    thread,
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::FILETIME,
    System::{Diagnostics::Etw::EVENT_RECORD, SystemInformation::GetSystemTimePreciseAsFileTime},
};
const CHANNEL: usize = 32768;
const PENDING: usize = 131072;
const LIFECYCLES: usize = 8192;
const LAG: i64 = 3;
const BATCH_SECONDS: usize = 5;
const UNIX_OFFSET: i128 = 116444736000000000;

#[derive(Clone, Copy)]
pub(crate) struct Clock {
    anchor: i64,
    filetime: i128,
    freq: i64,
}
impl Clock {
    pub(crate) fn sample() -> io::Result<Self> {
        let freq = identity::frequency()?;
        let a = identity::qpc()?;
        let mut ft = FILETIME {
            dwLowDateTime: 0,
            dwHighDateTime: 0,
        };
        unsafe { GetSystemTimePreciseAsFileTime(&mut ft) };
        let b = identity::qpc()?;
        if b < a || b - a > freq / 100 {
            return Err(io::Error::other("Unreliable wall/QPC clock sample"));
        }
        let filetime = ((u64::from(ft.dwHighDateTime) << 32) | u64::from(ft.dwLowDateTime)) as i128;
        Ok(Self {
            anchor: a + (b - a) / 2,
            filetime,
            freq,
        })
    }
    fn file_at(self, at: i64) -> i128 {
        self.filetime
            + (i128::from(at) - i128::from(self.anchor)) * 10_000_000 / i128::from(self.freq)
    }
    fn second(self, at: i64) -> i64 {
        ((self.file_at(at) - UNIX_OFFSET).div_euclid(10_000_000)) as i64
    }
    fn stable(self) -> io::Result<bool> {
        let fresh = Self::sample()?;
        // Conservative stop for material wall time corrections; do not
        // generate repeated UTC buckets or infer traffic during a jump.
        Ok((self.file_at(fresh.anchor) - fresh.filetime).abs() <= 2_500_000)
    }
}
pub(crate) enum Event {
    Net(Net),
    Classic(Transition),
    Modern(Transition),
    Begin {
        before: i64,
        after: i64,
    },
    Health {
        at: i64,
        healthy: bool,
    },
    End {
        at: i64,
        complete_before: i64,
        healthy: bool,
    },
}
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct IngressSummary {
    pub dropped: Totals,
    pub metadata_dropped: u64,
    pub metadata_errors: u64,
    pub unsupported: u64,
}
pub(crate) struct Ingress {
    tx: SyncSender<Event>,
    map: DeviceMap,
    summary: IngressSummary,
    unhealthy: Arc<AtomicBool>,
}
impl Ingress {
    pub(crate) fn new(tx: SyncSender<Event>) -> Self {
        Self {
            tx,
            map: DeviceMap::load(),
            summary: IngressSummary::default(),
            unhealthy: Arc::new(AtomicBool::new(false)),
        }
    }
    pub(crate) fn network(&mut self, n: Net) {
        if let Err(TrySendError::Full(Event::Net(n)) | TrySendError::Disconnected(Event::Net(n))) =
            self.tx.try_send(Event::Net(n))
        {
            self.summary.dropped.add(n.network);
            self.unhealthy.store(true, Ordering::Release);
        }
    }
    fn send_meta(&mut self, e: Event) {
        if self.tx.try_send(e).is_err() {
            self.summary.metadata_dropped += 1;
            self.unhealthy.store(true, Ordering::Release);
        }
    }
    pub(crate) fn classic(&mut self, record: &EVENT_RECORD) {
        match crate::process_etw::decode(record) {
            Ok(Some(e)) => self.send_meta(Event::Classic(e)),
            Ok(None) => {}
            Err(_) => {
                self.summary.metadata_errors += 1;
                self.unhealthy.store(true, Ordering::Release);
            }
        }
    }
    pub(crate) fn modern(&mut self, record: &EVENT_RECORD) {
        match identity::decode_modern(record, &self.map) {
            Ok(Some(e)) => self.send_meta(Event::Modern(e)),
            Ok(None) => {}
            Err(_) => {
                self.summary.metadata_errors += 1;
                self.unhealthy.store(true, Ordering::Release);
            }
        }
    }
    pub(crate) fn unsupported(&mut self) {
        self.summary.unsupported += 1;
        self.unhealthy.store(true, Ordering::Release);
    }
    pub(crate) fn health_signal(&self) -> HealthSignal {
        HealthSignal {
            tx: self.tx.clone(),
            unhealthy: Arc::clone(&self.unhealthy),
        }
    }
    pub(crate) fn finish(
        mut self,
        end: i64,
        complete_before: i64,
        session_healthy: bool,
    ) -> IngressSummary {
        let healthy = session_healthy && !self.unhealthy.load(Ordering::Acquire);
        if self
            .tx
            .send(Event::End {
                at: end,
                complete_before,
                healthy,
            })
            .is_err()
        {
            self.summary.metadata_dropped += 1;
        }
        self.summary
    }
}
pub(crate) struct HealthSignal {
    tx: SyncSender<Event>,
    unhealthy: Arc<AtomicBool>,
}
impl HealthSignal {
    pub(crate) fn begin(&self, before: i64, after: i64) -> io::Result<()> {
        self.tx
            .send(Event::Begin { before, after })
            .map_err(|_| io::Error::other("Streaming aggregator unavailable at start"))
    }
    pub(crate) fn checkpoint(&self, at: i64, session_healthy: bool) {
        if !session_healthy {
            self.unhealthy.store(true, Ordering::Release);
        }
        let healthy = !self.unhealthy.load(Ordering::Acquire);
        if self.tx.try_send(Event::Health { at, healthy }).is_err() {
            self.unhealthy.store(true, Ordering::Release);
        }
    }
}

#[derive(Default)]
struct Counts {
    known: Totals,
    unknown: Totals,
    late: Totals,
    conflicts: u64,
    metadata_late: u64,
    capacity_errors: u64,
    seconds: u64,
    eligible_complete: u64,
    max_pending: usize,
    max_classic: usize,
    max_modern: usize,
}
struct Model {
    clock: Clock,
    first: i64,
    complete_from: i64,
    next: i64,
    pending: BTreeMap<i64, Vec<Net>>,
    pending_count: usize,
    classic: Vec<Transition>,
    modern: Vec<Transition>,
    observations: Vec<Observation>,
    counts: Counts,
    recent: Recent,
}
impl Model {
    fn new(clock: Clock) -> Self {
        let first = clock.second(clock.anchor);
        Self {
            clock,
            first,
            complete_from: first + 1,
            next: first,
            pending: BTreeMap::new(),
            pending_count: 0,
            classic: vec![],
            modern: vec![],
            observations: vec![],
            counts: Counts::default(),
            recent: Recent::default(),
        }
    }
    fn net(&mut self, n: Net) -> io::Result<()> {
        let second = self.clock.second(n.network.time);
        if second < self.next {
            self.counts.late.add(n.network);
            return Err(io::Error::other("Network event arrived after finalization"));
        }
        if self.pending_count >= PENDING {
            self.counts.capacity_errors += 1;
            return Err(io::Error::other("Pending network event cap exceeded"));
        }
        self.pending.entry(second).or_default().push(n);
        self.pending_count += 1;
        self.counts.max_pending = self.counts.max_pending.max(self.pending_count);
        Ok(())
    }
    fn metadata(&mut self, e: Transition, modern: bool, query_object: bool) -> io::Result<()> {
        if self.clock.second(e.time) < self.next {
            self.counts.metadata_late += 1;
            return Err(io::Error::other(
                "Lifecycle event arrived after finalization",
            ));
        }
        let dest = if modern {
            &mut self.modern
        } else {
            &mut self.classic
        };
        if dest.len() >= LIFECYCLES {
            self.counts.capacity_errors += 1;
            return Err(io::Error::other("Lifecycle cap exceeded"));
        }
        if !modern
            && query_object
            && e.action != Action::End
            && let Some(o) = identity::observe(e.pid)
        {
            if self.observations.len() >= LIFECYCLES {
                self.counts.capacity_errors += 1;
                return Err(io::Error::other("Live identity evidence cap exceeded"));
            }
            self.observations.push(o);
        }
        dest.push(e);
        self.counts.max_classic = self.counts.max_classic.max(self.classic.len());
        self.counts.max_modern = self.counts.max_modern.max(self.modern.len());
        Ok(())
    }
    fn finalize(&mut self, until: i64, end: Option<i64>) -> io::Result<Vec<Second>> {
        if until <= self.next {
            return Ok(vec![]);
        }
        if until - self.next > 300 {
            return Err(io::Error::other(
                "Clock gap exceeds bounded finalization interval",
            ));
        }
        let resolver = Resolver::new(
            self.classic.clone(),
            self.modern.clone(),
            self.observations.clone(),
            self.clock.freq / 100,
        );
        let mut result = Vec::new();
        for second in self.next..until {
            self.recent.advance(second);
            let mut apps = HashMap::<Option<&str>, Totals>::new();
            if let Some(events) = self.pending.remove(&second) {
                self.pending_count -= events.len();
                for event in events {
                    let n = event.network;
                    let key = match resolver.path(n.pid, n.time) {
                        Choice::Path(path, _) => {
                            self.counts.known.add(n);
                            Some(path)
                        }
                        Choice::Conflict => {
                            self.counts.conflicts += 1;
                            self.counts.unknown.add(n);
                            None
                        }
                        Choice::Unknown => {
                            self.counts.unknown.add(n);
                            None
                        }
                    };
                    apps.entry(key).or_default().add(n);
                    self.recent.observe(key, event);
                }
            }
            if apps.len() > 2048 {
                return Err(io::Error::other("Per-second application cap exceeded"));
            }
            let samples = apps
                .into_iter()
                .map(|(path, t)| {
                    let app = match path {
                        Some(p) => AppId::verified(p)
                            .map_err(|_| io::Error::other("Invalid full path for stored key"))?,
                        None => AppId::unknown(),
                    };
                    Ok(AppSecond {
                        app,
                        sent: t.sent,
                        received: t.received,
                        events: t.events,
                    })
                })
                .collect::<io::Result<Vec<_>>>()?;
            result.push(Second {
                at: second,
                complete: second >= self.complete_from && end.is_none_or(|t| second < t),
                apps: samples,
            });
            self.counts.seconds += 1;
            if result.last().is_some_and(|s| s.complete) {
                self.counts.eligible_complete += 1;
            }
        }
        self.next = until;
        self.compact();
        Ok(result)
    }
    fn compact(&mut self) {
        // Preserve each provably open interval's original event, including
        // its original start/rundown kind, and every not-yet-finalized event.
        // Old closed owners and their evidence cannot grow with runtime.
        let cutoff = self.next;
        let clock = self.clock;
        let prior = self
            .classic
            .iter()
            .filter(|t| clock.second(t.time) < cutoff)
            .cloned()
            .collect();
        let open = lifetimes(prior);
        let active = |pid, time, key| {
            open.get(&pid).is_some_and(|v| {
                v.iter()
                    .any(|x| x.end.is_none() && x.lifetime.start == time && x.lifetime.key == key)
            })
        };
        self.classic
            .retain(|e| clock.second(e.time) >= cutoff || active(e.pid, e.time, e.key));
        let prior = self
            .modern
            .iter()
            .filter(|t| clock.second(t.time) < cutoff)
            .cloned()
            .collect();
        let open_modern = intervals(prior);
        self.modern.retain(|e| {
            clock.second(e.time) >= cutoff
                || open_modern.get(&e.pid).is_some_and(|v| {
                    v.iter().any(|x| {
                        x.end.is_none() && x.lifetime.start == e.time && x.lifetime.key == e.key
                    })
                })
        });
        self.observations.retain(|o| {
            clock.second(o.at) >= cutoff
                || lookup_interval(&open, o.pid, o.at)
                    .is_some_and(|life| active(life.pid, life.start, life.key))
        });
        // Rundown duplicates for a long-lived process should not accumulate.
        self.observations
            .dedup_by(|a, b| a.pid == b.pid && a.path == b.path && a.at == b.at);
    }
}
struct History {
    worker: Worker,
    epoch: [u8; 16],
    sequence: u64,
    pending: VecDeque<Receiver<Receipt>>,
    buffer: Vec<Second>,
    rows: usize,
    committed: u64,
    confirmed: u64,
    health_checks: u64,
    last_confirmed: i64,
    queries: u64,
    max_query_ms: f64,
}
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
impl History {
    fn new(path: PathBuf) -> Result<Self> {
        let epoch = [0x53; 16]; // unique disposable database, one owner
        let (worker, _) = Worker::start(path, Policy::default(), epoch, false)?;
        Ok(Self {
            worker,
            epoch,
            sequence: 0,
            pending: VecDeque::new(),
            buffer: vec![],
            rows: 0,
            committed: 0,
            confirmed: 0,
            health_checks: 0,
            last_confirmed: 0,
            queries: 0,
            max_query_ms: 0.,
        })
    }
    fn receive(&mut self) -> Result<()> {
        let r = self
            .pending
            .pop_front()
            .ok_or_else(|| io::Error::other("No pending receipt"))?
            .recv_timeout(Duration::from_secs(5))?;
        match r.outcome.map_err(io::Error::other)? {
            TimelineCommit::Applied { sequence, tiers } => {
                if sequence != r.batch.sequence()
                    || tiers
                        .iter()
                        .any(|t| t.capacity_evicted_rows != 0 || t.age_evicted_rows != 0)
                {
                    return Err(io::Error::other("Unexpected timeline pruning or sequence").into());
                }
                self.committed += r.batch.seconds().len() as u64;
                Ok(())
            }
            _ => Err(io::Error::other("Unexpected duplicate timeline receipt").into()),
        }
    }
    fn flush(&mut self) -> Result<()> {
        if self.buffer.is_empty() {
            return Ok(());
        }
        self.sequence += 1;
        let mut id = [0; 16];
        id[..8].copy_from_slice(&self.sequence.to_le_bytes());
        let now = self.buffer.last().unwrap().at + 1;
        let mut b = TimelineBatch::new(
            self.epoch,
            self.sequence,
            id,
            now,
            std::mem::take(&mut self.buffer),
        )?
        .provisional();
        self.rows = 0;
        while self.pending.len() >= 4 {
            self.receive()?
        }
        loop {
            match self.worker.try_write(b) {
                Ok(rx) => {
                    self.pending.push_back(rx);
                    break;
                }
                Err(QueueError::Full(retry)) => {
                    b = retry;
                    self.receive()?
                }
                Err(QueueError::Closed(_)) => {
                    return Err(io::Error::other("History worker closed").into());
                }
            }
        }
        Ok(())
    }
    fn add(&mut self, seconds: Vec<Second>) -> Result<()> {
        for second in seconds {
            if self.rows + second.apps.len() > 2048 || self.buffer.len() >= BATCH_SECONDS {
                self.flush()?;
            }
            self.rows += second.apps.len();
            self.buffer.push(second);
        }
        if self.buffer.len() >= BATCH_SECONDS {
            self.flush()?;
        }
        Ok(())
    }
    fn graph(&mut self, start: i64, end: i64) -> Result<()> {
        let t = Instant::now();
        let graph = self.worker.graph(start, end, 1, None)?;
        assert_eq!(graph.points.len(), (end - start) as usize);
        self.queries += 1;
        self.max_query_ms = self.max_query_ms.max(t.elapsed().as_secs_f64() * 1000.);
        Ok(())
    }
    fn ready(&mut self) -> Result<()> {
        self.flush()?;
        while !self.pending.is_empty() {
            self.receive()?;
        }
        Ok(())
    }
    fn confirm(&mut self, through: i64) -> Result<()> {
        if through <= self.last_confirmed || self.sequence == 0 && self.buffer.is_empty() {
            return Ok(());
        }
        self.ready()?;
        self.confirmed += self.worker.confirm_health(through)?;
        self.health_checks += 1;
        self.last_confirmed = through;
        Ok(())
    }
    fn fault(&mut self, reason: Reason, start: i64, end: i64, dropped: Totals) -> Result<()> {
        self.ready()?;
        let mut token = [0; 16];
        token[..8].copy_from_slice(&self.sequence.to_le_bytes());
        token[8..].copy_from_slice(&start.to_le_bytes());
        self.worker.record_gap(Gap {
            token,
            reason,
            start,
            end: end.max(start + 1),
            dropped_events: dropped.events,
            dropped_sent: dropped.sent,
            dropped_received: dropped.received,
        })?;
        Ok(())
    }
    fn finish(mut self, through: i64) -> Result<(u64, u64, u64, u64, f64)> {
        self.ready()?;
        self.confirm(through)?;
        let done = self.worker.shutdown()?;
        if !done.clean || !done.checkpoint_complete {
            return Err(io::Error::other("Timeline shutdown incomplete").into());
        }
        Ok((
            self.committed,
            self.confirmed,
            self.health_checks,
            self.queries,
            self.max_query_ms,
        ))
    }
}
struct StreamReport {
    counts: Counts,
    recent: Recent,
    first: i64,
    end: i64,
    committed: u64,
    confirmed: u64,
    health_checks: u64,
    queries: u64,
    max_query_ms: f64,
}
fn aggregate(rx: Receiver<Event>, path: PathBuf, clock: Clock, live: bool) -> Result<StreamReport> {
    let mut model = Model::new(clock);
    let mut history = History::new(path)?;
    let interface = if live {
        Some(crate::pipe::LivePipe::start(
            crate::pipe::live_name(std::process::id()),
            history.worker.reader()?,
        )?)
    } else {
        None
    };
    let mut last_poll = Instant::now();
    let mut last_graph = Instant::now();
    let mut begun = false;
    let (end, complete_before, healthy) = loop {
        match rx.recv_timeout(Duration::from_millis(50)) {
            Ok(Event::Begin { before, after }) => {
                if begun {
                    return Err(io::Error::other("Repeated capture start").into());
                }
                begun = true;
                model.first = clock.second(before);
                model.next = model.first;
                model.complete_from = clock.second(after) + 1;
                history.last_confirmed = model.first;
            }
            Ok(Event::Net(n)) => {
                if let Err(e) = model.net(n) {
                    let mut dropped = Totals::default();
                    dropped.add(n.network);
                    let start = clock.second(n.network.time);
                    let reason = if start < model.next {
                        Reason::LateEvent
                    } else {
                        Reason::IngressPressure
                    };
                    history.fault(reason, start, model.next.max(start + 1), dropped)?;
                    return Err(e.into());
                }
            }
            Ok(event @ (Event::Classic(_) | Event::Modern(_))) => {
                let (e, modern) = match event {
                    Event::Classic(e) => (e, false),
                    Event::Modern(e) => (e, true),
                    _ => unreachable!(),
                };
                let start = clock.second(e.time);
                if let Err(error) = model.metadata(e, modern, true) {
                    let reason = if start < model.next {
                        Reason::LateEvent
                    } else {
                        Reason::IngressPressure
                    };
                    history.fault(reason, start, model.next.max(start + 1), Totals::default())?;
                    return Err(error.into());
                }
            }
            Ok(Event::Health { at, healthy }) => {
                if !healthy {
                    history.fault(
                        Reason::EtwLoss,
                        history.last_confirmed,
                        clock.second(at) + 1,
                        Totals::default(),
                    )?;
                    return Err(io::Error::other("Capture health checkpoint reported loss").into());
                }
                let until = clock.second(at) - LAG;
                history.add(model.finalize(until, None)?)?;
                history.confirm(until.min(model.next))?;
                if let Some(p) = &interface
                    && model.next > model.first
                    && history.last_confirmed >= model.next
                {
                    p.publish(&model.recent)?;
                }
            }
            Ok(Event::End {
                at,
                complete_before,
                healthy,
            }) => break (clock.second(at), clock.second(complete_before), healthy),
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                return Err(io::Error::other("Capture ended without terminal marker").into());
            }
        }
        if begun && last_poll.elapsed() >= Duration::from_millis(200) {
            last_poll = Instant::now();
            if !clock.stable()? {
                history.fault(
                    Reason::ClockGap,
                    history.last_confirmed,
                    clock.second(identity::qpc()?) + 1,
                    Totals::default(),
                )?;
                return Err(
                    io::Error::other("UTC clock correction; capture window unqualified").into(),
                );
            }
            let until = clock.second(identity::qpc()?) - LAG;
            history.add(model.finalize(until, None)?)?;
            if last_graph.elapsed() >= Duration::from_secs(5) && history.sequence > 0 {
                last_graph = Instant::now();
                history.graph(model.first, model.next)?;
            }
        }
    };
    history.add(model.finalize(end + 1, Some(complete_before))?)?;
    if !model.pending.is_empty() {
        return Err(io::Error::other("Event later than end marker").into());
    }
    if !healthy {
        history.fault(
            Reason::EtwLoss,
            history.last_confirmed,
            end + 1,
            Totals::default(),
        )?;
        return Err(io::Error::other("Final capture health reported loss").into());
    }
    if let Some(p) = interface {
        let stats = p.finish()?;
        println!(
            "Local interface: {} completed, {} rejected, {} timed out; stopped cleanly",
            stats.completed, stats.rejected, stats.timed_out
        );
        if stats.completed < 10 || stats.timed_out < 1 {
            return Err(io::Error::other("Live interface recovery unqualified").into());
        }
    }
    let (committed, confirmed, health_checks, queries, max_query_ms) = history.finish(end + 1)?;
    Ok(StreamReport {
        counts: model.counts,
        recent: model.recent,
        first: model.first,
        end: end + 1,
        committed,
        confirmed,
        health_checks,
        queries,
        max_query_ms,
    })
}
struct Scratch(PathBuf);
impl Scratch {
    fn new() -> io::Result<Self> {
        let dir = std::env::temp_dir().join(format!(
            "fluorite-stream-{}-{}",
            std::process::id(),
            identity::qpc()?
        ));
        std::fs::create_dir(&dir)?;
        Ok(Self(dir))
    }
    fn db(&self) -> PathBuf {
        self.0.join("timeline.sqlite")
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        for name in [
            "timeline.sqlite",
            "timeline.sqlite-wal",
            "timeline.sqlite-shm",
        ] {
            let _ = std::fs::remove_file(self.0.join(name));
        }
        let _ = std::fs::remove_dir(&self.0);
    }
}
fn verify_store(
    path: &Path,
    r: &StreamReport,
    capture: &crate::etw::Capture,
    fixture: Option<&identity::Fixture>,
    load_bytes: Option<u64>,
    cases: &[crate::traffic::TestCase],
) -> Result<bool> {
    let db = Timeline::open(path, Policy::default())?;
    let graph = db.graph(r.first, r.end, 1, None)?;
    let total = graph.points.iter().fold(Totals::default(), |mut t, p| {
        t.sent += p.sent;
        t.received += p.received;
        t.events += p.events;
        t
    });
    let observed = graph.points.iter().map(|p| p.observed_seconds).sum::<u64>();
    let complete = graph.points.iter().map(|p| p.complete_seconds).sum::<u64>();
    let stored_match = total.sent == capture.stats.sent.bytes
        && total.received == capture.stats.received.bytes
        && total.events == capture.stats.sent.events + capture.stats.received.events;
    println!(
        "Streaming accounting: captured TX/RX {}/{}, stored {}/{}, decoded/stored events {}/{}; conserved {stored_match}",
        capture.stats.sent.bytes,
        capture.stats.received.bytes,
        total.sent,
        total.received,
        capture.stats.sent.events + capture.stats.received.events,
        total.events
    );
    let unknown = db.graph(r.first, r.end, 1, Some(&AppId::unknown()))?;
    let got_unknown = unknown.points.iter().fold(Totals::default(), |mut t, p| {
        t.sent += p.sent;
        t.received += p.received;
        t.events += p.events;
        t
    });
    let expected_unknown = r.counts.unknown;
    let mut known_plus_unknown = r.counts.known;
    known_plus_unknown.merge(expected_unknown);
    let reconciled = got_unknown == expected_unknown && known_plus_unknown == total;
    let detail = r.recent.detail(None);
    let mut detailed = detail.listed;
    detailed.merge(detail.overflow);
    let detail_ok = detail.start == r.first
        && detail.end == r.end
        && detailed == detail.all
        && detail.all == total;
    println!(
        "Recent endpoint accounting: {} app/peer minute rows, {} unique peers, {} overflow events; conserved {detail_ok}",
        detail.rows,
        detail.peers.len(),
        detail.overflow.events
    );
    let known_bytes = r.counts.known.sent + r.counts.known.received;
    println!(
        "Canonical path coverage {:.4}%; Unknown bytes {}; conflicts {}; late events {}; late metadata {}; capacity errors {}",
        known_bytes as f64 / (total.sent + total.received).max(1) as f64 * 100.,
        expected_unknown.sent + expected_unknown.received,
        r.counts.conflicts,
        r.counts.late.events,
        r.counts.metadata_late,
        r.counts.capacity_errors
    );
    println!(
        "Observed seconds {observed}; complete seconds {complete}; committed seconds {}; peak pending {} network, {} classic, {} modern; {} graph queries during collection, worst {:.1} ms",
        r.committed,
        r.counts.max_pending,
        r.counts.max_classic,
        r.counts.max_modern,
        r.queries,
        r.max_query_ms
    );
    let mut case_ok = true;
    if let Some(fixture) = fixture {
        let paths = fixture.expected()?;
        for (path, expected) in [
            (&paths[0], load_bytes.unwrap_or(2 * 1048576)),
            (&paths[1], load_bytes.unwrap_or(2 * 65536)),
        ] {
            let app = AppId::verified(path)?;
            let graph = db.graph(r.first, r.end, 1, Some(&app))?;
            let tx = graph.points.iter().map(|p| p.sent).sum::<u64>();
            let rx = graph.points.iter().map(|p| p.received).sum::<u64>();
            let ok = tx == expected && rx == expected;
            let endpoints = r.recent.detail(Some(path));
            let endpoint_ok = endpoints.listed.sent == expected
                && endpoints.listed.received == expected
                && !endpoints.peers.is_empty();
            case_ok &= endpoint_ok;
            println!(
                "Same-basename app endpoint totals: {} distinct peers, exact per-app TX/RX {endpoint_ok}",
                endpoints.peers.len()
            );
            case_ok &= ok;
            println!(
                "Same-basename distinct-path history: expected each direction {expected}, stored {tx}/{rx}: {}",
                if ok { "MATCH" } else { "DIFFERENCE" }
            );
        }
        if load_bytes.is_none() {
            if cases.len() != 4 {
                return Err(io::Error::other("Incorrect endpoint fixture count").into());
            }
            for (case, path) in cases.iter().zip(paths.iter()) {
                let endpoints = r.recent.detail(Some(path));
                let peer = crate::destination::Peer {
                    transport: case.protocol,
                    address: case.server,
                };
                let exact = endpoints.peers.get(&peer).is_some_and(|n| {
                    n.sent == case.expected_each_way && n.received == case.expected_each_way
                });
                case_ok &= exact;
                println!("Controlled client remote IP/port/protocol TX/RX match: {exact}");
            }
        }
        if load_bytes.is_none() {
            let path = std::env::current_exe()?;
            let app = AppId::verified(
                &identity::normalize_dos(
                    path.to_str()
                        .ok_or_else(|| io::Error::other("Non-Unicode current executable"))?,
                )
                .ok_or_else(|| io::Error::other("Invalid executable path"))?,
            )?;
            let endpoints = r.recent.detail(app.as_str().strip_prefix("app:"));
            for case in cases {
                let peer = crate::destination::Peer {
                    transport: case.protocol,
                    address: case.client,
                };
                let exact = endpoints.peers.get(&peer).is_some_and(|n| {
                    n.sent == case.expected_each_way && n.received == case.expected_each_way
                });
                case_ok &= exact;
                println!("Controlled startup server remote IP/port/protocol TX/RX match: {exact}");
            }
            let graph = db.graph(r.first, r.end, 1, Some(&app))?;
            let expected = 2 * (1048576u64 + 65536);
            let tx = graph.points.iter().map(|p| p.sent).sum::<u64>();
            let rx = graph.points.iter().map(|p| p.received).sum::<u64>();
            let ok = tx == expected && rx == expected;
            case_ok &= ok;
            println!(
                "Startup-process history: expected each direction {expected}, stored {tx}/{rx}: {}",
                if ok { "MATCH" } else { "DIFFERENCE" }
            );
        }
    }
    println!(
        "Health checkpoints {}; confirmed complete seconds {}; durable fault count {}",
        r.health_checks,
        r.confirmed,
        db.faults(1)?.len()
    );
    let ingress = capture
        .streaming
        .ok_or_else(|| io::Error::other("No ingress summary"))?;
    let clean = stored_match
        && detail_ok
        && reconciled
        && case_ok
        && observed == r.committed
        && r.committed == r.counts.seconds
        && complete == r.confirmed
        && complete == r.counts.eligible_complete
        && r.confirmed > 0
        && r.counts.late.events == 0
        && r.counts.metadata_late == 0
        && r.counts.capacity_errors == 0
        && ingress.dropped.events == 0
        && ingress.metadata_dropped == 0
        && ingress.metadata_errors == 0
        && ingress.unsupported == 0
        && capture.events_lost == 0
        && capture.realtime_buffers_lost == 0
        && capture.stats.unsupported == 0
        && capture.stats.truncated == 0;
    println!(
        "Ingress losses: {} network events, {} metadata dropped, {} metadata errors; ETW lost {}, buffers lost {}",
        ingress.dropped.events,
        ingress.metadata_dropped,
        ingress.metadata_errors,
        capture.events_lost,
        capture.realtime_buffers_lost
    );
    Ok(clean)
}
/// No persistent service, firewall changes, or exported traffic data.
pub fn run(seconds: u64, controlled: bool) -> Result<bool> {
    run_inner(seconds, controlled, None, false)
}
pub fn run_load(seconds: u64, rate: u64) -> Result<bool> {
    if !(10..=120).contains(&seconds) || !(1..=128).contains(&rate) {
        return Err(io::Error::other("Invalid streaming load parameters").into());
    }
    run_inner(seconds, true, Some(rate), false)
}
pub fn run_live_ordinary(seconds: u64) -> Result<bool> {
    if !(30..=120).contains(&seconds) {
        return Err(io::Error::other("Live interface ordinary test needs 30-120 seconds").into());
    }
    run_inner(seconds, false, None, true)
}
pub fn run_live(seconds: u64, rate: u64) -> Result<bool> {
    if !(30..=120).contains(&seconds) || !(1..=128).contains(&rate) {
        return Err(io::Error::other("Invalid live interface parameters").into());
    }
    run_inner(seconds, true, Some(rate), true)
}
fn run_inner(seconds: u64, controlled: bool, load_rate: Option<u64>, live: bool) -> Result<bool> {
    if !(10..=180).contains(&seconds) {
        return Err(io::Error::other("Streaming test duration must be 10-180 seconds").into());
    }
    let scratch = Scratch::new()?;
    let fixture = if controlled {
        Some(identity::Fixture::new()?)
    } else {
        None
    };
    let clock = Clock::sample()?;
    let (tx, rx) = mpsc::sync_channel(CHANNEL);
    let path = scratch.db();
    let worker_path = path.clone();
    // Transfer only a string on errors across threads; no raw path data.
    let failed = Arc::new(AtomicBool::new(false));
    let signal = Arc::clone(&failed);
    let aggregator = thread::spawn(move || {
        let result = aggregate(rx, worker_path, clock, live).map_err(|e| e.to_string());
        if result.is_err() {
            signal.store(true, Ordering::Release);
        }
        result
    });
    let mut cases = Vec::new();
    let mut client = None;
    let captured = crate::etw::capture_stream(Ingress::new(tx), || {
        let mut duration = seconds;
        if live {
            client = Some(crate::pipe::LiveClient::start(seconds - 10)?);
        }
        if let Some(f) = &fixture {
            if let Some(rate) = load_rate {
                let paths = f.paths();
                crate::traffic::run_load(paths[0], paths[1], seconds, rate, &failed)?;
                duration = 2;
            } else {
                cases = crate::traffic::run_with_executables(f.paths())?;
            }
        }
        let deadline = Instant::now() + Duration::from_secs(duration);
        while Instant::now() < deadline {
            if failed.load(Ordering::Acquire) {
                return Err(io::Error::other("Streaming aggregator stopped"));
            }
            thread::sleep(Duration::from_millis(100));
        }
        Ok(())
    });
    let aggregated = aggregator
        .join()
        .map_err(|_| io::Error::other("Aggregator panicked"))?
        .map_err(io::Error::other);
    if let Some(c) = client {
        c.finish()?;
    }
    let report = aggregated?;
    let (capture, ()) = captured?;
    verify_store(
        &path,
        &report,
        &capture,
        fixture.as_ref(),
        load_rate.map(|rate| rate * seconds * 1048576),
        &cases,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{attribution::Network, net::Direction};
    fn clock() -> Clock {
        Clock {
            anchor: 1000,
            filetime: UNIX_OFFSET + 3600 * 10_000_000,
            freq: 1000,
        }
    }
    fn transition(
        pid: u32,
        time: i64,
        key: u64,
        action: Action,
        label: Option<&str>,
    ) -> Transition {
        Transition {
            pid,
            time,
            key,
            action,
            label: label.map(str::to_owned),
        }
    }
    fn event(pid: u32, time: i64, bytes: u32) -> Net {
        Net {
            network: Network {
                pid,
                time,
                direction: Direction::Send,
                bytes,
            },
            peer: crate::destination::Peer {
                transport: crate::net::Protocol::Tcp,
                address: "192.0.2.1:443".parse().unwrap(),
            },
        }
    }
    #[test]
    fn active_identity_survives_multiple_compactions_without_reopening_etw() {
        let mut m = Model::new(clock());
        m.metadata(transition(1, 1100, 1, Action::Start, None), false, false)
            .unwrap();
        m.metadata(
            transition(1, 1101, 99, Action::Start, Some(r"C:\a.exe")),
            true,
            false,
        )
        .unwrap();
        m.net(event(1, 1500, 7)).unwrap();
        let first = m.finalize(3601, None).unwrap();
        assert_eq!(first[0].apps[0].app, AppId::verified(r"C:\a.exe").unwrap());
        assert!(!first[0].complete);
        assert_eq!(m.classic.len(), 1);
        assert_eq!(m.modern.len(), 1);
        m.net(event(1, 2500, 9)).unwrap();
        let next = m.finalize(3602, None).unwrap();
        assert_eq!(next[0].apps[0].app, AppId::verified(r"C:\a.exe").unwrap());
        assert_eq!(next[0].apps[0].sent, 9);
        assert!(next[0].complete);
        m.metadata(transition(1, 3200, 1, Action::End, None), false, false)
            .unwrap();
        m.metadata(transition(1, 3201, 99, Action::End, None), true, false)
            .unwrap();
        m.finalize(3603, None).unwrap();
        assert!(m.classic.is_empty() && m.modern.is_empty());
    }
    #[test]
    fn reordered_lifetimes_resolve_and_late_data_is_visible_failure() {
        let mut m = Model::new(clock());
        m.net(event(5, 1400, 10)).unwrap();
        m.metadata(transition(5, 1600, 1, Action::End, None), false, false)
            .unwrap();
        m.metadata(transition(5, 1100, 1, Action::Start, None), false, false)
            .unwrap();
        m.metadata(
            transition(5, 1101, 99, Action::Start, Some(r"C:\first.exe")),
            true,
            false,
        )
        .unwrap();
        m.metadata(transition(5, 1601, 99, Action::End, None), true, false)
            .unwrap();
        m.metadata(transition(5, 1700, 2, Action::Start, None), false, false)
            .unwrap();
        m.metadata(
            transition(5, 1701, 100, Action::Start, Some(r"C:\second.exe")),
            true,
            false,
        )
        .unwrap();
        m.net(event(5, 1800, 20)).unwrap();
        let s = m.finalize(3601, None).unwrap();
        assert_eq!(s[0].apps.iter().map(|a| a.sent).sum::<u64>(), 30);
        assert_eq!(s[0].apps.len(), 2);
        assert!(m.net(event(5, 1401, 1)).is_err());
        assert_eq!(m.counts.late.events, 1);
        assert!(
            m.metadata(transition(5, 1402, 1, Action::End, None), false, false)
                .is_err()
        );
    }
    #[test]
    fn startup_object_evidence_is_retained_and_empty_observed_seconds_are_zero() {
        let mut m = Model::new(clock());
        m.metadata(transition(7, 1100, 1, Action::Rundown, None), false, false)
            .unwrap();
        m.observations.push(Observation {
            pid: 7,
            at: 1200,
            path: r"C:\live.exe".into(),
        });
        m.finalize(3601, None).unwrap();
        m.net(event(7, 2500, 5)).unwrap();
        let s = m.finalize(3603, Some(3602)).unwrap();
        assert_eq!(s[0].apps[0].app, AppId::verified(r"C:\live.exe").unwrap());
        assert!(s[0].complete);
        assert!(s[1].apps.is_empty());
        assert!(!s[1].complete);
    }
    #[test]
    fn callback_queue_overflow_returns_explicit_loss_totals() {
        let (tx, rx) = mpsc::sync_channel(1);
        let mut ingress = Ingress::new(tx);
        ingress.network(event(1, 1000, 12));
        ingress.network(event(1, 1001, 19));
        assert_eq!(ingress.summary.dropped.sent, 19);
        assert_eq!(ingress.summary.dropped.events, 1);
        drop(rx);
        ingress.network(event(1, 1002, 5));
        assert_eq!(ingress.summary.dropped.sent, 24);
    }
}
