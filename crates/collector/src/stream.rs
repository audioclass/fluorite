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
        AppSecond, CountryKey, CountrySample, CountrySecond, Policy, Second, Timeline,
        TimelineBatch, TimelineCommit,
        health::{Gap, Reason},
        worker::{QueueError, Receipt},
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
    System::{
        Diagnostics::Etw::EVENT_RECORD, SystemInformation::GetSystemTimePreciseAsFileTime,
        WindowsProgramming::QueryUnbiasedInterruptTimePrecise,
    },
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
    unbiased: u64,
}
impl Clock {
    pub(crate) fn sample() -> io::Result<Self> {
        let freq = identity::frequency()?;
        let a = identity::qpc()?;
        let mut ft = FILETIME {
            dwLowDateTime: 0,
            dwHighDateTime: 0,
        };
        let mut unbiased = 0;
        unsafe {
            GetSystemTimePreciseAsFileTime(&mut ft);
            QueryUnbiasedInterruptTimePrecise(&mut unbiased);
        };
        let b = identity::qpc()?;
        if b < a || b - a > freq / 100 {
            return Err(io::Error::other("Unreliable wall/QPC clock sample"));
        }
        let filetime = ((u64::from(ft.dwHighDateTime) << 32) | u64::from(ft.dwLowDateTime)) as i128;
        Ok(Self {
            anchor: a + (b - a) / 2,
            filetime,
            freq,
            unbiased,
        })
    }
    fn file_at(self, at: i64) -> i128 {
        self.filetime
            + (i128::from(at) - i128::from(self.anchor)) * 10_000_000 / i128::from(self.freq)
    }
    fn second(self, at: i64) -> i64 {
        ((self.file_at(at) - UNIX_OFFSET).div_euclid(10_000_000)) as i64
    }
    // QPC includes sleep, while unbiased interrupt time excludes sleep.
    // A healthy post-wake ETW query cannot establish coverage for the gap.
    // An unexplained >10-second observation stall is also conservative.
    fn continuous(self, prior: Self, fresh: Self) -> bool {
        if self.freq <= 0
            || fresh.freq != self.freq
            || prior.freq != self.freq
            || fresh.anchor < prior.anchor
            || fresh.unbiased < prior.unbiased
        {
            return false;
        }
        let elapsed = (i128::from(fresh.anchor) - i128::from(prior.anchor)) * 10_000_000
            / i128::from(self.freq);
        let awake = i128::from(fresh.unbiased - prior.unbiased);
        (self.file_at(fresh.anchor) - fresh.filetime).abs() <= 2_500_000
            && (elapsed - awake).abs() <= 2_500_000
            && elapsed <= 100_000_000
    }
}
pub(crate) enum Event {
    Net(Net),
    Dns(Box<crate::dns::Answer>, u64),
    Classic(Transition),
    Modern(Transition),
    Begin {
        before: i64,
        after: i64,
    },
    Health {
        at: i64,
        healthy: bool,
        dns_loss: bool,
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
    dns_loss: Arc<AtomicBool>,
}
impl Ingress {
    pub(crate) fn new(tx: SyncSender<Event>) -> Self {
        Self {
            tx,
            map: DeviceMap::load(),
            summary: IngressSummary::default(),
            unhealthy: Arc::new(AtomicBool::new(false)),
            dns_loss: Arc::new(AtomicBool::new(false)),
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
    pub(crate) fn dns(&mut self, record: &EVENT_RECORD) {
        let generation = crate::dns::GENERATION.load(Ordering::Acquire);
        if crate::dns::ENABLED.load(Ordering::Acquire)
            && let Some(answer) = crate::dns::decode(record)
            && generation == crate::dns::GENERATION.load(Ordering::Acquire)
            && self
                .tx
                .try_send(Event::Dns(Box::new(answer), generation))
                .is_err()
        {
            self.dns_loss.store(true, Ordering::Release);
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
    pub(crate) fn manifest(&mut self, record: &EVENT_RECORD) {
        match identity::decode_manifest(record, &self.map) {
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
            dns_loss: Arc::clone(&self.dns_loss),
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
    dns_loss: Arc<AtomicBool>,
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
        if self
            .tx
            .try_send(Event::Health {
                at,
                healthy,
                dns_loss: self.dns_loss.swap(false, Ordering::AcqRel),
            })
            .is_err()
        {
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
    manifest: bool,
    first: i64,
    complete_from: i64,
    next: i64,
    pending: BTreeMap<i64, Vec<Net>>,
    pending_count: usize,
    preview: Option<crate::preview::Ring>,
    classic: Vec<Transition>,
    modern: Vec<Transition>,
    observations: Vec<Observation>,
    counts: Counts,
    recent: Recent,
    dns: crate::dns::RecentDns,
    classifier: Option<crate::country_classifier::CountryClassifier>,
    country_finalized: Vec<CountrySecond>,
}
impl Model {
    fn new(clock: Clock) -> Self {
        let first = clock.second(clock.anchor);
        Self {
            clock,
            manifest: false,
            first,
            complete_from: first + 1,
            next: first,
            pending: BTreeMap::new(),
            pending_count: 0,
            preview: None,
            classic: vec![],
            modern: vec![],
            observations: vec![],
            counts: Counts::default(),
            recent: Recent::default(),
            dns: crate::dns::RecentDns::default(),
            classifier: None,
            country_finalized: Vec::new(),
        }
    }
    fn net(&mut self, n: Net) -> io::Result<()> {
        let unix = self.clock.file_at(n.network.time) - UNIX_OFFSET;
        let second = unix.div_euclid(10_000_000) as i64;
        if second < self.next {
            self.counts.late.add(n.network);
            return Err(io::Error::other("Network event arrived after finalization"));
        }
        if self.pending_count >= PENDING {
            self.counts.capacity_errors += 1;
            return Err(io::Error::other("Pending network event cap exceeded"));
        }
        if let Some(preview) = &mut self.preview {
            preview.observe_scoped(
                unix.div_euclid(10_000) as i64,
                n.network,
                !n.peer.is_loopback(),
            );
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
        if self.manifest && modern && e.action == Action::Rundown && self.next > self.first {
            // Enumeration was explicitly requested once at startup. A later
            // rundown cannot recreate an owner whose ended evidence was
            // already compacted. Leave unattributable bytes Unknown.
            return Ok(());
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
        let resolver = (!self.manifest).then(|| {
            Resolver::new(
                self.classic.clone(),
                self.modern.clone(),
                self.observations.clone(),
                self.clock.freq / 100,
            )
        });
        let manifest = self
            .manifest
            .then(|| identity::manifest_intervals(self.modern.clone()));
        let mut result = Vec::new();
        for second in self.next..until {
            self.recent.advance(second);
            let mut apps = HashMap::<Option<&str>, (Totals, Totals)>::new();
            // At most 512 identified app-country combinations per second,
            // plus exact nonloopback Unknown and Loopback residual per app.
            // With five seconds/2048 base app rows per batch this fits the
            // independent 8192-country-row envelope.
            let mut countries = HashMap::<(Option<&str>, CountryKey), Totals>::new();
            let mut identified = 0usize;
            if let Some(events) = self.pending.remove(&second) {
                self.pending_count -= events.len();
                for event in events {
                    let n = event.network;
                    let choice = if let Some(r) = &resolver {
                        r.path(n.pid, n.time)
                    } else if let Some(life) = manifest
                        .as_ref()
                        .and_then(|m| lookup_interval(m, n.pid, n.time))
                    {
                        Choice::Path(life.label.as_str(), true)
                    } else {
                        Choice::Unknown
                    };
                    let key = match choice {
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
                    let (all, network) = apps.entry(key).or_default();
                    all.add(n);
                    if !event.peer.is_loopback() {
                        network.add(n);
                    }

                    if let Some(classifier) = &mut self.classifier {
                        let mut country = classifier.get(event.peer);
                        if !matches!(country, CountryKey::Unknown | CountryKey::Loopback)
                            && !countries.contains_key(&(key, country))
                        {
                            if identified >= 512 {
                                country = CountryKey::Unknown;
                            } else {
                                identified += 1;
                            }
                        }
                        countries.entry((key, country)).or_default().add(n);
                    }
                    self.recent.observe(key, event);
                    if self.dns.has_answers()
                        && let Some(app) = key
                        && let Some(intervals) = &manifest
                        && let Some(life) = lookup_interval(intervals, n.pid, n.time)
                    {
                        let proof = self.dns.evidence(
                            life,
                            event.peer.address.ip(),
                            n.time,
                            self.clock.freq,
                            intervals,
                        );
                        if proof != crate::dns::Evidence::Unknown {
                            self.recent.observe_dns(app, event.peer, proof);
                        }
                    }
                }
            }
            if apps.len() > 2048 {
                return Err(io::Error::other("Per-second application cap exceeded"));
            }
            let mut samples = Vec::with_capacity(apps.len());
            let mut scoped = Vec::with_capacity(apps.len());
            for (path, (all, network)) in apps {
                let app = match path {
                    Some(p) => AppId::verified(p)
                        .map_err(|_| io::Error::other("Invalid full path for stored key"))?,
                    None => AppId::unknown(),
                };
                if network.events != 0 {
                    scoped.push(AppSecond {
                        app: app.clone(),
                        sent: network.sent,
                        received: network.received,
                        events: network.events,
                    });
                }
                samples.push(AppSecond {
                    app,
                    sent: all.sent,
                    received: all.received,
                    events: all.events,
                });
            }
            if self.classifier.is_some() {
                let rows = countries
                    .into_iter()
                    .map(|((path, country), total)| {
                        let app = match path {
                            Some(p) => AppId::verified(p).ok()?,
                            None => AppId::unknown(),
                        };
                        Some(CountrySample {
                            app,
                            country,
                            sent: total.sent,
                            received: total.received,
                            events: total.events,
                        })
                    })
                    .collect::<Option<Vec<_>>>();
                if let Some(rows) = rows {
                    self.country_finalized
                        .push(CountrySecond { at: second, rows });
                }
                if let Some(classifier) = &mut self.classifier {
                    classifier.trim();
                }
            }
            result.push(Second {
                at: second,
                complete: second >= self.complete_from && end.is_none_or(|t| second < t),
                apps: samples,
                network_apps: Some(scoped),
            });
            self.counts.seconds += 1;
            if result.last().is_some_and(|s| s.complete) {
                self.counts.eligible_complete += 1;
            }
        }
        self.next = until;
        self.dns.prune(
            self.clock.anchor.saturating_add(
                (until - self.clock.second(self.clock.anchor)).saturating_mul(self.clock.freq),
            ),
            self.clock.freq,
        );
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
        let open_modern = if self.manifest {
            identity::manifest_intervals(prior)
        } else {
            intervals(prior)
        };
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
struct History<'a> {
    worker: crate::lifecycle::Epoch<'a>,
    epoch: [u8; 16],
    sequence: u64,
    pending: VecDeque<Receiver<Receipt>>,
    buffer: Vec<Second>,
    country_buffer: Vec<CountrySecond>,
    rows: usize,
    committed: u64,
    confirmed: u64,
    health_checks: u64,
    last_confirmed: i64,
    queries: u64,
    max_query_ms: f64,
}
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
impl<'a> History<'a> {
    fn new(owner: &'a mut crate::lifecycle::Owner) -> Result<Self> {
        let worker = owner.begin(Policy::default())?;
        let epoch = worker.id;
        Ok(Self {
            worker,
            epoch,
            sequence: 0,
            pending: VecDeque::new(),
            buffer: vec![],
            country_buffer: vec![],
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
                if sequence != r.batch.sequence() {
                    return Err(io::Error::other("Unexpected timeline sequence").into());
                }
                // Retention and capacity floors are normal for a resident
                // history. Diagnostic verification still requires exact
                // coverage over its finite capture window.
                let age = tiers.iter().map(|t| t.age_evicted_rows).sum::<u64>();
                let capacity = tiers.iter().map(|t| t.capacity_evicted_rows).sum::<u64>();
                if age != 0 || capacity != 0 {
                    println!(
                        "Timeline retention: {age} age-evicted, {capacity} capacity-evicted rows"
                    );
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
        .provisional()
        .with_countries(std::mem::take(&mut self.country_buffer));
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
    #[cfg(test)]
    fn add(&mut self, seconds: Vec<Second>) -> Result<()> {
        self.add_countries(seconds, Vec::new())
    }
    fn add_countries(&mut self, seconds: Vec<Second>, countries: Vec<CountrySecond>) -> Result<()> {
        let mut countries = countries.into_iter().peekable();
        for second in seconds {
            if self.rows + second.apps.len() > 2048 || self.buffer.len() >= BATCH_SECONDS {
                self.flush()?;
            }
            while countries.peek().is_some_and(|c| c.at < second.at) {
                countries.next();
            }
            if countries.peek().is_some_and(|c| c.at == second.at) {
                self.country_buffer.push(countries.next().unwrap());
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
    epoch: [u8; 16],
    live_stats: Option<crate::pipe::LiveStats>,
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
fn aggregate(
    rx: Receiver<Event>,
    path: PathBuf,
    clock: Clock,
    live: bool,
    manifest: bool,
) -> Result<StreamReport> {
    let mut owner = crate::lifecycle::Owner::acquire(
        path.parent()
            .ok_or_else(|| io::Error::other("History parent missing"))?,
    )?;
    aggregate_owned(rx, &mut owner, clock, live, None, None, manifest)
}
fn aggregate_owned(
    rx: Receiver<Event>,
    owner: &mut crate::lifecycle::Owner,
    clock: Clock,
    live: bool,
    service: Option<&crate::service::Config>,
    ready: Option<SyncSender<()>>,
    manifest: bool,
) -> Result<StreamReport> {
    let mut model = Model::new(clock);
    model.manifest = manifest;
    if service.is_some() {
        model.classifier = Some(crate::country_classifier::CountryClassifier::default());
    }
    let dns_store = service.map(|c| c.dns_store.clone());
    let mut dns_generation = dns_store.as_ref().map_or(0, |s| s.generation());
    model.recent.set_dns_generation(dns_generation);
    let mut history = History::new(owner)?;
    let interface = if let Some(c) = service {
        Some(crate::pipe::LivePipe::start_service(
            crate::service::PIPE_NAME.to_owned(),
            history.worker.reader()?,
            c.operator.clone(),
            c.sid.clone(),
            history.worker.settings()?,
            dns_store.clone().expect("service DNS store"),
        )?)
    } else if live {
        Some(crate::pipe::LivePipe::start(
            crate::pipe::live_name(std::process::id()),
            history.worker.reader()?,
        )?)
    } else {
        None
    };
    if interface.is_some() {
        model.preview = Some(crate::preview::Ring::default());
    }
    if let Some(tx) = ready {
        tx.send(())
            .map_err(|_| io::Error::other("Capture startup cancelled"))?;
    }
    let mut last_poll = Instant::now();
    let mut last_clock = clock;
    let mut last_graph = Instant::now();
    let mut last_health: Option<i64> = None;
    let mut begun = false;
    let (end, complete_before, healthy) = loop {
        let incoming = rx.recv_timeout(Duration::from_millis(50));
        if let Some(store) = &dns_store {
            let generation = store.generation();
            if generation != dns_generation {
                dns_generation = generation;
                model.dns = crate::dns::RecentDns::default();
                model.recent.set_dns_generation(generation);
            }
        }
        let poll_due = last_poll.elapsed() >= Duration::from_millis(200);
        if begun && (poll_due || matches!(&incoming, Ok(Event::Health { .. } | Event::End { .. })))
        {
            let fresh = Clock::sample()?;
            if !clock.continuous(last_clock, fresh) {
                if let Some(p) = &interface {
                    p.invalidate()?;
                }
                let mut discarded = Totals::default();
                for event in model.pending.values().flatten() {
                    discarded.add(event.network);
                }
                if let Ok(Event::Net(n)) = &incoming {
                    discarded.add(n.network);
                }
                let end = model
                    .next
                    .max(clock.second(fresh.anchor) + 1)
                    .max(fresh.second(fresh.anchor) + 1);
                history.fault(Reason::ClockGap, history.last_confirmed, end, discarded)?;
                return Err(io::Error::other(
                    "Sleep, clock correction or monitoring gap; fresh capture epoch required",
                )
                .into());
            }
            last_clock = fresh;
        }
        match incoming {
            Ok(Event::Begin { before, after }) => {
                if begun {
                    return Err(io::Error::other("Repeated capture start").into());
                }
                begun = true;
                model.first = clock.second(before);
                history.worker.check_start(model.first)?;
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
                    if let Some(p) = &interface {
                        p.invalidate()?;
                    }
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
                    if let Some(p) = &interface {
                        p.invalidate()?;
                    }
                    history.fault(reason, start, model.next.max(start + 1), Totals::default())?;
                    return Err(error.into());
                }
            }
            Ok(Event::Dns(answer, event_generation)) => {
                if let Some(store) = &dns_store {
                    if !store.enabled() || event_generation != dns_generation {
                        continue;
                    }
                    store.record(&answer, clock.second(answer.at), dns_generation);
                }
                if clock.second(answer.at) < model.next {
                    model.dns.clear_on_loss(last_clock.anchor, clock.freq);
                    model.recent.clear_dns();
                } else {
                    if !model.dns.insert(
                        *answer,
                        last_clock
                            .anchor
                            .max(identity::qpc().unwrap_or(last_clock.anchor)),
                        clock.freq,
                    ) {
                        model.recent.clear_dns();
                    }
                }
            }
            Ok(Event::Health {
                at,
                healthy,
                dns_loss,
            }) => {
                if dns_loss {
                    model.dns.clear_on_loss(at, clock.freq);
                    model.recent.clear_dns();
                }
                if !healthy {
                    if let Some(p) = &interface {
                        p.invalidate()?;
                    }
                    history.fault(
                        Reason::EtwLoss,
                        history.last_confirmed,
                        clock.second(at) + 1,
                        Totals::default(),
                    )?;
                    return Err(io::Error::other("Capture health checkpoint reported loss").into());
                }
                last_health = Some(at);
                let until = clock.second(at) - LAG;
                let seconds = model.finalize(until, None)?;
                history.add_countries(seconds, std::mem::take(&mut model.country_finalized))?;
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
        if begun && poll_due {
            last_poll = Instant::now();
            // A preview is never a health claim. Stop publishing when the
            // existing independent health signal is stale; the pipe expires
            // the last snapshot rather than filling any interval with zeros.
            if last_health.is_some_and(|at| {
                let elapsed = i128::from(last_clock.anchor) - i128::from(at);
                elapsed >= 0 && elapsed * 2 < i128::from(clock.freq) * 5
            }) && let Some(p) = &interface
                && let Some(ring) = &model.preview
            {
                let as_of_ms =
                    ((clock.file_at(last_clock.anchor) - UNIX_OFFSET).div_euclid(10_000)) as i64;
                p.publish_preview(ring.snapshot(as_of_ms))?;
            }
            let until = clock.second(last_clock.anchor) - LAG;
            let seconds = model.finalize(until, None)?;
            history.add_countries(seconds, std::mem::take(&mut model.country_finalized))?;
            if last_graph.elapsed() >= Duration::from_secs(5) && history.sequence > 0 {
                last_graph = Instant::now();
                history.graph(model.first.max(model.next - 60), model.next)?;
            }
        }
    };
    let seconds = model.finalize(end + 1, Some(complete_before))?;
    history.add_countries(seconds, std::mem::take(&mut model.country_finalized))?;
    if !model.pending.is_empty() {
        return Err(io::Error::other("Event later than end marker").into());
    }
    if !healthy {
        if let Some(p) = &interface {
            p.invalidate()?;
        }
        history.fault(
            Reason::EtwLoss,
            history.last_confirmed,
            end + 1,
            Totals::default(),
        )?;
        return Err(io::Error::other("Final capture health reported loss").into());
    }
    let live_stats = if let Some(p) = interface {
        p.invalidate()?;
        let stats = p.finish()?;
        println!(
            "Local interface: {} completed, {} rejected, {} timed out; stopped cleanly",
            stats.completed, stats.rejected, stats.timed_out
        );
        Some(stats)
    } else {
        None
    };
    let epoch = history.epoch;
    let (committed, confirmed, health_checks, queries, max_query_ms) = history.finish(end + 1)?;
    Ok(StreamReport {
        epoch,
        live_stats,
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
fn reconcile_service_results<T, U>(
    capture: io::Result<T>,
    aggregate: std::result::Result<U, String>,
) -> Result<(T, U)> {
    match (capture, aggregate) {
        (Ok(c), Ok(a)) => Ok((c, a)),
        (Err(c), Ok(_)) => Err(c.into()),
        (Ok(_), Err(a)) => Err(io::Error::other(a).into()),
        (Err(c), Err(a)) => Err(io::Error::other(format!("Capture: {c}; aggregator: {a}")).into()),
    }
}
// One service-owned capture epoch, controlled by the SCM supervisor. The
// owner lease persists across epochs; all ETW and writer threads join before
// the next one starts. The service never starts test traffic or test clients.
pub fn service_epoch(
    owner: &mut crate::lifecycle::Owner,
    c: &crate::service::Config,
    control: &crate::service::Control,
    generation: u64,
) -> Result<()> {
    let clock = Clock::sample()?;
    let (tx, rx) = mpsc::sync_channel(CHANNEL);
    let (ready, wait) = mpsc::sync_channel(1);
    let failed = AtomicBool::new(false);
    thread::scope(|scope| {
        let f = &failed;
        let aggregator = scope.spawn(move || {
            let result = aggregate_owned(
                rx,
                owner,
                clock,
                false,
                Some(c),
                Some(ready),
                c.manifest_guid.is_some(),
            )
            .map_err(|e| e.to_string());
            if result.is_err() {
                f.store(true, Ordering::Release);
            }
            result
        });
        if wait.recv_timeout(Duration::from_secs(5)).is_err() {
            drop(tx);
            let result = aggregator
                .join()
                .map_err(|_| io::Error::other("Service aggregator panicked"))?;
            return Err(io::Error::other(
                result
                    .err()
                    .unwrap_or_else(|| "Service capture startup unavailable".into()),
            )
            .into());
        }
        let captured =
            crate::etw::capture_service_stream(Ingress::new(tx), &c.dir, c.manifest_guid, || {
                if !control.interrupted(generation) {
                    control.mark_ready();
                }
                while !control.interrupted(generation) {
                    if failed.load(Ordering::Acquire) {
                        return Err(io::Error::other("Service capture fault"));
                    }
                    thread::sleep(Duration::from_millis(100));
                }
                Ok(())
            });
        let aggregated = aggregator
            .join()
            .map_err(|_| io::Error::other("Service aggregator panicked"))?;
        let ((capture, ()), report) = reconcile_service_results(captured, aggregated)?;
        let ingress = capture
            .streaming
            .ok_or_else(|| io::Error::other("Service capture end unavailable"))?;
        if ingress.dropped.events != 0
            || ingress.metadata_dropped != 0
            || ingress.metadata_errors != 0
            || ingress.unsupported != 0
            || capture.events_lost != 0
            || capture.realtime_buffers_lost != 0
            || report.live_stats.is_none()
        {
            return Err(io::Error::other("Service capture ended with loss").into());
        }
        Ok(())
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
            "owner.lock",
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
    run_inner(seconds, controlled, None, false, false)
}
pub fn run_load(seconds: u64, rate: u64) -> Result<bool> {
    if !(10..=120).contains(&seconds) || !(1..=128).contains(&rate) {
        return Err(io::Error::other("Invalid streaming load parameters").into());
    }
    run_inner(seconds, true, Some(rate), false, false)
}
pub fn run_live_ordinary(seconds: u64) -> Result<bool> {
    if !(30..=120).contains(&seconds) {
        return Err(io::Error::other("Live interface ordinary test needs 30-120 seconds").into());
    }
    run_inner(seconds, false, None, true, false)
}
pub fn run_live(seconds: u64, rate: u64) -> Result<bool> {
    if !(30..=120).contains(&seconds) || !(1..=128).contains(&rate) {
        return Err(io::Error::other("Invalid live interface parameters").into());
    }
    run_inner(seconds, true, Some(rate), true, false)
}
pub fn run_manifest(seconds: u64, controlled: bool) -> Result<bool> {
    run_inner(seconds, controlled, None, false, true)
}

pub fn run_manifest_live(seconds: u64, rate: u64) -> Result<bool> {
    if !(30..=120).contains(&seconds) || !(1..=128).contains(&rate) {
        return Err(io::Error::other("Invalid manifest live load parameters").into());
    }
    run_inner(seconds, true, Some(rate), true, true)
}

fn run_inner(
    seconds: u64,
    controlled: bool,
    load_rate: Option<u64>,
    live: bool,
    manifest: bool,
) -> Result<bool> {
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
        let result = aggregate(rx, worker_path, clock, live, manifest).map_err(|e| e.to_string());
        if result.is_err() {
            signal.store(true, Ordering::Release);
        }
        result
    });
    let mut cases = Vec::new();
    let mut client = None;
    let captured = crate::etw::capture_stream_backend(Ingress::new(tx), manifest, || {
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
    let ((capture, ()), report) =
        reconcile_service_results(captured, aggregated.map_err(|e| e.to_string()))?;
    if live
        && report
            .live_stats
            .is_none_or(|s| s.completed < 10 || s.timed_out < 1)
    {
        return Err(io::Error::other("Live interface recovery unqualified").into());
    }
    verify_store(
        &path,
        &report,
        &capture,
        fixture.as_ref(),
        load_rate.map(|rate| rate * seconds * 1048576),
        &cases,
    )
}

// Finite diagnostic: stop an owned capture while independent loopback
// traffic and a stalled local reader are still active; wait for owned
// children, then restart on exactly the same disposable database.
fn lifecycle_epoch(path: &Path, manifest: bool) -> Result<StreamReport> {
    use std::sync::OnceLock;
    let clock = Clock::sample()?;
    let (tx, rx) = mpsc::sync_channel(CHANNEL);
    let worker_path = path.to_owned();
    let failed = Arc::new(AtomicBool::new(false));
    let signal = Arc::clone(&failed);
    let aggregator = thread::spawn(move || {
        let result = aggregate(rx, worker_path, clock, true, manifest).map_err(|e| e.to_string());
        if result.is_err() {
            signal.store(true, Ordering::Release);
        }
        result
    });
    let requested = Arc::new(AtomicBool::new(false));
    let stop_time = Arc::new(OnceLock::new());
    let executable = std::env::current_exe()?;
    let (captured, report, stop_elapsed, traffic_finished, stall_finished) =
        thread::scope(|scope| {
            let mut producer = None;
            let mut stopper = None;
            let mut stalled = None;
            let captured = crate::etw::capture_stream_backend(Ingress::new(tx), manifest, || {
                let signal = Arc::clone(&failed);
                producer = Some(scope.spawn(move || {
                    crate::traffic::run_load(&executable, &executable, 15, 32, &signal)
                }));
                let stop = Arc::clone(&requested);
                let time = Arc::clone(&stop_time);
                stopper = Some(scope.spawn(move || {
                    thread::sleep(Duration::from_secs(8));
                    let _ = time.set(Instant::now());
                    stop.store(true, Ordering::Release);
                }));
                stalled = Some(scope.spawn(|| {
                    thread::sleep(Duration::from_secs(6));
                    crate::pipe::lifecycle_stall()
                }));
                while !requested.load(Ordering::Acquire) {
                    if failed.load(Ordering::Acquire) {
                        return Err(io::Error::other("Lifecycle aggregator stopped"));
                    }
                    thread::sleep(Duration::from_millis(25));
                }
                Ok(())
            });
            let report = aggregator
                .join()
                .map_err(|_| io::Error::other("Lifecycle aggregator panicked"))
                .and_then(|r| r.map_err(io::Error::other));
            let stop_elapsed = stop_time.get().map(Instant::elapsed);
            let _ = stopper.map(|j| j.join());
            let traffic_finished = producer
                .map(|j| j.join().is_ok_and(|r| r.is_ok()))
                .unwrap_or(false);
            let stall_finished = stalled
                .map(|j| j.join().is_ok_and(|r| r.is_ok()))
                .unwrap_or(false);
            (
                captured,
                report,
                stop_elapsed,
                traffic_finished,
                stall_finished,
            )
        });
    let (capture, ()) = captured?;
    let report = report?;
    let elapsed = stop_elapsed.ok_or_else(|| io::Error::other("Stop signal not observed"))?;
    if elapsed > Duration::from_secs(8)
        || !traffic_finished
        || !stall_finished
        || report.live_stats.is_none_or(|s| s.timed_out != 1)
        || capture.stats.sent.bytes == 0
        || capture.stats.received.bytes == 0
        || !verify_store(path, &report, &capture, None, None, &[])?
    {
        return Err(io::Error::other("Lifecycle stop during traffic unqualified").into());
    }
    println!(
        "Graceful stop from signal through trace, pipe and writer shutdown: {:.3}s; independent traffic finished afterward",
        elapsed.as_secs_f64()
    );
    Ok(report)
}
pub fn run_lifecycle(manifest: bool) -> Result<bool> {
    let scratch = Scratch::new()?;
    let first = lifecycle_epoch(&scratch.db(), manifest)?;
    // Actual downtime is unobserved. Both epochs use the same locked DB,
    // with a distinct random epoch and fresh process lifetime evidence.
    thread::sleep(Duration::from_secs(2));
    let second = lifecycle_epoch(&scratch.db(), manifest)?;
    if first.epoch == second.epoch || second.first <= first.end {
        return Err(io::Error::other("Restart epoch or downtime invalid").into());
    }
    let db = Timeline::open(&scratch.db(), Policy::default())?;
    let graph = db.graph(first.first, second.end, 1, None)?;
    let mut expected = first.counts.known;
    expected.merge(first.counts.unknown);
    expected.merge(second.counts.known);
    expected.merge(second.counts.unknown);
    let mut actual = Totals::default();
    for p in &graph.points {
        actual.merge(Totals {
            sent: p.sent,
            received: p.received,
            events: p.events,
        });
    }
    let gap = graph
        .points
        .iter()
        .filter(|p| p.start >= first.end && p.start < second.first)
        .collect::<Vec<_>>();
    let gap_ok = gap.len() == (second.first - first.end) as usize
        && gap.iter().all(|p| {
            p.sent == 0
                && p.received == 0
                && p.events == 0
                && p.observed_seconds == 0
                && p.complete_seconds == 0
        });
    let exact = actual == expected
        && graph.points.iter().map(|p| p.observed_seconds).sum::<u64>()
            == first.committed + second.committed
        && graph.points.iter().map(|p| p.complete_seconds).sum::<u64>()
            == first.confirmed + second.confirmed;
    println!(
        "Two distinct epochs, shared reopened history: exact totals {exact}; {} unobserved downtime seconds, gap correct {gap_ok}",
        gap.len()
    );
    Ok(exact && gap_ok)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{attribution::Network, net::Direction};
    #[test]
    fn service_start_failure_keeps_original_capture_error() {
        let c: io::Result<()> = Err(io::Error::other("StartTraceW: Access denied"));
        let a: std::result::Result<(), String> =
            Err("Capture ended without terminal marker".into());
        let error = reconcile_service_results(c, a).unwrap_err().to_string();
        assert!(error.contains("StartTraceW: Access denied"));
        assert!(error.contains("Capture ended without terminal marker"));
        assert_eq!(reconcile_service_results(Ok(4), Ok(5)).unwrap(), (4, 5));
    }
    fn clock() -> Clock {
        Clock {
            anchor: 1000,
            filetime: UNIX_OFFSET + 3600 * 10_000_000,
            freq: 1000,
            unbiased: 10_000_000,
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
    fn country_classification_conserves_unknown_local_loopback() {
        let mut m = Model::new(clock());
        m.classifier = Some(crate::country_classifier::CountryClassifier::default());
        for (ip, bytes) in [
            ("192.0.2.1:443", 11),
            ("192.168.1.10:443", 22),
            ("127.0.0.1:443", 33),
        ] {
            let mut n = event(42, 1500, bytes);
            n.peer.address = ip.parse().unwrap();
            m.net(n).unwrap();
        }
        let sec = m.finalize(3601, None).unwrap();
        let countries = std::mem::take(&mut m.country_finalized);
        assert_eq!(countries.len(), 1);
        let rows = &countries[0].rows;
        for (k, bytes) in [
            (CountryKey::Unknown, 11),
            (CountryKey::Local, 22),
            (CountryKey::Loopback, 33),
        ] {
            assert_eq!(rows.iter().find(|r| r.country == k).unwrap().sent, bytes);
        }
        let batch = TimelineBatch::new([1; 16], 1, [2; 16], 3601, sec)
            .unwrap()
            .with_countries(countries);
        assert_eq!(batch.country_rejected(), 0);
    }
    #[test]
    fn mixed_normal_and_loopback_events_finalize_independent_scope_totals() {
        let mut model = Model::new(clock());
        model.preview = Some(crate::preview::Ring::default());
        let mut loopback = event(123, 1030, 70);
        loopback.peer.address = "[::ffff:127.2.3.4]:3".parse().unwrap();
        model.net(loopback).unwrap();
        model.net(event(123, 1090, 20)).unwrap();
        let durable = model.finalize(3602, None).unwrap();
        assert_eq!(durable[0].apps.iter().map(|a| a.sent).sum::<u64>(), 90);
        assert_eq!(
            durable[0]
                .network_apps
                .as_ref()
                .unwrap()
                .iter()
                .map(|a| a.sent)
                .sum::<u64>(),
            20
        );
        assert!(durable[1].network_apps.as_ref().unwrap().is_empty());
        assert_eq!(model.recent.detail_scoped(None, true).all.sent, 20);
        assert_eq!(model.recent.detail(None).all.sent, 90);
    }
    #[test]
    fn fake_ingress_preview_never_mutates_final_history_or_admits_late_event() {
        let mut model = Model::new(clock());
        model.preview = Some(crate::preview::Ring::default());
        // Event-time order differs from callback order, including a missing
        // quarter-second bin; no PID/path inference is in the preview.
        for (time, bytes) in [(1700, 17), (1090, 2), (1020, 3), (2400, 23)] {
            model.net(event(9123, time, bytes)).unwrap();
        }
        let read = |m: &Model, watermark| {
            fluorite_ipc::preview::decode(
                &m.preview
                    .as_ref()
                    .unwrap()
                    .snapshot(3_601_500)
                    .body(watermark)
                    .unwrap(),
            )
            .unwrap()
        };
        let observed = read(&model, None);
        assert_eq!(
            observed
                .bins
                .iter()
                .map(|p| (p.start_ms, p.tx, p.events))
                .collect::<Vec<_>>(),
            vec![(3_600_000, 5, 2), (3_600_500, 17, 1), (3_601_250, 23, 1)]
        );
        let durable = model.finalize(3601, None).unwrap();
        assert_eq!(durable.len(), 1);
        assert_eq!(durable[0].apps.iter().map(|a| a.sent).sum::<u64>(), 22);
        let before = read(&model, Some(3601));
        assert_eq!(before.bins.len(), 1);
        assert_eq!(before.bins[0].tx, 23);
        assert!(model.net(event(9123, 1200, 200)).is_err());
        assert_eq!(read(&model, Some(3601)), before);
    }
    fn advanced(c: Clock, elapsed: i64, awake: i64) -> Clock {
        Clock {
            anchor: c.anchor + elapsed * c.freq,
            filetime: c.filetime + i128::from(elapsed) * 10_000_000,
            unbiased: c.unbiased + (awake as u64) * 10_000_000,
            ..c
        }
    }
    #[test]
    fn clock_guard_distinguishes_awake_ticks_sleep_and_wall_correction() {
        let start = clock();
        let prior = advanced(start, 3, 3);
        assert!(start.continuous(prior, advanced(prior, 1, 1)));
        for duration in [120, 8 * 3600] {
            assert!(!start.continuous(prior, advanced(prior, duration + 1, 1)));
        }
        let mut shifted = advanced(prior, 1, 1);
        shifted.filetime += 10_000_000;
        assert!(!start.continuous(prior, shifted));
        assert!(!start.continuous(prior, advanced(prior, 11, 11)));
    }
    #[test]
    fn short_and_long_sleep_restart_preserve_acknowledged_bytes_without_fake_idle() {
        for sleep in [120, 8 * 3600] {
            let scratch = Scratch::new().unwrap();
            let mut owner = crate::lifecycle::Owner::acquire(&scratch.0).unwrap();
            assert!(crate::lifecycle::Owner::acquire(&scratch.0).is_err());
            let c = clock();
            let mut model = Model::new(c);
            let mut history = History::new(&mut owner).unwrap();
            let first_epoch = history.epoch;
            history.worker.check_start(3600).unwrap();
            history.last_confirmed = 3600;
            for (time, bytes) in [(1500, 11), (2500, 22)] {
                model.net(event(1, time, bytes)).unwrap();
            }
            history.add(model.finalize(3602, None).unwrap()).unwrap();
            history.confirm(3602).unwrap();
            model.net(event(1, 3500, 33)).unwrap();
            history.add(model.finalize(3603, None).unwrap()).unwrap();
            history.ready().unwrap();
            assert_eq!(history.worker.last_second().unwrap(), 3602);
            // The confirmed first two observations survive. Third second
            // was committed provisionally and retains observed bytes only.
            let prior = advanced(c, 3, 3);
            let fresh = advanced(prior, sleep, 0);
            assert!(!c.continuous(prior, fresh));
            let resume = fresh.second(fresh.anchor);
            let until = resume;
            history
                .fault(Reason::ClockGap, 3602, until, Totals::default())
                .unwrap();
            let shutdown = history.worker.shutdown().unwrap();
            assert!(shutdown.clean && shutdown.checkpoint_complete);
            // Fresh epoch and fresh event-time model, no replay/catch-up.
            let mut history = History::new(&mut owner).unwrap();
            assert_ne!(history.epoch, first_epoch);
            assert_eq!(history.worker.previous_last, 3602);
            assert!(history.worker.check_start(3602).is_err());
            history.worker.check_start(resume).unwrap();
            let mut model = Model::new(fresh);
            assert_eq!(model.next, resume);
            history.last_confirmed = resume;
            model.net(event(1, fresh.anchor + 500, 44)).unwrap();
            model.net(event(1, fresh.anchor + 1500, 55)).unwrap();
            let seconds = model.finalize(resume + 2, None).unwrap();
            assert_eq!(seconds.len(), 2);
            assert!(!seconds[0].complete && seconds[1].complete);
            history.add(seconds).unwrap();
            history.confirm(resume + 2).unwrap();
            let shutdown = history.worker.shutdown().unwrap();
            assert!(shutdown.clean && shutdown.checkpoint_complete);
            drop(owner);
            let db = Timeline::open(&scratch.db(), Policy::default()).unwrap();
            let end = (resume + 2 + 59) / 60 * 60;
            let coarse = db.graph(3600, end, 60, None).unwrap();
            assert_eq!(coarse.points.iter().map(|p| p.sent).sum::<u64>(), 165);
            assert_eq!(coarse.points.iter().map(|p| p.events).sum::<u64>(), 5);
            assert_eq!(
                coarse
                    .points
                    .iter()
                    .map(|p| p.observed_seconds)
                    .sum::<u64>(),
                5
            );
            assert_eq!(
                coarse
                    .points
                    .iter()
                    .map(|p| p.complete_seconds)
                    .sum::<u64>(),
                2
            );
            for p in &coarse.points {
                if p.start >= 3660 && p.start + 60 <= resume {
                    assert_eq!((p.sent, p.observed_seconds, p.complete_seconds), (0, 0, 0));
                }
            }
            let recent = db.graph(resume, resume + 2, 1, None).unwrap();
            assert_eq!(
                (recent.points[0].sent, recent.points[0].complete_seconds),
                (44, 0)
            );
            assert_eq!(
                (recent.points[1].sent, recent.points[1].complete_seconds),
                (55, 1)
            );
            if sleep == 120 {
                let fine = db.graph(3600, resume + 2, 1, None).unwrap();
                assert_eq!(fine.points[2].sent, 33);
                assert_eq!(fine.points[2].complete_seconds, 0);
                assert!(
                    fine.points[3..(resume - 3600) as usize]
                        .iter()
                        .all(|p| p.observed_seconds == 0 && p.complete_seconds == 0)
                );
            }
            let faults = db.faults(5).unwrap();
            assert_eq!(faults.len(), 1);
            assert_eq!(
                (faults[0].reason, faults[0].start, faults[0].end),
                (Reason::ClockGap, 3602, resume)
            );
            assert!(db.status().unwrap().iter().all(|t| t.rows <= 10));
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
    fn manifest_lifetime_survives_compaction_and_cannot_resurrect() {
        let mut m = Model::new(clock());
        m.manifest = true;
        let first = r"C:\first\same.exe";
        let second = r"C:\second\same.exe";
        m.metadata(
            transition(7, 1100, 1, Action::Rundown, Some(first)),
            true,
            false,
        )
        .unwrap();
        m.net(event(7, 1050, 2)).unwrap(); // earlier than enumeration remains Unknown
        m.net(event(7, 1500, 10)).unwrap();
        m.finalize(3601, None).unwrap();
        assert_eq!(m.counts.known.sent, 10);
        assert_eq!(m.counts.unknown.sent, 2);
        assert_eq!(m.modern.len(), 1);
        m.net(event(7, 2500, 11)).unwrap();
        m.metadata(transition(7, 2600, 1, Action::End, None), true, false)
            .unwrap();
        m.finalize(3602, None).unwrap();
        assert_eq!(m.counts.known.sent, 21);
        assert!(m.modern.is_empty());
        m.metadata(
            transition(7, 3100, 1, Action::Rundown, Some(first)),
            true,
            false,
        )
        .unwrap();
        m.net(event(7, 3200, 5)).unwrap(); // delayed enumeration cannot resurrect closed owner
        m.metadata(
            transition(7, 3300, 2, Action::Start, Some(second)),
            true,
            false,
        )
        .unwrap();
        m.net(event(7, 3500, 13)).unwrap();
        let out = m.finalize(3603, None).unwrap();
        assert!(
            out[0]
                .apps
                .iter()
                .any(|a| a.app == AppId::unknown() && a.sent == 5)
        );
        assert!(
            out[0]
                .apps
                .iter()
                .any(|a| a.app == AppId::verified(second).unwrap() && a.sent == 13)
        );
        assert_eq!(m.counts.known.sent, 34);
        assert_eq!(m.counts.unknown.sent, 7);
        assert!(m.classic.is_empty());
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
