//! Original multi-resolution history. One finalized second is the input unit;
//! each retained resolution is derived transactionally from that input, never
//! from smoothed chart pixels. The prototype minute-only store stays isolated.
use super::{AppId, EpochStart, Result, checked_int, read_writer};
use rusqlite::{Connection, OpenFlags, OptionalExtension, Transaction, params};
use std::{
    collections::{HashMap, HashSet},
    io,
    path::{Path, PathBuf},
    time::Duration,
};

pub const YEAR: i64 = 366 * 86_400;
pub mod country;
pub mod health;
pub use country::{CountryKey, CountrySample, CountrySecond, CountryTotal, CountryTotals};
pub mod worker;
const STEPS: [i64; 4] = [1, 5, 60, 3600];
const WINDOWS: [i64; 4] = [3600, 86_400, 30 * 86_400, YEAR];
const MAX_INPUT_ROWS: usize = 2048;
const MAX_SECONDS: usize = 300;
pub const MAX_GRAPH_POINTS: usize = 4096;
pub const KNOWN_APP_PAGE: usize = 64;
const MAX_IDENTITIES: u64 = 65_536;
const WAL_PRESSURE: u64 = 8 * 1024 * 1024;

fn err(message: &str) -> Box<dyn std::error::Error> {
    io::Error::other(message).into()
}
fn align(at: i64, step: i64) -> i64 {
    at - at.rem_euclid(step)
}

#[derive(Clone, Copy, Debug)]
pub struct Policy {
    /// User's total retention horizon; fixed resolution windows are clipped
    /// to this duration. Later increases do not recover discarded data.
    pub retention_seconds: i64,
    /// Each cap counts app rows and all-traffic rows. Exhausting a finer
    /// tier never removes the independently retained coarser totals.
    pub row_caps: [u64; 4],
    pub database_bytes: u64,
}
impl Default for Policy {
    fn default() -> Self {
        Self {
            retention_seconds: YEAR,
            row_caps: [400_000, 250_000, 600_000, 350_000],
            database_bytes: 128 * 1024 * 1024,
        }
    }
}
impl Policy {
    fn validate(self) -> Result<Self> {
        if !(3600..=YEAR).contains(&self.retention_seconds)
            || self.row_caps.iter().any(|n| !(1..=2_000_000).contains(n))
            || !(1024 * 1024..=1024 * 1024 * 1024).contains(&self.database_bytes)
        {
            return Err(err("Timeline policy outside supported limits"));
        }
        Ok(self)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AppSecond {
    pub app: AppId,
    pub sent: u64,
    pub received: u64,
    pub events: u64,
}
/// An absent second is unobserved, not zero. A partial second can carry
/// counted bytes but is explicitly incomplete (e.g. a capture loss).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Second {
    pub at: i64,
    pub complete: bool,
    pub apps: Vec<AppSecond>,
    /// None means the source did not classify its traffic (legacy v4).
    /// Some(empty) means observed traffic was entirely loopback or zero.
    pub network_apps: Option<Vec<AppSecond>>,
}
#[derive(Clone, Debug)]
pub struct TimelineBatch {
    epoch: [u8; 16],
    sequence: u64,
    id: [u8; 16],
    now: i64,
    seconds: Vec<Second>,
    provisional: bool,
    countries: Vec<CountrySecond>,
    country_rejected: usize,
}
impl TimelineBatch {
    pub fn new(
        epoch: [u8; 16],
        sequence: u64,
        id: [u8; 16],
        now: i64,
        seconds: Vec<Second>,
    ) -> Result<Self> {
        if epoch == [0; 16]
            || id == [0; 16]
            || sequence == 0
            || now < 0
            || seconds.len() > MAX_SECONDS
        {
            return Err(err("Invalid timeline batch"));
        }
        checked_int(sequence)?;
        let mut previous = -1;
        let mut rows = 0usize;
        for second in &seconds {
            if second.at <= previous || second.at >= now {
                return Err(err("Seconds must be unique, ordered and finalized"));
            }
            previous = second.at;
            rows = rows
                .checked_add(second.apps.len())
                .ok_or_else(|| err("Too many app samples"))?;
            if rows > MAX_INPUT_ROWS {
                return Err(err("Too many app samples"));
            }
            let mut seen = HashSet::new();
            let mut total = Volume::default();
            for sample in &second.apps {
                if !seen.insert(sample.app.as_str()) {
                    return Err(err("Duplicate app within finalized second"));
                }
                total.add(sample)?;
            }
            total.check()?;
            if let Some(network) = &second.network_apps {
                // Every scoped sample is a true subset of the same second's
                // all-traffic application. No synthetic peak subtraction.
                if network.len() > second.apps.len() {
                    return Err(err("Invalid network scope row count"));
                }
                let source: HashMap<_, _> =
                    second.apps.iter().map(|a| (a.app.as_str(), a)).collect();
                let mut seen = HashSet::new();
                let mut totals = Volume::default();
                for sample in network {
                    let Some(all) = source.get(sample.app.as_str()) else {
                        return Err(err("Network scope app absent from all traffic"));
                    };
                    if !seen.insert(sample.app.as_str())
                        || sample.sent > all.sent
                        || sample.received > all.received
                        || sample.events > all.events
                    {
                        return Err(err("Invalid network scope subset"));
                    }
                    totals.add(sample)?;
                }
                totals.check()?;
            }
        }
        Ok(Self {
            epoch,
            sequence,
            id,
            now,
            seconds,
            provisional: false,
            countries: Vec::new(),
            country_rejected: 0,
        })
    }
    /// Production capture may write observed bytes before its health
    /// watermark is confirmed. Eligibility is retained separately; these
    /// seconds do not count as complete until the explicit confirmation.
    pub fn provisional(mut self) -> Self {
        self.provisional = true;
        self
    }
    pub fn sequence(&self) -> u64 {
        self.sequence
    }
    pub fn seconds(&self) -> &[Second] {
        &self.seconds
    }
}

#[derive(Clone, Copy, Default)]
struct Volume {
    tx: u64,
    rx: u64,
    events: u64,
}
impl Volume {
    fn add(&mut self, s: &AppSecond) -> Result<()> {
        self.tx = self
            .tx
            .checked_add(s.sent)
            .ok_or_else(|| err("TX overflow"))?;
        self.rx = self
            .rx
            .checked_add(s.received)
            .ok_or_else(|| err("RX overflow"))?;
        self.events = self
            .events
            .checked_add(s.events)
            .ok_or_else(|| err("Event overflow"))?;
        self.check()
    }
    fn check(self) -> Result<()> {
        checked_int(self.tx)?;
        checked_int(self.rx)?;
        checked_int(self.events)?;
        Ok(())
    }
}
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TierStatus {
    pub resolution: i64,
    pub available_from: i64,
    pub rows: u64,
    pub age_evicted_rows: u64,
    pub capacity_evicted_rows: u64,
}
#[derive(Debug, Eq, PartialEq)]
pub enum TimelineCommit {
    Applied {
        sequence: u64,
        tiers: [TierStatus; 4],
    },
    Duplicate {
        sequence: u64,
    },
}
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct GraphPoint {
    pub start: i64,
    pub sent: u64,
    pub received: u64,
    pub events: u64,
    /// Independent directional peaks of measured one-second totals. For
    /// incomplete coverage they are observed peaks, not verified maxima.
    pub peak_sent_per_second: u64,
    pub peak_received_per_second: u64,
    pub observed_seconds: u64,
    pub complete_seconds: u64,
}
#[derive(Debug)]
pub struct Graph {
    pub step: i64,
    pub source_resolution: i64,
    pub points: Vec<GraphPoint>,
}

pub struct Timeline {
    conn: Connection,
    policy: Policy,
    wal: PathBuf,
}
impl Timeline {
    /// The supplied horizon seeds new/migrated databases; once saved, the durable user setting wins on reopen.
    pub fn open(path: &Path, policy: Policy) -> Result<Self> {
        let policy = policy.validate()?;
        let conn = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_CREATE
                | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        conn.busy_timeout(Duration::from_secs(2))?;
        let version: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        let app: i64 = conn.query_row("PRAGMA application_id", [], |r| r.get(0))?;
        // The previously tested v1 minute-only format contains no finalized
        // seconds or peak/coverage evidence. Do not silently convert it.
        if version == 0 && app == 0 {
            let count: i64 = conn.query_row(
                "SELECT count(*) FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%'",
                [],
                |r| r.get(0),
            )?;
            if count != 0 {
                return Err(err("Not an empty fluorite timeline database"));
            }
        } else if !matches!(version, 3 | 4) || app != 0x464c554f {
            return Err(err("Unsupported or unrelated timeline database"));
        }
        if version == 0 {
            conn.execute_batch("PRAGMA auto_vacuum=INCREMENTAL;")?;
        }
        conn.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA foreign_keys=ON; PRAGMA cache_size=-2048; PRAGMA mmap_size=0; PRAGMA temp_store=FILE; PRAGMA synchronous=FULL;")?;
        let mode: String = conn.query_row("PRAGMA journal_mode=WAL", [], |r| r.get(0))?;
        if !mode.eq_ignore_ascii_case("wal") {
            return Err(err("WAL unavailable"));
        }
        conn.execute_batch("PRAGMA wal_autocheckpoint=256; PRAGMA journal_size_limit=1048576;")?;
        let page_size: u64 = conn.query_row("PRAGMA page_size", [], |r| r.get(0))?;
        let pages: u64 = conn.query_row("PRAGMA page_count", [], |r| r.get(0))?;
        let cap = policy.database_bytes / page_size;
        if pages > cap {
            return Err(err(
                "Existing timeline exceeds configured physical page limit",
            ));
        }
        let actual: u64 =
            conn.query_row(&format!("PRAGMA max_page_count={cap}"), [], |r| r.get(0))?;
        if actual != cap {
            return Err(err("Could not set timeline page limit"));
        }
        if version == 0 {
            conn.execute_batch(
                "BEGIN IMMEDIATE;
                CREATE TABLE apps(id INTEGER PRIMARY KEY, key TEXT NOT NULL UNIQUE CHECK(length(key)<=1024), refs INTEGER NOT NULL DEFAULT 0 CHECK(refs>=0)) STRICT;
                INSERT INTO apps(id,key) VALUES(0,'@all'),(1,'@unknown');
                CREATE INDEX apps_unreferenced ON apps(id) WHERE refs=0;
                CREATE TABLE usage(tier INTEGER NOT NULL CHECK(tier BETWEEN 0 AND 3),
                    bucket INTEGER NOT NULL CHECK(bucket>=0),
                    app INTEGER NOT NULL REFERENCES apps(id),
                    tx INTEGER NOT NULL CHECK(tx>=0), rx INTEGER NOT NULL CHECK(rx>=0),
                    events INTEGER NOT NULL CHECK(events>=0),
                    peak_tx INTEGER NOT NULL CHECK(peak_tx>=0), peak_rx INTEGER NOT NULL CHECK(peak_rx>=0),
                    PRIMARY KEY(tier,bucket,app)) STRICT, WITHOUT ROWID;
                CREATE TABLE coverage(tier INTEGER NOT NULL CHECK(tier BETWEEN 0 AND 3),
                    bucket INTEGER NOT NULL CHECK(bucket>=0),
                    observed INTEGER NOT NULL CHECK(observed>=0), complete INTEGER NOT NULL CHECK(complete>=0 AND complete<=observed),
                    PRIMARY KEY(tier,bucket)) STRICT, WITHOUT ROWID;
                CREATE TABLE tier_state(tier INTEGER PRIMARY KEY, floor INTEGER NOT NULL CHECK(floor>=0), row_count INTEGER NOT NULL CHECK(row_count>=0)) STRICT;
                INSERT INTO tier_state VALUES(0,0,0),(1,0,0),(2,0,0),(3,0,0);
                CREATE TRIGGER usage_added AFTER INSERT ON usage BEGIN UPDATE tier_state SET row_count=row_count+1 WHERE tier=NEW.tier; UPDATE apps SET refs=refs+1 WHERE id=NEW.app; END;
                CREATE TRIGGER usage_removed AFTER DELETE ON usage BEGIN UPDATE tier_state SET row_count=row_count-1 WHERE tier=OLD.tier; UPDATE apps SET refs=refs-1 WHERE id=OLD.app; END;
                CREATE TABLE timeline_state(singleton INTEGER PRIMARY KEY CHECK(singleton=1), last_second INTEGER NOT NULL) STRICT;
                INSERT INTO timeline_state VALUES(1,-1);
                CREATE TABLE writer_state(singleton INTEGER PRIMARY KEY CHECK(singleton=1), epoch BLOB NOT NULL CHECK(length(epoch)=16), sequence INTEGER NOT NULL CHECK(sequence>=0), last_batch BLOB CHECK(last_batch IS NULL OR length(last_batch)=16), clean INTEGER NOT NULL CHECK(clean IN(0,1))) STRICT;
                CREATE TABLE pending_health(at INTEGER PRIMARY KEY CHECK(at>=0)) STRICT;
                CREATE TABLE health_faults(seq INTEGER PRIMARY KEY, epoch BLOB NOT NULL CHECK(length(epoch)=16), token BLOB NOT NULL CHECK(length(token)=16),
                    reason INTEGER NOT NULL CHECK(reason BETWEEN 1 AND 6), start INTEGER NOT NULL CHECK(start>=0), end INTEGER NOT NULL CHECK(end>start),
                    events INTEGER NOT NULL CHECK(events>=0), tx INTEGER NOT NULL CHECK(tx>=0), rx INTEGER NOT NULL CHECK(rx>=0),
                    UNIQUE(epoch,token,reason)) STRICT;
                CREATE INDEX health_fault_end ON health_faults(end);
                PRAGMA application_id=1179407695; PRAGMA user_version=3; COMMIT;"
            )?;
        }

        // v3 had a monotonic pruning floor but did not persist the selected
        // horizon. Migrate only the verified fluorite timeline; initial
        // settings and schema version change atomically.
        if version == 0 || version == 3 {
            let tx = conn.unchecked_transaction()?;
            tx.execute_batch("CREATE TABLE retention_policy(singleton INTEGER PRIMARY KEY CHECK(singleton=1), seconds INTEGER NOT NULL CHECK(seconds BETWEEN 3600 AND 31622400)) STRICT;")?;
            tx.execute(
                "INSERT INTO retention_policy VALUES(1,?1)",
                [policy.retention_seconds],
            )?;
            tx.execute_batch("PRAGMA user_version=4;")?;
            tx.commit()?;
        }
        // Additive v4 extension. The original writer's INSERTs, columns and
        // user_version stay unchanged. A rollback may record unclassified
        // seconds, never silently labeling them as filtered. Existing parent
        // retention and old-binary pruning also cascade to these side rows.
        conn.execute_batch(
            "BEGIN IMMEDIATE;
            CREATE TABLE IF NOT EXISTS network_usage(
                tier INTEGER NOT NULL CHECK(tier BETWEEN 0 AND 3),
                bucket INTEGER NOT NULL CHECK(bucket>=0),
                app INTEGER NOT NULL,
                tx INTEGER NOT NULL CHECK(tx>=0), rx INTEGER NOT NULL CHECK(rx>=0),
                events INTEGER NOT NULL CHECK(events>=0),
                peak_tx INTEGER NOT NULL CHECK(peak_tx>=0), peak_rx INTEGER NOT NULL CHECK(peak_rx>=0),
                PRIMARY KEY(tier,bucket,app),
                FOREIGN KEY(tier,bucket,app) REFERENCES usage(tier,bucket,app) ON DELETE CASCADE
            ) STRICT, WITHOUT ROWID;
            CREATE TABLE IF NOT EXISTS network_coverage(
                tier INTEGER NOT NULL CHECK(tier BETWEEN 0 AND 3),
                bucket INTEGER NOT NULL CHECK(bucket>=0),
                observed INTEGER NOT NULL CHECK(observed>0),
                PRIMARY KEY(tier,bucket),
                FOREIGN KEY(tier,bucket) REFERENCES coverage(tier,bucket) ON DELETE CASCADE
            ) STRICT, WITHOUT ROWID;
            COMMIT;"
        )?;
        country::open_schema(&conn)?;
        let durable: i64 = conn.query_row(
            "SELECT seconds FROM retention_policy WHERE singleton=1",
            [],
            |r| r.get(0),
        )?;
        let policy = Policy {
            retention_seconds: durable,
            ..policy
        }
        .validate()?;

        let mut wal = path.as_os_str().to_os_string();
        wal.push("-wal");
        Ok(Self {
            conn,
            policy,
            wal: wal.into(),
        })
    }
    pub fn begin_epoch(&mut self, epoch: [u8; 16], recover_unclean: bool) -> Result<EpochStart> {
        if epoch == [0; 16] {
            return Err(err("Invalid timeline epoch"));
        }
        let tx = self
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let prior = read_writer(&tx)?;
        let previous_unclean = prior.as_ref().is_some_and(|w| !w.clean);
        if previous_unclean && !recover_unclean {
            return Err(err("Unclean timeline epoch requires exclusive recovery"));
        }
        if previous_unclean {
            health::recover_pending(&tx, prior.as_ref().expect("unclean epoch exists"))?;
        }
        let last_sequence = if let Some(prior) = prior.filter(|w| w.epoch == epoch) {
            tx.execute("UPDATE writer_state SET clean=0 WHERE singleton=1", [])?;
            prior.sequence
        } else {
            tx.execute("INSERT INTO writer_state VALUES(1,?1,0,NULL,0) ON CONFLICT(singleton) DO UPDATE SET epoch=excluded.epoch,sequence=0,last_batch=NULL,clean=0", [&epoch[..]])?;
            0
        };
        tx.commit()?;
        Ok(EpochStart {
            last_sequence,
            previous_unclean,
        })
    }
    /// Last committed observation, not the retention floor or wall clock.
    pub fn last_second(&self) -> Result<i64> {
        Ok(self
            .conn
            .query_row("SELECT last_second FROM timeline_state", [], |r| r.get(0))?)
    }
    pub fn checkpoint(&self) -> Result<bool> {
        let busy: i64 = self
            .conn
            .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| r.get(0))?;
        Ok(busy == 0)
    }
    fn check_wal_pressure(&self) -> Result<()> {
        let bytes = match std::fs::metadata(&self.wal) {
            Ok(metadata) => metadata.len(),
            Err(error) if error.kind() == io::ErrorKind::NotFound => 0,
            Err(error) => return Err(error.into()),
        };
        if bytes >= WAL_PRESSURE && !self.checkpoint()? {
            return Err(err(
                "Timeline WAL pressure: checkpoint blocked, writes paused",
            ));
        }
        Ok(())
    }
    pub fn finish_epoch(&mut self, epoch: [u8; 16]) -> Result<()> {
        let pending: u64 = self
            .conn
            .query_row("SELECT count(*) FROM pending_health", [], |r| r.get(0))?;
        if pending != 0 {
            return Err(err("Unconfirmed capture coverage remains pending"));
        }

        if self.conn.execute(
            "UPDATE writer_state SET clean=1 WHERE singleton=1 AND epoch=?1 AND clean=0",
            [&epoch[..]],
        )? != 1
        {
            return Err(err("Timeline epoch not active"));
        }
        Ok(())
    }
    /// One owner, one transaction: per-second input, four tiers, coverage
    /// and durable sequence advance. No dropping input on writer pressure.
    pub fn write(&mut self, batch: &TimelineBatch) -> Result<TimelineCommit> {
        // Country context is optional. Any failure in its transaction may
        // abort SQLite's transaction; retry ordinary measured bytes with the
        // same sequence and batch ID, never retry with a fabricated map.
        match self.write_inner(batch, !batch.countries.is_empty()) {
            Err(_) if !batch.countries.is_empty() => self.write_inner(batch, false),
            result => result,
        }
    }
    fn write_inner(
        &mut self,
        batch: &TimelineBatch,
        include_countries: bool,
    ) -> Result<TimelineCommit> {
        self.check_wal_pressure()?;
        let tx = self
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let writer = read_writer(&tx)?.ok_or_else(|| err("No active timeline epoch"))?;
        if writer.clean || writer.epoch != batch.epoch {
            return Err(err("Timeline epoch mismatch or closed"));
        }
        if writer.sequence == batch.sequence {
            if writer.last_batch.as_deref() != Some(&batch.id[..]) {
                return Err(err("Timeline sequence reused with different ID"));
            }
            tx.commit()?;
            return Ok(TimelineCommit::Duplicate {
                sequence: batch.sequence,
            });
        }
        if writer.sequence.checked_add(1) != Some(batch.sequence) {
            return Err(err("Stale or skipped timeline sequence"));
        }
        let last: i64 = tx.query_row("SELECT last_second FROM timeline_state", [], |r| r.get(0))?;
        if batch.seconds.first().is_some_and(|s| s.at <= last) {
            return Err(err("Finalized timeline second cannot be applied twice"));
        }
        let mut status = [TierStatus::default(); 4];
        for i in 0..4 {
            let tier = i as i64;
            let old: i64 =
                tx.query_row("SELECT floor FROM tier_state WHERE tier=?1", [tier], |r| {
                    r.get(0)
                })?;
            let floor = old.max(align(
                batch
                    .now
                    .saturating_sub(WINDOWS[i].min(self.policy.retention_seconds))
                    .max(0),
                STEPS[i],
            ));
            let age_evicted_rows = prune(&tx, tier, floor)?;
            status[i] = TierStatus {
                resolution: STEPS[i],
                available_from: floor,
                age_evicted_rows,
                ..TierStatus::default()
            };
        }
        if let Some(first) = batch.seconds.first() {
            reserve_pages(&tx, self.policy.database_bytes, first.at, &mut status)?;
        }
        // Intern each distinct key once per batch; fixed-width foreign keys
        // avoid repeating full paths in every graph point.
        tx.execute("DELETE FROM apps WHERE id>1 AND refs=0", [])?;
        let mut app_cache: HashMap<&str, i64> = HashMap::new();
        let mut app_count: u64 = tx.query_row("SELECT COUNT(*) FROM apps", [], |r| r.get(0))?;
        {
            let mut lookup = tx.prepare("SELECT id FROM apps WHERE key=?1")?;
            let mut insert_app = tx.prepare("INSERT INTO apps(key) VALUES(?1)")?;
            let mut usage = tx.prepare(
                "INSERT INTO usage(tier,bucket,app,tx,rx,events,peak_tx,peak_rx)
                VALUES(?1,?2,?3,?4,?5,?6,?4,?5)
                ON CONFLICT(tier,bucket,app) DO UPDATE SET
                tx=tx+excluded.tx,rx=rx+excluded.rx,events=events+excluded.events,
                peak_tx=max(peak_tx,excluded.peak_tx),peak_rx=max(peak_rx,excluded.peak_rx)",
            )?;
            let mut network_usage = tx.prepare(
                "INSERT INTO network_usage(tier,bucket,app,tx,rx,events,peak_tx,peak_rx)
                VALUES(?1,?2,?3,?4,?5,?6,?4,?5)
                ON CONFLICT(tier,bucket,app) DO UPDATE SET
                tx=tx+excluded.tx,rx=rx+excluded.rx,events=events+excluded.events,
                peak_tx=max(peak_tx,excluded.peak_tx),peak_rx=max(peak_rx,excluded.peak_rx)",
            )?;
            let mut network_coverage = tx.prepare(
                "INSERT INTO network_coverage VALUES(?1,?2,1)
                ON CONFLICT(tier,bucket) DO UPDATE SET observed=observed+1",
            )?;
            let mut pending_health = tx.prepare("INSERT INTO pending_health(at) VALUES(?1)")?;
            let mut coverage = tx.prepare("INSERT INTO coverage VALUES(?1,?2,1,?3)
                ON CONFLICT(tier,bucket) DO UPDATE SET observed=observed+1,complete=complete+excluded.complete")?;
            for s in &batch.seconds {
                let buckets: Vec<(i64, i64)> = (0..4)
                    .filter_map(|i| {
                        let b = align(s.at, STEPS[i]);
                        (b >= status[i].available_from).then_some((i as i64, b))
                    })
                    .collect();
                if buckets.is_empty() {
                    return Err(err(
                        "Finalized second is outside all retained history tiers",
                    ));
                }
                if batch.provisional && s.complete {
                    pending_health.execute([s.at])?;
                }
                let mut total = Volume::default();
                for sample in &s.apps {
                    total.add(sample)?;
                    if sample.sent == 0 && sample.received == 0 && sample.events == 0 {
                        continue;
                    }
                    let key = sample.app.as_str();
                    let app = if let Some(id) = app_cache.get(key) {
                        *id
                    } else {
                        let id = match lookup.query_row([key], |r| r.get::<_, i64>(0)).optional()? {
                            Some(id) => id,
                            None => {
                                if app_count >= MAX_IDENTITIES {
                                    return Err(err(
                                        "Timeline application identity capacity reached",
                                    ));
                                }
                                insert_app.execute([key])?;
                                app_count += 1;
                                tx.last_insert_rowid()
                            }
                        };
                        app_cache.insert(key, id);
                        id
                    };
                    for &(tier, bucket) in &buckets {
                        usage.execute(params![
                            tier,
                            bucket,
                            app,
                            checked_int(sample.sent)?,
                            checked_int(sample.received)?,
                            checked_int(sample.events)?
                        ])?;
                    }
                }
                for &(tier, bucket) in &buckets {
                    coverage.execute(params![
                        tier,
                        bucket,
                        i64::from(s.complete && !batch.provisional)
                    ])?;
                    if total.tx != 0 || total.rx != 0 || total.events != 0 {
                        usage.execute(params![
                            tier,
                            bucket,
                            0,
                            checked_int(total.tx)?,
                            checked_int(total.rx)?,
                            checked_int(total.events)?
                        ])?;
                    }
                }
                if let Some(samples) = &s.network_apps {
                    let mut subtotal = Volume::default();
                    for sample in samples {
                        subtotal.add(sample)?;
                        if sample.sent == 0 && sample.received == 0 && sample.events == 0 {
                            continue;
                        }
                        let app = *app_cache.get(sample.app.as_str()).ok_or_else(|| {
                            err("Network scope references absent all-traffic sample")
                        })?;
                        for &(tier, bucket) in &buckets {
                            network_usage.execute(params![
                                tier,
                                bucket,
                                app,
                                checked_int(sample.sent)?,
                                checked_int(sample.received)?,
                                checked_int(sample.events)?
                            ])?;
                        }
                    }
                    // A classified zero second still has scope coverage,
                    // even when no network usage row is needed.
                    for &(tier, bucket) in &buckets {
                        network_coverage.execute(params![tier, bucket])?;
                        if subtotal.tx != 0 || subtotal.rx != 0 || subtotal.events != 0 {
                            network_usage.execute(params![
                                tier,
                                bucket,
                                0,
                                checked_int(subtotal.tx)?,
                                checked_int(subtotal.rx)?,
                                checked_int(subtotal.events)?
                            ])?;
                        }
                    }
                }
            }
        }
        let pending: u64 = tx.query_row("SELECT count(*) FROM pending_health", [], |r| r.get(0))?;
        if pending > health::MAX_PENDING {
            return Err(err("Capture health confirmation window exceeded"));
        }
        for i in 0..4 {
            let tier = i as i64;
            let count: u64 = tx.query_row(
                "SELECT row_count FROM tier_state WHERE tier=?1",
                [tier],
                |r| r.get(0),
            )?;
            // Every network_usage row references an existing usage row, so
            // each scope has the same logical cap; shared physical pressure
            // is handled before writes with one permanent page-byte limit.
            let mut evicted = 0;
            if count > self.policy.row_caps[i] {
                let offset = count - self.policy.row_caps[i] - 1;
                let boundary: i64 = tx.query_row(
                    "SELECT bucket FROM usage WHERE tier=?1 ORDER BY bucket,app LIMIT 1 OFFSET ?2",
                    params![tier, checked_int(offset)?],
                    |r| r.get(0),
                )?;
                let floor = boundary
                    .checked_add(STEPS[i])
                    .ok_or_else(|| err("Timeline cutoff overflow"))?;
                evicted = prune(&tx, tier, floor)?;
                status[i].capacity_evicted_rows += evicted;
                status[i].available_from = floor.max(status[i].available_from);
            }
            status[i].rows = count - evicted;
        }
        if include_countries {
            country::write_batch(&tx, &batch.countries, &app_cache, &status, self.policy)?;
        }
        // Numeric identifiers are internal; remove keys that no retained
        // row references. They can be safely interned again by canonical key.
        tx.execute("DELETE FROM apps WHERE id>1 AND refs=0", [])?;
        if let Some(s) = batch.seconds.last() {
            tx.execute("UPDATE timeline_state SET last_second=?1", [s.at])?;
        }
        health::prune_faults(
            &tx,
            batch
                .now
                .saturating_sub(self.policy.retention_seconds)
                .max(0),
        )?;
        tx.execute(
            "UPDATE writer_state SET sequence=?1,last_batch=?2 WHERE singleton=1",
            params![checked_int(batch.sequence)?, &batch.id[..]],
        )?;
        tx.commit()?;
        Ok(TimelineCommit::Applied {
            sequence: batch.sequence,
            tiers: status,
        })
    }
    /// All retained exact application keys, not merely the traffic top 100.
    /// A bounded lexical page keeps the writer responsive. This is a
    /// read-only catalog, not a claim that a path currently exists.
    pub fn known_apps(&self, after: &str) -> Result<Vec<String>> {
        if after.len() > 1024
            || after.chars().any(char::is_control)
            || (!after.is_empty() && !after.starts_with("app:"))
        {
            return Err(err("Invalid app catalog cursor"));
        }
        let mut query = self.conn.prepare(
            "SELECT key FROM apps WHERE key>?1 AND id>1 AND refs>0 ORDER BY key LIMIT ?2",
        )?;
        Ok(query
            .query_map(params![after, KNOWN_APP_PAGE as i64], |row| row.get(0))?
            .collect::<rusqlite::Result<Vec<String>>>()?)
    }
    /// Persisted tier floors and row counts, including after restart.
    /// No implication that every second after a floor was observed.
    pub fn status(&self) -> Result<[TierStatus; 4]> {
        let mut result = [TierStatus::default(); 4];
        for (i, status) in result.iter_mut().enumerate() {
            let (floor, rows) = self.conn.query_row(
                "SELECT floor,row_count FROM tier_state WHERE tier=?1",
                [i as i64],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            *status = TierStatus {
                resolution: STEPS[i],
                available_from: floor,
                rows,
                ..TierStatus::default()
            };
        }
        Ok(result)
    }
    /// Apply a user-selected total horizon immediately, without modifying
    /// the fixed bucket resolutions. Caller owns persistence of settings;
    /// the durable cutoff itself never moves backwards on restart.
    pub fn retention_seconds(&self) -> i64 {
        self.policy.retention_seconds
    }
    pub fn change_retention(&mut self, seconds: i64, now: i64) -> Result<[TierStatus; 4]> {
        if now < 0 {
            return Err(err("Invalid retention clock"));
        }
        let policy = Policy {
            retention_seconds: seconds,
            ..self.policy
        }
        .validate()?;
        self.check_wal_pressure()?;
        let tx = self
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let mut status = [TierStatus::default(); 4];
        for i in 0..4 {
            let tier = i as i64;
            let old: i64 =
                tx.query_row("SELECT floor FROM tier_state WHERE tier=?1", [tier], |r| {
                    r.get(0)
                })?;
            let floor = old.max(align(
                now.saturating_sub(WINDOWS[i].min(seconds)).max(0),
                STEPS[i],
            ));
            let age_evicted_rows = prune(&tx, tier, floor)?;
            let rows = tx.query_row(
                "SELECT row_count FROM tier_state WHERE tier=?1",
                [tier],
                |r| r.get(0),
            )?;
            status[i] = TierStatus {
                resolution: STEPS[i],
                available_from: floor,
                rows,
                age_evicted_rows,
                capacity_evicted_rows: 0,
            };
        }
        tx.execute("DELETE FROM apps WHERE id>1 AND refs=0", [])?;
        health::prune_faults(&tx, now.saturating_sub(seconds).max(0))?;
        if tx.execute(
            "UPDATE retention_policy SET seconds=?1 WHERE singleton=1",
            [seconds],
        )? != 1
        {
            return Err(err("Missing durable retention setting"));
        }
        tx.commit()?;
        self.policy = policy;
        Ok(status)
    }
    /// Space freed by retention is immediately reusable; incremental vacuum
    /// lets explicit maintenance return bounded chunks to the filesystem.
    /// A blocked WAL checkpoint is reported rather than assumed successful.
    pub fn reclaim_storage(&self, max_pages: u32) -> Result<(u64, bool)> {
        if !(1..=256).contains(&max_pages) {
            return Err(err("Invalid reclamation chunk"));
        }
        self.check_wal_pressure()?;
        self.conn
            .execute_batch(&format!("PRAGMA incremental_vacuum({max_pages});"))?;
        let remaining = self
            .conn
            .query_row("PRAGMA freelist_count", [], |r| r.get(0))?;
        Ok((remaining, self.checkpoint()?))
    }
    /// A compatible source tier covers the complete aligned display range.
    /// Never blend overlapping tiers or distribute coarse bytes over finer
    /// invented points. The caller may request a coarser graph if needed.
    pub fn graph(&self, start: i64, end: i64, step: i64, app: Option<&AppId>) -> Result<Graph> {
        self.graph_scoped(start, end, step, app, false)
    }
    fn source_tier(&self, start: i64, end: i64, step: i64) -> Result<usize> {
        if start < 0
            || end <= start
            || step < 1
            || start % step != 0
            || (end - start) % step != 0
            || (end - start) / step > MAX_GRAPH_POINTS as i64
        {
            return Err(err("Invalid or oversized timeline graph range"));
        }
        let mut source = None;
        for i in (0..4).rev() {
            if step % STEPS[i] != 0 {
                continue;
            }
            let floor: i64 = self.conn.query_row(
                "SELECT floor FROM tier_state WHERE tier=?1",
                [i as i64],
                |r| r.get(0),
            )?;
            if start >= floor {
                source = Some(i);
                break;
            }
        }
        source.ok_or_else(|| err("Requested resolution or range no longer retained"))
    }
    pub fn graph_scoped(
        &self,
        start: i64,
        end: i64,
        step: i64,
        app: Option<&AppId>,
        network: bool,
    ) -> Result<Graph> {
        let i = self.source_tier(start, end, step)?;
        let length = ((end - start) / step) as usize;
        let mut points = (0..length)
            .map(|n| GraphPoint {
                start: start + n as i64 * step,
                ..GraphPoint::default()
            })
            .collect::<Vec<_>>();
        // The original health records are shared by both scopes. When a
        // coarse bucket mixes classified and legacy observations, the
        // confirmed classified count is a conservative lower bound:
        // confirmed(all) - unclassified(all). Exact whenever all observed
        // seconds are classified or all are confirmed. Rollback health
        // faults therefore never leave stale scoped completeness.
        let cov_sql = if network {
            "SELECT (n.bucket-?2)/?4,SUM(n.observed),
               SUM(max(0,c.complete-(c.observed-n.observed)))
             FROM network_coverage n JOIN coverage c USING(tier,bucket)
             WHERE n.tier=?1 AND n.bucket>=?2 AND n.bucket<?3 GROUP BY 1"
        } else {
            "SELECT (bucket-?2)/?4,SUM(observed),SUM(complete) FROM coverage
             WHERE tier=?1 AND bucket>=?2 AND bucket<?3 GROUP BY 1"
        };
        let mut cov = self.conn.prepare(cov_sql)?;
        let rows = cov.query_map(params![i as i64, start, end, step], |r| {
            Ok((
                r.get::<_, usize>(0)?,
                r.get::<_, u64>(1)?,
                r.get::<_, u64>(2)?,
            ))
        })?;
        for row in rows {
            let (n, observed, complete) = row?;
            if n >= length || complete > observed || observed > step as u64 {
                return Err(err("Invalid persisted coverage"));
            }
            points[n].observed_seconds = observed;
            points[n].complete_seconds = complete;
        }
        let id = match app {
            None => Some(0),
            Some(a) => self
                .conn
                .query_row("SELECT id FROM apps WHERE key=?1", [a.as_str()], |r| {
                    r.get::<_, i64>(0)
                })
                .optional()?,
        };
        if let Some(id) = id {
            let table = if network { "network_usage" } else { "usage" };
            let mut usage=self.conn.prepare(&format!("SELECT (bucket-?2)/?4,SUM(tx),SUM(rx),SUM(events),MAX(peak_tx),MAX(peak_rx) FROM {table}
                WHERE tier=?1 AND bucket>=?2 AND bucket<?3 AND app=?5 GROUP BY 1"))?;
            let rows = usage.query_map(params![i as i64, start, end, step, id], |r| {
                Ok((
                    r.get::<_, usize>(0)?,
                    r.get::<_, u64>(1)?,
                    r.get::<_, u64>(2)?,
                    r.get::<_, u64>(3)?,
                    r.get::<_, u64>(4)?,
                    r.get::<_, u64>(5)?,
                ))
            })?;
            for row in rows {
                let (n, sent, received, events, peak_sent, peak_received) = row?;
                if n >= length {
                    return Err(err("Invalid persisted graph bin"));
                }
                points[n].sent = sent;
                points[n].received = received;
                points[n].events = events;
                points[n].peak_sent_per_second = peak_sent;
                points[n].peak_received_per_second = peak_received;
            }
        }
        Ok(Graph {
            step,
            source_resolution: STEPS[i],
            points,
        })
    }
}

#[derive(Debug, Clone)]
pub struct AppTotal {
    pub key: String,
    pub sent: u64,
    pub received: u64,
    pub events: u64,
}
#[derive(Debug, Clone)]
pub struct AppTotals {
    pub source_resolution: i64,
    pub observed: u64,
    pub complete: u64,
    pub total: [u64; 3],
    pub other: [u64; 3],
    pub rows: Vec<AppTotal>,
}
pub const MAX_APP_TOTALS: usize = 100;

impl Timeline {
    /// One exact retained tier; the top named apps and explicit Unknown are
    /// disjoint, with omitted named totals preserved as Other. Bound the
    /// expensive grouping operation so a dashboard cannot stall capture.
    pub fn app_totals(&mut self, start: i64, end: i64, step: i64) -> Result<AppTotals> {
        self.app_totals_scoped(start, end, step, false)
    }
    pub fn app_totals_scoped(
        &mut self,
        start: i64,
        end: i64,
        step: i64,
        network: bool,
    ) -> Result<AppTotals> {
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(250);
        self.conn
            .progress_handler(1000, Some(move || std::time::Instant::now() >= deadline))?;
        let result = (|| {
            let graph = self.graph_scoped(start, end, step, None, network)?;
            let source = STEPS
                .iter()
                .position(|x| *x == graph.source_resolution)
                .ok_or_else(|| err("Invalid rollup tier"))?;
            let mut result = AppTotals {
                source_resolution: graph.source_resolution,
                observed: 0,
                complete: 0,
                total: [0; 3],
                other: [0; 3],
                rows: Vec::new(),
            };
            for p in graph.points {
                result.observed = result
                    .observed
                    .checked_add(p.observed_seconds)
                    .ok_or_else(|| err("Coverage overflow"))?;
                result.complete = result
                    .complete
                    .checked_add(p.complete_seconds)
                    .ok_or_else(|| err("Coverage overflow"))?;
                for (sum, n) in result.total.iter_mut().zip([p.sent, p.received, p.events]) {
                    *sum = sum
                        .checked_add(n)
                        .ok_or_else(|| err("App rollup overflow"))?;
                }
            }
            let table = if network { "network_usage" } else { "usage" };
            let mut query=self.conn.prepare(&format!("SELECT apps.key,SUM(u.tx),SUM(u.rx),SUM(u.events) FROM {table} u JOIN apps ON apps.id=u.app WHERE tier=?1 AND bucket>=?2 AND bucket<?3 AND app>1 GROUP BY app ORDER BY SUM(u.tx)+SUM(u.rx) DESC,apps.key LIMIT ?4"))?;
            let rows = query.query_map(
                params![source as i64, start, end, MAX_APP_TOTALS as i64],
                |r| {
                    Ok(AppTotal {
                        key: r.get(0)?,
                        sent: r.get(1)?,
                        received: r.get(2)?,
                        events: r.get(3)?,
                    })
                },
            )?;
            for row in rows {
                result.rows.push(row?);
            }
            let unknown: (u64,u64,u64)=self.conn.query_row(&format!("SELECT COALESCE(SUM(tx),0),COALESCE(SUM(rx),0),COALESCE(SUM(events),0) FROM {table} WHERE tier=?1 AND bucket>=?2 AND bucket<?3 AND app=1"),params![source as i64,start,end],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?)))?;
            if unknown != (0, 0, 0) {
                result.rows.push(AppTotal {
                    key: "@unknown".into(),
                    sent: unknown.0,
                    received: unknown.1,
                    events: unknown.2,
                });
            }
            result.other = result.total;
            for row in &result.rows {
                for (sum, n) in result
                    .other
                    .iter_mut()
                    .zip([row.sent, row.received, row.events])
                {
                    *sum = sum
                        .checked_sub(n)
                        .ok_or_else(|| err("App totals exceed global total"))?;
                }
            }
            Ok(result)
        })();
        self.conn.progress_handler(0, None::<fn() -> bool>)?;
        result
    }
}

/// Keep slack in the shared physical DB before a bounded ingest batch.
/// SQLite's max_page_count remains the hard limit. Deleting whole older
/// buckets makes pages reusable without expanding the file or rewriting
/// surviving data; cascade keeps both scopes aligned. This is independent
/// of time-based and logical row retention.
fn reserve_pages(
    tx: &Transaction<'_>,
    bytes: u64,
    first: i64,
    status: &mut [TierStatus; 4],
) -> Result<()> {
    let page_size: u64 = tx.query_row("PRAGMA page_size", [], |r| r.get(0))?;
    let cap = bytes / page_size;
    // 16 MiB slack on typical 128 MiB default; larger policies need no
    // larger reserve since input row count and identity key size are fixed.
    let reserve = (cap / 8).min(16 * 1024 * 1024 / page_size).max(16);
    let active = |tx: &Transaction<'_>| -> Result<u64> {
        let pages: u64 = tx.query_row("PRAGMA page_count", [], |r| r.get(0))?;
        let free: u64 = tx.query_row("PRAGMA freelist_count", [], |r| r.get(0))?;
        pages
            .checked_sub(free)
            .ok_or_else(|| err("Invalid SQLite page counters"))
    };
    if active(tx)? <= cap.saturating_sub(reserve) {
        return Ok(());
    }
    let target = cap.saturating_sub(reserve.saturating_add(reserve / 8));
    // Reclaim optional derived detail first, with a separate bounded
    // pass so the established base-history pressure handling is unchanged.
    for _ in 0..64 {
        if active(tx)? <= target {
            return Ok(());
        }
        if !country::relieve_one(tx, first)? {
            break;
        }
    }
    for _ in 0..64 {
        if active(tx)? <= target {
            return Ok(());
        }
        // Prefer the largest occupied tier, deleting up to 16k of its
        // oldest rows. Never advance a floor over the current batch.
        let mut choice: Option<(u64, usize, i64)> = None;
        for (i, step) in STEPS.iter().enumerate() {
            let bound = align(first, *step);
            if bound <= status[i].available_from {
                continue;
            }
            let count: u64 = tx.query_row(
                "SELECT row_count FROM tier_state WHERE tier=?1",
                [i as i64],
                |r| r.get(0),
            )?;
            let boundary: Option<i64> = tx.query_row(
                "SELECT max(bucket) FROM (SELECT bucket FROM usage
                WHERE tier=?1 AND bucket<?2 ORDER BY bucket,app LIMIT ?3)",
                params![i as i64, bound, checked_int((count / 8).clamp(256, 16384))?],
                |r| r.get(0),
            )?;
            let candidate=match boundary {
                Some(b)=>Some((count,i,b)),
                None=>tx.query_row("SELECT max(bucket) FROM (SELECT bucket FROM coverage WHERE tier=?1 AND bucket<?2 ORDER BY bucket LIMIT 1024)",
                    params![i as i64,bound],|r|r.get::<_,Option<i64>>(0))?.map(|b|(0,i,b))
            };
            if let Some(c) = candidate
                && choice.is_none_or(|best| c.0 > best.0)
            {
                choice = Some(c);
            }
        }
        let Some((_, i, bucket)) = choice else {
            break;
        };
        let floor = bucket
            .checked_add(STEPS[i])
            .ok_or_else(|| err("Timeline cutoff overflow"))?;
        status[i].capacity_evicted_rows += prune(tx, i as i64, floor)?;
        status[i].available_from = status[i].available_from.max(floor);
        tx.execute("DELETE FROM apps WHERE id>1 AND refs=0", [])?;
    }
    // A pathological single retained bucket may be impossible to fit. The
    // hard SQLite limit still prevents an unbounded file, and ingest will
    // explicitly fail rather than silently discard current bytes.
    Ok(())
}

fn prune(tx: &Transaction<'_>, tier: i64, floor: i64) -> Result<u64> {
    let deleted = tx.execute(
        "DELETE FROM usage WHERE tier=?1 AND bucket<?2",
        params![tier, floor],
    )?;
    tx.execute(
        "DELETE FROM coverage WHERE tier=?1 AND bucket<?2",
        params![tier, floor],
    )?;
    tx.execute(
        "UPDATE tier_state SET floor=max(floor,?2) WHERE tier=?1",
        params![tier, floor],
    )?;
    Ok(deleted as u64)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};
    static NEXT: AtomicU32 = AtomicU32::new(0);
    struct Scratch(PathBuf);
    impl Scratch {
        fn new() -> Self {
            let dir = std::env::temp_dir().join(format!(
                "fluorite-timeline-test-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir(&dir).unwrap();
            Self(dir)
        }
        fn file(&self) -> PathBuf {
            self.0.join("timeline.sqlite")
        }
    }
    impl Drop for Scratch {
        fn drop(&mut self) {
            for f in [
                "timeline.sqlite",
                "timeline.sqlite-wal",
                "timeline.sqlite-shm",
            ] {
                let _ = std::fs::remove_file(self.0.join(f));
            }
            let _ = std::fs::remove_dir(&self.0);
        }
    }
    fn app(s: &str) -> AppId {
        AppId::verified(s).unwrap()
    }
    fn obs(app: AppId, bytes: u64) -> AppSecond {
        AppSecond {
            app,
            sent: bytes,
            received: bytes,
            events: 1,
        }
    }
    fn sec(at: i64, complete: bool, apps: Vec<AppSecond>) -> Second {
        Second {
            at,
            complete,
            apps,
            network_apps: None,
        }
    }
    fn batch(seq: u64, now: i64, seconds: Vec<Second>) -> TimelineBatch {
        let mut id = [0; 16];
        id[..8].copy_from_slice(&seq.to_le_bytes());
        TimelineBatch::new([1; 16], seq, id, now, seconds).unwrap()
    }
    fn setup(p: &Scratch, policy: Policy) -> Timeline {
        let mut db = Timeline::open(&p.file(), policy).unwrap();
        db.begin_epoch([1; 16], false).unwrap();
        db
    }
    fn total(g: &Graph) -> u64 {
        g.points.iter().map(|p| p.sent).sum()
    }
    fn peak(g: &Graph) -> u64 {
        g.points
            .iter()
            .map(|p| p.peak_sent_per_second)
            .max()
            .unwrap_or(0)
    }
    #[test]
    fn bounded_app_totals_preserve_unknown_and_other() {
        let p = Scratch::new();
        let mut db = setup(&p, Policy::default());
        let mut rows = Vec::new();
        for i in 1..=105 {
            rows.push(obs(app(&format!("app-{i}")), i));
        }
        rows.push(obs(AppId::unknown(), 200));
        db.write(&batch(1, 101, vec![sec(100, true, rows)]))
            .unwrap();
        let totals = db.app_totals(100, 101, 1).unwrap();
        assert_eq!(totals.observed, 1);
        assert_eq!(totals.complete, 1);
        assert_eq!(totals.total, [5765, 5765, 106]);
        assert_eq!(totals.rows.len(), 101);
        assert_eq!(totals.other, [15, 15, 5]);
        assert!(
            totals
                .rows
                .iter()
                .any(|r| r.key == "@unknown" && r.sent == 200)
        );
        assert_eq!(totals.rows.first().unwrap().sent, 105);
        let first = db.known_apps("").unwrap();
        assert_eq!(first.len(), KNOWN_APP_PAGE);
        let second = db.known_apps(first.last().unwrap()).unwrap();
        assert_eq!(second.len(), 41);
        assert!(db.known_apps(second.last().unwrap()).unwrap().is_empty());
        let combined = first.into_iter().chain(second).collect::<Vec<_>>();
        assert_eq!(combined.len(), 105);
        assert!(combined.windows(2).all(|w| w[0] < w[1]));
        assert!(!combined.iter().any(|v| v == "@unknown"));
        assert!(db.known_apps("invalid").is_err());

        assert!(db.app_totals(101, 100, 1).is_err());
        assert_eq!(db.graph(100, 101, 1, None).unwrap().points[0].sent, 5765);
    }

    fn classified(at: i64, complete: bool, a: Vec<AppSecond>, network: Vec<AppSecond>) -> Second {
        Second {
            at,
            complete,
            apps: a,
            network_apps: Some(network),
        }
    }
    #[test]
    fn classified_scope_legacy_zeros_and_independent_directional_peaks() {
        let p = Scratch::new();
        let mut db = setup(&p, Policy::default());
        let a = app("scope-a");
        let b = app("scope-b");
        db.write(&batch(
            1,
            3660,
            vec![
                sec(3600, true, vec![obs(a.clone(), 300)]), // pre-scope unknown, not zero
                classified(
                    3601,
                    true,
                    vec![obs(a.clone(), 120), obs(b.clone(), 100)],
                    vec![obs(a.clone(), 10)],
                ),
                classified(
                    3602,
                    true,
                    vec![obs(a.clone(), 80), obs(b.clone(), 20)],
                    vec![obs(a.clone(), 70), obs(b.clone(), 20)],
                ),
                classified(3603, true, vec![obs(b.clone(), 160)], vec![]), // loopback-only
                classified(3604, true, vec![], vec![]),                    // actual idle
                classified(
                    3606,
                    false,
                    vec![obs(AppId::unknown(), 7)],
                    vec![obs(AppId::unknown(), 7)],
                ),
            ],
        ))
        .unwrap();
        for step in [1, 5, 60, 3600] {
            let all = db.graph(3600, 7200, step, None).unwrap();
            let net = db.graph_scoped(3600, 7200, step, None, true).unwrap();
            assert_eq!((total(&all), peak(&all)), (787, 300));
            // max network second occurs at t=3602, not at all peak; don't
            // subtract independent all/loopback peaks.
            assert_eq!((total(&net), peak(&net)), (107, 90));
            assert_eq!(
                net.points.iter().map(|p| p.observed_seconds).sum::<u64>(),
                5
            );
            assert_eq!(
                net.points.iter().map(|p| p.complete_seconds).sum::<u64>(),
                4
            );
        }
        let points = db.graph_scoped(3600, 3607, 1, None, true).unwrap().points;
        assert_eq!((points[0].sent, points[0].observed_seconds), (0, 0));
        assert_eq!((points[3].sent, points[3].complete_seconds), (0, 1));
        assert_eq!((points[4].sent, points[4].complete_seconds), (0, 1));
        assert_eq!((points[5].sent, points[5].observed_seconds), (0, 0));
        assert_eq!((points[6].sent, points[6].complete_seconds), (7, 0));
        let app_a = db.graph_scoped(3600, 3660, 60, Some(&a), true).unwrap();
        assert_eq!((total(&app_a), peak(&app_a)), (80, 70));
        let apps = db.app_totals_scoped(3600, 3660, 60, true).unwrap();
        assert_eq!(apps.total, [107, 107, 4]);
        assert_eq!(apps.other, [0, 0, 0]);
        assert_eq!(apps.observed, 5);
        assert!(apps.rows.iter().any(|r| r.key == "@unknown" && r.sent == 7));
        db.finish_epoch([1; 16]).unwrap();
        drop(db);
        let db = Timeline::open(&p.file(), Policy::default()).unwrap();
        assert_eq!(
            total(&db.graph_scoped(3600, 3660, 60, None, true).unwrap()),
            107
        );
        assert_eq!(total(&db.graph(3600, 3660, 60, None).unwrap()), 787);
    }
    #[test]
    fn v4_extension_reopen_and_legacy_sql_are_compatible() {
        let p = Scratch::new();
        let mut db = setup(&p, Policy::default());
        db.write(&batch(
            1,
            3601,
            vec![sec(3600, true, vec![obs(app("legacy"), 50)])],
        ))
        .unwrap();
        db.finish_epoch([1; 16]).unwrap();
        // Recreate exact pre-extension schema in the synthetic test only.
        db.conn
            .execute_batch("DROP TABLE network_usage;DROP TABLE network_coverage;")
            .unwrap();
        drop(db);
        let mut db = Timeline::open(&p.file(), Policy::default()).unwrap();
        assert_eq!(
            db.conn
                .query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))
                .unwrap(),
            4
        );
        assert_eq!(total(&db.graph(3600, 3601, 1, None).unwrap()), 50);
        assert_eq!(
            db.graph_scoped(3600, 3601, 1, None, true).unwrap().points[0].observed_seconds,
            0
        );
        db.begin_epoch([1; 16], false).unwrap();
        let a = app("legacy");
        db.write(&batch(
            2,
            3602,
            vec![classified(
                3601,
                true,
                vec![obs(a.clone(), 30)],
                vec![obs(a, 10)],
            )],
        ))
        .unwrap();
        db.finish_epoch([1; 16]).unwrap();
        drop(db);

        // Simulate rollback with the original v4 INSERT/UPSERT shape and
        // PRAGMA settings. No network side data is synthesized. Old readers
        // continue to see all usage and old prunes cascade safely.
        let old = Connection::open(p.file()).unwrap();
        old.execute_batch("PRAGMA trusted_schema=OFF;PRAGMA foreign_keys=ON;
            BEGIN IMMEDIATE;
            INSERT INTO coverage VALUES(0,3602,1,1);
            INSERT INTO coverage VALUES(1,3600,1,1) ON CONFLICT(tier,bucket) DO UPDATE SET observed=observed+1,complete=complete+excluded.complete;
            INSERT INTO usage VALUES(0,3602,0,25,25,1,25,25);
            INSERT INTO usage VALUES(1,3600,0,25,25,1,25,25) ON CONFLICT(tier,bucket,app) DO UPDATE SET tx=tx+excluded.tx,rx=rx+excluded.rx,events=events+excluded.events,peak_tx=max(peak_tx,excluded.peak_tx),peak_rx=max(peak_rx,excluded.peak_rx);
            UPDATE timeline_state SET last_second=3602;
            DELETE FROM usage WHERE tier=0 AND bucket<3602;
            DELETE FROM coverage WHERE tier=0 AND bucket<3602;
            UPDATE tier_state SET floor=max(floor,3602) WHERE tier=0;
            COMMIT;").unwrap();
        assert_eq!(
            old.query_row(
                "SELECT sum(tx) FROM usage WHERE tier=1 AND app=0",
                [],
                |r| r.get::<_, u64>(0)
            )
            .unwrap(),
            105
        );
        drop(old);
        let db = Timeline::open(&p.file(), Policy::default()).unwrap();
        let g = db.graph_scoped(3600, 3605, 5, None, true).unwrap();
        assert_eq!(
            (
                total(&g),
                g.points[0].observed_seconds,
                g.points[0].complete_seconds
            ),
            (10, 1, 1)
        );
        assert!(db.graph_scoped(3601, 3603, 1, None, true).is_err());
        let g = db.graph_scoped(3602, 3603, 1, None, true).unwrap();
        assert_eq!(g.points[0].observed_seconds, 0);
        assert_eq!(
            db.conn
                .query_row("SELECT count(*) FROM pragma_foreign_key_check", [], |r| r
                    .get::<_, u64>(
                    0
                ))
                .unwrap(),
            0
        );
    }
    #[test]
    fn classified_health_confirmation_gap_and_scope_subset_validation() {
        use health::{Gap, Reason};
        let p = Scratch::new();
        let mut db = setup(&p, Policy::default());
        let a = app("scoped-health");
        let bad = classified(3600, true, vec![obs(a.clone(), 2)], vec![obs(a.clone(), 3)]);
        assert!(TimelineBatch::new([1; 16], 1, [9; 16], 3601, vec![bad]).is_err());
        let b = batch(
            1,
            3603,
            vec![
                sec(3600, true, vec![]),
                classified(
                    3601,
                    true,
                    vec![obs(a.clone(), 75)],
                    vec![obs(a.clone(), 20)],
                ),
                classified(3602, true, vec![], vec![]),
            ],
        )
        .provisional();
        db.write(&b).unwrap();
        let g = db.graph_scoped(3600, 3605, 5, None, true).unwrap();
        assert_eq!(
            (g.points[0].observed_seconds, g.points[0].complete_seconds),
            (2, 0)
        );
        db.confirm_health([1; 16], 3603).unwrap();
        assert_eq!(
            db.graph_scoped(3600, 3605, 5, None, true).unwrap().points[0].complete_seconds,
            2
        );
        db.record_gap(
            [1; 16],
            Gap {
                token: [3; 16],
                reason: Reason::LateEvent,
                start: 3601,
                end: 3602,
                dropped_events: 1,
                dropped_sent: 1,
                dropped_received: 0,
            },
        )
        .unwrap();
        let g = db.graph_scoped(3600, 3605, 5, None, true).unwrap();
        assert_eq!((total(&g), g.points[0].complete_seconds), (20, 1));
        let g = db.graph_scoped(3600, 3603, 1, None, true).unwrap();
        assert_eq!((g.points[1].sent, g.points[1].complete_seconds), (20, 0));
    }
    #[test]
    fn scoped_rows_follow_age_capacity_and_legacy_parent_prunes() {
        let p = Scratch::new();
        let policy = Policy {
            row_caps: [3, 100, 100, 100],
            ..Policy::default()
        };
        let mut db = setup(&p, policy);
        let a = app("a");
        let b = app("b");
        db.write(&batch(
            1,
            3602,
            vec![
                classified(3600, true, vec![obs(a.clone(), 20)], vec![obs(a, 10)]),
                classified(3601, true, vec![obs(b.clone(), 30)], vec![obs(b, 5)]),
            ],
        ))
        .unwrap();
        assert!(db.graph_scoped(3600, 3602, 1, None, true).is_err());
        assert_eq!(
            total(&db.graph_scoped(3601, 3602, 1, None, true).unwrap()),
            5
        );
        assert_eq!(
            total(&db.graph_scoped(3600, 3605, 5, None, true).unwrap()),
            15
        );
        db.change_retention(3600, 10800).unwrap();
        let count = db
            .conn
            .query_row("SELECT count(*) FROM network_usage", [], |r| {
                r.get::<_, u64>(0)
            })
            .unwrap();
        assert_eq!(count, 0);
        assert_eq!(
            db.conn
                .query_row("SELECT count(*) FROM network_coverage", [], |r| r
                    .get::<_, u64>(0))
                .unwrap(),
            0
        );
        assert_eq!(
            db.conn
                .query_row("SELECT count(*) FROM pragma_foreign_key_check", [], |r| r
                    .get::<_, u64>(
                    0
                ))
                .unwrap(),
            0
        );
    }
    #[test]
    fn shared_page_pressure_reclaims_old_scoped_and_all_rows_without_stalling() {
        let p = Scratch::new();
        let policy = Policy {
            database_bytes: 2 * 1024 * 1024,
            ..Policy::default()
        };
        let mut db = setup(&p, policy);
        let keys = (0..24)
            .map(|i| app(&format!("synthetic-{i:03}")))
            .collect::<Vec<_>>();
        let mut pruned = 0;
        for seq in 1..=120 {
            let at = 3600 + (seq as i64 - 1) * 40;
            let seconds = (at..at + 40)
                .map(|at| {
                    let samples = keys.iter().map(|a| obs(a.clone(), 1)).collect::<Vec<_>>();
                    classified(at, true, samples.clone(), samples)
                })
                .collect::<Vec<_>>();
            let TimelineCommit::Applied { tiers, .. } =
                db.write(&batch(seq, at + 40, seconds)).unwrap()
            else {
                panic!("unexpected receipt")
            };
            pruned += tiers.iter().map(|t| t.capacity_evicted_rows).sum::<u64>();
            let all = db.graph(at + 39, at + 40, 1, None).unwrap();
            let net = db.graph_scoped(at + 39, at + 40, 1, None, true).unwrap();
            assert_eq!((total(&all), total(&net)), (24, 24));
        }
        assert!(pruned > 0);
        assert!(db.checkpoint().unwrap());
        assert!(std::fs::metadata(p.file()).unwrap().len() <= policy.database_bytes);
        assert_eq!(
            db.conn
                .query_row("SELECT count(*) FROM pragma_foreign_key_check", [], |r| r
                    .get::<_, u64>(
                    0
                ))
                .unwrap(),
            0
        );
    }
    #[test]
    fn exact_zoom_totals_peaks_and_missing_vs_zero() {
        let p = Scratch::new();
        let mut db = setup(&p, Policy::default());
        let a = app("a");
        let b = app("b");
        let input = vec![
            sec(3600, true, vec![obs(a.clone(), 10), obs(b.clone(), 20)]),
            sec(3601, true, vec![obs(a.clone(), 40), obs(b.clone(), 1)]),
            sec(3602, true, vec![]),
            sec(3603, false, vec![obs(AppId::unknown(), 13)]),
            sec(3605, true, vec![obs(b, 8)]),
        ];
        db.write(&batch(1, 3660, input)).unwrap();
        let live = db.graph(3600, 3610, 1, None).unwrap();
        assert_eq!(live.source_resolution, 1);
        assert_eq!(live.points[0].sent, 30);
        assert_eq!(live.points[1].sent, 41);
        assert_eq!(
            (live.points[2].sent, live.points[2].complete_seconds),
            (0, 1)
        );
        assert_eq!(
            (
                live.points[3].sent,
                live.points[3].observed_seconds,
                live.points[3].complete_seconds
            ),
            (13, 1, 0)
        );
        assert_eq!(
            (live.points[4].sent, live.points[4].observed_seconds),
            (0, 0)
        );
        let graphs = [
            db.graph(3600, 7200, 5, None).unwrap(),
            db.graph(3600, 7200, 60, None).unwrap(),
            db.graph(3600, 7200, 3600, None).unwrap(),
        ];
        for graph in &graphs {
            assert_eq!(total(graph), 92);
            assert_eq!(
                peak(graph),
                41,
                "all-app peak is the greatest simultaneous one-second total, not the sum of individual peaks"
            );
            assert_eq!(
                graph.points.iter().map(|p| p.observed_seconds).sum::<u64>(),
                5
            );
            assert_eq!(
                graph.points.iter().map(|p| p.complete_seconds).sum::<u64>(),
                4
            );
        }
        assert_eq!(graphs.map(|g| g.source_resolution), [5, 60, 3600]);
        let per_app = db.graph(3600, 3660, 60, Some(&a)).unwrap();
        assert_eq!((total(&per_app), peak(&per_app)), (50, 40));
        assert_eq!(
            total(&db.graph(3600, 3660, 60, Some(&AppId::unknown())).unwrap()),
            13
        );
        let unknown = db.graph(3600, 3660, 60, Some(&app("never seen"))).unwrap();
        assert_eq!(unknown.points[0].sent, 0);
        assert_eq!(unknown.points[0].complete_seconds, 4);
    }
    #[test]
    fn capacity_removes_whole_fine_bucket_but_coarse_totals_survive_restart() {
        let p = Scratch::new();
        let policy = Policy {
            row_caps: [3, 100, 100, 100],
            ..Policy::default()
        };
        let mut db = setup(&p, policy);
        let outcome = db
            .write(&batch(
                1,
                3610,
                vec![
                    sec(3600, true, vec![obs(app("a"), 10)]),
                    sec(3601, true, vec![obs(app("b"), 20)]),
                ],
            ))
            .unwrap();
        let TimelineCommit::Applied { tiers, .. } = outcome else {
            panic!("not applied")
        };
        assert_eq!(tiers[0].rows, 2);
        assert_eq!(tiers[0].capacity_evicted_rows, 2);
        assert_eq!(tiers[0].available_from, 3601);
        assert!(db.graph(3600, 3605, 1, None).is_err());
        assert_eq!(total(&db.graph(3600, 3605, 5, None).unwrap()), 30);
        db.finish_epoch([1; 16]).unwrap();
        assert!(db.checkpoint().unwrap());
        drop(db);
        let db = Timeline::open(&p.file(), policy).unwrap();
        assert!(db.graph(3600, 3605, 1, None).is_err());
        assert_eq!(total(&db.graph(3600, 3605, 5, None).unwrap()), 30);
        assert_eq!(total(&db.graph(3601, 3602, 1, None).unwrap()), 20);
        assert_eq!(db.status().unwrap()[0].available_from, 3601);
    }

    #[test]
    fn external_retention_settings_compare_and_set_survives_worker_restart() {
        let p = Scratch::new();
        let (worker, _) =
            worker::Worker::start(p.file(), Policy::default(), [1; 16], false).unwrap();
        let setting = worker.settings().unwrap();
        assert_eq!(setting.retention().unwrap(), YEAR);
        assert!(setting.set_retention(3600, 86400).is_err());
        assert!(setting.set_retention(YEAR, 3599).is_err());
        assert_eq!(setting.set_retention(YEAR, 7 * 86400).unwrap(), 7 * 86400);
        assert!(worker.shutdown().unwrap().clean);
        let (worker, _) =
            worker::Worker::start(p.file(), Policy::default(), [2; 16], false).unwrap();
        assert_eq!(worker.settings().unwrap().retention().unwrap(), 7 * 86400);
        assert!(worker.shutdown().unwrap().clean);
    }

    #[test]
    fn retention_preference_is_durable_and_v3_migration_is_explicit() {
        let p = Scratch::new();
        let mut db = setup(&p, Policy::default());
        db.change_retention(7 * 86400, 10 * 86400).unwrap();
        assert_eq!(db.retention_seconds(), 7 * 86400);
        drop(db);
        let mut db = Timeline::open(&p.file(), Policy::default()).unwrap();
        assert_eq!(db.retention_seconds(), 7 * 86400);
        assert!(db.change_retention(3599, 10 * 86400).is_err());
        assert_eq!(db.retention_seconds(), 7 * 86400);
        db.change_retention(YEAR, 10 * 86400).unwrap();
        drop(db);
        let db = Timeline::open(&p.file(), Policy::default()).unwrap();
        assert_eq!(db.retention_seconds(), YEAR);
        drop(db);
        // Recreate the exact predecessor schema (the only v4 addition is the
        // singleton retention table); migration must preserve other tables.
        let c = Connection::open(p.file()).unwrap();
        c.execute_batch("DROP TABLE retention_policy; PRAGMA user_version=3;")
            .unwrap();
        drop(c);
        let db = Timeline::open(
            &p.file(),
            Policy {
                retention_seconds: 30 * 86400,
                ..Policy::default()
            },
        )
        .unwrap();
        assert_eq!(db.retention_seconds(), 30 * 86400);
        assert_eq!(db.last_second().unwrap(), -1);
        drop(db);
        let db = Timeline::open(&p.file(), Policy::default()).unwrap();
        assert_eq!(db.retention_seconds(), 30 * 86400);
    }

    #[test]
    fn fixed_tier_ages_and_user_retention_do_not_resurrect_history() {
        let p = Scratch::new();
        let old = 3600;
        let recent = old + 31 * 86400;
        let mut db = setup(&p, Policy::default());
        db.write(&batch(
            1,
            old + 1,
            vec![sec(old, true, vec![obs(app("a"), 5)])],
        ))
        .unwrap();
        db.write(&batch(
            2,
            recent + 1,
            vec![sec(recent, true, vec![obs(app("a"), 9)])],
        ))
        .unwrap();
        assert!(db.graph(old, old + 60, 60, None).is_err());
        assert_eq!(total(&db.graph(old, old + 3600, 3600, None).unwrap()), 5);
        assert_eq!(total(&db.graph(recent, recent + 5, 1, None).unwrap()), 9);
        db.finish_epoch([1; 16]).unwrap();
        drop(db);
        let mut db = setup(&p, Policy::default());
        db.change_retention(7 * 86400, recent + 60).unwrap();
        db.write(&batch(3, recent + 60, vec![])).unwrap();
        assert!(db.graph(old, old + 3600, 3600, None).is_err());
        assert_eq!(total(&db.graph(recent, recent + 60, 60, None).unwrap()), 9);
        db.finish_epoch([1; 16]).unwrap();
        drop(db);
        let db = Timeline::open(&p.file(), Policy::default()).unwrap();
        assert!(db.graph(old, old + 3600, 3600, None).is_err());
        assert_eq!(
            total(&db.graph(recent, recent + 3600, 3600, None).unwrap()),
            9
        );
    }
    #[test]
    fn duplicate_sequence_and_overlapping_second_cannot_double_count() {
        let p = Scratch::new();
        let mut db = setup(&p, Policy::default());
        let a = batch(1, 4000, vec![sec(3600, true, vec![obs(app("a"), 22)])]);
        db.write(&a).unwrap();
        assert!(matches!(
            db.write(&a).unwrap(),
            TimelineCommit::Duplicate { sequence: 1 }
        ));
        assert!(
            db.write(&batch(
                3,
                4001,
                vec![sec(3601, true, vec![obs(app("a"), 1)])]
            ))
            .is_err()
        );
        assert!(
            db.write(&batch(
                2,
                4001,
                vec![sec(3600, true, vec![obs(app("a"), 1)])]
            ))
            .is_err()
        );
        db.write(&batch(
            2,
            4001,
            vec![sec(3601, true, vec![obs(app("a"), 3)])],
        ))
        .unwrap();
        assert_eq!(total(&db.graph(3600, 3660, 60, None).unwrap()), 25);
    }
    #[test]
    fn coarse_integer_overflow_rolls_back_all_tiers_and_sequence() {
        let p = Scratch::new();
        let mut db = setup(&p, Policy::default());
        db.write(&batch(
            1,
            3601,
            vec![sec(3600, true, vec![obs(app("a"), i64::MAX as u64)])],
        ))
        .unwrap();
        assert!(
            db.write(&batch(
                2,
                3602,
                vec![sec(3601, true, vec![obs(app("a"), 1)])]
            ))
            .is_err()
        );
        let graph = db.graph(3600, 3602, 1, None).unwrap();
        assert_eq!(graph.points[1].observed_seconds, 0);
        db.write(&batch(2, 3602, vec![sec(3601, true, vec![])]))
            .unwrap();
        assert_eq!(
            db.graph(3600, 3602, 1, None).unwrap().points[1].complete_seconds,
            1
        );
        assert_eq!(
            total(&db.graph(3600, 3660, 60, None).unwrap()),
            i64::MAX as u64
        );
    }
    #[test]
    fn guards_unrelated_and_prototype_databases() {
        let p = Scratch::new();
        let store = crate::Store::open(&p.file(), crate::Config::default()).unwrap();
        drop(store);
        assert!(Timeline::open(&p.file(), Policy::default()).is_err());
        let p2 = Scratch::new();
        let c = Connection::open(p2.file()).unwrap();
        c.execute("CREATE TABLE unrelated(a INTEGER)", []).unwrap();
        drop(c);
        assert!(Timeline::open(&p2.file(), Policy::default()).is_err());
    }
    #[test]
    fn malformed_samples_and_unaligned_graphs_are_rejected() {
        let p = Scratch::new();
        let db = setup(&p, Policy::default());
        let a = app("a");
        assert!(
            TimelineBatch::new(
                [1; 16],
                1,
                [2; 16],
                3601,
                vec![sec(3600, true, vec![obs(a.clone(), 1), obs(a, 2)])]
            )
            .is_err()
        );
        assert!(
            TimelineBatch::new([1; 16], 1, [2; 16], 3600, vec![sec(3600, true, vec![])]).is_err()
        );
        assert!(db.graph(3601, 3661, 60, None).is_err());
        assert!(db.graph(0, 4097, 1, None).is_err());
    }
    #[test]
    fn worker_drains_accepted_batches_and_queries_consistent_snapshot() {
        use super::worker::{QueueError, Worker};
        let p = Scratch::new();
        let (w, start) = Worker::start(p.file(), Policy::default(), [1; 16], false).unwrap();
        assert_eq!(start.last_sequence, 0);
        let mut receipts = Vec::new();
        for i in 0..3 {
            let b = batch(
                i + 1,
                3610,
                vec![sec(3600 + i as i64, true, vec![obs(app("a"), 10)])],
            );
            match w.try_write(b) {
                Ok(rx) => receipts.push(rx),
                Err(QueueError::Full(_) | QueueError::Closed(_)) => panic!("test queue failed"),
            }
        }
        assert_eq!(total(&w.graph(3600, 3605, 5, None).unwrap()), 30);
        for rx in receipts {
            assert!(rx.recv().unwrap().outcome.is_ok());
        }
        let done = w.shutdown().unwrap();
        assert!(done.clean && done.checkpoint_complete);
        let db = Timeline::open(&p.file(), Policy::default()).unwrap();
        assert_eq!(total(&db.graph(3600, 3660, 60, None).unwrap()), 30);
    }
    #[test]
    fn change_retention_reclaims_pages_and_orphaned_identity_keys() {
        let p = Scratch::new();
        let mut db = setup(&p, Policy::default());
        let old = 3600;
        for seq in 1..=5 {
            let mut samples = Vec::new();
            for second in 0..10 {
                let entries = (0..100)
                    .map(|n| obs(app(&format!("old-{seq}-{second}-{n}")), 100))
                    .collect();
                samples.push(sec(old + (seq as i64 - 1) * 10 + second, true, entries));
            }
            db.write(&batch(seq, old + 100, samples)).unwrap();
        }
        assert!(db.checkpoint().unwrap());
        let before = std::fs::metadata(p.file()).unwrap().len();
        let recent = old + 32 * 86400;
        db.write(&batch(
            6,
            recent + 1,
            vec![sec(recent, true, vec![obs(app("recent"), 19)])],
        ))
        .unwrap();
        let st = db.change_retention(3600, recent + 1).unwrap();
        assert!(st[3].age_evicted_rows > 0);
        assert!(db.graph(old, old + 3600, 3600, None).is_err());
        assert_eq!(
            db.conn
                .query_row("SELECT count(*) FROM apps", [], |r| r.get::<_, u64>(0))
                .unwrap(),
            3
        );
        assert_eq!(
            total(&db.graph(recent, recent + 3600, 3600, None).unwrap()),
            19
        );
        let mut left = u64::MAX;
        for _ in 0..256 {
            let (next, done) = db.reclaim_storage(256).unwrap();
            assert!(done);
            left = next;
            if left == 0 {
                break;
            }
        }
        assert_eq!(left, 0, "incremental vacuum returns reusable pages");
        let after = std::fs::metadata(p.file()).unwrap().len();
        assert!(
            after < before,
            "history file should physically shrink on bounded reclamation"
        );
        db.change_retention(YEAR, recent + 2).unwrap();
        assert!(db.graph(old, old + 3600, 3600, None).is_err());
    }
    #[test]
    fn writer_reports_wal_pressure_and_retries_same_batch_after_reader_releases() {
        let p = Scratch::new();
        let mut db = setup(&p, Policy::default());
        assert!(db.checkpoint().unwrap());
        let reader =
            Connection::open_with_flags(p.file(), OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
        reader.execute_batch("BEGIN").unwrap();
        assert_eq!(
            reader
                .query_row("SELECT COUNT(*) FROM usage", [], |r| r.get::<_, u64>(0))
                .unwrap(),
            0
        );
        let keys = (0..20)
            .map(|n| app(&format!("synthetic-{n}")))
            .collect::<Vec<_>>();
        let mut rejected = None;
        for seq in 1..=100 {
            let at = 3600 + (seq as i64 - 1) * 100;
            let samples = (at..at + 100)
                .map(|t| sec(t, true, keys.iter().map(|a| obs(a.clone(), 1)).collect()))
                .collect();
            let b = batch(seq, at + 100, samples);
            match db.write(&b) {
                Ok(TimelineCommit::Applied { .. }) => {}
                Ok(_) => panic!("unexpected duplicate"),
                Err(e) => {
                    assert!(
                        e.to_string().contains("WAL pressure"),
                        "unexpected error: {e}"
                    );
                    rejected = Some(b);
                    break;
                }
            }
        }
        let b = rejected.expect("held reader should cause visible WAL pressure");
        let last = read_writer(&db.conn).unwrap().unwrap().sequence;
        assert_eq!(last + 1, b.sequence());
        reader.execute_batch("ROLLBACK").unwrap();
        drop(reader);
        assert!(matches!(
            db.write(&b).unwrap(),
            TimelineCommit::Applied { .. }
        ));
        assert!(db.checkpoint().unwrap());
        assert_eq!(std::fs::metadata(&db.wal).map_or(0, |m| m.len()), 0);
    }
    #[test]
    fn row_counter_matches_table_after_pruning() {
        let p = Scratch::new();
        let mut db = setup(
            &p,
            Policy {
                row_caps: [10, 10, 10, 10],
                ..Policy::default()
            },
        );
        for i in 0..15 {
            db.write(&batch(
                i + 1,
                3601 + i as i64 * 3600,
                vec![sec(3600 + i as i64 * 3600, true, vec![obs(app("a"), 1)])],
            ))
            .unwrap();
        }
        for i in 0..4 {
            let n: u64 = db
                .conn
                .query_row("SELECT row_count FROM tier_state WHERE tier=?1", [i], |r| {
                    r.get(0)
                })
                .unwrap();
            let actual: u64 = db
                .conn
                .query_row("SELECT COUNT(*) FROM usage WHERE tier=?1", [i], |r| {
                    r.get(0)
                })
                .unwrap();
            assert_eq!(n, actual);
        }
    }
}
