//! Bounded local history foundation. This library accepts already-verified
//! application identifiers or Unknown; it deliberately cannot resolve a PID.
//! No live capture is written here until process identity has been qualified.
pub mod timeline;
pub mod worker;

use rusqlite::{Connection, OpenFlags, Transaction, params};
use std::{io, path::Path, time::Duration};

pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

const MAX_BATCH: usize = 2048;
const MAX_PAGE: usize = 512;
const MAX_APP: usize = 1024;
const UNKNOWN: &str = "@unknown";
const BUCKET_SECONDS: i64 = 60;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AppId(String);
impl AppId {
    pub fn unknown() -> Self {
        Self(UNKNOWN.to_owned())
    }
    /// The caller must independently corroborate this stable application key.
    /// This is not a substitute for process lifetime or path verification.
    pub fn verified(canonical_id: &str) -> Result<Self> {
        if canonical_id.is_empty()
            || canonical_id.len() > MAX_APP - 4
            || canonical_id.chars().any(char::is_control)
        {
            return Err(io::Error::other("Invalid verified application key").into());
        }
        Ok(Self(format!("app:{canonical_id}")))
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Config {
    pub retention_seconds: i64,
    pub max_rows: u32,
    pub max_database_bytes: u64,
}
impl Default for Config {
    fn default() -> Self {
        Self {
            retention_seconds: 7 * 86400,
            max_rows: 250_000,
            max_database_bytes: 128 * 1024 * 1024,
        }
    }
}
impl Config {
    fn validate(self) -> Result<Self> {
        if !(BUCKET_SECONDS..=366 * 86400).contains(&self.retention_seconds)
            || !(1..=2_000_000).contains(&self.max_rows)
            || !(1024 * 1024..=1024 * 1024 * 1024).contains(&self.max_database_bytes)
        {
            return Err(io::Error::other("History limits outside supported range").into());
        }
        Ok(self)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Row {
    pub minute: i64,
    pub app: AppId,
    pub sent: u64,
    pub received: u64,
    pub events: u64,
}
fn checked_int(value: u64) -> Result<i64> {
    Ok(i64::try_from(value)?)
}
fn validate_row(row: &Row, now: i64) -> Result<()> {
    if row.minute < 0
        || row.minute % BUCKET_SECONDS != 0
        || row.minute > now - now % BUCKET_SECONDS
        || row.app.0.len() > MAX_APP
        || !(row.app.0 == UNKNOWN || row.app.0.starts_with("app:"))
    {
        return Err(io::Error::other("Invalid history row minute or app key").into());
    }
    checked_int(row.sent)?;
    checked_int(row.received)?;
    checked_int(row.events)?;
    Ok(())
}
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Pruned {
    pub rows: u64,
    pub sent: u64,
    pub received: u64,
    pub events: u64,
}
impl Pruned {
    fn include(&mut self, row: &Row) -> Result<()> {
        self.rows = self
            .rows
            .checked_add(1)
            .ok_or_else(|| io::Error::other("Row count overflow"))?;
        self.sent = self
            .sent
            .checked_add(row.sent)
            .ok_or_else(|| io::Error::other("Sent count overflow"))?;
        self.received = self
            .received
            .checked_add(row.received)
            .ok_or_else(|| io::Error::other("Received count overflow"))?;
        self.events = self
            .events
            .checked_add(row.events)
            .ok_or_else(|| io::Error::other("Event count overflow"))?;
        Ok(())
    }
}
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PruneReport {
    pub age: Pruned,
    pub capacity: Pruned,
    pub late_age: Pruned,
    pub late_capacity: Pruned,
    /// Oldest minute that can still accept data. Never goes backward after
    /// expiration, even if the system clock or configured retention changes.
    pub retention_floor: i64,
    /// When this is set, history at or before this whole bucket has been
    /// removed by the row cap. Persisted in metadata for future UI queries.
    pub capacity_through: Option<i64>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Cursor {
    pub minute: i64,
    pub app: AppId,
}
pub struct Page {
    pub rows: Vec<Row>,
    pub next: Option<Cursor>,
}

pub struct Store {
    conn: Connection,
    config: Config,
}
impl Store {
    pub fn open(path: &Path, config: Config) -> Result<Self> {
        let config = config.validate()?;
        let conn = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_CREATE
                | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        conn.busy_timeout(Duration::from_secs(2))?;
        // Refuse an existing unrelated SQLite database before mutating its
        // journal mode or schema. New empty databases have both values zero.
        const APP_ID: i64 = 0x464c554f; // FLUO
        let version: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        let app_id: i64 = conn.query_row("PRAGMA application_id", [], |r| r.get(0))?;
        if version == 0 && app_id == 0 {
            let objects: i64 = conn.query_row(
                "SELECT count(*) FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%'",
                [],
                |r| r.get(0),
            )?;
            if objects != 0 {
                return Err(io::Error::other("Not an empty fluorite history database").into());
            }
        } else if version != 1 || app_id != APP_ID {
            return Err(io::Error::other("Unsupported or unrelated history database").into());
        }
        // Keep SQLite's internal cache small and force disk-based temp work.
        // WAL checkpointing keeps ordinary WAL growth down; concurrent readers
        // can defer checkpointing, so file size is separately measured.
        conn.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA foreign_keys=ON; PRAGMA cache_size=-2048; PRAGMA mmap_size=0; PRAGMA temp_store=FILE; PRAGMA synchronous=FULL;")?;
        let mode: String = conn.query_row("PRAGMA journal_mode=WAL", [], |r| r.get(0))?;
        if !mode.eq_ignore_ascii_case("wal") {
            return Err(io::Error::other("WAL unavailable for history store").into());
        }
        conn.execute_batch("PRAGMA wal_autocheckpoint=256; PRAGMA journal_size_limit=1048576;")?;
        let page_size: u64 = conn.query_row("PRAGMA page_size", [], |r| r.get(0))?;
        let page_count: u64 = conn.query_row("PRAGMA page_count", [], |r| r.get(0))?;
        let max_pages = config.max_database_bytes / page_size;
        if max_pages < page_count {
            return Err(
                io::Error::other("Existing history exceeds configured database limit").into(),
            );
        }
        let effective: u64 =
            conn.query_row(&format!("PRAGMA max_page_count={max_pages}"), [], |r| {
                r.get(0)
            })?;
        if effective != max_pages {
            return Err(io::Error::other("Could not enforce database page cap").into());
        }

        match version {
            0 => {
                conn.execute_batch(
                    "BEGIN IMMEDIATE;
                    CREATE TABLE minute_usage(
                      minute INTEGER NOT NULL CHECK(minute>=0 AND minute%60=0),
                      app TEXT NOT NULL CHECK(length(app)>0 AND length(app)<=1024),
                      tx INTEGER NOT NULL CHECK(tx>=0),
                      rx INTEGER NOT NULL CHECK(rx>=0),
                      event_count INTEGER NOT NULL CHECK(event_count>=0),
                      PRIMARY KEY(minute,app)
                    ) STRICT, WITHOUT ROWID;
                    CREATE TABLE metadata(key TEXT PRIMARY KEY, value INTEGER NOT NULL) STRICT, WITHOUT ROWID;
                    CREATE TABLE writer_state(singleton INTEGER PRIMARY KEY CHECK(singleton=1), epoch BLOB NOT NULL CHECK(length(epoch)=16), sequence INTEGER NOT NULL CHECK(sequence>=0), last_batch BLOB CHECK(last_batch IS NULL OR length(last_batch)=16), clean INTEGER NOT NULL CHECK(clean IN(0,1))) STRICT;
                    PRAGMA application_id=1179407695;
                    PRAGMA user_version=1;
                    COMMIT;"
                )?;
            }
            1 => {}
            _ => return Err(io::Error::other("Unsupported history schema version").into()),
        }
        Ok(Self { conn, config })
    }

    /// One bounded transaction. Retention deletes whole expired buckets;
    /// capacity pruning deletes whole oldest buckets, never a partial graph
    /// minute. The report tells the consumer exactly what was removed.
    /// Direct single-writer benchmark path; production callers use ordered
    /// batches to avoid accidental double counting after acknowledgement loss.
    pub fn write_batch(&mut self, rows: &[Row], now: i64) -> Result<PruneReport> {
        validate_batch(rows, now)?;
        let tx = self
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        if read_writer(&tx)?.is_some_and(|w| !w.clean) {
            return Err(io::Error::other("Ordered writer active").into());
        }
        let report = apply_batch(&tx, self.config, rows, now)?;
        tx.commit()?;
        Ok(report)
    }

    /// Establish one writer epoch. Only a caller that already owns the
    /// exclusive service instance may intentionally recover an unclean epoch.
    pub fn begin_epoch(&mut self, epoch: [u8; 16], recover_unclean: bool) -> Result<EpochStart> {
        if epoch == [0; 16] {
            return Err(io::Error::other("Writer epoch must be nonzero").into());
        }
        let tx = self
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let old = read_writer(&tx)?;
        let previous_unclean = old.as_ref().is_some_and(|w| !w.clean);
        let last_sequence;
        if let Some(w) = old.as_ref().filter(|w| w.epoch == epoch) {
            if !recover_unclean && !w.clean {
                return Err(
                    io::Error::other("Unclean writer epoch requires exclusive recovery").into(),
                );
            }
            last_sequence = w.sequence;
            tx.execute("UPDATE writer_state SET clean=0 WHERE singleton=1", [])?;
        } else {
            if previous_unclean && !recover_unclean {
                return Err(
                    io::Error::other("Unclean writer epoch requires exclusive recovery").into(),
                );
            }
            last_sequence = 0;
            tx.execute("INSERT INTO writer_state(singleton,epoch,sequence,last_batch,clean) VALUES(1,?1,0,NULL,0) ON CONFLICT(singleton) DO UPDATE SET epoch=excluded.epoch,sequence=0,last_batch=NULL,clean=0",[&epoch[..]])?;
        }
        tx.commit()?;
        Ok(EpochStart {
            last_sequence,
            previous_unclean,
        })
    }

    /// Atomically commit a batch together with its sequence watermark. A
    /// retry of the immediately prior immutable batch is recognized by ID,
    /// and earlier/reused/skipped sequences fail explicitly.
    pub fn write_ordered(&mut self, batch: &Batch) -> Result<OrderedCommit> {
        if batch.sequence == 0 || batch.id == [0; 16] {
            return Err(io::Error::other("Invalid batch identity").into());
        }
        let seq = checked_int(batch.sequence)?;
        validate_batch(&batch.rows, batch.now)?;
        let tx = self
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let writer = read_writer(&tx)?.ok_or_else(|| io::Error::other("No active writer epoch"))?;
        if writer.clean || writer.epoch != batch.epoch {
            return Err(io::Error::other("Writer epoch mismatch or closed").into());
        }
        if batch.sequence == writer.sequence {
            if writer.last_batch.as_deref() == Some(&batch.id[..]) {
                tx.commit()?;
                return Ok(OrderedCommit::Duplicate {
                    sequence: batch.sequence,
                });
            }
            return Err(io::Error::other("Sequence reused with different batch ID").into());
        }
        if writer.sequence.checked_add(1) != Some(batch.sequence) {
            return Err(io::Error::other("Stale or skipped writer sequence").into());
        }
        let report = apply_batch(&tx, self.config, &batch.rows, batch.now)?;
        tx.execute(
            "UPDATE writer_state SET sequence=?1,last_batch=?2 WHERE singleton=1",
            params![seq, &batch.id[..]],
        )?;
        tx.commit()?;
        Ok(OrderedCommit::Applied {
            sequence: batch.sequence,
            report,
        })
    }

    pub fn finish_epoch(&mut self, epoch: [u8; 16]) -> Result<()> {
        let changed = self.conn.execute(
            "UPDATE writer_state SET clean=1 WHERE singleton=1 AND epoch=?1 AND clean=0",
            [&epoch[..]],
        )?;
        if changed != 1 {
            return Err(io::Error::other("Writer epoch not active").into());
        }
        Ok(())
    }

    /// Read at most a page plus one row using indexed keyset pagination. An
    /// interface can render graphs incrementally without loading its database.
    pub fn page(&self, start: i64, end: i64, after: Option<&Cursor>, limit: usize) -> Result<Page> {
        if start < 0 || end <= start || !(1..=MAX_PAGE).contains(&limit) {
            return Err(io::Error::other("Invalid history query").into());
        }
        let (minute, app) = after.map_or((-1, ""), |c| (c.minute, c.app.as_str()));
        let mut statement = self.conn.prepare(
            "SELECT minute,app,tx,rx,event_count FROM minute_usage
             WHERE minute>=?1 AND minute<?2 AND (minute,app)>(?3,?4)
             ORDER BY minute,app LIMIT ?5",
        )?;
        let mut rows = statement
            .query_map(params![start, end, minute, app, (limit + 1) as i64], |r| {
                Ok(Row {
                    minute: r.get(0)?,
                    app: AppId(r.get(1)?),
                    sent: r.get(2)?,
                    received: r.get(3)?,
                    events: r.get(4)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let more = rows.len() > limit;
        rows.truncate(limit);
        let next = if more {
            rows.last().map(|r| Cursor {
                minute: r.minute,
                app: r.app.clone(),
            })
        } else {
            None
        };
        Ok(Page { rows, next })
    }
    /// A checkpoint flushes committed WAL data; report whether another reader
    /// prevented a full checkpoint. No assumption that WAL size is hard capped.
    pub fn checkpoint(&self) -> Result<bool> {
        let busy: i64 = self
            .conn
            .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| r.get(0))?;
        Ok(busy == 0)
    }
    pub fn sqlite_version(&self) -> Result<String> {
        Ok(self
            .conn
            .query_row("SELECT sqlite_version()", [], |r| r.get(0))?)
    }
}

#[derive(Clone, Debug)]
pub struct Batch {
    epoch: [u8; 16],
    sequence: u64,
    id: [u8; 16],
    rows: Vec<Row>,
    now: i64,
}
impl Batch {
    pub fn new(
        epoch: [u8; 16],
        sequence: u64,
        id: [u8; 16],
        rows: Vec<Row>,
        now: i64,
    ) -> Result<Self> {
        validate_batch(&rows, now)?;
        if epoch == [0; 16] || id == [0; 16] || sequence == 0 {
            return Err(io::Error::other("Invalid writer batch identity").into());
        }
        checked_int(sequence)?;
        Ok(Self {
            epoch,
            sequence,
            id,
            rows,
            now,
        })
    }
    pub fn sequence(&self) -> u64 {
        self.sequence
    }
    pub fn rows(&self) -> &[Row] {
        &self.rows
    }
}
#[derive(Debug, Eq, PartialEq)]
pub struct EpochStart {
    pub last_sequence: u64,
    pub previous_unclean: bool,
}
#[derive(Debug, Eq, PartialEq)]
pub enum OrderedCommit {
    Applied { sequence: u64, report: PruneReport },
    Duplicate { sequence: u64 },
}
struct WriterState {
    epoch: Vec<u8>,
    sequence: u64,
    last_batch: Option<Vec<u8>>,
    clean: bool,
}
fn read_writer(tx: &Connection) -> Result<Option<WriterState>> {
    use rusqlite::OptionalExtension;
    Ok(tx
        .query_row(
            "SELECT epoch,sequence,last_batch,clean FROM writer_state WHERE singleton=1",
            [],
            |r| {
                Ok(WriterState {
                    epoch: r.get(0)?,
                    sequence: r.get(1)?,
                    last_batch: r.get(2)?,
                    clean: r.get(3)?,
                })
            },
        )
        .optional()?)
}
fn validate_batch(rows: &[Row], now: i64) -> Result<()> {
    if rows.len() > MAX_BATCH || now < 0 {
        return Err(io::Error::other("Invalid history batch").into());
    }
    for row in rows {
        validate_row(row, now)?;
    }
    Ok(())
}
fn apply_batch(
    tx: &Transaction<'_>,
    config: Config,
    rows: &[Row],
    now: i64,
) -> Result<PruneReport> {
    let cutoff = now.saturating_sub(config.retention_seconds).max(0);
    let cutoff = cutoff - cutoff % BUCKET_SECONDS;
    let prior_floor: i64 = tx.query_row(
        "SELECT coalesce(max(value),0) FROM metadata WHERE key='retention_floor'",
        [],
        |r| r.get(0),
    )?;
    let cutoff = cutoff.max(prior_floor);
    let prior_capacity: Option<i64> = tx.query_row(
        "SELECT max(value) FROM metadata WHERE key='capacity_through'",
        [],
        |r| r.get(0),
    )?;
    let mut late_age = Pruned::default();
    let mut late_capacity = Pruned::default();
    let age = prune_before(tx, cutoff)?;
    tx.execute("INSERT INTO metadata(key,value) VALUES('retention_floor',?1) ON CONFLICT(key) DO UPDATE SET value=max(value,excluded.value)",[cutoff])?;
    // Upsert uses SQLite STRICT INTEGER fields: a sum beyond i64 remains
    // an error instead of coercing to a floating point total.
    {
        let mut statement=tx.prepare(
                "INSERT INTO minute_usage(minute,app,tx,rx,event_count)
                 VALUES (?1,?2,?3,?4,?5)
                 ON CONFLICT(minute,app) DO UPDATE SET tx=tx+excluded.tx,rx=rx+excluded.rx,event_count=event_count+excluded.event_count"
            )?;
        for row in rows {
            if row.minute < cutoff {
                late_age.include(row)?;
                continue;
            }
            if prior_capacity.is_some_and(|through| row.minute <= through) {
                late_capacity.include(row)?;
                continue;
            }
            statement.execute(params![
                row.minute,
                row.app.as_str(),
                checked_int(row.sent)?,
                checked_int(row.received)?,
                checked_int(row.events)?
            ])?;
        }
    }

    let count: u64 = tx.query_row("SELECT count(*) FROM minute_usage", [], |r| r.get(0))?;
    let mut capacity = Pruned::default();
    if count > u64::from(config.max_rows) {
        let offset = count - u64::from(config.max_rows) - 1;
        let boundary: i64 = tx.query_row(
            "SELECT minute FROM minute_usage ORDER BY minute,app LIMIT 1 OFFSET ?1",
            [checked_int(offset)?],
            |r| r.get(0),
        )?;
        capacity = prune_before(
            tx,
            boundary
                .checked_add(BUCKET_SECONDS)
                .ok_or_else(|| io::Error::other("Bucket overflow"))?,
        )?;
        tx.execute("INSERT INTO metadata(key,value) VALUES('capacity_through',?1) ON CONFLICT(key) DO UPDATE SET value=max(value,excluded.value)",[boundary])?;
    }
    let capacity_through = tx.query_row(
        "SELECT max(value) FROM metadata WHERE key='capacity_through'",
        [],
        |r| r.get(0),
    )?;
    Ok(PruneReport {
        age,
        capacity,
        late_age,
        late_capacity,
        retention_floor: cutoff,
        capacity_through,
    })
}

fn prune_before(tx: &Transaction<'_>, cutoff: i64) -> Result<Pruned> {
    let pruned=tx.query_row("SELECT count(*),coalesce(sum(tx),0),coalesce(sum(rx),0),coalesce(sum(event_count),0) FROM minute_usage WHERE minute<?1",[cutoff],|r|Ok(Pruned{rows:r.get(0)?,sent:r.get(1)?,received:r.get(2)?,events:r.get(3)?}))?;
    tx.execute("DELETE FROM minute_usage WHERE minute<?1", [cutoff])?;
    Ok(pruned)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};
    static COUNT: AtomicU32 = AtomicU32::new(0);
    struct Scratch(std::path::PathBuf);
    impl Scratch {
        fn new() -> Self {
            let mut d = std::env::temp_dir();
            d.push(format!(
                "fluorite-history-test-{}-{}",
                std::process::id(),
                COUNT.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir(&d).unwrap();
            Self(d)
        }
        fn file(&self) -> std::path::PathBuf {
            self.0.join("test.sqlite")
        }
    }
    impl Drop for Scratch {
        fn drop(&mut self) {
            for name in ["test.sqlite", "test.sqlite-wal", "test.sqlite-shm"] {
                let _ = std::fs::remove_file(self.0.join(name));
            }
            let _ = std::fs::remove_dir(&self.0);
        }
    }
    fn row(minute: i64, app: AppId, sent: u64) -> Row {
        Row {
            minute,
            app,
            sent,
            received: sent * 2,
            events: 1,
        }
    }
    fn app(id: &str) -> AppId {
        AppId::verified(id).unwrap()
    }
    #[test]
    fn aggregates_unknown_and_named_and_reopens() {
        let d = Scratch::new();
        let mut store = Store::open(&d.file(), Config::default()).unwrap();
        let a = app("synthetic:A");
        store
            .write_batch(
                &[
                    row(60, a.clone(), 10),
                    row(60, a.clone(), 20),
                    row(60, AppId::unknown(), 7),
                ],
                120,
            )
            .unwrap();
        assert!(store.checkpoint().unwrap());
        drop(store);
        let store = Store::open(&d.file(), Config::default()).unwrap();
        let page = store.page(0, 180, None, 8).unwrap();
        assert_eq!(page.rows.len(), 2);
        assert_eq!(page.rows.iter().map(|r| r.sent).sum::<u64>(), 37);
        assert_eq!(page.rows.iter().find(|r| r.app == a).unwrap().events, 2);
        assert_eq!(
            page.rows
                .iter()
                .find(|r| r.app == AppId::unknown())
                .unwrap()
                .sent,
            7
        );
    }
    #[test]
    fn capacity_prunes_entire_minute_and_survives_restart() {
        let d = Scratch::new();
        let config = Config {
            max_rows: 3,
            ..Default::default()
        };
        let mut store = Store::open(&d.file(), config).unwrap();
        let batch = [
            row(60, app("A"), 1),
            row(60, app("B"), 2),
            row(120, app("A"), 3),
            row(120, app("B"), 4),
        ];
        let r = store.write_batch(&batch, 120).unwrap();
        assert_eq!(r.capacity.rows, 2);
        assert_eq!(r.capacity.sent, 3);
        assert_eq!(r.capacity_through, Some(60));
        drop(store);
        let mut store = Store::open(&d.file(), config).unwrap();
        let data = store.page(0, 180, None, 8).unwrap();
        assert_eq!(data.rows.len(), 2);
        assert!(data.rows.iter().all(|r| r.minute == 120));
        assert_eq!(
            store.write_batch(&[], 120).unwrap().capacity_through,
            Some(60)
        );
    }
    #[test]
    fn old_rows_expire_with_exact_prune_totals() {
        let d = Scratch::new();
        let mut store = Store::open(
            &d.file(),
            Config {
                retention_seconds: 120,
                ..Default::default()
            },
        )
        .unwrap();
        let rows = [
            row(0, app("A"), 2),
            row(60, app("A"), 3),
            row(120, app("A"), 7),
        ];
        store.write_batch(&rows, 120).unwrap();
        let pruned = store.write_batch(&[], 240).unwrap();
        assert_eq!(pruned.age.rows, 2);
        assert_eq!(pruned.age.sent, 5);
        assert_eq!(pruned.age.received, 10);
        assert_eq!(store.page(0, 300, None, 8).unwrap().rows.len(), 1);
    }
    #[test]
    fn keyset_pagination_is_bounded_and_exact() {
        let d = Scratch::new();
        let mut store = Store::open(&d.file(), Config::default()).unwrap();
        let rows: Vec<_> = (0..1025)
            .map(|i| row(60 * (i / 5), app(&format!("app{i}")), 1))
            .collect();
        store.write_batch(&rows, 60 * 205).unwrap();
        let mut cursor = None;
        let mut total = 0;
        loop {
            let page = store.page(0, 60 * 206, cursor.as_ref(), MAX_PAGE).unwrap();
            assert!(page.rows.len() <= MAX_PAGE);
            total += page.rows.len();
            cursor = page.next;
            if cursor.is_none() {
                break;
            }
        }
        assert_eq!(total, rows.len());
        assert!(store.page(0, 180, None, MAX_PAGE + 1).is_err());
    }
    #[test]
    fn overflow_rolls_back_every_row_in_batch() {
        let d = Scratch::new();
        let mut store = Store::open(&d.file(), Config::default()).unwrap();
        let a = app("A");
        store
            .write_batch(
                &[Row {
                    minute: 60,
                    app: a.clone(),
                    sent: i64::MAX as u64,
                    received: 0,
                    events: 1,
                }],
                60,
            )
            .unwrap();
        assert!(
            store
                .write_batch(&[row(60, app("B"), 1), row(60, a.clone(), 1)], 60)
                .is_err()
        );
        let page = store.page(0, 120, None, 8).unwrap();
        assert_eq!(page.rows.len(), 1);
        assert_eq!(page.rows[0].sent, i64::MAX as u64);
    }
    #[test]
    fn invalid_future_unaligned_and_large_batch_rejected() {
        let d = Scratch::new();
        let mut store = Store::open(&d.file(), Config::default()).unwrap();
        assert!(store.write_batch(&[row(61, app("A"), 1)], 120).is_err());
        assert!(store.write_batch(&[row(180, app("A"), 1)], 120).is_err());
        assert!(
            store
                .write_batch(&vec![row(60, app("A"), 1); MAX_BATCH + 1], 120)
                .is_err()
        );
        assert!(AppId::verified("").is_err());
        assert!(store.page(0, 180, None, 8).unwrap().rows.is_empty());
    }
    #[test]
    fn late_data_cannot_resurrect_capacity_pruned_minutes() {
        let d = Scratch::new();
        let config = Config {
            max_rows: 2,
            ..Default::default()
        };
        let mut store = Store::open(&d.file(), config).unwrap();
        store
            .write_batch(
                &[
                    row(60, app("A"), 1),
                    row(120, app("A"), 2),
                    row(120, app("B"), 3),
                ],
                120,
            )
            .unwrap();
        let late = store.write_batch(&[row(60, app("C"), 9)], 120).unwrap();
        assert_eq!(late.late_capacity.sent, 9);
        let rows = store.page(0, 180, None, 8).unwrap().rows;
        assert_eq!(rows.len(), 2);
        assert!(rows.iter().all(|r| r.minute == 120));
    }
    #[test]
    fn retention_floor_survives_clock_rollback_and_reports_late_bytes() {
        let d = Scratch::new();
        let config = Config {
            retention_seconds: 120,
            ..Default::default()
        };
        let mut store = Store::open(&d.file(), config).unwrap();
        store.write_batch(&[row(60, app("A"), 2)], 120).unwrap();
        assert_eq!(store.write_batch(&[], 240).unwrap().retention_floor, 120);
        drop(store);
        let mut store = Store::open(&d.file(), config).unwrap();
        let report = store.write_batch(&[row(60, app("A"), 3)], 120).unwrap();
        assert_eq!(report.late_age.sent, 3);
        assert_eq!(report.retention_floor, 120);
        assert!(store.page(0, 180, None, 10).unwrap().rows.is_empty());
    }
    #[test]
    fn unrelated_database_is_not_mutated() {
        let d = Scratch::new();
        let conn = Connection::open(d.file()).unwrap();
        conn.execute("CREATE TABLE unrelated(value TEXT)", [])
            .unwrap();
        let mode: String = conn
            .query_row("PRAGMA journal_mode", [], |r| r.get(0))
            .unwrap();
        drop(conn);
        assert!(Store::open(&d.file(), Config::default()).is_err());
        let conn = Connection::open(d.file()).unwrap();
        let actual: String = conn
            .query_row("PRAGMA journal_mode", [], |r| r.get(0))
            .unwrap();
        assert_eq!(mode, actual);
        assert_eq!(
            conn.query_row(
                "SELECT count(*) FROM sqlite_schema WHERE name='unrelated'",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
            1
        );
    }

    fn batch(epoch: [u8; 16], seq: u64, id: u8, rows: Vec<Row>) -> Batch {
        Batch::new(epoch, seq, [id; 16], rows, 120).unwrap()
    }
    #[test]
    fn ordered_commit_retry_is_idempotent_and_gap_or_reuse_rejected() {
        let d = Scratch::new();
        let mut store = Store::open(&d.file(), Config::default()).unwrap();
        let epoch = [1; 16];
        store.begin_epoch(epoch, false).unwrap();
        let first = batch(epoch, 1, 1, vec![row(60, app("A"), 17)]);
        assert!(matches!(
            store.write_ordered(&first).unwrap(),
            OrderedCommit::Applied { sequence: 1, .. }
        ));
        assert_eq!(
            store.write_ordered(&first).unwrap(),
            OrderedCommit::Duplicate { sequence: 1 }
        );
        assert!(
            store
                .write_ordered(&batch(epoch, 1, 8, vec![row(60, app("A"), 99)]))
                .is_err()
        );
        assert!(
            store
                .write_ordered(&batch(epoch, 3, 3, vec![row(60, app("A"), 99)]))
                .is_err()
        );
        assert_eq!(store.page(0, 180, None, 4).unwrap().rows[0].sent, 17);
        assert!(store.write_batch(&[row(60, app("A"), 99)], 120).is_err());
        store.finish_epoch(epoch).unwrap();
        assert!(store.write_ordered(&first).is_err());
    }
    #[test]
    fn ordered_write_does_not_advance_watermark_on_atomic_failure() {
        let d = Scratch::new();
        let mut store = Store::open(&d.file(), Config::default()).unwrap();
        let epoch = [1; 16];
        store.begin_epoch(epoch, false).unwrap();
        let a = app("A");
        let first = batch(
            epoch,
            1,
            1,
            vec![Row {
                minute: 60,
                app: a.clone(),
                sent: i64::MAX as u64,
                received: 0,
                events: 1,
            }],
        );
        store.write_ordered(&first).unwrap();
        let failed = batch(
            epoch,
            2,
            2,
            vec![row(60, app("B"), 1), row(60, a.clone(), 1)],
        );
        assert!(store.write_ordered(&failed).is_err());
        drop(store);
        let mut store = Store::open(&d.file(), Config::default()).unwrap();
        assert!(store.begin_epoch(epoch, false).is_err());
        let resume = store.begin_epoch(epoch, true).unwrap();
        assert!(resume.previous_unclean);
        assert_eq!(resume.last_sequence, 1);
        assert_eq!(store.page(0, 180, None, 4).unwrap().rows.len(), 1);
        assert_eq!(
            store.write_ordered(&first).unwrap(),
            OrderedCommit::Duplicate { sequence: 1 }
        );
    }
    #[test]
    fn worker_fifo_drains_commits_before_clean_shutdown() {
        let d = Scratch::new();
        let epoch = [4; 16];
        let (worker, start) =
            worker::Worker::start(d.file(), Config::default(), epoch, false).unwrap();
        assert_eq!(start.last_sequence, 0);
        assert!(!start.previous_unclean);
        let first = worker
            .try_commit(batch(epoch, 1, 1, vec![row(60, app("A"), 11)]))
            .ok()
            .unwrap();
        let second = worker
            .try_commit(batch(epoch, 2, 2, vec![row(60, app("A"), 13)]))
            .ok()
            .unwrap();
        let stop = worker.shutdown().unwrap();
        assert!(stop.clean_epoch);
        assert!(stop.checkpoint_complete);
        assert!(first.recv().unwrap().outcome.is_ok());
        assert!(second.recv().unwrap().outcome.is_ok());
        let mut store = Store::open(&d.file(), Config::default()).unwrap();
        assert_eq!(store.page(0, 180, None, 4).unwrap().rows[0].sent, 24);
        assert!(!store.begin_epoch([5; 16], false).unwrap().previous_unclean);
    }
    #[test]
    fn worker_refuses_to_claim_clean_after_failed_batch() {
        let d = Scratch::new();
        let epoch = [4; 16];
        let (worker, _) = worker::Worker::start(d.file(), Config::default(), epoch, false).unwrap();
        let result = worker
            .try_commit(batch(epoch, 2, 2, vec![row(60, app("A"), 13)]))
            .ok()
            .unwrap()
            .recv()
            .unwrap();
        assert!(result.outcome.is_err());
        assert_eq!(result.batch.sequence(), 2);
        assert!(!worker.shutdown().unwrap().clean_epoch);
        let mut store = Store::open(&d.file(), Config::default()).unwrap();
        assert!(store.begin_epoch([5; 16], false).is_err());
        assert!(store.begin_epoch([5; 16], true).unwrap().previous_unclean);
    }
    #[test]
    fn compiled_sqlite_is_current_pinned_version() {
        let d = Scratch::new();
        let store = Store::open(&d.file(), Config::default()).unwrap();
        assert_eq!(store.sqlite_version().unwrap(), "3.55.0");
    }
}
