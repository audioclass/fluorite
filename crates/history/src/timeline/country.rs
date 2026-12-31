//! Optional durable country context. No peer address, port, DNS name or
//! country lookup is stored. All bytes originate in the finalized app second.
use super::{
    AppId, Connection, HashMap, HashSet, OptionalExtension, Policy, Result, STEPS, TierStatus,
    Timeline, TimelineBatch, Transaction, align, checked_int, err, params,
};
const MAX_COUNTRY_ROWS: usize = 8192;
const COUNTRIES: i64 = 679;
const ROW_CAPS: [u64; 4] = [150_000, 300_000, 650_000, 350_000];

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub enum CountryKey {
    Unknown,
    Local,
    Loopback,
    Country([u8; 2]),
}
impl CountryKey {
    pub fn from_code(code: [u8; 2]) -> Option<Self> {
        if code.iter().all(u8::is_ascii_uppercase) {
            Some(Self::Country(code))
        } else {
            None
        }
    }
    fn encode(self) -> Option<i64> {
        Some(match self {
            Self::Unknown => 0,
            Self::Local => 1,
            Self::Loopback => 2,
            Self::Country([a, b]) if a.is_ascii_uppercase() && b.is_ascii_uppercase() => {
                3 + i64::from(a - b'A') * 26 + i64::from(b - b'A')
            }
            Self::Country(_) => return None,
        })
    }
    fn decode(n: i64) -> Option<Self> {
        Some(match n {
            0 => Self::Unknown,
            1 => Self::Local,
            2 => Self::Loopback,
            3..=678 => Self::Country([b'A' + ((n - 3) / 26) as u8, b'A' + ((n - 3) % 26) as u8]),
            _ => return None,
        })
    }
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CountrySample {
    pub app: AppId,
    pub country: CountryKey,
    pub sent: u64,
    pub received: u64,
    pub events: u64,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CountrySecond {
    pub at: i64,
    pub rows: Vec<CountrySample>,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CountryTotal {
    pub country: CountryKey,
    pub sent: u64,
    pub received: u64,
    pub events: u64,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CountryTotals {
    pub source_resolution: i64,
    /// Seconds classified, including observed zero or loopback-only seconds.
    pub observed: u64,
    /// Confirmed classified seconds; conservative lower bound in mixed buckets.
    pub complete: u64,
    /// Sums of measured country rows, including Unknown/Local/Loopback.
    pub total: [u64; 3],
    /// Measured base traffic lacking country detail (legacy, rejected or evicted).
    pub unclassified: [u64; 3],
    pub rows: Vec<CountryTotal>,
}
fn add(a: &mut [u64; 3], b: [u64; 3]) -> Option<()> {
    for (v, n) in a.iter_mut().zip(b) {
        *v = v.checked_add(n)?;
        if *v > i64::MAX as u64 {
            return None;
        }
    }
    Some(())
}
fn validate(second: &super::Second, country: &CountrySecond) -> Option<()> {
    let network = second.network_apps.as_ref()?;
    let mut all = HashMap::<&str, [u64; 3]>::new();
    let mut net = HashMap::<&str, [u64; 3]>::new();
    let mut keys = HashSet::new();
    let base: HashMap<_, _> = second
        .apps
        .iter()
        .map(|a| (a.app.as_str(), [a.sent, a.received, a.events]))
        .collect();
    let scoped: HashMap<_, _> = network
        .iter()
        .map(|a| (a.app.as_str(), [a.sent, a.received, a.events]))
        .collect();
    for r in &country.rows {
        let key = r.app.as_str();
        r.country.encode()?;
        if !base.contains_key(key) || !keys.insert((key, r.country)) {
            return None;
        }
        let values = [r.sent, r.received, r.events];
        if values == [0; 3] {
            continue;
        }
        add(all.entry(key).or_default(), values)?;
        if r.country != CountryKey::Loopback {
            add(net.entry(key).or_default(), values)?;
        }
    }
    if base
        .iter()
        .any(|(key, v)| all.get(key).copied().unwrap_or_default() != *v)
        || scoped
            .iter()
            .any(|(key, v)| net.get(key).copied().unwrap_or_default() != *v)
        || net
            .iter()
            .any(|(key, v)| scoped.get(key).copied().unwrap_or_default() != *v)
    {
        return None;
    }
    Some(())
}
impl TimelineBatch {
    /// Attach independently validated optional enrichment. Invalid, duplicate
    /// or oversized country seconds are discarded, never base traffic.
    pub fn with_countries(mut self, input: Vec<CountrySecond>) -> Self {
        self.countries.clear();
        self.country_rejected = 0;
        if input.len() > super::MAX_SECONDS {
            self.country_rejected = input.len();
            return self;
        }
        let mut seen = HashSet::new();
        let mut duplicate = HashSet::new();
        // Duplicate timestamps are ambiguous even if one entry looked valid.
        for s in &input {
            if !seen.insert(s.at) {
                duplicate.insert(s.at);
            }
        }
        let mut count = 0usize;
        for c in input {
            let valid = !duplicate.contains(&c.at)
                && count
                    .checked_add(c.rows.len())
                    .is_some_and(|n| n <= MAX_COUNTRY_ROWS)
                && self
                    .seconds
                    .binary_search_by_key(&c.at, |s| s.at)
                    .ok()
                    .is_some_and(|i| validate(&self.seconds[i], &c).is_some());
            if valid {
                count += c.rows.len();
                self.countries.push(c);
            } else {
                self.country_rejected = self.country_rejected.saturating_add(1);
            }
        }
        self.countries.sort_unstable_by_key(|s| s.at);
        self
    }
    pub fn country_rejected(&self) -> usize {
        self.country_rejected
    }
    pub fn countries(&self) -> &[CountrySecond] {
        &self.countries
    }
}
pub(super) fn open_schema(conn: &Connection) -> Result<()> {
    // Additive v4; old writers ignore the extension and parent pruning
    // cascades on both country tables. No preexisting history backfill.
    conn.execute_batch("BEGIN IMMEDIATE;
      CREATE TABLE IF NOT EXISTS country_usage(
        tier INTEGER NOT NULL CHECK(tier BETWEEN 0 AND 3),
        bucket INTEGER NOT NULL CHECK(bucket>=0),
        app INTEGER NOT NULL CHECK(app>0),
        country INTEGER NOT NULL CHECK(country BETWEEN 0 AND 678),
        tx INTEGER NOT NULL CHECK(tx>=0),rx INTEGER NOT NULL CHECK(rx>=0),events INTEGER NOT NULL CHECK(events>=0),
        PRIMARY KEY(tier,bucket,app,country),
        FOREIGN KEY(tier,bucket,app) REFERENCES usage(tier,bucket,app) ON DELETE CASCADE
      ) STRICT, WITHOUT ROWID;
      CREATE TABLE IF NOT EXISTS country_coverage(
        tier INTEGER NOT NULL CHECK(tier BETWEEN 0 AND 3),bucket INTEGER NOT NULL CHECK(bucket>=0),
        observed INTEGER NOT NULL CHECK(observed>0),
        PRIMARY KEY(tier,bucket),FOREIGN KEY(tier,bucket) REFERENCES coverage(tier,bucket) ON DELETE CASCADE
      ) STRICT, WITHOUT ROWID;
      CREATE TABLE IF NOT EXISTS country_state(
        tier INTEGER PRIMARY KEY CHECK(tier BETWEEN 0 AND 3),floor INTEGER NOT NULL CHECK(floor>=0),row_count INTEGER NOT NULL CHECK(row_count>=0)
      ) STRICT;
      INSERT OR IGNORE INTO country_state VALUES(0,0,0),(1,0,0),(2,0,0),(3,0,0);
      CREATE TRIGGER IF NOT EXISTS country_added AFTER INSERT ON country_usage BEGIN UPDATE country_state SET row_count=row_count+1 WHERE tier=NEW.tier; END;
      CREATE TRIGGER IF NOT EXISTS country_removed AFTER DELETE ON country_usage BEGIN UPDATE country_state SET row_count=row_count-1 WHERE tier=OLD.tier; END;
      COMMIT;")?;
    Ok(())
}
fn floor(tx: &Transaction<'_>, tier: i64) -> Result<i64> {
    Ok(tx.query_row(
        "SELECT floor FROM country_state WHERE tier=?1",
        [tier],
        |r| r.get(0),
    )?)
}
fn prune(tx: &Transaction<'_>, tier: i64, new_floor: i64) -> Result<()> {
    tx.execute(
        "DELETE FROM country_usage WHERE tier=?1 AND bucket<?2",
        params![tier, new_floor],
    )?;
    tx.execute(
        "DELETE FROM country_coverage WHERE tier=?1 AND bucket<?2",
        params![tier, new_floor],
    )?;
    tx.execute(
        "UPDATE country_state SET floor=max(floor,?2) WHERE tier=?1",
        params![tier, new_floor],
    )?;
    Ok(())
}
/// Prefer eviction of derived country-only buckets before measured base
/// history under shared DB pressure. Never advance over the incoming batch.
pub(super) fn relieve_one(tx: &Transaction<'_>, first: i64) -> Result<bool> {
    let mut choice: Option<(u64, usize, i64)> = None;
    for (i, step) in STEPS.iter().enumerate() {
        let bound = align(first, *step);
        let tier = i as i64;
        let count: u64 = tx.query_row(
            "SELECT row_count FROM country_state WHERE tier=?1",
            [tier],
            |r| r.get(0),
        )?;
        let boundary:Option<i64>=tx.query_row("SELECT max(bucket) FROM (SELECT bucket FROM country_usage WHERE tier=?1 AND bucket<?2 ORDER BY bucket,app,country LIMIT ?3)",params![tier,bound,checked_int((count/8).clamp(256,16384))?],|r|r.get(0))?;
        let candidate=match boundary{
            Some(b)=>Some((count,i,b)),
            None=>tx.query_row("SELECT max(bucket) FROM (SELECT bucket FROM country_coverage WHERE tier=?1 AND bucket<?2 ORDER BY bucket LIMIT 1024)",params![tier,bound],|r|r.get::<_,Option<i64>>(0))?.map(|b|(0,i,b)),
        };
        if let Some(c) = candidate
            && choice.is_none_or(|best| c.0 > best.0)
        {
            choice = Some(c);
        }
    }
    if let Some((_, i, b)) = choice {
        prune(
            tx,
            i as i64,
            b.checked_add(STEPS[i])
                .ok_or_else(|| err("Country cutoff overflow"))?,
        )?;
        Ok(true)
    } else {
        Ok(false)
    }
}
fn physical_active(tx: &Transaction<'_>) -> Result<(u64, u64)> {
    let page_size: u64 = tx.query_row("PRAGMA page_size", [], |r| r.get(0))?;
    let pages: u64 = tx.query_row("PRAGMA page_count", [], |r| r.get(0))?;
    let free: u64 = tx.query_row("PRAGMA freelist_count", [], |r| r.get(0))?;
    Ok((
        pages
            .checked_sub(free)
            .ok_or_else(|| err("Invalid SQLite page counters"))?
            .saturating_mul(page_size),
        page_size,
    ))
}
pub(super) fn write_batch(
    tx: &Transaction<'_>,
    seconds: &[CountrySecond],
    app_cache: &HashMap<&str, i64>,
    status: &[TierStatus; 4],
    policy: Policy,
) -> Result<()> {
    if seconds.is_empty() {
        return Ok(());
    }
    // Conservative worst-case preflight. Base rows already written; leave
    // at least 1/16 of physical policy for base traffic / future writes.
    // Optional geo enrichment must never exhaust a very small DB policy.
    let budget = policy.database_bytes;
    let rows = seconds.iter().map(|s| s.rows.len() as u64).sum::<u64>();
    let estimate = rows
        .saturating_mul(4)
        .saturating_mul(160)
        .saturating_add(seconds.len() as u64 * 4 * 80);
    let target = budget.saturating_sub(budget / 16).saturating_sub(estimate);
    if estimate > budget / 4 {
        return Ok(());
    }
    for _ in 0..64 {
        if physical_active(tx)?.0 <= target {
            break;
        }
        if !relieve_one(tx, seconds[0].at)? {
            return Ok(());
        }
    }
    if physical_active(tx)?.0 > target {
        return Ok(());
    }
    let mut floors = [0; 4];
    for i in 0..4 {
        floors[i] = floor(tx, i as i64)?.max(status[i].available_from);
    }
    {
        let mut usage=tx.prepare("INSERT INTO country_usage(tier,bucket,app,country,tx,rx,events) VALUES(?1,?2,?3,?4,?5,?6,?7) ON CONFLICT(tier,bucket,app,country) DO UPDATE SET tx=tx+excluded.tx,rx=rx+excluded.rx,events=events+excluded.events")?;
        let mut coverage=tx.prepare("INSERT INTO country_coverage VALUES(?1,?2,1) ON CONFLICT(tier,bucket) DO UPDATE SET observed=observed+1")?;
        for s in seconds {
            for (i, step) in STEPS.iter().enumerate() {
                let tier = i as i64;
                let bucket = align(s.at, *step);
                if bucket < floors[i] {
                    continue;
                }
                coverage.execute(params![tier, bucket])?;
                for r in &s.rows {
                    if r.sent == 0 && r.received == 0 && r.events == 0 {
                        continue;
                    }
                    let app = *app_cache
                        .get(r.app.as_str())
                        .ok_or_else(|| err("Country sample absent from measured apps"))?;
                    usage.execute(params![
                        tier,
                        bucket,
                        app,
                        r.country
                            .encode()
                            .ok_or_else(|| err("Invalid country key"))?,
                        checked_int(r.sent)?,
                        checked_int(r.received)?,
                        checked_int(r.events)?
                    ])?;
                }
            }
        }
    }
    for (i, step) in STEPS.iter().enumerate() {
        let tier = i as i64;
        // Independent fixed logical caps, scale down for small configured DB.
        let cap = ROW_CAPS[i].saturating_mul(budget.min(128 * 1024 * 1024)) / (128 * 1024 * 1024);
        let cap = cap.max(64);
        let count: u64 = tx.query_row(
            "SELECT row_count FROM country_state WHERE tier=?1",
            [tier],
            |r| r.get(0),
        )?;
        if count > cap {
            let boundary:i64=tx.query_row("SELECT bucket FROM country_usage WHERE tier=?1 ORDER BY bucket,app,country LIMIT 1 OFFSET ?2",params![tier,checked_int(count-cap-1)?],|r|r.get(0))?;
            prune(
                tx,
                tier,
                boundary
                    .checked_add(*step)
                    .ok_or_else(|| err("Country cutoff overflow"))?,
            )?;
        }
    }
    Ok(())
}
impl Timeline {
    pub fn country_totals(
        &mut self,
        start: i64,
        end: i64,
        step: i64,
        app: Option<&AppId>,
        network: bool,
    ) -> Result<CountryTotals> {
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(250);
        self.conn
            .progress_handler(1000, Some(move || std::time::Instant::now() >= deadline))?;
        let result = (|| {
            // Same range validation and retained tier selection as the
            // traffic graph, but map rollup needs no per-point peaks.
            let index = self.source_tier(start, end, step)?;
            let source = index as i64;
            let source_resolution = STEPS[index];
            let id = match app {
                None => Some(0),
                Some(a) => self
                    .conn
                    .query_row("SELECT id FROM apps WHERE key=?1", [a.as_str()], |r| {
                        r.get::<_, i64>(0)
                    })
                    .optional()?,
            };
            let base = if let Some(id) = id {
                let table = if network { "network_usage" } else { "usage" };
                self.conn.query_row(&format!("SELECT COALESCE(SUM(tx),0),COALESCE(SUM(rx),0),COALESCE(SUM(events),0) FROM {table}
                    WHERE tier=?1 AND bucket>=?2 AND bucket<?3 AND app=?4"),params![source,start,end,id],
                    |r|Ok([r.get::<_,u64>(0)?,r.get::<_,u64>(1)?,r.get::<_,u64>(2)?]))?
            } else {
                [0; 3]
            };
            let (observed,complete):(u64,u64)=self.conn.query_row(
                "SELECT COALESCE(SUM(n.observed),0),COALESCE(SUM(max(0,c.complete-(c.observed-n.observed))),0)
                 FROM country_coverage n JOIN coverage c USING(tier,bucket)
                 WHERE n.tier=?1 AND n.bucket>=?2 AND n.bucket<?3",
                params![source,start,end],|r|Ok((r.get(0)?,r.get(1)?)))?;
            if observed > (end - start) as u64 || complete > observed {
                return Err(err("Invalid country coverage"));
            }
            let mut total = [0u64; 3];
            let mut rows = Vec::new();
            if let Some(id) = id {
                let sql = if id == 0 {
                    "SELECT country,SUM(tx),SUM(rx),SUM(events) FROM country_usage WHERE tier=?1 AND bucket>=?2 AND bucket<?3 AND (?4=0 OR country<>2) GROUP BY country ORDER BY country"
                } else {
                    "SELECT country,SUM(tx),SUM(rx),SUM(events) FROM country_usage WHERE tier=?1 AND bucket>=?2 AND bucket<?3 AND (?4=0 OR country<>2) AND app=?5 GROUP BY country ORDER BY country"
                };
                let mut stmt = self.conn.prepare(sql)?;
                let mut mapped = if id == 0 {
                    stmt.query(params![source, start, end, network])?
                } else {
                    stmt.query(params![source, start, end, network, id])?
                };
                while let Some(r) = mapped.next()? {
                    if rows.len() >= COUNTRIES as usize {
                        return Err(err("Country key count overflow"));
                    }
                    let n = r.get::<_, i64>(0)?;
                    let country =
                        CountryKey::decode(n).ok_or_else(|| err("Invalid stored country key"))?;
                    let row = CountryTotal {
                        country,
                        sent: r.get(1)?,
                        received: r.get(2)?,
                        events: r.get(3)?,
                    };
                    add(&mut total, [row.sent, row.received, row.events])
                        .ok_or_else(|| err("Country total overflow"))?;
                    rows.push(row);
                }
            }
            let mut unclassified = base;
            for (a, n) in unclassified.iter_mut().zip(total) {
                *a = a
                    .checked_sub(n)
                    .ok_or_else(|| err("Country totals exceed measured base"))?;
            }
            Ok(CountryTotals {
                source_resolution,
                observed,
                complete,
                total,
                unclassified,
                rows,
            })
        })();
        self.conn.progress_handler(0, None::<fn() -> bool>)?;
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::timeline::{AppSecond, Second, TimelineCommit};
    use std::{
        path::PathBuf,
        sync::atomic::{AtomicUsize, Ordering},
    };
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    struct Scratch(PathBuf);
    impl Scratch {
        fn new() -> Self {
            let p = std::env::temp_dir().join(format!(
                "fluorite-country-test-{}-{}.sqlite",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            Self(p)
        }
        fn open(&self, policy: Policy) -> Timeline {
            let mut db = Timeline::open(&self.0, policy).unwrap();
            db.begin_epoch([1; 16], false).unwrap();
            db
        }
    }
    impl Drop for Scratch {
        fn drop(&mut self) {
            for suf in ["", "-wal", "-shm"] {
                let _ = std::fs::remove_file(format!("{}{suf}", self.0.display()));
            }
        }
    }
    fn app(name: &str) -> AppId {
        AppId::verified(name).unwrap()
    }
    fn a(app: &AppId, v: u64) -> AppSecond {
        AppSecond {
            app: app.clone(),
            sent: v,
            received: v * 2,
            events: v,
        }
    }
    fn c(app: &AppId, country: CountryKey, v: u64) -> CountrySample {
        CountrySample {
            app: app.clone(),
            country,
            sent: v,
            received: v * 2,
            events: v,
        }
    }
    fn sec(at: i64, complete: bool, apps: Vec<AppSecond>, network: Vec<AppSecond>) -> Second {
        Second {
            at,
            complete,
            apps,
            network_apps: Some(network),
        }
    }
    fn batch(
        sequence: u64,
        now: i64,
        seconds: Vec<Second>,
        countries: Vec<CountrySecond>,
    ) -> TimelineBatch {
        TimelineBatch::new([1; 16], sequence, [sequence as u8; 16], now, seconds)
            .unwrap()
            .with_countries(countries)
    }
    fn us() -> CountryKey {
        CountryKey::from_code(*b"US").unwrap()
    }
    #[test]
    fn country_scopes_conserve_exact_bytes_and_coverage_at_every_zoom() {
        let p = Scratch::new();
        let mut db = p.open(Policy::default());
        let one = app("one");
        let two = app("two");
        let unknown = AppId::unknown();
        let b = batch(
            1,
            3660,
            vec![
                sec(3600, true, vec![a(&one, 10)], vec![a(&one, 10)]), // old unclassified
                sec(
                    3601,
                    true,
                    vec![a(&one, 15), a(&two, 5)],
                    vec![a(&one, 11), a(&two, 5)],
                ),
                sec(3602, true, vec![], vec![]),
                sec(3603, false, vec![a(&unknown, 3)], vec![a(&unknown, 3)]),
                sec(3604, true, vec![a(&two, 9)], vec![a(&two, 9)]), // invalid geo
                sec(3606, true, vec![a(&one, 2)], vec![]),           // loopback-only
            ],
            vec![
                CountrySecond {
                    at: 3601,
                    rows: vec![
                        c(&one, us(), 8),
                        c(&one, CountryKey::Local, 3),
                        c(&one, CountryKey::Loopback, 4),
                        c(&two, us(), 5),
                    ],
                },
                CountrySecond {
                    at: 3602,
                    rows: vec![],
                },
                CountrySecond {
                    at: 3603,
                    rows: vec![c(&unknown, CountryKey::Unknown, 3)],
                },
                CountrySecond {
                    at: 3604,
                    rows: vec![c(&two, us(), 8)],
                },
                CountrySecond {
                    at: 3606,
                    rows: vec![c(&one, CountryKey::Loopback, 2)],
                },
            ],
        );
        assert_eq!(b.country_rejected(), 1);
        db.write(&b).unwrap();
        for step in [1, 5, 60, 3600] {
            let all = db.country_totals(3600, 7200, step, None, false).unwrap();
            let net = db.country_totals(3600, 7200, step, None, true).unwrap();
            assert_eq!(all.total, [25, 50, 25]);
            assert_eq!(all.unclassified, [19, 38, 19]);
            assert_eq!(net.total, [19, 38, 19]);
            assert_eq!(net.unclassified, [19, 38, 19]);
            assert_eq!((all.observed, all.complete), (4, 3));
            assert_eq!((net.observed, net.complete), (4, 3));
            assert_eq!(
                all.rows.iter().find(|r| r.country == us()).unwrap().sent,
                13
            );
            assert!(net.rows.iter().all(|r| r.country != CountryKey::Loopback));
            let selected = db
                .country_totals(3600, 7200, step, Some(&one), true)
                .unwrap();
            assert_eq!(selected.total, [11, 22, 11]);
            assert_eq!(selected.unclassified, [10, 20, 10]);
        }
        db.finish_epoch([1; 16]).unwrap();
        drop(db);
        let mut db = Timeline::open(&p.0, Policy::default()).unwrap();
        assert_eq!(
            db.country_totals(3600, 7200, 60, None, false)
                .unwrap()
                .total,
            [25, 50, 25]
        );
        let version: i64 = db
            .conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(version, 4);
    }
    #[test]
    fn malformed_duplicate_and_scope_mismatch_do_not_drop_base() {
        let p = Scratch::new();
        let mut db = p.open(Policy::default());
        let a1 = app("one");
        let b = batch(
            1,
            3604,
            vec![
                sec(3600, true, vec![a(&a1, 10)], vec![a(&a1, 8)]),
                sec(3601, true, vec![a(&a1, 1)], vec![a(&a1, 1)]),
            ],
            vec![
                CountrySecond {
                    at: 3600,
                    rows: vec![c(&a1, us(), 10)],
                }, // no loopback discrepancy
                CountrySecond {
                    at: 3601,
                    rows: vec![c(&a1, us(), 1)],
                },
                CountrySecond {
                    at: 3601,
                    rows: vec![c(&a1, us(), 1)],
                },
            ],
        );
        assert_eq!(b.country_rejected(), 3);
        assert!(b.countries().is_empty());
        db.write(&b).unwrap();
        let all = db.country_totals(3600, 3604, 1, None, false).unwrap();
        assert_eq!(all.total, [0; 3]);
        assert_eq!(all.unclassified, [11, 22, 11]);
        assert_eq!(all.observed, 0);
        assert_eq!(
            db.country_totals(3600, 3604, 1, None, true)
                .unwrap()
                .unclassified,
            [9, 18, 9]
        );
    }
    #[test]
    fn optional_db_write_failure_retries_base_once_without_enrichment() {
        let p = Scratch::new();
        let mut db = p.open(Policy::default());
        let a1 = app("one");
        db.conn.execute_batch("CREATE TRIGGER synthetic_country_failure BEFORE INSERT ON country_usage BEGIN SELECT RAISE(ROLLBACK,'synthetic optional failure'); END;").unwrap();
        let b = batch(
            1,
            3601,
            vec![sec(3600, true, vec![a(&a1, 10)], vec![a(&a1, 10)])],
            vec![CountrySecond {
                at: 3600,
                rows: vec![c(&a1, us(), 10)],
            }],
        );
        assert!(matches!(
            db.write(&b).unwrap(),
            TimelineCommit::Applied { .. }
        ));
        db.conn
            .execute_batch("DROP TRIGGER synthetic_country_failure;")
            .unwrap();
        assert!(matches!(
            db.write(&b).unwrap(),
            TimelineCommit::Duplicate { .. }
        ));
        let result = db.country_totals(3600, 3601, 1, None, false).unwrap();
        assert_eq!(result.observed, 0);
        assert_eq!(result.total, [0; 3]);
        assert_eq!(result.unclassified, [10, 20, 10]);
        let next = batch(
            2,
            3602,
            vec![sec(3601, true, vec![a(&a1, 7)], vec![a(&a1, 7)])],
            vec![CountrySecond {
                at: 3601,
                rows: vec![c(&a1, us(), 7)],
            }],
        );
        db.write(&next).unwrap();
        assert_eq!(
            db.country_totals(3600, 3602, 1, None, false).unwrap().total,
            [7, 14, 7]
        );
    }
    #[test]
    fn country_only_capacity_prunes_detail_not_base() {
        let p = Scratch::new();
        let policy = Policy {
            database_bytes: 8 * 1024 * 1024,
            ..Policy::default()
        };
        let mut db = p.open(policy);
        let a1 = app("one");
        // Fine tier country cap ~9375 at 8MiB; 110*100 unique rows.
        for i in 0..110i64 {
            let at = 3600 + i;
            let rows = (0..100)
                .map(|n| {
                    c(
                        &a1,
                        CountryKey::Country([b'A' + (n / 26) as u8, b'A' + (n % 26) as u8]),
                        1,
                    )
                })
                .collect();
            let b = batch(
                i as u64 + 1,
                at + 1,
                vec![sec(at, true, vec![a(&a1, 100)], vec![a(&a1, 100)])],
                vec![CountrySecond { at, rows }],
            );
            db.write(&b).unwrap();
        }
        let result = db.country_totals(3600, 3710, 1, None, false).unwrap();
        assert_eq!(result.total[0] + result.unclassified[0], 11000);
        assert!(result.observed < 110 && result.observed > 0);
        assert!(result.unclassified[0] > 0);
        assert_eq!(
            db.graph(3600, 3710, 1, None)
                .unwrap()
                .points
                .iter()
                .map(|p| p.sent)
                .sum::<u64>(),
            11000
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
    fn legacy_parent_prune_cascades_and_rollback_new_rows_stay_unclassified() {
        let p = Scratch::new();
        let mut db = p.open(Policy::default());
        let a1 = app("one");
        let b = batch(
            1,
            3601,
            vec![sec(3600, true, vec![a(&a1, 5)], vec![a(&a1, 5)])],
            vec![CountrySecond {
                at: 3600,
                rows: vec![c(&a1, us(), 5)],
            }],
        );
        db.write(&b).unwrap();
        db.conn.execute_batch("DELETE FROM usage WHERE tier=0 AND bucket=3600;DELETE FROM coverage WHERE tier=0 AND bucket=3600;").unwrap();
        let count: u64 = db
            .conn
            .query_row("SELECT count(*) FROM country_usage WHERE tier=0", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(count, 0);
        assert_eq!(
            db.conn
                .query_row(
                    "SELECT row_count FROM country_state WHERE tier=0",
                    [],
                    |r| r.get::<_, u64>(0)
                )
                .unwrap(),
            0
        );
        let old = batch(
            2,
            3602,
            vec![sec(3601, true, vec![a(&a1, 8)], vec![a(&a1, 8)])],
            vec![],
        );
        db.write(&old).unwrap();
        let fine = db.country_totals(3600, 3602, 1, None, false).unwrap();
        assert_eq!(fine.total, [0; 3]);
        assert_eq!(fine.unclassified, [8, 16, 8]);
        assert_eq!(fine.observed, 0);
        let coarse = db.country_totals(3600, 3660, 60, None, false).unwrap();
        assert_eq!(coarse.total, [5, 10, 5]);
        assert_eq!(coarse.unclassified, [8, 16, 8]);
        assert_eq!(coarse.observed, 1);
    }
    #[test]
    fn country_health_follows_base_confirmation_fault_and_retention() {
        use crate::timeline::health::{Gap, Reason};
        let p = Scratch::new();
        let mut db = p.open(Policy::default());
        let app = app("one");
        let b = batch(
            1,
            3602,
            vec![
                sec(3600, true, vec![a(&app, 5)], vec![a(&app, 5)]),
                sec(3601, true, vec![a(&app, 7)], vec![a(&app, 7)]),
            ],
            vec![CountrySecond {
                at: 3600,
                rows: vec![c(&app, us(), 5)],
            }],
        )
        .provisional();
        db.write(&b).unwrap();
        let before = db.country_totals(3600, 3660, 60, None, true).unwrap();
        assert_eq!((before.observed, before.complete), (1, 0));
        db.confirm_health([1; 16], 3602).unwrap();
        assert_eq!(
            db.country_totals(3600, 3660, 60, None, true)
                .unwrap()
                .complete,
            1
        );
        db.record_gap(
            [1; 16],
            Gap {
                token: [3; 16],
                reason: Reason::LateEvent,
                start: 3600,
                end: 3601,
                dropped_events: 1,
                dropped_sent: 3,
                dropped_received: 0,
            },
        )
        .unwrap();
        let after = db.country_totals(3600, 3660, 60, None, true).unwrap();
        assert_eq!((after.observed, after.complete), (1, 0));
        assert_eq!(after.total, [5, 10, 5]);
        db.change_retention(3600, 10800).unwrap();
        assert_eq!(
            db.conn
                .query_row("SELECT count(*) FROM country_usage", [], |r| r
                    .get::<_, u64>(0))
                .unwrap(),
            0
        );
        assert_eq!(
            db.conn
                .query_row("SELECT count(*) FROM country_coverage", [], |r| r
                    .get::<_, u64>(0))
                .unwrap(),
            0
        );
        db.change_retention(super::super::YEAR, 10800).unwrap();
        assert_eq!(
            db.conn
                .query_row("SELECT count(*) FROM country_usage", [], |r| r
                    .get::<_, u64>(0))
                .unwrap(),
            0
        );
    }
    #[test]
    fn country_pressure_relief_does_not_prune_base() {
        let p = Scratch::new();
        let mut db = p.open(Policy::default());
        let a1 = app("one");
        for i in 0..5u64 {
            let at = 3600 + i as i64;
            let b = batch(
                i + 1,
                at + 1,
                vec![sec(at, true, vec![a(&a1, 10)], vec![a(&a1, 10)])],
                vec![CountrySecond {
                    at,
                    rows: vec![c(&a1, us(), 10)],
                }],
            );
            db.write(&b).unwrap();
        }
        let tx = db.conn.unchecked_transaction().unwrap();
        assert!(relieve_one(&tx, 3605).unwrap());
        tx.commit().unwrap();
        let fine = db.country_totals(3600, 3605, 1, None, false).unwrap();
        assert_eq!(fine.total[0] + fine.unclassified[0], 50);
        assert!(fine.unclassified[0] > 0);
        assert_eq!(
            db.graph(3600, 3605, 1, None)
                .unwrap()
                .points
                .iter()
                .map(|p| p.sent)
                .sum::<u64>(),
            50
        );
    }
}
