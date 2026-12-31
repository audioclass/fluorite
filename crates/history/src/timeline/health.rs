//! Durable capture health. The observation counters are separate from the
//! eligibility of a sample to be called complete. An unclean epoch cannot
//! silently turn provisional coverage into healthy historical coverage.
use super::{STEPS, Timeline, align, checked_int, err};
use crate::{Result, WriterState, read_writer};
use rusqlite::{OptionalExtension, Transaction, params};

pub(crate) const MAX_PENDING: u64 = 600;
const MAX_FAULTS: u64 = 4096;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(i64)]
pub enum Reason {
    UncleanRestart = 1,
    EtwLoss = 2,
    IngressPressure = 3,
    LateEvent = 4,
    ClockGap = 5,
    CollectorError = 6,
}
impl Reason {
    fn from_int(n: i64) -> Result<Self> {
        match n {
            1 => Ok(Self::UncleanRestart),
            2 => Ok(Self::EtwLoss),
            3 => Ok(Self::IngressPressure),
            4 => Ok(Self::LateEvent),
            5 => Ok(Self::ClockGap),
            6 => Ok(Self::CollectorError),
            _ => Err(err("Invalid persisted capture fault reason")),
        }
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Gap {
    pub token: [u8; 16],
    pub reason: Reason,
    pub start: i64,
    pub end: i64,
    pub dropped_events: u64,
    pub dropped_sent: u64,
    pub dropped_received: u64,
}
impl Gap {
    fn validate(self) -> Result<Self> {
        if self.token == [0; 16]
            || self.start < 0
            || self.end <= self.start
            || self.reason == Reason::UncleanRestart
        {
            return Err(err("Invalid capture gap"));
        }
        checked_int(self.dropped_events)?;
        checked_int(self.dropped_sent)?;
        checked_int(self.dropped_received)?;
        Ok(self)
    }
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Fault {
    pub reason: Reason,
    pub start: i64,
    pub end: i64,
    pub dropped_events: u64,
    pub dropped_sent: u64,
    pub dropped_received: u64,
}
fn owned(tx: &Transaction<'_>, epoch: [u8; 16]) -> Result<WriterState> {
    let state = read_writer(tx)?.ok_or_else(|| err("No active capture epoch"))?;
    if state.clean || state.epoch != epoch {
        return Err(err("Capture health epoch mismatch or closed"));
    }
    Ok(state)
}
impl Timeline {
    /// Upgrade only known eligible, persisted seconds, in this active
    /// epoch, after the capture controller verifies health through a
    /// finalized boundary. Replaying a confirmation is idempotent.
    pub fn confirm_health(&mut self, epoch: [u8; 16], through: i64) -> Result<u64> {
        if through < 0 {
            return Err(err("Invalid capture confirmation boundary"));
        }
        self.check_wal_pressure()?;
        let tx = self
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        owned(&tx, epoch)?;
        let last: i64 = tx.query_row("SELECT last_second FROM timeline_state", [], |r| r.get(0))?;
        if through > last.saturating_add(1) {
            return Err(err("Capture confirmation extends beyond finalized seconds"));
        }
        let seconds = {
            let mut q =
                tx.prepare("SELECT at FROM pending_health WHERE at<?1 ORDER BY at LIMIT ?2")?;
            q.query_map(params![through, MAX_PENDING + 1], |r| r.get::<_, i64>(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?
        };
        if seconds.len() as u64 > MAX_PENDING {
            return Err(err("Pending health capacity exceeded"));
        }
        {
            let mut put=tx.prepare("UPDATE coverage SET complete=complete+1 WHERE tier=?1 AND bucket=?2 AND complete<observed")?;
            for at in &seconds {
                for (i, step) in STEPS.iter().enumerate() {
                    put.execute(params![i as i64, align(*at, *step)])?;
                }
            }
        }
        tx.execute("DELETE FROM pending_health WHERE at<?1", [through])?;
        tx.commit()?;
        Ok(seconds.len() as u64)
    }
    /// Record a fault, remove affected pending eligibility, and invalidate
    /// already-confirmed coverage if late evidence calls it into question.
    /// Observed byte totals remain observed totals, never made up to cover
    /// missing data. Retry of the identical token does not inflate counters.
    pub fn record_gap(&mut self, epoch: [u8; 16], gap: Gap) -> Result<bool> {
        let gap = gap.validate()?;
        self.check_wal_pressure()?;
        let tx = self
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        owned(&tx, epoch)?;
        let old=tx.query_row("SELECT start,end,events,tx,rx FROM health_faults WHERE epoch=?1 AND token=?2 AND reason=?3",
            params![&epoch[..],&gap.token[..],gap.reason as i64],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,i64>(1)?,r.get::<_,u64>(2)?,r.get::<_,u64>(3)?,r.get::<_,u64>(4)?))).optional()?;
        if let Some(old) = old {
            if old
                != (
                    gap.start,
                    gap.end,
                    gap.dropped_events,
                    gap.dropped_sent,
                    gap.dropped_received,
                )
            {
                return Err(err("Capture fault token reused with different data"));
            }
            tx.commit()?;
            return Ok(false);
        }
        invalidate(&tx, gap.start, gap.end)?;
        insert_fault(
            &tx,
            &epoch,
            &gap.token,
            Fault {
                reason: gap.reason,
                start: gap.start,
                end: gap.end,
                dropped_events: gap.dropped_events,
                dropped_sent: gap.dropped_sent,
                dropped_received: gap.dropped_received,
            },
        )?;
        tx.commit()?;
        Ok(true)
    }
    pub fn faults(&self, limit: usize) -> Result<Vec<Fault>> {
        if !(1..=128).contains(&limit) {
            return Err(err("Invalid fault query limit"));
        }
        let mut q = self.conn.prepare(
            "SELECT reason,start,end,events,tx,rx FROM health_faults ORDER BY seq DESC LIMIT ?1",
        )?;
        let records = q.query_map([limit as i64], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, u64>(3)?,
                r.get::<_, u64>(4)?,
                r.get::<_, u64>(5)?,
            ))
        })?;
        let mut result = Vec::new();
        for r in records {
            let (reason, start, end, dropped_events, dropped_sent, dropped_received) = r?;
            result.push(Fault {
                reason: Reason::from_int(reason)?,
                start,
                end,
                dropped_events,
                dropped_sent,
                dropped_received,
            })
        }
        Ok(result)
    }
}
fn invalidate(tx: &Transaction<'_>, start: i64, end: i64) -> Result<()> {
    let floor: i64 = tx.query_row("SELECT floor FROM tier_state WHERE tier=0", [], |r| {
        r.get(0)
    })?;
    // If exact one-second confirmation flags have aged out, an older
    // overlapping coarse bucket is conservatively not complete. For recent
    // flags, subtract only confirmed seconds in the requested range.
    for (i, step) in STEPS.iter().enumerate().skip(1) {
        let first = align(start, *step);
        let last = align(end - 1, *step);
        let old_end = end.min(floor);
        if old_end > start {
            tx.execute(
                "UPDATE coverage SET complete=0 WHERE tier=?1 AND bucket>=?2 AND bucket<=?3",
                params![i as i64, first, align(old_end - 1, *step)],
            )?;
        }
        tx.execute("UPDATE coverage AS coarse SET complete=max(0,complete-coalesce((
            SELECT SUM(fine.complete) FROM coverage AS fine WHERE fine.tier=0
              AND fine.bucket>=?4 AND fine.bucket<?5 AND fine.bucket>=coarse.bucket AND fine.bucket-coarse.bucket<?6
            ),0)) WHERE tier=?1 AND bucket>=?2 AND bucket<=?3",
            params![i as i64,first,last,start.max(floor),end,*step])?;
    }
    tx.execute(
        "UPDATE coverage SET complete=0 WHERE tier=0 AND bucket>=?1 AND bucket<?2",
        params![start, end],
    )?;
    tx.execute(
        "DELETE FROM pending_health WHERE at>=?1 AND at<?2",
        params![start, end],
    )?;
    Ok(())
}
fn insert_fault(tx: &Transaction<'_>, epoch: &[u8], token: &[u8; 16], fault: Fault) -> Result<()> {
    tx.execute("INSERT INTO health_faults(epoch,token,reason,start,end,events,tx,rx) VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
        params![epoch,&token[..],fault.reason as i64,fault.start,fault.end,checked_int(fault.dropped_events)?,checked_int(fault.dropped_sent)?,checked_int(fault.dropped_received)?])?;
    let count: u64 = tx.query_row("SELECT count(*) FROM health_faults", [], |r| r.get(0))?;
    if count > MAX_FAULTS {
        tx.execute("DELETE FROM health_faults WHERE seq IN (SELECT seq FROM health_faults ORDER BY seq LIMIT ?1)",[count-MAX_FAULTS])?;
    }
    Ok(())
}
pub(crate) fn recover_pending(tx: &Transaction<'_>, prior: &WriterState) -> Result<()> {
    let (first, last): (Option<i64>, Option<i64>) =
        tx.query_row("SELECT min(at),max(at) FROM pending_health", [], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })?;
    if let (Some(start), Some(last)) = (first, last) {
        let end = last
            .checked_add(1)
            .ok_or_else(|| err("Capture recovery boundary overflow"))?;
        let mut token = [0; 16];
        token[..8].copy_from_slice(&prior.sequence.to_le_bytes());
        insert_fault(
            tx,
            &prior.epoch,
            &token,
            Fault {
                reason: Reason::UncleanRestart,
                start,
                end,
                dropped_events: 0,
                dropped_sent: 0,
                dropped_received: 0,
            },
        )?;
        tx.execute("DELETE FROM pending_health", [])?;
    }
    Ok(())
}
pub(crate) fn prune_faults(tx: &Transaction<'_>, before: i64) -> Result<()> {
    tx.execute("DELETE FROM health_faults WHERE end<=?1", [before])?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        AppId,
        timeline::{AppSecond, Policy, Second, TimelineBatch},
    };
    use std::{
        path::PathBuf,
        sync::atomic::{AtomicU32, Ordering},
    };
    static NEXT: AtomicU32 = AtomicU32::new(0);
    struct Scratch(PathBuf);
    impl Scratch {
        fn new() -> Self {
            let p = std::env::temp_dir().join(format!(
                "fluorite-health-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir(&p).unwrap();
            Self(p)
        }
        fn db(&self) -> PathBuf {
            self.0.join("health.sqlite")
        }
    }
    impl Drop for Scratch {
        fn drop(&mut self) {
            for f in ["health.sqlite", "health.sqlite-wal", "health.sqlite-shm"] {
                let _ = std::fs::remove_file(self.0.join(f));
            }
            let _ = std::fs::remove_dir(&self.0);
        }
    }
    fn open(p: &Scratch) -> Timeline {
        let mut db = Timeline::open(&p.db(), Policy::default()).unwrap();
        db.begin_epoch([1; 16], false).unwrap();
        db
    }
    fn batch(seq: u64, now: i64, start: i64, count: i64) -> TimelineBatch {
        let mut id = [0; 16];
        id[..8].copy_from_slice(&seq.to_le_bytes());
        TimelineBatch::new(
            [1; 16],
            seq,
            id,
            now,
            (start..start + count)
                .map(|at| Second {
                    network_apps: None,
                    at,
                    complete: true,
                    apps: vec![AppSecond {
                        app: AppId::verified("synthetic").unwrap(),
                        sent: 10,
                        received: 20,
                        events: 1,
                    }],
                })
                .collect(),
        )
        .unwrap()
        .provisional()
    }
    fn gap(token: u8, start: i64, end: i64) -> Gap {
        Gap {
            token: [token; 16],
            reason: Reason::LateEvent,
            start,
            end,
            dropped_events: 1,
            dropped_sent: 3,
            dropped_received: 4,
        }
    }
    #[test]
    fn complete_only_after_confirmation_and_exact_invalidation_across_tiers() {
        let p = Scratch::new();
        let mut db = open(&p);
        db.write(&batch(1, 3605, 3600, 5)).unwrap();
        let g = db.graph(3600, 3605, 5, None).unwrap();
        assert_eq!(
            (
                g.points[0].sent,
                g.points[0].complete_seconds,
                g.points[0].observed_seconds
            ),
            (50, 0, 5)
        );
        assert!(db.finish_epoch([1; 16]).is_err());
        assert_eq!(db.confirm_health([1; 16], 3603).unwrap(), 3);
        assert_eq!(db.confirm_health([1; 16], 3603).unwrap(), 0);
        assert!(db.confirm_health([1; 16], 3606).is_err());
        assert_eq!(db.confirm_health([1; 16], 3605).unwrap(), 2);
        assert!(db.record_gap([1; 16], gap(2, 3601, 3603)).unwrap());
        assert!(!db.record_gap([1; 16], gap(2, 3601, 3603)).unwrap());
        assert!(db.record_gap([1; 16], gap(2, 3600, 3603)).is_err());
        for step in [1, 5, 60, 3600] {
            let g = db.graph(3600, 7200, step, None).unwrap();
            assert_eq!(g.points.iter().map(|p| p.complete_seconds).sum::<u64>(), 3);
            assert_eq!(g.points.iter().map(|p| p.observed_seconds).sum::<u64>(), 5);
            assert_eq!(g.points.iter().map(|p| p.sent).sum::<u64>(), 50);
        }
        assert_eq!(db.faults(10).unwrap().len(), 1);
        db.finish_epoch([1; 16]).unwrap();
        drop(db);
        let db = Timeline::open(&p.db(), Policy::default()).unwrap();
        assert_eq!(
            db.graph(3600, 3605, 5, None).unwrap().points[0].complete_seconds,
            3
        );
        assert_eq!(db.faults(10).unwrap()[0].dropped_events, 1);
    }
    #[test]
    fn gap_before_confirmation_never_becomes_complete() {
        let p = Scratch::new();
        let mut db = open(&p);
        db.write(&batch(1, 3610, 3600, 5)).unwrap();
        db.record_gap([1; 16], gap(1, 3601, 3604)).unwrap();
        assert_eq!(db.confirm_health([1; 16], 3605).unwrap(), 2);
        let g = db.graph(3600, 3605, 5, None).unwrap();
        assert_eq!(g.points[0].complete_seconds, 2);
        assert_eq!(g.points[0].sent, 50);
        db.finish_epoch([1; 16]).unwrap();
    }
    #[test]
    fn older_fault_with_expired_fine_flags_conservatively_invalidates_coarser_bucket() {
        let p = Scratch::new();
        let mut db = open(&p);
        db.write(&batch(1, 3605, 3600, 5)).unwrap();
        db.confirm_health([1; 16], 3605).unwrap();
        db.write(&batch(2, 8000, 7999, 1)).unwrap();
        db.confirm_health([1; 16], 8000).unwrap();
        assert!(db.graph(3600, 3605, 1, None).is_err());
        db.record_gap([1; 16], gap(4, 3601, 3602)).unwrap();
        let g = db.graph(3600, 3605, 5, None).unwrap();
        assert_eq!(g.points[0].complete_seconds, 0);
        assert_eq!(g.points[0].sent, 50);
        db.finish_epoch([1; 16]).unwrap();
    }
    #[test]
    fn interrupted_epoch_preserves_observed_bytes_but_cannot_confirm_old_provisional_seconds() {
        let p = Scratch::new();
        let mut db = open(&p);
        db.write(&batch(1, 3605, 3600, 5)).unwrap();
        db.confirm_health([1; 16], 3602).unwrap();
        drop(db);
        let mut db = Timeline::open(&p.db(), Policy::default()).unwrap();
        assert!(db.begin_epoch([2; 16], false).is_err());
        let start = db.begin_epoch([2; 16], true).unwrap();
        assert!(start.previous_unclean);
        assert_eq!(db.confirm_health([2; 16], 3605).unwrap(), 0);
        assert_eq!(
            db.graph(3600, 3605, 5, None).unwrap().points[0].complete_seconds,
            2
        );
        let f = db.faults(10).unwrap();
        assert_eq!(f[0].reason, Reason::UncleanRestart);
        assert_eq!((f[0].start, f[0].end), (3602, 3605));
        db.finish_epoch([2; 16]).unwrap();
    }
    #[test]
    fn abrupt_exit_child_fixture() {
        let Some(path) = std::env::var_os("FLUORITE_TEST_CRASH_DB") else {
            return;
        };
        let mut db = Timeline::open(&PathBuf::from(path), Policy::default()).unwrap();
        db.begin_epoch([1; 16], false).unwrap();
        db.write(&batch(1, 3605, 3600, 5)).unwrap();
        db.confirm_health([1; 16], 3602).unwrap();
        // Deliberately exit without dropping the connection or marking the
        // writer clean, leaving committed WAL and provisional eligibility.
        std::process::exit(91);
    }
    #[test]
    fn actual_child_exit_reopens_committed_wal_and_marks_unconfirmed_gap() {
        let p = Scratch::new();
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "timeline::health::tests::abrupt_exit_child_fixture",
                "--nocapture",
            ])
            .env("FLUORITE_TEST_CRASH_DB", p.db())
            .output()
            .unwrap();
        assert_eq!(child.status.code(), Some(91));
        let mut db = Timeline::open(&p.db(), Policy::default()).unwrap();
        assert!(db.begin_epoch([2; 16], false).is_err());
        assert!(db.begin_epoch([2; 16], true).unwrap().previous_unclean);
        let g = db.graph(3600, 3605, 5, None).unwrap();
        assert_eq!(
            (
                g.points[0].sent,
                g.points[0].complete_seconds,
                g.points[0].observed_seconds
            ),
            (50, 2, 5)
        );
        assert_eq!(db.faults(1).unwrap()[0].reason, Reason::UncleanRestart);
        db.finish_epoch([2; 16]).unwrap();
        assert!(db.checkpoint().unwrap());
    }
    #[test]
    fn protected_worker_does_not_claim_clean_when_confirmation_is_outstanding() {
        use crate::timeline::worker::Worker;
        let p = Scratch::new();
        let (w, _) = Worker::start(p.db(), Policy::default(), [1; 16], false).unwrap();
        let r = w
            .try_write(batch(1, 3605, 3600, 5))
            .ok()
            .unwrap()
            .recv()
            .unwrap();
        assert!(r.outcome.is_ok());
        assert!(w.shutdown().is_err());
        let mut db = Timeline::open(&p.db(), Policy::default()).unwrap();
        assert!(db.begin_epoch([2; 16], false).is_err());
    }
    #[test]
    fn provisional_capacity_is_atomic_and_confirmation_releases_it() {
        let p = Scratch::new();
        let mut db = open(&p);
        db.write(&batch(1, 3900, 3600, 300)).unwrap();
        db.write(&batch(2, 4200, 3900, 300)).unwrap();
        assert!(db.write(&batch(3, 4201, 4200, 1)).is_err());
        assert_eq!(
            db.graph(4200, 4201, 1, None).unwrap().points[0].observed_seconds,
            0
        );
        assert_eq!(db.confirm_health([1; 16], 4200).unwrap(), 600);
        db.write(&batch(3, 4201, 4200, 1)).unwrap();
        db.confirm_health([1; 16], 4201).unwrap();
        db.finish_epoch([1; 16]).unwrap();
    }
}
