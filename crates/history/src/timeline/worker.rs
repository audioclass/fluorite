//! Bounded asynchronous timeline writer. The sole DB connection owns queries
//! as well as writes, so dashboard paging cannot pin a second WAL snapshot.
use super::{
    AppTotals, CountryTotals, Graph, Policy, TierStatus, Timeline, TimelineBatch, TimelineCommit,
    health::{Fault, Gap},
};
use crate::{AppId, EpochStart, Result};
use std::{
    io,
    path::PathBuf,
    sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender, TryRecvError, TrySendError},
    thread::{self, JoinHandle},
};
const CAPACITY: usize = 4;
type Reply<T> = mpsc::Sender<std::result::Result<T, String>>;
pub struct Receipt {
    pub batch: TimelineBatch,
    pub outcome: std::result::Result<TimelineCommit, String>,
}
pub enum QueueError {
    Full(TimelineBatch),
    Closed(TimelineBatch),
}
#[derive(Debug, Eq, PartialEq)]
pub struct Shutdown {
    pub clean: bool,
    pub checkpoint_complete: bool,
}
enum Request {
    Write(TimelineBatch, mpsc::Sender<Receipt>),
    Graph {
        start: i64,
        end: i64,
        step: i64,
        app: Option<AppId>,
        reply: Reply<Graph>,
    },
    Retention {
        seconds: i64,
        now: i64,
        reply: Reply<[TierStatus; 4]>,
    },
    Reclaim {
        max_pages: u32,
        reply: Reply<(u64, bool)>,
    },
    Status(Reply<[TierStatus; 4]>),
    Confirm {
        through: i64,
        reply: Reply<u64>,
    },
    Gap {
        gap: Gap,
        reply: Reply<bool>,
    },
    LastSecond(Reply<i64>),
    Faults {
        limit: usize,
        reply: Reply<Vec<Fault>>,
    },
    Stop(Reply<Shutdown>),
}
fn close(db: &mut Timeline, epoch: [u8; 16], failed: bool) -> Result<Shutdown> {
    if !failed {
        db.finish_epoch(epoch)?;
    }
    Ok(Shutdown {
        clean: !failed,
        checkpoint_complete: db.checkpoint()?,
    })
}
enum ReadRequest {
    KnownApps {
        after: String,
        reply: Reply<Vec<String>>,
    },
    AppTotals {
        start: i64,
        end: i64,
        step: i64,
        network: bool,
        reply: Reply<AppTotals>,
    },
    CountryTotals {
        start: i64,
        end: i64,
        step: i64,
        app: Option<AppId>,
        network: bool,
        reply: Reply<CountryTotals>,
    },
    Graph {
        start: i64,
        end: i64,
        step: i64,
        app: Option<AppId>,
        network: bool,
        reply: Reply<Graph>,
    },
    Status(Reply<[TierStatus; 4]>),
}
/// Cloneable read-only lane, independent of the bounded write/control queue.
#[derive(Clone)]
pub struct Reader {
    tx: SyncSender<ReadRequest>,
}
impl Reader {
    pub fn known_apps(&self, after: String) -> Result<Vec<String>> {
        let (reply, rx) = mpsc::channel();
        self.tx
            .try_send(ReadRequest::KnownApps { after, reply })
            .map_err(|_| io::Error::other("Timeline busy"))?;
        Ok(rx
            .recv_timeout(std::time::Duration::from_secs(2))?
            .map_err(io::Error::other)?)
    }
    pub fn app_totals(&self, start: i64, end: i64, step: i64) -> Result<AppTotals> {
        self.app_totals_scoped(start, end, step, false)
    }
    pub fn app_totals_scoped(
        &self,
        start: i64,
        end: i64,
        step: i64,
        network: bool,
    ) -> Result<AppTotals> {
        let (reply, rx) = mpsc::channel();
        self.tx
            .try_send(ReadRequest::AppTotals {
                start,
                end,
                step,
                network,
                reply,
            })
            .map_err(|_| io::Error::other("Timeline busy"))?;
        Ok(rx
            .recv_timeout(std::time::Duration::from_secs(2))?
            .map_err(io::Error::other)?)
    }
    pub fn country_totals(
        &self,
        start: i64,
        end: i64,
        step: i64,
        app: Option<AppId>,
        network: bool,
    ) -> Result<CountryTotals> {
        let (reply, rx) = mpsc::channel();
        self.tx
            .try_send(ReadRequest::CountryTotals {
                start,
                end,
                step,
                app,
                network,
                reply,
            })
            .map_err(|_| io::Error::other("Timeline busy"))?;
        Ok(rx
            .recv_timeout(std::time::Duration::from_secs(2))?
            .map_err(io::Error::other)?)
    }
    pub fn read_graph(&self, start: i64, end: i64, step: i64, app: Option<AppId>) -> Result<Graph> {
        self.read_graph_scoped(start, end, step, app, false)
    }
    pub fn read_graph_scoped(
        &self,
        start: i64,
        end: i64,
        step: i64,
        app: Option<AppId>,
        network: bool,
    ) -> Result<Graph> {
        let (reply, rx) = mpsc::channel();
        self.tx
            .try_send(ReadRequest::Graph {
                start,
                end,
                step,
                app,
                network,
                reply,
            })
            .map_err(|_| io::Error::other("Timeline busy"))?;
        Ok(rx
            .recv_timeout(std::time::Duration::from_secs(2))?
            .map_err(io::Error::other)?)
    }
    pub fn read_status(&self) -> Result<[TierStatus; 4]> {
        let (reply, rx) = mpsc::channel();
        self.tx
            .try_send(ReadRequest::Status(reply))
            .map_err(|_| io::Error::other("Timeline busy"))?;
        Ok(rx
            .recv_timeout(std::time::Duration::from_secs(2))?
            .map_err(io::Error::other)?)
    }
}
fn service_read(db: &mut Timeline, request: ReadRequest) {
    match request {
        ReadRequest::KnownApps { after, reply } => {
            let _ = reply.send(db.known_apps(&after).map_err(|e| e.to_string()));
        }
        ReadRequest::AppTotals {
            start,
            end,
            step,
            network,
            reply,
        } => {
            let _ = reply.send(
                db.app_totals_scoped(start, end, step, network)
                    .map_err(|e| e.to_string()),
            );
        }
        ReadRequest::CountryTotals {
            start,
            end,
            step,
            app,
            network,
            reply,
        } => {
            let _ = reply.send(
                db.country_totals(start, end, step, app.as_ref(), network)
                    .map_err(|e| e.to_string()),
            );
        }
        ReadRequest::Graph {
            start,
            end,
            step,
            app,
            network,
            reply,
        } => {
            let _ = reply.send(
                db.graph_scoped(start, end, step, app.as_ref(), network)
                    .map_err(|e| e.to_string()),
            );
        }
        ReadRequest::Status(reply) => {
            let _ = reply.send(db.status().map_err(|e| e.to_string()));
        }
    }
}

// Separate bounded control lane: external callers cannot occupy owner write
// slots. A queued mutation is declined if its deadline has already elapsed.
// An in-flight atomic commit can finish after a client timeout; read back.
enum SettingRequest {
    Get(Reply<i64>),
    Set {
        expected: i64,
        desired: i64,
        deadline: std::time::Instant,
        reply: Reply<i64>,
    },
}
#[derive(Clone)]
pub struct Settings {
    tx: SyncSender<SettingRequest>,
}
impl Settings {
    pub fn retention(&self) -> Result<i64> {
        let (reply, rx) = mpsc::channel();
        self.tx
            .try_send(SettingRequest::Get(reply))
            .map_err(|_| io::Error::other("Settings busy"))?;
        Ok(rx
            .recv_timeout(std::time::Duration::from_secs(2))?
            .map_err(io::Error::other)?)
    }
    pub fn set_retention(&self, expected: i64, desired: i64) -> Result<i64> {
        if !(3600..=super::YEAR).contains(&expected) || !(3600..=super::YEAR).contains(&desired) {
            return Err(io::Error::other("Invalid retention horizon").into());
        }
        let (reply, rx) = mpsc::channel();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        self.tx
            .try_send(SettingRequest::Set {
                expected,
                desired,
                deadline,
                reply,
            })
            .map_err(|_| io::Error::other("Settings busy"))?;
        Ok(rx
            .recv_timeout(std::time::Duration::from_secs(2))?
            .map_err(io::Error::other)?)
    }
}
fn service_setting(db: &mut Timeline, request: SettingRequest) {
    match request {
        SettingRequest::Get(reply) => {
            let _ = reply.send(Ok(db.retention_seconds()));
        }
        SettingRequest::Set {
            expected,
            desired,
            deadline,
            reply,
        } => {
            let result = (|| {
                if std::time::Instant::now() >= deadline {
                    return Err(io::Error::other("Settings request expired").into());
                }
                if db.retention_seconds() != expected {
                    return Err(io::Error::other("Retention changed; refresh and review").into());
                }
                // Use the capture's committed observation boundary, not
                // an externally supplied clock or a future wall-clock jump.
                if expected != desired {
                    let now = db.last_second()?.saturating_add(1).max(0);
                    db.change_retention(desired, now)?;
                }
                Ok(db.retention_seconds())
            })()
            .map_err(|e: Box<dyn std::error::Error>| e.to_string());
            let _ = reply.send(result);
        }
    }
}

fn serve(
    mut db: Timeline,
    epoch: [u8; 16],
    rx: Receiver<Request>,
    reads: Receiver<ReadRequest>,
    settings: Receiver<SettingRequest>,
) {
    let mut failed = false;
    loop {
        // Owner writes, control and shutdown win over queued external reads.
        // One in-progress SQL read may finish, but readers cannot occupy
        // a writer slot or keep the writer alive after its owner drops.
        let request = match rx.try_recv() {
            Ok(r) => r,
            Err(TryRecvError::Disconnected) => break,
            Err(TryRecvError::Empty) => {
                if let Ok(setting) = settings.try_recv() {
                    service_setting(&mut db, setting);
                    continue;
                }
                if let Ok(query) = reads.try_recv() {
                    service_read(&mut db, query);
                    continue;
                }
                match rx.recv_timeout(std::time::Duration::from_millis(25)) {
                    Ok(r) => r,
                    Err(RecvTimeoutError::Timeout) => continue,
                    Err(RecvTimeoutError::Disconnected) => break,
                }
            }
        };
        match request {
            Request::Write(batch, reply) => {
                let outcome = db.write(&batch).map_err(|e| e.to_string());
                failed |= outcome.is_err();
                let _ = reply.send(Receipt { batch, outcome });
            }
            Request::Graph {
                start,
                end,
                step,
                app,
                reply,
            } => {
                let _ = reply.send(
                    db.graph(start, end, step, app.as_ref())
                        .map_err(|e| e.to_string()),
                );
            }
            Request::Retention {
                seconds,
                now,
                reply,
            } => {
                let _ = reply.send(db.change_retention(seconds, now).map_err(|e| e.to_string()));
            }
            Request::Reclaim { max_pages, reply } => {
                let _ = reply.send(db.reclaim_storage(max_pages).map_err(|e| e.to_string()));
            }
            Request::Status(reply) => {
                let _ = reply.send(db.status().map_err(|e| e.to_string()));
            }
            Request::Confirm { through, reply } => {
                let result = db.confirm_health(epoch, through).map_err(|e| e.to_string());
                failed |= result.is_err();
                let _ = reply.send(result);
            }
            Request::Gap { gap, reply } => {
                let result = db.record_gap(epoch, gap).map_err(|e| e.to_string());
                failed |= result.is_err();
                let _ = reply.send(result);
            }
            Request::LastSecond(reply) => {
                let _ = reply.send(db.last_second().map_err(|e| e.to_string()));
            }
            Request::Faults { limit, reply } => {
                let _ = reply.send(db.faults(limit).map_err(|e| e.to_string()));
            }
            Request::Stop(reply) => {
                let _ = reply.send(close(&mut db, epoch, failed).map_err(|e| e.to_string()));
                return;
            }
        }
    }
    if let Err(e) = close(&mut db, epoch, failed) {
        eprintln!("Timeline shutdown: {e}");
    }
}
pub struct Worker {
    tx: Option<SyncSender<Request>>,
    reader: Option<Reader>,
    settings: Option<Settings>,
    join: Option<JoinHandle<()>>,
}
impl Worker {
    pub fn start(
        path: PathBuf,
        policy: Policy,
        epoch: [u8; 16],
        recover_unclean: bool,
    ) -> Result<(Self, EpochStart)> {
        let (tx, rx) = mpsc::sync_channel(CAPACITY);
        let (read_tx, read_rx) = mpsc::sync_channel(1);
        let (setting_tx, setting_rx) = mpsc::sync_channel(1);
        let (ready, wait) = mpsc::sync_channel(1);
        let join = thread::Builder::new()
            .name("fluorite-timeline-writer".into())
            .spawn(move || {
                match Timeline::open(&path, policy).and_then(|mut db| {
                    let start = db.begin_epoch(epoch, recover_unclean)?;
                    Ok((db, start))
                }) {
                    Ok((db, start)) => {
                        if ready.send(Ok(start)).is_ok() {
                            serve(db, epoch, rx, read_rx, setting_rx)
                        }
                    }
                    Err(e) => {
                        let _ = ready.send(Err(e.to_string()));
                    }
                }
            })?;
        match wait.recv() {
            Ok(Ok(start)) => Ok((
                Self {
                    tx: Some(tx),
                    reader: Some(Reader { tx: read_tx }),
                    settings: Some(Settings { tx: setting_tx }),
                    join: Some(join),
                },
                start,
            )),
            Ok(Err(e)) => {
                let _ = join.join();
                Err(io::Error::other(e).into())
            }
            Err(_) => {
                let _ = join.join();
                Err(io::Error::other("Timeline startup terminated").into())
            }
        }
    }
    pub fn try_write(
        &self,
        batch: TimelineBatch,
    ) -> std::result::Result<Receiver<Receipt>, QueueError> {
        let Some(tx) = &self.tx else {
            return Err(QueueError::Closed(batch));
        };
        let (reply, rx) = mpsc::channel();
        match tx.try_send(Request::Write(batch, reply)) {
            Ok(()) => Ok(rx),
            Err(TrySendError::Full(Request::Write(b, _))) => Err(QueueError::Full(b)),
            Err(TrySendError::Disconnected(Request::Write(b, _))) => Err(QueueError::Closed(b)),
            _ => unreachable!("Only a write request is submitted here"),
        }
    }
    pub fn graph(&self, start: i64, end: i64, step: i64, app: Option<AppId>) -> Result<Graph> {
        let (tx, rx) = mpsc::channel();
        self.tx
            .as_ref()
            .ok_or_else(|| io::Error::other("Timeline worker closed"))?
            .send(Request::Graph {
                start,
                end,
                step,
                app,
                reply: tx,
            })
            .map_err(|_| io::Error::other("Timeline worker disconnected"))?;
        Ok(rx.recv()?.map_err(io::Error::other)?)
    }
    pub fn settings(&self) -> Result<Settings> {
        self.settings
            .clone()
            .ok_or_else(|| io::Error::other("Timeline settings closed").into())
    }
    pub fn reader(&self) -> Result<Reader> {
        self.reader
            .clone()
            .ok_or_else(|| io::Error::other("Timeline worker closed").into())
    }
    pub fn read_graph(&self, start: i64, end: i64, step: i64, app: Option<AppId>) -> Result<Graph> {
        self.reader()?.read_graph(start, end, step, app)
    }
    pub fn read_status(&self) -> Result<[TierStatus; 4]> {
        self.reader()?.read_status()
    }
    pub fn change_retention(&self, seconds: i64, now: i64) -> Result<[TierStatus; 4]> {
        let (reply, rx) = mpsc::channel();
        self.tx
            .as_ref()
            .ok_or_else(|| io::Error::other("Timeline worker closed"))?
            .send(Request::Retention {
                seconds,
                now,
                reply,
            })
            .map_err(|_| io::Error::other("Timeline worker disconnected"))?;
        Ok(rx.recv()?.map_err(io::Error::other)?)
    }
    pub fn reclaim_storage(&self, max_pages: u32) -> Result<(u64, bool)> {
        let (reply, rx) = mpsc::channel();
        self.tx
            .as_ref()
            .ok_or_else(|| io::Error::other("Timeline worker closed"))?
            .send(Request::Reclaim { max_pages, reply })
            .map_err(|_| io::Error::other("Timeline worker disconnected"))?;
        Ok(rx.recv()?.map_err(io::Error::other)?)
    }
    pub fn status(&self) -> Result<[TierStatus; 4]> {
        let (reply, rx) = mpsc::channel();
        self.tx
            .as_ref()
            .ok_or_else(|| io::Error::other("Timeline worker closed"))?
            .send(Request::Status(reply))
            .map_err(|_| io::Error::other("Timeline worker disconnected"))?;
        Ok(rx.recv()?.map_err(io::Error::other)?)
    }
    pub fn confirm_health(&self, through: i64) -> Result<u64> {
        let (reply, rx) = mpsc::channel();
        self.tx
            .as_ref()
            .ok_or_else(|| io::Error::other("Timeline worker closed"))?
            .send(Request::Confirm { through, reply })
            .map_err(|_| io::Error::other("Timeline worker disconnected"))?;
        Ok(rx.recv()?.map_err(io::Error::other)?)
    }
    pub fn record_gap(&self, gap: Gap) -> Result<bool> {
        let (reply, rx) = mpsc::channel();
        self.tx
            .as_ref()
            .ok_or_else(|| io::Error::other("Timeline worker closed"))?
            .send(Request::Gap { gap, reply })
            .map_err(|_| io::Error::other("Timeline worker disconnected"))?;
        Ok(rx.recv()?.map_err(io::Error::other)?)
    }
    pub fn last_second(&self) -> Result<i64> {
        let (reply, rx) = mpsc::channel();
        self.tx
            .as_ref()
            .ok_or_else(|| io::Error::other("Timeline worker closed"))?
            .send(Request::LastSecond(reply))
            .map_err(|_| io::Error::other("Timeline worker disconnected"))?;
        Ok(rx.recv()?.map_err(io::Error::other)?)
    }
    pub fn faults(&self, limit: usize) -> Result<Vec<Fault>> {
        let (reply, rx) = mpsc::channel();
        self.tx
            .as_ref()
            .ok_or_else(|| io::Error::other("Timeline worker closed"))?
            .send(Request::Faults { limit, reply })
            .map_err(|_| io::Error::other("Timeline worker disconnected"))?;
        Ok(rx.recv()?.map_err(io::Error::other)?)
    }
    pub fn shutdown(mut self) -> Result<Shutdown> {
        let (reply, rx) = mpsc::channel();
        let tx = self
            .tx
            .take()
            .ok_or_else(|| io::Error::other("Timeline worker closed"))?;
        tx.send(Request::Stop(reply))
            .map_err(|_| io::Error::other("Timeline worker disconnected"))?;
        drop(tx);
        let response = rx.recv()?.map_err(io::Error::other);
        if self.join.take().is_some_and(|j| j.join().is_err()) {
            return Err(io::Error::other("Timeline worker panicked").into());
        }
        Ok(response?)
    }
}
impl Drop for Worker {
    fn drop(&mut self) {
        drop(self.tx.take());
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_setting_lane_cannot_consume_owner_write_slot() {
        let (tx, rx) = mpsc::sync_channel(1);
        let (stx, srx) = mpsc::sync_channel(1);
        let (reply, _) = mpsc::channel();
        stx.try_send(SettingRequest::Get(reply)).ok().unwrap();
        let worker = Worker {
            tx: Some(tx),
            reader: None,
            settings: Some(Settings { tx: stx }),
            join: None,
        };
        assert!(
            worker
                .settings()
                .unwrap()
                .set_retention(super::super::YEAR, 3600)
                .is_err()
        );
        let batch = TimelineBatch::new(
            [1; 16],
            1,
            [2; 16],
            10,
            vec![super::super::Second {
                network_apps: None,
                at: 9,
                complete: true,
                apps: vec![],
            }],
        )
        .unwrap();
        assert!(worker.try_write(batch).is_ok());
        assert!(matches!(rx.try_recv(), Ok(Request::Write(_, _))));
        assert!(matches!(srx.try_recv(), Ok(SettingRequest::Get(_))));
    }

    #[test]
    fn full_external_read_lane_cannot_consume_owner_write_slot() {
        let (tx, rx) = mpsc::sync_channel(1);
        let (rtx, rrx) = mpsc::sync_channel(1);
        let (reply, _) = mpsc::channel();
        rtx.try_send(ReadRequest::Status(reply)).ok().unwrap();
        let worker = Worker {
            tx: Some(tx),
            reader: Some(Reader { tx: rtx }),
            settings: None,
            join: None,
        };
        assert!(worker.reader().unwrap().read_status().is_err());
        let batch = TimelineBatch::new(
            [1; 16],
            1,
            [2; 16],
            10,
            vec![super::super::Second {
                network_apps: None,
                at: 9,
                complete: true,
                apps: vec![],
            }],
        )
        .unwrap();
        assert!(worker.try_write(batch).is_ok());
        assert!(matches!(rx.try_recv(), Ok(Request::Write(_, _))));
        assert!(matches!(rrx.try_recv(), Ok(ReadRequest::Status(_))));
    }
    #[test]
    fn full_or_disconnected_queue_returns_original_immutable_batch() {
        let (tx, rx) = mpsc::sync_channel(0);
        let worker = Worker {
            tx: Some(tx),
            reader: None,
            settings: None,
            join: None,
        };
        let batch = TimelineBatch::new(
            [1; 16],
            1,
            [2; 16],
            10,
            vec![super::super::Second {
                network_apps: None,
                at: 9,
                complete: true,
                apps: vec![],
            }],
        )
        .unwrap();
        let held = match worker.try_write(batch.clone()) {
            Err(QueueError::Full(recovered)) => recovered,
            _ => panic!("Expected full queue"),
        };
        assert_eq!(held.seconds(), batch.seconds());
        assert_eq!(held.sequence(), batch.sequence());
        drop(rx);
        match worker.try_write(held) {
            Err(QueueError::Closed(recovered)) => {
                assert_eq!(recovered.seconds(), batch.seconds());
                assert_eq!(recovered.sequence(), batch.sequence());
            }
            _ => panic!("Expected disconnected queue"),
        }
    }
}
