//! Bounded asynchronous timeline writer. The sole DB connection owns queries
//! as well as writes, so dashboard paging cannot pin a second WAL snapshot.
use super::{
    Graph, Policy, TierStatus, Timeline, TimelineBatch, TimelineCommit,
    health::{Fault, Gap},
};
use crate::{AppId, EpochStart, Result};
use std::{
    io,
    path::PathBuf,
    sync::mpsc::{self, Receiver, SyncSender, TrySendError},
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
fn serve(mut db: Timeline, epoch: [u8; 16], rx: Receiver<Request>) {
    let mut failed = false;
    while let Ok(request) = rx.recv() {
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
                            serve(db, epoch, rx)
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
    // IPC callers may not wait indefinitely or fill the writer queue.
    pub fn read_graph(&self, start: i64, end: i64, step: i64, app: Option<AppId>) -> Result<Graph> {
        let (reply, rx) = mpsc::channel();
        self.tx
            .as_ref()
            .ok_or_else(|| io::Error::other("Timeline worker closed"))?
            .try_send(Request::Graph {
                start,
                end,
                step,
                app,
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
            .as_ref()
            .ok_or_else(|| io::Error::other("Timeline worker closed"))?
            .try_send(Request::Status(reply))
            .map_err(|_| io::Error::other("Timeline busy"))?;
        Ok(rx
            .recv_timeout(std::time::Duration::from_secs(2))?
            .map_err(io::Error::other)?)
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
    fn full_or_disconnected_queue_returns_original_immutable_batch() {
        let (tx, rx) = mpsc::sync_channel(0);
        let worker = Worker {
            tx: Some(tx),
            join: None,
        };
        let batch = TimelineBatch::new(
            [1; 16],
            1,
            [2; 16],
            10,
            vec![super::super::Second {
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
