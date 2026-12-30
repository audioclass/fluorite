//! Single-owner background history worker. This is intentionally not an
//! installed Windows service, and has no public IPC surface. Its bounded
//! queue is for a future collector's aggregator, never the ETW callback.
use crate::{Batch, Config, Cursor, EpochStart, OrderedCommit, Page, Result, Store};
use std::{
    io,
    path::PathBuf,
    sync::mpsc::{self, Receiver, SyncSender, TrySendError},
    thread::{self, JoinHandle},
};

const QUEUE_CAPACITY: usize = 4;
type Reply<T> = mpsc::Sender<std::result::Result<T, String>>;
pub struct WriteReply {
    pub batch: Batch,
    pub outcome: std::result::Result<OrderedCommit, String>,
}
pub enum QueueError {
    Full(Batch),
    Disconnected(Batch),
}
#[derive(Debug, Eq, PartialEq)]
pub struct StopReport {
    pub clean_epoch: bool,
    pub checkpoint_complete: bool,
}
enum Request {
    Commit {
        batch: Batch,
        reply: mpsc::Sender<WriteReply>,
    },
    Page {
        start: i64,
        end: i64,
        after: Option<Cursor>,
        limit: usize,
        reply: Reply<Page>,
    },
    Stop {
        reply: Reply<StopReport>,
    },
}

fn enqueue(
    sender: &SyncSender<Request>,
    batch: Batch,
) -> std::result::Result<Receiver<WriteReply>, QueueError> {
    let (reply, rx) = mpsc::channel();
    match sender.try_send(Request::Commit { batch, reply }) {
        Ok(()) => Ok(rx),
        Err(TrySendError::Full(Request::Commit { batch, .. })) => Err(QueueError::Full(batch)),
        Err(TrySendError::Disconnected(Request::Commit { batch, .. })) => {
            Err(QueueError::Disconnected(batch))
        }
        _ => unreachable!("Only a commit request is submitted here"),
    }
}
fn complete(store: &mut Store, epoch: [u8; 16], unresolved: bool) -> Result<StopReport> {
    // An acknowledged error keeps the epoch visibly unclean. Committed data
    // remains durable; later recovery must reconcile the writer watermark.
    if !unresolved {
        store.finish_epoch(epoch)?;
    }
    let checkpoint_complete = store.checkpoint()?;
    Ok(StopReport {
        clean_epoch: !unresolved,
        checkpoint_complete,
    })
}
fn run(mut store: Store, epoch: [u8; 16], rx: Receiver<Request>) {
    let mut unresolved = false;
    while let Ok(request) = rx.recv() {
        match request {
            Request::Commit { batch, reply } => {
                let outcome = store
                    .write_ordered(&batch)
                    .map_err(|error| error.to_string());
                unresolved |= outcome.is_err();
                // If the caller vanished, never replay here. The batch
                // watermark makes an explicit identical retry idempotent.
                let _ = reply.send(WriteReply { batch, outcome });
            }
            Request::Page {
                start,
                end,
                after,
                limit,
                reply,
            } => {
                let _ = reply.send(
                    store
                        .page(start, end, after.as_ref(), limit)
                        .map_err(|error| error.to_string()),
                );
            }
            Request::Stop { reply } => {
                let _ = reply.send(
                    complete(&mut store, epoch, unresolved).map_err(|error| error.to_string()),
                );
                return;
            }
        }
    }
    if let Err(error) = complete(&mut store, epoch, unresolved) {
        eprintln!("History worker shutdown: {error}");
    }
}

pub struct Worker {
    sender: Option<SyncSender<Request>>,
    join: Option<JoinHandle<()>>,
}
impl Worker {
    /// Only a verified exclusive service owner may set recover_unclean.
    /// Start returns after the database opens and the epoch is established.
    pub fn start(
        path: PathBuf,
        config: Config,
        epoch: [u8; 16],
        recover_unclean: bool,
    ) -> Result<(Self, EpochStart)> {
        let (sender, rx) = mpsc::sync_channel(QUEUE_CAPACITY);
        let (ready, ready_rx) = mpsc::sync_channel(1);
        let join = thread::Builder::new()
            .name("fluorite-history-writer".to_owned())
            .spawn(move || {
                match Store::open(&path, config).and_then(|mut store| {
                    let status = store.begin_epoch(epoch, recover_unclean)?;
                    Ok((store, status))
                }) {
                    Ok((store, status)) => {
                        if ready.send(Ok(status)).is_ok() {
                            run(store, epoch, rx);
                        }
                    }
                    Err(error) => {
                        let _ = ready.send(Err(error.to_string()));
                    }
                }
            })?;
        match ready_rx.recv() {
            Ok(Ok(status)) => Ok((
                Self {
                    sender: Some(sender),
                    join: Some(join),
                },
                status,
            )),
            Ok(Err(error)) => {
                let _ = join.join();
                Err(io::Error::other(error).into())
            }
            Err(_) => {
                let _ = join.join();
                Err(io::Error::other("History writer exited during startup").into())
            }
        }
    }
    /// A full queue returns the original immutable batch; do not truncate it
    /// or count submission as durable storage. Collectors should backpressure
    /// at their aggregation boundary and report any eventual loss explicitly.
    pub fn try_commit(
        &self,
        batch: Batch,
    ) -> std::result::Result<Receiver<WriteReply>, QueueError> {
        match &self.sender {
            Some(sender) => enqueue(sender, batch),
            None => Err(QueueError::Disconnected(batch)),
        }
    }
    pub fn page(&self, start: i64, end: i64, after: Option<Cursor>, limit: usize) -> Result<Page> {
        let (reply, rx) = mpsc::channel();
        self.sender
            .as_ref()
            .ok_or_else(|| io::Error::other("History worker closed"))?
            .send(Request::Page {
                start,
                end,
                after,
                limit,
                reply,
            })
            .map_err(|_| io::Error::other("History worker disconnected"))?;
        Ok(rx
            .recv()
            .map_err(|_| io::Error::other("History query response lost"))?
            .map_err(io::Error::other)?)
    }
    /// FIFO barrier: previously accepted writes finish before the checkpoint.
    /// If the worker panicked or a response was lost, report an error.
    pub fn shutdown(mut self) -> Result<StopReport> {
        let (reply, rx) = mpsc::channel();
        let sender = self
            .sender
            .take()
            .ok_or_else(|| io::Error::other("History worker closed"))?;
        sender
            .send(Request::Stop { reply })
            .map_err(|_| io::Error::other("History worker disconnected"))?;
        drop(sender);
        let report = rx
            .recv()
            .map_err(|_| io::Error::other("History shutdown response lost"))?
            .map_err(io::Error::other);
        if self.join.take().is_some_and(|j| j.join().is_err()) {
            return Err(io::Error::other("History worker panicked").into());
        }
        Ok(report?)
    }
}
impl Drop for Worker {
    fn drop(&mut self) {
        drop(self.sender.take());
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AppId, Row};
    #[test]
    fn full_queue_returns_original_batch() {
        let (send, _rx) = mpsc::sync_channel(1);
        let batch = |seq| {
            Batch::new(
                [1; 16],
                seq,
                [seq as u8; 16],
                vec![Row {
                    minute: 60,
                    app: AppId::unknown(),
                    sent: seq,
                    received: 0,
                    events: 1,
                }],
                60,
            )
            .unwrap()
        };
        assert!(enqueue(&send, batch(1)).is_ok());
        match enqueue(&send, batch(2)) {
            Err(QueueError::Full(returned)) => {
                assert_eq!(returned.sequence(), 2);
                assert_eq!(returned.rows()[0].sent, 2);
            }
            _ => panic!("Expected full queue to return original batch"),
        }
    }
}
