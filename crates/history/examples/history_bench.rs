//! Finite synthetic stress test; uses no live capture or installed service.
//! Creates one unique temporary database and deletes only its own fixture.
use fluorite_history::{
    AppId, Batch, Config, OrderedCommit, Row, Store,
    worker::{QueueError, Worker, WriteReply},
};
use std::{collections::VecDeque, io, path::PathBuf, sync::mpsc::Receiver, time::Instant};
#[cfg(windows)]
use windows_sys::Win32::System::{
    ProcessStatus::{GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS, PROCESS_MEMORY_COUNTERS_EX},
    Threading::GetCurrentProcess,
};

const ROWS: usize = 500_000;
const APPS: usize = 100;
const BATCH: usize = 1000;
struct Scratch(PathBuf);
impl Scratch {
    fn new() -> io::Result<Self> {
        let folder =
            std::env::temp_dir().join(format!("fluorite-history-bench-{}", std::process::id()));
        std::fs::create_dir(&folder)?;
        Ok(Self(folder))
    }
    fn db(&self) -> PathBuf {
        self.0.join("synthetic.sqlite")
    }
    fn sizes(&self) -> (u64, u64) {
        (
            std::fs::metadata(self.db()).map_or(0, |m| m.len()),
            std::fs::metadata(self.0.join("synthetic.sqlite-wal")).map_or(0, |m| m.len()),
        )
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        for file in [
            "synthetic.sqlite",
            "synthetic.sqlite-wal",
            "synthetic.sqlite-shm",
        ] {
            let _ = std::fs::remove_file(self.0.join(file));
        }
        let _ = std::fs::remove_dir(&self.0);
    }
}
#[cfg(windows)]
fn memory(label: &str) -> io::Result<()> {
    let mut c: PROCESS_MEMORY_COUNTERS_EX = unsafe { std::mem::zeroed() };
    c.cb = std::mem::size_of::<PROCESS_MEMORY_COUNTERS_EX>() as u32;
    if unsafe {
        GetProcessMemoryInfo(
            GetCurrentProcess(),
            (&raw mut c).cast::<PROCESS_MEMORY_COUNTERS>(),
            c.cb,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    println!(
        "{label}: working set {:.2} MiB, peak {:.2} MiB, private bytes {:.2} MiB",
        c.WorkingSetSize as f64 / 1048576.0,
        c.PeakWorkingSetSize as f64 / 1048576.0,
        c.PrivateUsage as f64 / 1048576.0
    );
    Ok(())
}
#[cfg(not(windows))]
fn memory(_: &str) -> io::Result<()> {
    Ok(())
}
fn consume(rx: Receiver<WriteReply>) -> fluorite_history::Result<u64> {
    let response = rx.recv()?;
    match response.outcome.map_err(io::Error::other)? {
        OrderedCommit::Applied { sequence, report } => {
            assert_eq!(sequence, response.batch.sequence());
            assert_eq!(report.late_age.rows + report.late_capacity.rows, 0);
            Ok(report.capacity.rows)
        }
        _ => Err(io::Error::other("Unexpected duplicate during benchmark").into()),
    }
}
fn worker_ingest(
    scratch: &Scratch,
    config: Config,
    apps: &[AppId],
) -> fluorite_history::Result<u64> {
    let epoch = [3u8; 16];
    let (worker, start) = Worker::start(scratch.db(), config, epoch, false)?;
    assert_eq!(start.last_sequence, 0);
    let mut pending = VecDeque::new();
    let mut rows = Vec::with_capacity(BATCH);
    let mut seq = 0u64;
    let mut pruned = 0u64;
    let mut backpressure = 0u64;
    for n in 0..ROWS {
        let minute = (n / APPS) as i64 * 60;
        rows.push(Row {
            minute,
            app: apps[n % APPS].clone(),
            sent: 1024,
            received: 2048,
            events: 2,
        });
        if rows.len() == BATCH {
            seq += 1;
            let mut id = [0u8; 16];
            id[..8].copy_from_slice(&seq.to_le_bytes());
            let mut batch = Batch::new(
                epoch,
                seq,
                id,
                std::mem::replace(&mut rows, Vec::with_capacity(BATCH)),
                minute,
            )?;
            loop {
                match worker.try_commit(batch) {
                    Ok(reply) => {
                        pending.push_back(reply);
                        break;
                    }
                    Err(QueueError::Full(returned)) => {
                        backpressure += 1;
                        batch = returned;
                        let reply = pending.pop_front().ok_or_else(|| {
                            io::Error::other("Unexpected queue saturation without pending batches")
                        })?;
                        pruned += consume(reply)?;
                    }
                    Err(QueueError::Disconnected(_)) => {
                        return Err(io::Error::other("Worker disconnected").into());
                    }
                }
            }
            // Maximum four queued batches plus one in flight. Keep caller's
            // outstanding completion receipts bounded too.
            if pending.len() >= 5 {
                pruned += consume(pending.pop_front().unwrap())?;
            }
        }
        if (n + 1) % 100_000 == 0 {
            let t = Instant::now();
            let page = worker.page(0, (ROWS / APPS) as i64 * 60, None, 512)?;
            println!(
                "Worker page during ingest: {} rows, {:.3} ms",
                page.rows.len(),
                t.elapsed().as_secs_f64() * 1000.0
            );
            let (db, wal) = scratch.sizes();
            println!(
                "Worker submitted {} rows; DB {:.2} MiB, WAL {:.2} MiB",
                n + 1,
                db as f64 / 1048576.0,
                wal as f64 / 1048576.0
            );
            memory("worker ingest")?;
        }
    }
    let stop = worker.shutdown()?;
    assert!(stop.clean_epoch && stop.checkpoint_complete);
    for reply in pending {
        pruned += consume(reply)?;
    }
    println!("Explicit backpressure retries (no lost rows): {backpressure}");
    Ok(pruned)
}
fn direct_ingest(
    scratch: &Scratch,
    config: Config,
    apps: &[AppId],
) -> fluorite_history::Result<u64> {
    let mut store = Store::open(&scratch.db(), config)?;
    println!(
        "SQLite {}; {ROWS} synthetic rows, {} row cap",
        store.sqlite_version()?,
        config.max_rows
    );
    let mut pruned = 0u64;
    let mut rows = Vec::with_capacity(BATCH);
    for n in 0..ROWS {
        let minute = (n / APPS) as i64 * 60;
        rows.push(Row {
            minute,
            app: apps[n % APPS].clone(),
            sent: 1024,
            received: 2048,
            events: 2,
        });
        if rows.len() == BATCH {
            let report = store.write_batch(&rows, minute)?;
            pruned += report.capacity.rows;
            rows.clear();
        }
        if (n + 1) % 100_000 == 0 {
            let (db, wal) = scratch.sizes();
            println!(
                "Processed {} rows; DB {:.2} MiB, WAL {:.2} MiB",
                n + 1,
                db as f64 / 1048576.0,
                wal as f64 / 1048576.0
            );
            memory("ingest")?;
        }
    }
    assert!(rows.is_empty());
    assert!(store.checkpoint()?);
    Ok(pruned)
}
fn main() -> fluorite_history::Result<()> {
    let scratch = Scratch::new()?;
    let config = Config::default();
    let apps: Vec<_> = (0..APPS)
        .map(|i| {
            AppId::verified(&format!(
                "synthetic:fixture/example_application/install_{i}/bin/test_application_{i}.exe"
            ))
        })
        .collect::<fluorite_history::Result<_>>()?;
    let start = Instant::now();
    let pruned = if std::env::args().any(|a| a == "--worker") {
        println!(
            "Ordered background worker; {ROWS} synthetic rows, {} row cap",
            config.max_rows
        );
        worker_ingest(&scratch, config, &apps)?
    } else {
        direct_ingest(&scratch, config, &apps)?
    };
    println!(
        "Ingest time {:.3}s; capacity pruned {pruned}",
        start.elapsed().as_secs_f64()
    );
    assert_eq!(pruned, ROWS as u64 - u64::from(config.max_rows));
    let (db, wal) = scratch.sizes();
    println!(
        "Checkpointed DB {:.2} MiB; WAL {:.2} MiB",
        db as f64 / 1048576.0,
        wal as f64 / 1048576.0
    );
    let store = Store::open(&scratch.db(), config)?;
    let mut cursor = None;
    let mut retained = 0usize;
    let mut tx = 0;
    let mut rx = 0;
    let start = Instant::now();
    loop {
        let page = store.page(0, (ROWS / APPS) as i64 * 60, cursor.as_ref(), 512)?;
        retained += page.rows.len();
        for row in page.rows {
            tx += row.sent;
            rx += row.received;
        }
        cursor = page.next;
        if cursor.is_none() {
            break;
        }
    }
    println!(
        "Reopen + paged scan: {retained} rows, {tx} TX bytes, {rx} RX bytes, {:.3}s scan",
        start.elapsed().as_secs_f64()
    );
    assert_eq!(retained, config.max_rows as usize);
    assert_eq!((tx, rx), (retained as u64 * 1024, retained as u64 * 2048));
    memory("after paged scan")?;
    drop(store);
    println!("PASS (synthetic history only)");
    Ok(())
}
