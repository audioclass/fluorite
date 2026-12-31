//! Synthetic retention sizing and zoom conservation, no real traffic data.
//! History ages are populated sparsely at their retained resolution; the
//! last hour is populated for every second. Missing coverage is intentional.
use fluorite_history::{
    AppId, Result,
    timeline::{
        AppSecond, Graph, Policy, Second, Timeline, TimelineBatch, TimelineCommit, YEAR,
        worker::{QueueError, Receipt, Worker},
    },
};
use std::{collections::VecDeque, io, path::PathBuf, sync::mpsc::Receiver, time::Instant};
#[cfg(windows)]
use windows_sys::Win32::System::{
    ProcessStatus::{GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS, PROCESS_MEMORY_COUNTERS_EX},
    Threading::GetCurrentProcess,
};
struct Scratch(PathBuf);
impl Scratch {
    fn new() -> io::Result<Self> {
        let p =
            std::env::temp_dir().join(format!("fluorite-timeline-bench-{}", std::process::id()));
        std::fs::create_dir(&p)?;
        Ok(Self(p))
    }
    fn db(&self) -> PathBuf {
        self.0.join("timeline.sqlite")
    }
    fn size(&self) -> (u64, u64) {
        (
            std::fs::metadata(self.db()).map_or(0, |m| m.len()),
            std::fs::metadata(self.0.join("timeline.sqlite-wal")).map_or(0, |m| m.len()),
        )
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
        "{label}: WS {:.2} MiB, peak {:.2} MiB, private {:.2} MiB",
        c.WorkingSetSize as f64 / 1048576.,
        c.PeakWorkingSetSize as f64 / 1048576.,
        c.PrivateUsage as f64 / 1048576.
    );
    Ok(())
}
#[cfg(not(windows))]
fn memory(_: &str) -> io::Result<()> {
    Ok(())
}
fn check(rx: Receiver<Receipt>) -> Result<[u64; 4]> {
    let r = rx.recv()?;
    match r.outcome.map_err(io::Error::other)? {
        TimelineCommit::Applied { tiers, sequence } => {
            assert_eq!(sequence, r.batch.sequence());
            assert!(
                tiers
                    .iter()
                    .all(|t| t.age_evicted_rows == 0 && t.capacity_evicted_rows == 0)
            );
            Ok(tiers.map(|t| t.rows))
        }
        _ => Err(io::Error::other("Duplicate in synthetic fixture").into()),
    }
}
fn send(
    w: &Worker,
    pending: &mut VecDeque<Receiver<Receipt>>,
    mut b: TimelineBatch,
    last: &mut [u64; 4],
) -> Result<()> {
    while pending.len() >= 4 {
        *last = check(pending.pop_front().unwrap())?;
    }
    loop {
        match w.try_write(b) {
            Ok(r) => {
                pending.push_back(r);
                return Ok(());
            }
            Err(QueueError::Full(recovered)) => {
                b = recovered;
                *last = check(
                    pending
                        .pop_front()
                        .ok_or_else(|| io::Error::other("Queue full without receipts"))?,
                )?;
            }
            Err(QueueError::Closed(_)) => {
                return Err(io::Error::other("Timeline writer closed").into());
            }
        }
    }
}
#[derive(Clone, Copy, Default)]
struct Expected {
    tx: u64,
    rx: u64,
    events: u64,
    coverage: u64,
    peak_tx: u64,
    peak_rx: u64,
}
impl Expected {
    fn add(&mut self, o: Self) {
        self.tx += o.tx;
        self.rx += o.rx;
        self.events += o.events;
        self.coverage += o.coverage;
        self.peak_tx = self.peak_tx.max(o.peak_tx);
        self.peak_rx = self.peak_rx.max(o.peak_rx);
    }
    fn verify(self, g: &Graph) {
        assert_eq!(g.points.iter().map(|b| b.sent).sum::<u64>(), self.tx);
        assert_eq!(g.points.iter().map(|b| b.received).sum::<u64>(), self.rx);
        assert_eq!(g.points.iter().map(|b| b.events).sum::<u64>(), self.events);
        assert_eq!(
            g.points.iter().map(|b| b.observed_seconds).sum::<u64>(),
            self.coverage
        );
        assert_eq!(
            g.points.iter().map(|b| b.complete_seconds).sum::<u64>(),
            self.coverage
        );
        assert_eq!(
            g.points
                .iter()
                .map(|b| b.peak_sent_per_second)
                .max()
                .unwrap(),
            self.peak_tx
        );
        assert_eq!(
            g.points
                .iter()
                .map(|b| b.peak_received_per_second)
                .max()
                .unwrap(),
            self.peak_rx
        );
    }
}
fn main() -> Result<()> {
    let network = std::env::args().any(|arg| arg == "--network");
    let scratch = Scratch::new()?;
    let p = Policy::default();
    let end = 2_000_000_000i64 / 86400 * 86400;
    let cuts = [end - YEAR, end - 30 * 86400, end - 86400, end - 3600, end];
    let steps = [3600, 60, 5, 1];
    let sizes = [24, 10, 10, 10];
    let apps = (0..24)
        .map(|n| AppId::verified(&format!("synthetic-executable-{n:02}")))
        .collect::<Result<Vec<_>>>()?;
    let epoch = [7; 16];
    let (w, _) = Worker::start(scratch.db(), p, epoch, false)?;
    let mut pending = VecDeque::new();
    let mut seq = 0u64;
    let mut last = [0; 4];
    let mut expected = [Expected::default(); 4];
    let mut total_input = 0usize;
    let mut total_seconds = 0usize;
    let time = Instant::now();
    let mut max_query = DurationMetric::default();
    for tier in 0..4 {
        let mut seconds = Vec::new();
        let mut input = 0;
        for at in (cuts[tier]..cuts[tier + 1]).step_by(steps[tier] as usize) {
            let entries = apps[..sizes[tier]]
                .iter()
                .enumerate()
                .map(|(i, app)| {
                    let burst = if at % 300 == 0 { 100 } else { 1 };
                    AppSecond {
                        app: app.clone(),
                        sent: (i as u64 + 1) * burst * 1024,
                        received: (i as u64 + 1) * burst * 2048,
                        events: 1,
                    }
                })
                .collect::<Vec<_>>();
            let tx = entries.iter().map(|r| r.sent).sum();
            let rx = entries.iter().map(|r| r.received).sum();
            expected[tier].add(Expected {
                tx,
                rx,
                events: entries.len() as u64,
                coverage: 1,
                peak_tx: tx,
                peak_rx: rx,
            });
            input += entries.len();
            total_input += entries.len();
            total_seconds += 1;
            seconds.push(Second {
                network_apps: network.then(|| entries.clone()),
                at,
                complete: true,
                apps: entries,
            });
            if input >= 1800 || seconds.len() >= 280 {
                seq += 1;
                let mut id = [0; 16];
                id[..8].copy_from_slice(&seq.to_le_bytes());
                send(
                    &w,
                    &mut pending,
                    TimelineBatch::new(epoch, seq, id, end, std::mem::take(&mut seconds))?,
                    &mut last,
                )?;
                input = 0;
                if seq.is_multiple_of(64) {
                    let qstart = Instant::now();
                    let graph = w.graph(cuts[0], end, 10800, None)?;
                    assert_eq!(graph.points.len(), 2928);
                    max_query.observe(qstart.elapsed().as_secs_f64());
                }
            }
        }
        if !seconds.is_empty() {
            seq += 1;
            let mut id = [0; 16];
            id[..8].copy_from_slice(&seq.to_le_bytes());
            send(
                &w,
                &mut pending,
                TimelineBatch::new(epoch, seq, id, end, seconds)?,
                &mut last,
            )?;
        }
        while let Some(rx) = pending.pop_front() {
            last = check(rx)?;
        }
        println!(
            "Phase {tier}: elapsed {:.3}s; retained usage rows {:?}",
            time.elapsed().as_secs_f64(),
            last
        );
    }
    let ingest = time.elapsed();
    let done = w.shutdown()?;
    assert!(done.clean && done.checkpoint_complete);
    let (db, wal) = scratch.size();
    println!(
        "Input {total_input} app samples, {total_seconds} observed seconds; {seq} batches; retained rows {:?}",
        last
    );
    println!(
        "Ingest {:.3}s; database {:.2} MiB; WAL {} bytes after checkpoint; {} concurrent-ingestion graph queries, max {:.1} ms",
        ingest.as_secs_f64(),
        db as f64 / 1048576.,
        wal,
        max_query.count,
        max_query.maximum * 1000.
    );
    memory("Ingest")?;
    let db = Timeline::open(&scratch.db(), p)?;
    let mut running = Expected::default();
    for n in (0..4).rev() {
        running.add(expected[n]);
        let step = [10800, 900, 30, 1][n];
        let t = Instant::now();
        let g = db.graph(cuts[n], end, step, None)?;
        running.verify(&g);
        if network {
            running.verify(&db.graph_scoped(cuts[n], end, step, None, true)?);
        }
        println!(
            "Window {n} / step {step}s, source {}s, {} points: exact totals, peaks and coverage; {:.1} ms",
            g.source_resolution,
            g.points.len(),
            t.elapsed().as_secs_f64() * 1000.
        );
    }
    for step in [1, 5, 60, 3600] {
        expected[3].verify(&db.graph(cuts[3], end, step, None)?);
    }
    memory("Reopened and verified all four resolutions")?;
    Ok(())
}
#[derive(Default)]
struct DurationMetric {
    count: usize,
    maximum: f64,
}
impl DurationMetric {
    fn observe(&mut self, v: f64) {
        self.count += 1;
        self.maximum = self.maximum.max(v);
    }
}
