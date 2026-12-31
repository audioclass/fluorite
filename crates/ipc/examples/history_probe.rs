//! Read-only historical snapshot for native upgrade qualification. The same
//! finalized interval can be queried before and after replacement.
use fluorite_ipc::model::{self, AppSelector, LiveState};
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    let (start, end) = match args.as_slice() {
        [] => {
            let (state, end) = model::live_state()?;
            if state != LiveState::Available {
                return Err("Collector unavailable".into());
            }
            let end = end.ok_or("No finalized seconds")?;
            (end.saturating_sub(30), end)
        }
        [a, b] => (a.parse::<i64>()?, b.parse::<i64>()?),
        _ => return Err("Usage: history_probe [start end]".into()),
    };
    let graph = model::graph(start, end, 1, &AppSelector::All)?;
    let total = graph.points.iter().fold([0u128; 6], |mut a, p| {
        for (i, n) in [p.tx, p.rx, p.events, p.observed, p.complete, p.peak_rx]
            .into_iter()
            .enumerate()
        {
            a[i] += n as u128;
        }
        a
    });
    println!(
        "{start} {end} {} {} {} {} {} {}",
        total[0], total[1], total[2], total[3], total[4], total[5]
    );
    if total[4] != (end - start) as u128 {
        return Err("Incomplete fixture coverage".into());
    }
    Ok(())
}
