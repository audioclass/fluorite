use fluorite_ipc::model::{self, AppSelector, LiveState};
fn main() -> std::io::Result<()> {
    let (state, end) = model::live_state()?;
    if state != LiveState::Available {
        return Err(std::io::Error::other("Collector not available"));
    }
    let end = end.ok_or_else(|| std::io::Error::other("Missing finalized window"))?;
    let start = end.saturating_sub(300);
    let g = model::graph(start, end, 1, &AppSelector::All)?;
    let a = model::apps(start, end, 1)?;
    let totals = g.points.iter().fold([0, 0, 0], |mut sum, p| {
        sum[0] += p.tx;
        sum[1] += p.rx;
        sum[2] += p.events;
        sum
    });
    if totals != a.total {
        return Err(std::io::Error::other("App rollup differs from graph"));
    }
    println!(
        "App rollup matched graph: rows={}, TX/RX={}/{}, events={}, observed={}/{} seconds",
        a.rows.len(),
        totals[0],
        totals[1],
        totals[2],
        a.observed,
        end - start
    );
    Ok(())
}
