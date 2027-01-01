//! Read-only native IPC proof for the seeded lab fixture while collecting.
use fluorite_ipc::model::{self, AppSelector, LiveState, TrafficScope};
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let a: Vec<_> = std::env::args().skip(1).collect();
    if a.len() != 2 {
        return Err("usage: sqlite_recovery_probe <start> <end>".into());
    }
    let start: i64 = a[0].parse()?;
    let end: i64 = a[1].parse()?;
    let expected = [64 * 3600 * 12345u64, 64 * 3600 * 67890u64, 64 * 3600u64];
    for scope in [TrafficScope::All, TrafficScope::Network] {
        let v = model::apps_scoped(start, end, 5, scope)?;
        assert_eq!(v.total, expected);
        assert_eq!(v.rows.len(), 64);
        assert_eq!(v.complete, 3600);
        println!(
            "Synthetic history {scope:?}: {:?}, {} apps, {} complete seconds",
            v.total,
            v.rows.len(),
            v.complete
        );
        let g = model::graph_scoped(start, end, 5, &AppSelector::All, scope)?;
        let totals = g.points.iter().fold([0; 3], |mut x, p| {
            x[0] += p.tx;
            x[1] += p.rx;
            x[2] += p.events;
            x
        });
        assert_eq!(totals, expected);
    }
    let until = std::time::Instant::now() + std::time::Duration::from_secs(70);
    loop {
        let (state, last) = model::live_state()?;
        if state == LiveState::Available
            && let Some(last) = last
            && last > end + 3600
            && let Ok(g) = model::graph(last - 30, last, 1, &AppSelector::All)
            && g.points.iter().map(|x| x.complete).sum::<u64>() == 30
        {
            println!("PASS: fresh 30-second collection and exact synthetic history.");
            break;
        }
        if std::time::Instant::now() >= until {
            return Err("no verified new 30s interval".into());
        }
        std::thread::sleep(std::time::Duration::from_secs(3));
    }
    Ok(())
}
