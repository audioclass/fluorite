//! Read-only fixed-interval scope qualification. Supply an exact synthetic
//! fixture executable path (or --all) and optionally a finalized start/end.
//! Print aggregate counts only, never application paths or endpoint addresses.
use fluorite_ipc::model::{self, AppSelector, LiveState, TrafficScope};
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
fn counts(g: &model::Graph) -> [u64; 7] {
    let mut a = [0u64; 7];
    for p in &g.points {
        for (sum, n) in a[..5]
            .iter_mut()
            .zip([p.tx, p.rx, p.events, p.observed, p.complete])
        {
            *sum = sum.checked_add(n).expect("valid aggregate");
        }
        a[5] = a[5].max(p.peak_tx);
        a[6] = a[6].max(p.peak_rx);
    }
    a
}
fn main() -> Result<()> {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    if args.len() != 1 && args.len() != 3 {
        return Err("Usage: scope_probe PATH|--all [start end]".into());
    }
    let app = if args[0] == "--all" {
        AppSelector::All
    } else {
        AppSelector::Path(args[0].clone())
    };
    let (start, end) = if args.len() == 3 {
        (args[1].parse::<i64>()?, args[2].parse::<i64>()?)
    } else {
        let (state, end) = model::live_state()?;
        if state != LiveState::Available {
            return Err("Collector unavailable".into());
        }
        let end = end.ok_or("Missing finalized watermark")?;
        (end.saturating_sub(30), end)
    };
    let all = counts(&model::graph_scoped(
        start,
        end,
        1,
        &app,
        TrafficScope::All,
    )?);
    let net = counts(&model::graph_scoped(
        start,
        end,
        1,
        &app,
        TrafficScope::Network,
    )?);
    if net.iter().zip(all).any(|(&a, b)| a > b) {
        return Err("Scoped result exceeds all traffic".into());
    }
    let output = |name: &str, x: [u64; 7]| {
        println!(
            "{name}: tx={} rx={} events={} observed={} complete={} peak_tx={} peak_rx={}",
            x[0], x[1], x[2], x[3], x[4], x[5], x[6]
        )
    };
    println!("Finalized interval [{start},{end})");
    output("All", all);
    output("Network", net);
    for scope in [TrafficScope::All, TrafficScope::Network] {
        // Recent destinations publish a short window independently of
        // history's requested interval. Compare the exact peer window.
        let p = model::peers_scoped(&app, scope)?;
        let g = counts(&model::graph_scoped(p.start, p.end, 1, &app, scope)?);
        if p.total != [g[0], g[1], g[2]] || p.observed != g[3] || p.complete != g[4] {
            return Err("Peer totals disagree with matching finalized history".into());
        }
        if scope == TrafficScope::Network
            && p.rows.iter().any(|p| match p.address.ip() {
                std::net::IpAddr::V4(ip) => ip.is_loopback(),
                std::net::IpAddr::V6(ip) => {
                    ip.is_loopback() || ip.to_ipv4_mapped().is_some_and(|ip| ip.is_loopback())
                }
            })
        {
            return Err("Network peer list contains loopback".into());
        }
        println!(
            "{scope:?} peer window [{},{}): tx={} rx={} events={} observed={} complete={} entries={}",
            p.start,
            p.end,
            p.total[0],
            p.total[1],
            p.total[2],
            p.observed,
            p.complete,
            p.rows.len()
        );
    }
    for scope in [TrafficScope::All, TrafficScope::Network] {
        match fluorite_ipc::preview::observed_traffic_scoped(scope) {
            Ok(p) => println!(
                "{scope:?} provisional observation available, bins={}",
                p.bins.len()
            ),
            Err(_) => println!("{scope:?} provisional observation unavailable"),
        }
    }
    Ok(())
}
