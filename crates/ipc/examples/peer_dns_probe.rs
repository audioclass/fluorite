//! Read-only lab qualification, never print unrelated endpoints or names.
use fluorite_ipc::model::{self, AppSelector, PeerName, TrafficScope, Transport};
use std::net::SocketAddr;
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    if args.len() != 2 {
        return Err(
            "usage: peer_dns_probe <loopback endpoint> <fixture.test|ambiguous|unknown>".into(),
        );
    }
    let addr: SocketAddr = args[0].parse()?;
    if !addr.ip().is_loopback() {
        return Err("lab-only loopback fixture required".into());
    }
    let peers = model::peers_scoped(&AppSelector::All, TrafficScope::All)?;
    let r = peers
        .rows
        .iter()
        .find(|r| r.transport == Transport::Tcp && r.address == addr)
        .ok_or("fixture peer unavailable")?;
    let good = match (&r.name, args[1].as_str()) {
        (PeerName::Observed(n), expected) if expected.ends_with(".test") => n == expected,
        (PeerName::Ambiguous { names, .. }, "ambiguous") => {
            names.iter().any(|n| n == "fluorite-dns-fixture.test")
                && names.iter().any(|n| n == "fluorite-dns-other.test")
        }
        (PeerName::Unknown, "unknown") => true,
        _ => false,
    };
    let graph = model::graph(peers.start, peers.end, 1, &AppSelector::All)?;
    let totals = graph.points.iter().fold([0u64; 3], |mut s, p| {
        for (total, n) in s.iter_mut().zip([p.tx, p.rx, p.events]) {
            *total += n;
        }
        s
    });
    println!(
        "Fixture peer present; DNS expected={good}; accounting exact={}; measured events={}; total fixture bytes={}",
        totals == peers.total,
        r.traffic[2],
        r.traffic[0] + r.traffic[1]
    );
    if !good || totals != peers.total || r.traffic[2] == 0 {
        return Err("DNS fixture mismatch".into());
    }
    Ok(())
}
