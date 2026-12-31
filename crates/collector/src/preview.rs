//! Bounded, ephemeral all-app traffic by event time. The 250-ms observation
//! bins are not durable coverage; no app labels or inferred zeroes.
use crate::attribution::{Network, Totals};
use fluorite_ipc::preview::{BIN_MS, MAX_BINS};
use std::{
    io,
    time::{Duration, Instant},
};

pub const MAX_AGE: Duration = Duration::from_millis(1500);
#[derive(Debug, Clone, Copy)]
struct Bucket {
    start_ms: i64,
    totals: Totals,
    network: Totals,
}
#[derive(Default)]
pub struct Ring {
    bins: [Option<Bucket>; MAX_BINS],
}
impl Ring {
    #[cfg(test)]
    pub fn observe(&mut self, at_ms: i64, n: Network) {
        self.observe_scoped(at_ms, n, true)
    }
    pub fn observe_scoped(&mut self, at_ms: i64, n: Network, network: bool) {
        if at_ms < 0 {
            return;
        }
        let start_ms = at_ms - at_ms.rem_euclid(BIN_MS);
        let index = (start_ms / BIN_MS).rem_euclid(MAX_BINS as i64) as usize;
        let slot = &mut self.bins[index];
        // An older reordered event may not displace a newer ring occupant.
        if slot.is_some_and(|b| b.start_ms > start_ms) {
            return;
        }
        let b = slot.get_or_insert(Bucket {
            start_ms,
            totals: Totals::default(),
            network: Totals::default(),
        });
        if b.start_ms != start_ms {
            *b = Bucket {
                start_ms,
                totals: Totals::default(),
                network: Totals::default(),
            };
        }
        b.totals.add(n);
        if network {
            b.network.add(n);
        }
    }
    pub fn snapshot(&self, as_of_ms: i64) -> Snapshot {
        let latest = as_of_ms - as_of_ms.rem_euclid(BIN_MS);
        let oldest = latest.saturating_sub((MAX_BINS as i64 - 1) * BIN_MS);
        let mut bins: Vec<_> = self
            .bins
            .iter()
            .flatten()
            .copied()
            .filter(|b| b.start_ms >= oldest && b.start_ms <= latest)
            .collect();
        bins.sort_unstable_by_key(|b| b.start_ms);
        Snapshot {
            as_of_ms,
            bins,
            copied: Instant::now(),
        }
    }
}
pub struct Snapshot {
    as_of_ms: i64,
    bins: Vec<Bucket>,
    copied: Instant,
}
impl Snapshot {
    pub fn body(&self, verified_end: Option<i64>) -> io::Result<Vec<u8>> {
        self.body_scoped(verified_end, false)
    }
    pub fn body_scoped(&self, verified_end: Option<i64>, network: bool) -> io::Result<Vec<u8>> {
        if self.copied.elapsed() > MAX_AGE || self.as_of_ms < 0 {
            return Err(io::Error::other("Observed traffic unavailable"));
        }
        let verified = match verified_end {
            Some(e) => e
                .checked_mul(1000)
                .filter(|m| *m >= 0 && *m <= self.as_of_ms)
                .ok_or_else(|| io::Error::other("Observed traffic boundary unavailable"))?,
            None => -1,
        };
        let included = self
            .bins
            .iter()
            .filter(|b| b.start_ms >= verified && (!network || b.network.events != 0));

        let mut out = Vec::with_capacity(20 + self.bins.len() * 32);
        out.extend(self.as_of_ms.to_le_bytes());
        out.extend(verified.to_le_bytes());
        out.extend((included.clone().count() as u32).to_le_bytes());
        for b in included {
            out.extend(b.start_ms.to_le_bytes());
            let totals = if network { b.network } else { b.totals };
            for v in [totals.sent, totals.received, totals.events] {
                out.extend(v.to_le_bytes());
            }
        }
        Ok(out)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::Direction;
    fn n(direction: Direction, bytes: u32) -> Network {
        Network {
            pid: 1,
            time: 0,
            direction,
            bytes,
        }
    }
    #[test]
    fn scoped_quarter_bins_exclude_loopback_without_fake_zero() {
        let mut r = Ring::default();
        r.observe_scoped(1000, n(Direction::Send, 9), false);
        r.observe_scoped(1250, n(Direction::Send, 4), true);
        r.observe_scoped(1260, n(Direction::Send, 17), false);
        r.observe_scoped(1500, n(Direction::Receive, 6), true);
        let snap = r.snapshot(1600);
        let net = fluorite_ipc::preview::decode(&snap.body_scoped(Some(1), true).unwrap()).unwrap();
        let all = fluorite_ipc::preview::decode(&snap.body(Some(1)).unwrap()).unwrap();
        assert_eq!(all.bins.len(), 3);
        assert_eq!(net.bins.len(), 2);
        assert_eq!(
            (net.bins[0].start_ms, net.bins[0].tx, net.bins[0].events),
            (1250, 4, 1)
        );
        assert_eq!(net.bins[1].rx, 6);
    }
    #[test]
    fn event_time_sparse_reorder_and_verified_clip() {
        let mut r = Ring::default();
        r.observe(3010, n(Direction::Receive, 100));
        r.observe(1001, n(Direction::Send, 3));
        r.observe(1020, n(Direction::Send, 7));
        r.observe(1015, n(Direction::Receive, 4));
        let a = fluorite_ipc::preview::decode(&r.snapshot(3250).body(None).unwrap()).unwrap();
        assert_eq!(a.bins.len(), 2);
        assert_eq!((a.bins[0].tx, a.bins[0].rx, a.bins[0].events), (10, 4, 3));
        let a = fluorite_ipc::preview::decode(&r.snapshot(3250).body(Some(2)).unwrap()).unwrap();
        assert_eq!(a.bins.len(), 1);
        assert_eq!((a.bins[0].start_ms, a.bins[0].rx), (3000, 100));
        assert!(r.snapshot(3250).body(Some(4)).is_err());
        r.observe(9001, n(Direction::Send, 9));
        r.observe(1002, n(Direction::Send, 99));
        let a = fluorite_ipc::preview::decode(&r.snapshot(9001).body(Some(9)).unwrap()).unwrap();
        assert_eq!(a.bins.len(), 1);
        assert_eq!(a.bins[0].tx, 9);
        assert!(
            fluorite_ipc::preview::decode(&r.snapshot(20000).body(None).unwrap())
                .unwrap()
                .bins
                .is_empty()
        );
        let mut stale = r.snapshot(9001);
        stale.copied -= MAX_AGE + Duration::from_millis(1);
        assert!(stale.body(None).is_err());
    }
}
