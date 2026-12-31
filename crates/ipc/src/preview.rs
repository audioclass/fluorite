//! Short-lived, unattributed, observed traffic only. NOT confirmed history
//! or instantaneous link utilization; ETW may deliver its buffers late.
use crate::{Endpoint, request};
use std::io;

pub const BIN_MS: i64 = 250;
pub const MAX_BINS: usize = 32;
pub const OP: u8 = 9;
pub const NETWORK_OP: u8 = 13;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ObservedBin {
    /// UTC Unix milliseconds; start of the 250-ms event-time bin.
    pub start_ms: i64,
    pub tx: u64,
    pub rx: u64,
    pub events: u64,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservedTraffic {
    /// Time at which the collector copied its in-memory observation buffer.
    pub as_of_ms: i64,
    /// Exclusive verified watermark. Never render provisional bins below
    /// this boundary beside durable history.
    pub verified_through_ms: Option<i64>,
    /// Sparse lower-bound observations only. Missing bins are NOT zero. Even
    /// present bins, including elapsed intervals, are not complete.
    pub bins: Vec<ObservedBin>,
}
fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "Invalid observed traffic reply")
}
pub fn decode(b: &[u8]) -> io::Result<ObservedTraffic> {
    if b.len() < 20 {
        return Err(invalid());
    }
    let i = |at: usize| i64::from_le_bytes(b[at..at + 8].try_into().unwrap());
    let u = |at: usize| u64::from_le_bytes(b[at..at + 8].try_into().unwrap());
    let as_of_ms = i(0);
    let verified = i(8);
    let count = u32::from_le_bytes(b[16..20].try_into().unwrap()) as usize;
    if as_of_ms < 0
        || verified < -1
        || verified > as_of_ms
        || (verified != -1 && verified % 1000 != 0)
        || count > MAX_BINS
        || b.len() != 20 + count * 32
    {
        return Err(invalid());
    }
    let latest = as_of_ms - as_of_ms.rem_euclid(BIN_MS);
    let oldest = latest.saturating_sub((MAX_BINS as i64 - 1) * BIN_MS).max(0);
    let mut bins = Vec::with_capacity(count);
    for n in 0..count {
        let at = 20 + n * 32;
        let p = ObservedBin {
            start_ms: i(at),
            tx: u(at + 8),
            rx: u(at + 16),
            events: u(at + 24),
        };
        if p.start_ms < oldest
            || p.start_ms > latest
            || p.start_ms < verified
            || p.start_ms % BIN_MS != 0
            || p.events == 0
            || bins
                .last()
                .is_some_and(|prev: &ObservedBin| prev.start_ms >= p.start_ms)
        {
            return Err(invalid());
        }
        bins.push(p);
    }
    Ok(ObservedTraffic {
        as_of_ms,
        verified_through_ms: (verified != -1).then_some(verified),
        bins,
    })
}
/// Fast, memory-only read; unsupported/old collector or expired observations
/// returns an error. An empty success means no delivered events in the
/// provisional window, not that there was no traffic.
pub fn observed_traffic() -> io::Result<ObservedTraffic> {
    observed_traffic_scoped(crate::model::TrafficScope::All)
}
pub fn observed_traffic_scoped(scope: crate::model::TrafficScope) -> io::Result<ObservedTraffic> {
    let op = if scope == crate::model::TrafficScope::Network {
        NETWORK_OP
    } else {
        OP
    };
    decode(&request(Endpoint::Collector, op, &[])?)
}
#[cfg(test)]
mod tests {
    use super::*;
    fn body(asof: i64, verified: i64, bins: &[(i64, u64, u64, u64)]) -> Vec<u8> {
        let mut b = asof.to_le_bytes().to_vec();
        b.extend(verified.to_le_bytes());
        b.extend((bins.len() as u32).to_le_bytes());
        for (t, tx, rx, e) in bins {
            b.extend(t.to_le_bytes());
            for v in [tx, rx, e] {
                b.extend(v.to_le_bytes());
            }
        }
        b
    }
    #[test]
    fn strict_sparse_preview() {
        let b = body(3251, 2000, &[(2000, 4, 0, 1), (3000, 0, 18, 2)]);
        let p = decode(&b).unwrap();
        assert_eq!(p.verified_through_ms, Some(2000));
        assert_eq!(p.bins.len(), 2);
        assert_eq!(p.bins[1].rx, 18);
        assert!(decode(&body(3251, 2000, &[(1750, 4, 0, 1)])).is_err());
        assert!(decode(&body(3251, 2000, &[(3000, 4, 0, 0)])).is_err());
        assert!(decode(&body(3251, 2000, &[(3000, 4, 0, 1), (3000, 0, 18, 2)])).is_err());
        assert!(decode(&body(3251, 2000, &[(3001, 4, 0, 1)])).is_err());
        assert!(decode(&body(3251, 2000, &[(3500, 4, 0, 1)])).is_err());
        assert!(decode(&body(12000, -1, &[(3000, 4, 0, 1)])).is_err());
        assert!(decode(&body(3251, 4000, &[])).is_err());
        assert!(decode(&body(3251, 2250, &[])).is_err());
        assert!(decode(&body(3251, 2000, &[])).unwrap().bins.is_empty());
        assert!(decode(&b[..b.len() - 1]).is_err());
    }
}
