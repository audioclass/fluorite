//! Bounded recent endpoint detail, independent of durable app totals.
//! Endpoint keys are packet peer IP/port and transport, not inferred host
//! names, local ephemeral ports or payload inspection. Optional passive DNS evidence only annotates exact retained peer rows.
use crate::{
    attribution::{Network, Totals},
    net::{Direction, Flow, Protocol},
};
use std::{
    collections::{HashMap, VecDeque},
    net::SocketAddr,
};
const MINUTES: usize = 5;
const PER_MINUTE: usize = 512;
const UNKNOWN: &str = "@unknown";

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct Peer {
    pub transport: Protocol,
    pub address: SocketAddr,
}
impl Peer {
    /// Normalize IPv4-mapped IPv6 before testing loopback. Preserve
    /// LAN, tunnel and other non-loopback peers; this is not Internet-only.
    pub fn is_loopback(self) -> bool {
        match self.address.ip() {
            std::net::IpAddr::V4(ip) => ip.is_loopback(),
            std::net::IpAddr::V6(ip) => {
                ip.is_loopback() || ip.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
            }
        }
    }
    pub fn from_flow(flow: Flow) -> Self {
        Self {
            transport: flow.protocol,
            address: match flow.direction {
                Direction::Send => flow.destination,
                Direction::Receive => flow.source,
            },
        }
    }
}
#[derive(Clone, Copy, Debug)]
pub struct Net {
    pub network: Network,
    pub peer: Peer,
}
#[derive(Default, Clone)]
struct Minute {
    start: i64,
    apps: HashMap<String, HashMap<Peer, Totals>>,
    names: HashMap<String, HashMap<Peer, crate::dns::Evidence>>,
    rows: usize,
    total: Totals,
    network_total: Totals,
    overflow: Totals,
    network_overflow: Totals,
}
/// Retains the current aligned UTC minute plus the previous four; no
/// restart history claim. Exact application totals remain in the timeline.
#[derive(Clone)]
pub struct Recent {
    minutes: VecDeque<Minute>,
    first: Option<i64>,
    end: i64,
    cap: usize,
    dns_generation: u64,
}
impl Default for Recent {
    fn default() -> Self {
        Self {
            minutes: VecDeque::new(),
            first: None,
            end: 0,
            cap: PER_MINUTE,
            dns_generation: 0,
        }
    }
}
pub struct Detail {
    pub start: i64,
    pub end: i64,
    pub peers: HashMap<Peer, Totals>,
    pub names: HashMap<Peer, crate::dns::Evidence>,
    pub listed: Totals,
    pub all: Totals,
    pub overflow: Totals,
    pub rows: usize,
}
impl Recent {
    pub fn advance(&mut self, second: i64) {
        let minute = second - second.rem_euclid(60);
        self.first.get_or_insert(second);
        self.end = second + 1;
        while self
            .minutes
            .front()
            .is_some_and(|m| m.start <= minute - (MINUTES as i64) * 60)
        {
            self.minutes.pop_front();
        }
        if self.minutes.back().is_none_or(|m| m.start != minute) {
            self.minutes.push_back(Minute {
                start: minute,
                ..Minute::default()
            });
        }
    }
    pub fn observe(&mut self, app: Option<&str>, n: Net) {
        let m = self
            .minutes
            .back_mut()
            .expect("Advance for every finalized second");
        let app = app.unwrap_or(UNKNOWN);
        m.total.add(n.network);
        if !n.peer.is_loopback() {
            m.network_total.add(n.network);
        }
        if let Some(t) = m.apps.get_mut(app).and_then(|peers| peers.get_mut(&n.peer)) {
            t.add(n.network);
        } else if m.rows < self.cap {
            let peers = if let Some(peers) = m.apps.get_mut(app) {
                peers
            } else {
                m.apps.entry(app.to_owned()).or_default()
            };
            peers.entry(n.peer).or_default().add(n.network);
            m.rows += 1;
        } else {
            m.overflow.add(n.network);
            if !n.peer.is_loopback() {
                m.network_overflow.add(n.network);
            }
        }
    }
    pub(crate) fn observe_dns(&mut self, app: &str, peer: Peer, proof: crate::dns::Evidence) {
        if let Some(m) = self.minutes.back_mut()
            && m.apps.get(app).is_some_and(|p| p.contains_key(&peer))
        {
            if let Some(names) = m.names.get_mut(app) {
                names.entry(peer).or_default().merge(proof);
            } else {
                m.names
                    .entry(app.to_owned())
                    .or_default()
                    .entry(peer)
                    .or_default()
                    .merge(proof);
            }
        }
    }
    pub(crate) fn dns_generation(&self) -> u64 {
        self.dns_generation
    }
    pub(crate) fn set_dns_generation(&mut self, generation: u64) {
        self.clear_dns();
        self.dns_generation = generation;
    }
    pub(crate) fn clear_dns(&mut self) {
        for m in &mut self.minutes {
            m.names.clear();
        }
    }
    /// No unlisted destination is presumed absent. For a selected app,
    /// derive its exact Other total by subtracting listed values from the
    /// independently committed app timeline over this very same interval.
    /// Global overflow is supplied separately and never attributed to a
    /// different app or fabricated as a specific destination.
    pub fn range(&self) -> (i64, i64) {
        let start = self
            .minutes
            .front()
            .map_or(self.end, |m| m.start.max(self.first.unwrap_or(m.start)));
        (start, self.end)
    }
    pub fn detail(&self, app: Option<&str>) -> Detail {
        self.detail_scoped(app, false)
    }
    pub fn detail_scoped(&self, app: Option<&str>, network: bool) -> Detail {
        let start = self
            .minutes
            .front()
            .map_or(self.end, |m| m.start.max(self.first.unwrap_or(m.start)));
        let mut d = Detail {
            start,
            end: self.end,
            peers: HashMap::new(),
            names: HashMap::new(),
            listed: Totals::default(),
            all: Totals::default(),
            overflow: Totals::default(),
            rows: 0,
        };
        for m in &self.minutes {
            d.all.merge(if network { m.network_total } else { m.total });
            d.overflow.merge(if network {
                m.network_overflow
            } else {
                m.overflow
            });
            d.rows += m.rows;
            for (key, peers) in &m.apps {
                if app.is_some_and(|a| a != key) {
                    continue;
                }
                for (peer, totals) in peers {
                    if network && peer.is_loopback() {
                        continue;
                    }
                    d.listed.merge(*totals);
                    d.peers.entry(*peer).or_default().merge(*totals);
                    if let Some(proof) = m.names.get(key).and_then(|names| names.get(peer)) {
                        d.names.entry(*peer).or_default().merge(proof.clone());
                    }
                }
            }
        }
        d
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn sample(direction: Direction, port: u16) -> Net {
        let local = "127.0.0.1:46000".parse().unwrap();
        let target = SocketAddr::from(([192, 0, 2, 1], port));
        let (source, destination) = match direction {
            Direction::Send => (local, target),
            Direction::Receive => (target, local),
        };
        Net {
            network: Network {
                pid: 42,
                time: 1,
                direction,
                bytes: 100,
            },
            peer: Peer::from_flow(Flow {
                pid: 42,
                protocol: Protocol::Tcp,
                source,
                destination,
                direction,
            }),
        }
    }
    #[test]
    fn scope_checks_loopback_range_mapped_and_preserves_lan() {
        let peer = |s: &str| Peer {
            transport: Protocol::Tcp,
            address: s.parse().unwrap(),
        };
        for addr in [
            "127.0.0.1:1",
            "127.8.9.10:2",
            "[::1]:3",
            "[::ffff:127.0.0.2]:4",
        ] {
            assert!(peer(addr).is_loopback());
        }
        for addr in [
            "192.168.1.1:1",
            "[fd00::1]:2",
            "[::ffff:192.168.1.2]:3",
            "8.8.8.8:4",
        ] {
            assert!(!peer(addr).is_loopback());
        }
        let mut recent = Recent {
            cap: 1,
            ..Recent::default()
        };
        recent.advance(10);
        let mut event = sample(Direction::Send, 1);
        event.peer = peer("127.0.0.1:1");
        recent.observe(None, event);
        event.peer = peer("192.168.1.1:1");
        recent.observe(None, event);
        let all = recent.detail(None);
        let net = recent.detail_scoped(None, true);
        assert_eq!((all.all.sent, net.all.sent), (200, 100));
        assert!(net.peers.is_empty());
        assert_eq!(net.overflow.sent, 100);
    }
    #[test]
    fn both_directions_use_same_remote_and_app_separation() {
        let mut recent = Recent::default();
        recent.advance(10);
        recent.observe(Some(r"C:\first.exe"), sample(Direction::Send, 443));
        recent.observe(Some(r"C:\first.exe"), sample(Direction::Receive, 443));
        recent.observe(Some(r"C:\second.exe"), sample(Direction::Send, 443));
        recent.observe(None, sample(Direction::Receive, 80));
        let d = recent.detail(Some(r"C:\first.exe"));
        assert_eq!(d.peers.len(), 1);
        assert_eq!(
            d.listed,
            Totals {
                sent: 100,
                received: 100,
                events: 2
            }
        );
        assert_eq!(recent.detail(Some(UNKNOWN)).listed.received, 100);
        assert_eq!(recent.detail(None).listed.events, 4);
    }
    #[test]
    fn capped_detail_preserves_every_byte_and_expires_without_growth() {
        let mut recent = Recent {
            cap: 2,
            ..Recent::default()
        };
        for minute in 0..600 {
            recent.advance(minute * 60);
            for port in 1..=5 {
                recent.observe(Some("app"), sample(Direction::Send, port));
            }
            recent.observe(Some("app"), sample(Direction::Receive, 1));
            assert!(recent.minutes.len() <= MINUTES);
        }
        let d = recent.detail(None);
        assert_eq!(d.rows, 10);
        assert_eq!(
            d.all,
            Totals {
                sent: 2500,
                received: 500,
                events: 30
            }
        );
        assert_eq!(
            d.listed,
            Totals {
                sent: 1000,
                received: 500,
                events: 15
            }
        );
        assert_eq!(
            d.overflow,
            Totals {
                sent: 1500,
                received: 0,
                events: 15
            }
        );
        recent.advance(605 * 60);
        assert_eq!(recent.detail(None).all, Totals::default());
    }
}
