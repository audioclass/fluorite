//! Decode the documented common prefix of version-2 kernel TCP/IP and UDP/IP
//! events. Only send/receive events are counted; retransmits and connection
//! lifecycle events are deliberately excluded from these totals.
use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
};

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Protocol {
    Tcp,
    Udp,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Direction {
    Send,
    Receive,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct Flow {
    pub pid: u32,
    pub protocol: Protocol,
    pub source: SocketAddr,
    pub destination: SocketAddr,
    pub direction: Direction,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Event {
    pub flow: Flow,
    pub bytes: u32,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Decode {
    Data(Event),
    Ignored,
    UnsupportedVersion,
    Truncated,
}

pub fn decode(protocol: Protocol, version: u8, opcode: u8, data: &[u8]) -> Decode {
    let (v6, direction) = match opcode {
        10 => (false, Direction::Send),
        11 => (false, Direction::Receive),
        26 => (true, Direction::Send),
        27 => (true, Direction::Receive),
        _ => return Decode::Ignored,
    };
    if version != 2 {
        return Decode::UnsupportedVersion;
    }
    decode_payload(protocol, v6, direction, data)
}

/// Experimental manifest-based network provider. Event IDs differ for UDP;
/// v0 exposes the same documented PID/size/address/port prefix. The existing
/// TCP receive orientation remains a hypothesis until the live peer fixture.
pub fn decode_manifest(version: u8, id: u16, data: &[u8]) -> Decode {
    let (protocol, v6, direction) = match id {
        10 => (Protocol::Tcp, false, Direction::Send),
        11 => (Protocol::Tcp, false, Direction::Receive),
        26 => (Protocol::Tcp, true, Direction::Send),
        27 => (Protocol::Tcp, true, Direction::Receive),
        42 => (Protocol::Udp, false, Direction::Send),
        43 => (Protocol::Udp, false, Direction::Receive),
        58 => (Protocol::Udp, true, Direction::Send),
        59 => (Protocol::Udp, true, Direction::Receive),
        _ => return Decode::Ignored,
    };
    if version != 0 {
        return Decode::UnsupportedVersion;
    }
    decode_payload(protocol, v6, direction, data)
}

fn decode_payload(protocol: Protocol, v6: bool, direction: Direction, data: &[u8]) -> Decode {
    let width = if v6 { 16 } else { 4 };
    if data.len() < 8 + width * 2 + 4 {
        return Decode::Truncated;
    }
    let pid = u32::from_le_bytes(data[0..4].try_into().unwrap());
    let bytes = u32::from_le_bytes(data[4..8].try_into().unwrap());
    let ip = |offset: usize| {
        if v6 {
            IpAddr::V6(Ipv6Addr::from(
                <[u8; 16]>::try_from(&data[offset..offset + 16]).unwrap(),
            ))
        } else {
            IpAddr::V4(Ipv4Addr::from(
                <[u8; 4]>::try_from(&data[offset..offset + 4]).unwrap(),
            ))
        }
    };
    let ports = 8 + width * 2;
    let dport = u16::from_be_bytes(data[ports..ports + 2].try_into().unwrap());
    let sport = u16::from_be_bytes(data[ports + 2..ports + 4].try_into().unwrap());
    // The version-2 TCP receive group describes endpoints local-to-remote,
    // not packet direction. This is corroborated by the Microsoft PerfView
    // MOF and observed in controlled IPv4 and IPv6 transfers. UDP receive
    // records on the tested Windows host use packet direction instead.
    // Independently validate each protocol on non-loopback traffic as well.
    let source = SocketAddr::new(ip(8 + width), sport);
    let destination = SocketAddr::new(ip(8), dport);
    let (source, destination) = if protocol == Protocol::Tcp && direction == Direction::Receive {
        (destination, source)
    } else {
        (source, destination)
    };
    Decode::Data(Event {
        flow: Flow {
            pid,
            protocol,
            source,
            destination,
            direction,
        },
        bytes,
    })
}

#[derive(Default, Debug)]
pub struct Counts {
    pub events: u64,
    pub bytes: u64,
}

impl Counts {
    fn add(&mut self, bytes: u32) {
        self.events = self.events.saturating_add(1);
        self.bytes = self.bytes.saturating_add(u64::from(bytes));
    }
}

pub struct Stats {
    pub flows: HashMap<Flow, Counts>,
    pub sent: Counts,
    pub received: Counts,
    pub over_cap: Counts,
    pub unsupported: u64,
    pub truncated: u64,
    limit: usize,
    detail: bool,
}

impl Stats {
    pub fn new(limit: usize) -> Self {
        Self {
            flows: HashMap::new(),
            sent: Counts::default(),
            received: Counts::default(),
            over_cap: Counts::default(),
            unsupported: 0,
            truncated: 0,
            limit,
            detail: true,
        }
    }

    pub fn totals_only() -> Self {
        Self {
            detail: false,
            ..Self::new(0)
        }
    }
    pub fn observe(&mut self, decoded: Decode) {
        match decoded {
            Decode::Data(event) => {
                match event.flow.direction {
                    Direction::Send => self.sent.add(event.bytes),
                    Direction::Receive => self.received.add(event.bytes),
                }
                if !self.detail {
                    return;
                }
                if let Some(counts) = self.flows.get_mut(&event.flow) {
                    counts.add(event.bytes);
                } else if self.flows.len() < self.limit {
                    let mut counts = Counts::default();
                    counts.add(event.bytes);
                    self.flows.insert(event.flow, counts);
                } else {
                    self.over_cap.add(event.bytes);
                }
            }
            Decode::UnsupportedVersion => self.unsupported += 1,
            Decode::Truncated => self.truncated += 1,
            Decode::Ignored => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v4() -> Vec<u8> {
        let mut data = Vec::new();
        data.extend(1234_u32.to_le_bytes());
        data.extend(4096_u32.to_le_bytes());
        data.extend([192, 0, 2, 8]);
        data.extend([198, 51, 100, 7]);
        data.extend(443_u16.to_be_bytes());
        data.extend(40000_u16.to_be_bytes());
        data
    }

    #[test]
    fn ipv4_payload_pid_ports_and_directions() {
        for protocol in [Protocol::Tcp, Protocol::Udp] {
            for opcode in [10, 11] {
                let Decode::Data(event) = decode(protocol, 2, opcode, &v4()) else {
                    panic!("valid event not decoded");
                };
                assert_eq!(event.flow.pid, 1234);
                assert_eq!(event.bytes, 4096);
                assert_eq!(event.flow.protocol, protocol);
                assert_eq!(
                    event.flow.direction,
                    if opcode == 10 {
                        Direction::Send
                    } else {
                        Direction::Receive
                    }
                );
                let (source, destination) = if protocol == Protocol::Tcp && opcode == 11 {
                    ("192.0.2.8:443", "198.51.100.7:40000")
                } else {
                    ("198.51.100.7:40000", "192.0.2.8:443")
                };
                assert_eq!(event.flow.source, source.parse().unwrap());
                assert_eq!(event.flow.destination, destination.parse().unwrap());
            }
        }
    }

    #[test]
    fn ipv6_ports_and_order() {
        let mut data = v4()[..8].to_vec();
        data.extend("2001:db8::2".parse::<Ipv6Addr>().unwrap().octets());
        data.extend("2001:db8::1".parse::<Ipv6Addr>().unwrap().octets());
        data.extend(443_u16.to_be_bytes());
        data.extend(40000_u16.to_be_bytes());
        for protocol in [Protocol::Tcp, Protocol::Udp] {
            for opcode in [26, 27] {
                let Decode::Data(event) = decode(protocol, 2, opcode, &data) else {
                    panic!("valid IPv6 event not decoded");
                };
                let (source, destination) = if protocol == Protocol::Tcp && opcode == 27 {
                    ("[2001:db8::2]:443", "[2001:db8::1]:40000")
                } else {
                    ("[2001:db8::1]:40000", "[2001:db8::2]:443")
                };
                assert_eq!(event.flow.source, source.parse().unwrap());
                assert_eq!(event.flow.destination, destination.parse().unwrap());
            }
        }
    }

    #[test]
    fn rejects_unknown_layouts_and_short_data() {
        assert_eq!(
            decode(Protocol::Tcp, 1, 10, &v4()),
            Decode::UnsupportedVersion
        );
        assert_eq!(decode(Protocol::Tcp, 2, 10, &v4()[..19]), Decode::Truncated);
        assert_eq!(decode(Protocol::Tcp, 2, 26, &v4()), Decode::Truncated);
        assert_eq!(decode(Protocol::Tcp, 2, 14, &v4()), Decode::Ignored);
    }

    #[test]
    fn bounded_flow_storage_preserves_total_and_reports_overflow() {
        let mut stats = Stats::new(1);
        stats.observe(decode(Protocol::Tcp, 2, 10, &v4()));
        stats.observe(decode(Protocol::Tcp, 2, 10, &v4()));
        stats.observe(decode(Protocol::Udp, 2, 11, &v4()));
        assert_eq!(stats.flows.len(), 1);
        assert_eq!(stats.sent.bytes, 8192);
        assert_eq!(stats.received.bytes, 4096);
        assert_eq!(stats.over_cap.events, 1);
        assert_eq!(stats.over_cap.bytes, 4096);
        assert_eq!(stats.flows.values().next().unwrap().events, 2);
    }
}

#[cfg(test)]
mod manifest_tests {
    use super::*;
    #[test]
    fn every_manifest_direction_and_address_family_is_explicit() {
        for (id, protocol, v6, direction) in [
            (10, Protocol::Tcp, false, Direction::Send),
            (11, Protocol::Tcp, false, Direction::Receive),
            (26, Protocol::Tcp, true, Direction::Send),
            (27, Protocol::Tcp, true, Direction::Receive),
            (42, Protocol::Udp, false, Direction::Send),
            (43, Protocol::Udp, false, Direction::Receive),
            (58, Protocol::Udp, true, Direction::Send),
            (59, Protocol::Udp, true, Direction::Receive),
        ] {
            let mut data = Vec::new();
            data.extend(1234u32.to_le_bytes());
            data.extend(4096u32.to_le_bytes());
            let len = if v6 { 16 } else { 4 };
            data.extend(vec![1; len]);
            data.extend(vec![2; len]);
            data.extend(443u16.to_be_bytes());
            data.extend(40000u16.to_be_bytes());
            let Decode::Data(e) = decode_manifest(0, id, &data) else {
                panic!("manifest data event did not decode");
            };
            assert_eq!(e.flow.pid, 1234);
            assert_eq!(e.bytes, 4096);
            assert_eq!(e.flow.protocol, protocol);
            assert_eq!(e.flow.direction, direction);
            assert_eq!(e.flow.source.is_ipv6(), v6);
            let reversed = protocol == Protocol::Tcp && direction == Direction::Receive;
            assert_eq!(e.flow.source.port(), if reversed { 443 } else { 40000 });
            assert_eq!(
                e.flow.destination.port(),
                if reversed { 40000 } else { 443 }
            );
            assert_eq!(decode_manifest(1, id, &data), Decode::UnsupportedVersion);
            assert_eq!(
                decode_manifest(0, id, &data[..data.len() - 1]),
                Decode::Truncated
            );
        }
        for id in [12, 13, 14, 15, 16, 17, 18, 28, 29, 30, 31, 32, 34, 49, 255] {
            assert_eq!(decode_manifest(0, id, &[]), Decode::Ignored);
        }
    }
}
