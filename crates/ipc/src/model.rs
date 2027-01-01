//! Strict typed replies and reviewed operations shared by native UI and diagnostics.
use crate::{Endpoint, REQUEST_MAX, request};
use std::io;
fn fail() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "Invalid fluorite reply")
}
fn u64at(b: &[u8], at: usize) -> io::Result<u64> {
    Ok(u64::from_le_bytes(
        b.get(at..at + 8).ok_or_else(fail)?.try_into().unwrap(),
    ))
}
fn i64at(b: &[u8], at: usize) -> io::Result<i64> {
    Ok(i64::from_le_bytes(
        b.get(at..at + 8).ok_or_else(fail)?.try_into().unwrap(),
    ))
}
fn u32at(b: &[u8], at: usize) -> io::Result<u32> {
    Ok(u32::from_le_bytes(
        b.get(at..at + 4).ok_or_else(fail)?.try_into().unwrap(),
    ))
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LiveState {
    Warming,
    Available,
    Unavailable,
}
pub fn live_state() -> io::Result<(LiveState, Option<i64>)> {
    let b = request(Endpoint::Collector, 5, &[])?;
    if b.len() != 9 {
        return Err(fail());
    }
    let state = match b[0] {
        0 => LiveState::Warming,
        1 => LiveState::Available,
        2 => LiveState::Unavailable,
        _ => return Err(fail()),
    };
    let end = i64at(&b, 1)?;
    if end < -1 {
        return Err(fail());
    }
    Ok((state, (end >= 0).then_some(end)))
}
#[derive(Debug, Clone, Copy, Default)]
pub struct Point {
    pub start: i64,
    pub tx: u64,
    pub rx: u64,
    pub events: u64,
    pub peak_tx: u64,
    pub peak_rx: u64,
    pub observed: u64,
    pub complete: u64,
}
#[derive(Debug, Clone)]
pub struct Graph {
    pub step: i64,
    pub resolution: i64,
    pub points: Vec<Point>,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AppSelector {
    All,
    Unknown,
    Path(String),
}
fn request_range(start: i64, end: i64, step: i64) -> io::Result<Vec<u8>> {
    if start < 0
        || end <= start
        || step <= 0
        || start % step != 0
        || (end - start) % step != 0
        || (end - start) / step > 4096
        || end - start > 366 * 86400
    {
        return Err(fail());
    }
    let mut b = Vec::with_capacity(24);
    for x in [start, end, step] {
        b.extend(x.to_le_bytes());
    }
    Ok(b)
}
fn selector(b: &mut Vec<u8>, app: &AppSelector) -> io::Result<()> {
    match app {
        AppSelector::All => b.push(0),
        AppSelector::Unknown => b.push(1),
        AppSelector::Path(p) => {
            if p.is_empty() || p.len() > 1020 || p.contains('\0') {
                return Err(fail());
            }
            b.push(2);
            b.extend_from_slice(p.as_bytes());
        }
    }
    if b.len() > REQUEST_MAX {
        return Err(fail());
    }
    Ok(())
}
pub fn decode_graph(b: &[u8], start: i64, end: i64, step: i64) -> io::Result<Graph> {
    request_range(start, end, step)?;
    if b.len() < 20 || i64at(b, 0)? != step {
        return Err(fail());
    }
    let resolution = i64at(b, 8)?;
    let count = u32at(b, 16)? as usize;
    if ![1, 5, 60, 3600].contains(&resolution)
        || step % resolution != 0
        || count != (end - start) as usize / step as usize
        || count > 4096
        || b.len() != 20 + count * 64
    {
        return Err(fail());
    }
    let mut points = Vec::with_capacity(count);
    for n in 0..count {
        let a = 20 + n * 64;
        let p = Point {
            start: i64at(b, a)?,
            tx: u64at(b, a + 8)?,
            rx: u64at(b, a + 16)?,
            events: u64at(b, a + 24)?,
            peak_tx: u64at(b, a + 32)?,
            peak_rx: u64at(b, a + 40)?,
            observed: u64at(b, a + 48)?,
            complete: u64at(b, a + 56)?,
        };
        if p.start != start + n as i64 * step || p.complete > p.observed || p.observed > step as u64
        {
            return Err(fail());
        }
        points.push(p);
    }
    Ok(Graph {
        step,
        resolution,
        points,
    })
}
/// Network excludes only explicitly loopback peer addresses, not LAN or VPN.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum TrafficScope {
    #[default]
    Network,
    All,
}
pub const GRAPH_NETWORK_OP: u8 = 10;
pub const APPS_NETWORK_OP: u8 = 11;
pub const PEERS_NETWORK_OP: u8 = 12;
pub const PEERS_DNS_OP: u8 = 14;
pub const PEERS_NETWORK_DNS_OP: u8 = 15;
pub const COUNTRIES_OP: u8 = 16;
pub const COUNTRIES_NETWORK_OP: u8 = 17;
pub const PEERS_DNS_NAMES_OP: u8 = 18;
pub const PEERS_NETWORK_DNS_NAMES_OP: u8 = 19;
pub const PEERS_DNS_POSSIBLE_OP: u8 = 21;
pub const PEERS_NETWORK_DNS_POSSIBLE_OP: u8 = 22;
pub const DNS_SETTINGS_GET_OP: u8 = 23;
pub const DNS_SETTINGS_SET_OP: u8 = 24;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DnsSettings {
    /// 0 = off, 1 = memory, 2 = 24 hours on disk, 3 = 7 days on disk.
    pub retention: u8,
    pub reverse: bool,
}
impl Default for DnsSettings {
    fn default() -> Self {
        Self {
            retention: 1,
            reverse: false,
        }
    }
}
impl DnsSettings {
    pub fn decode(b: &[u8]) -> io::Result<Self> {
        match b {
            [retention @ 0..=3, reverse @ 0..=1] if *retention != 0 || *reverse == 0 => Ok(Self {
                retention: *retention,
                reverse: *reverse == 1,
            }),
            _ => Err(fail()),
        }
    }
    pub fn encode(self) -> [u8; 2] {
        [self.retention, u8::from(self.reverse)]
    }
    pub fn ttl(self) -> i64 {
        match self.retention {
            1 => 900,
            2 => 86400,
            3 => 604800,
            _ => 0,
        }
    }
}
pub fn dns_settings() -> io::Result<DnsSettings> {
    DnsSettings::decode(&request(Endpoint::Collector, DNS_SETTINGS_GET_OP, &[])?)
}
pub fn set_dns_settings(expected: DnsSettings, desired: DnsSettings) -> io::Result<DnsSettings> {
    let b = [expected.encode(), desired.encode()].concat();
    let result = DnsSettings::decode(&request(Endpoint::Collector, DNS_SETTINGS_SET_OP, &b)?)?;
    if result != desired {
        return Err(fail());
    }
    Ok(result)
}
pub fn graph(start: i64, end: i64, step: i64, app: &AppSelector) -> io::Result<Graph> {
    graph_scoped(start, end, step, app, TrafficScope::All)
}
pub fn graph_scoped(
    start: i64,
    end: i64,
    step: i64,
    app: &AppSelector,
    scope: TrafficScope,
) -> io::Result<Graph> {
    let mut req = request_range(start, end, step)?;
    selector(&mut req, app)?;
    let op = if scope == TrafficScope::Network {
        GRAPH_NETWORK_OP
    } else {
        2
    };
    decode_graph(&request(Endpoint::Collector, op, &req)?, start, end, step)
}
#[derive(Debug, Clone)]
pub struct AppRow {
    pub key: String,
    pub traffic: [u64; 3],
}
impl AppRow {
    pub fn selector(&self) -> AppSelector {
        if self.key == "@unknown" {
            AppSelector::Unknown
        } else {
            AppSelector::Path(
                self.key
                    .strip_prefix("app:")
                    .unwrap_or(&self.key)
                    .to_owned(),
            )
        }
    }
}
#[derive(Debug, Clone)]
pub struct Apps {
    pub resolution: i64,
    pub observed: u64,
    pub complete: u64,
    pub total: [u64; 3],
    pub other: [u64; 3],
    pub rows: Vec<AppRow>,
}
pub fn decode_apps(b: &[u8], start: i64, end: i64, step: i64) -> io::Result<Apps> {
    request_range(start, end, step)?;
    if b.len() < 76 {
        return Err(fail());
    }
    let resolution = i64at(b, 0)?;
    let observed = u64at(b, 8)?;
    let complete = u64at(b, 16)?;
    if ![1, 5, 60, 3600].contains(&resolution)
        || step % resolution != 0
        || complete > observed
        || observed > (end - start) as u64
    {
        return Err(fail());
    }
    let total = [u64at(b, 24)?, u64at(b, 32)?, u64at(b, 40)?];
    let other = [u64at(b, 48)?, u64at(b, 56)?, u64at(b, 64)?];
    let count = u32at(b, 72)? as usize;
    if count > 101 {
        return Err(fail());
    }
    let mut rows = Vec::with_capacity(count);
    let mut seen = std::collections::HashSet::new();
    let mut at = 76;
    let mut sum = other;
    for _ in 0..count {
        let n =
            u16::from_le_bytes(b.get(at..at + 2).ok_or_else(fail)?.try_into().unwrap()) as usize;
        at += 2;
        if n == 0 || n > 1024 {
            return Err(fail());
        }
        let key = std::str::from_utf8(b.get(at..at + n).ok_or_else(fail)?)
            .map_err(|_| fail())?
            .to_owned();
        at += n;
        if (key != "@unknown" && !key.starts_with("app:"))
            || key.contains('\0')
            || !seen.insert(key.clone())
        {
            return Err(fail());
        }
        let traffic = [u64at(b, at)?, u64at(b, at + 8)?, u64at(b, at + 16)?];
        at += 24;
        for (s, n) in sum.iter_mut().zip(traffic) {
            *s = s.checked_add(n).ok_or_else(fail)?;
        }
        rows.push(AppRow { key, traffic });
    }
    if at != b.len() || sum != total {
        return Err(fail());
    }
    Ok(Apps {
        resolution,
        observed,
        complete,
        total,
        other,
        rows,
    })
}
pub fn apps(start: i64, end: i64, step: i64) -> io::Result<Apps> {
    apps_scoped(start, end, step, TrafficScope::All)
}
pub fn apps_scoped(start: i64, end: i64, step: i64, scope: TrafficScope) -> io::Result<Apps> {
    let req = request_range(start, end, step)?;
    let op = if scope == TrafficScope::Network {
        APPS_NETWORK_OP
    } else {
        6
    };
    decode_apps(&request(Endpoint::Collector, op, &req)?, start, end, step)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Transport {
    Tcp,
    Udp,
}
impl Transport {
    pub fn label(self) -> &'static str {
        match self {
            Self::Tcp => "TCP",
            Self::Udp => "UDP",
        }
    }
}
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum PeerName {
    #[default]
    Unknown,
    Observed(String),
    Possible {
        names: Vec<String>,
        more: bool,
    },
    /// Foreground-only PTR result; never accepted from the collector wire.
    Reverse(String),
    Ambiguous {
        names: Vec<String>,
        more: bool,
    },
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerRow {
    /// Passive, short-window DNS evidence, not verified endpoint identity.
    pub name: PeerName,
    pub transport: Transport,
    pub address: std::net::SocketAddr,
    /// Sent bytes, received bytes, ETW event count (not connection count).
    pub traffic: [u64; 3],
}
#[derive(Debug, Clone)]
pub struct Peers {
    pub start: i64,
    pub end: i64,
    pub observed: u64,
    pub complete: u64,
    pub total: [u64; 3],
    /// Measured traffic whose destination was not retained.
    pub other: [u64; 3],
    pub rows: Vec<PeerRow>,
}
pub fn decode_peers(b: &[u8]) -> io::Result<Peers> {
    if b.len() < 84 {
        return Err(fail());
    }
    let start = i64at(b, 0)?;
    let end = i64at(b, 8)?;
    if start < 0 || end <= start || end - start > 300 {
        return Err(fail());
    }
    let observed = u64at(b, 16)?;
    let complete = u64at(b, 24)?;
    // The service only publishes peer windows whose observed timeline is contiguous.
    // Complete coverage can still be lower and must be displayed explicitly.
    if observed != (end - start) as u64 || complete > observed {
        return Err(fail());
    }
    let total = [u64at(b, 32)?, u64at(b, 40)?, u64at(b, 48)?];
    let other = [u64at(b, 56)?, u64at(b, 64)?, u64at(b, 72)?];
    let count = u32at(b, 80)? as usize;
    if count > 2560 || b.len() != 84 + 44 * count {
        return Err(fail());
    }
    let mut rows = Vec::with_capacity(count);
    let mut seen = std::collections::HashSet::new();
    let mut sums = other;
    for i in 0..count {
        let at = 84 + i * 44;
        let transport = match b[at] {
            6 => Transport::Tcp,
            17 => Transport::Udp,
            _ => return Err(fail()),
        };
        let address = match b[at + 1] {
            4 if b[at + 6..at + 18] == [0; 12] => std::net::IpAddr::V4(std::net::Ipv4Addr::from(
                <[u8; 4]>::try_from(&b[at + 2..at + 6]).unwrap(),
            )),
            6 => std::net::IpAddr::V6(std::net::Ipv6Addr::from(
                <[u8; 16]>::try_from(&b[at + 2..at + 18]).unwrap(),
            )),
            _ => return Err(fail()),
        };
        let address = std::net::SocketAddr::new(
            address,
            u16::from_le_bytes(b[at + 18..at + 20].try_into().unwrap()),
        );
        if !seen.insert((transport, address)) {
            return Err(fail());
        }
        let traffic = [u64at(b, at + 20)?, u64at(b, at + 28)?, u64at(b, at + 36)?];
        for (sum, n) in sums.iter_mut().zip(traffic) {
            *sum = sum.checked_add(n).ok_or_else(fail)?;
        }
        rows.push(PeerRow {
            name: PeerName::Unknown,
            transport,
            address,
            traffic,
        });
    }
    if sums != total {
        return Err(fail());
    }
    Ok(Peers {
        start,
        end,
        observed,
        complete,
        total,
        other,
        rows,
    })
}
pub fn decode_peers_dns(b: &[u8]) -> io::Result<Peers> {
    let count = u32at(b, 80)? as usize;
    if count > 2560 {
        return Err(fail());
    }
    let base = 84 + 44 * count;
    let mut peers = decode_peers(b.get(..base).ok_or_else(fail)?)?;
    let ext = b.get(base..).ok_or_else(fail)?;
    let n = u16::from_le_bytes(ext.get(..2).ok_or_else(fail)?.try_into().unwrap()) as usize;
    if n > 1024 || n > count {
        return Err(fail());
    }
    let mut at = 2;
    let mut seen = std::collections::HashSet::new();
    for _ in 0..n {
        let header = ext.get(at..at + 5).ok_or_else(fail)?;
        let i = u16::from_le_bytes(header[..2].try_into().unwrap()) as usize;
        let kind = header[2];
        let len = u16::from_le_bytes(header[3..5].try_into().unwrap()) as usize;
        at += 5;
        if i >= count || len > 2042 || !seen.insert(i) {
            return Err(fail());
        }
        let payload = ext.get(at..at + len).ok_or_else(fail)?;
        at += len;
        let hostname = |bytes: &[u8]| -> io::Result<String> {
            let name = std::str::from_utf8(bytes).map_err(|_| fail())?;
            if name.is_empty()
                || name.len() > 253
                || name.parse::<std::net::IpAddr>().is_ok()
                || !name.split('.').all(|s| {
                    !s.is_empty()
                        && s.len() <= 63
                        && s.as_bytes()[0].is_ascii_alphanumeric()
                        && s.as_bytes()[s.len() - 1].is_ascii_alphanumeric()
                        && s.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
                })
            {
                return Err(fail());
            }
            Ok(name.to_ascii_lowercase())
        };
        peers.rows[i].name = match kind {
            1 => PeerName::Observed(hostname(payload)?),
            2 if len == 0 => PeerName::Ambiguous {
                names: Vec::new(),
                more: false,
            },
            3 | 4 => {
                let flags = *payload.first().ok_or_else(fail)?;
                let count = *payload.get(1).ok_or_else(fail)? as usize;
                if flags > 1 || !(if kind == 4 { 1 } else { 2 }..=8).contains(&count) {
                    return Err(fail());
                }
                let mut cursor = 2;
                let mut names = Vec::with_capacity(count);
                for _ in 0..count {
                    let n = u16::from_le_bytes(
                        payload
                            .get(cursor..cursor + 2)
                            .ok_or_else(fail)?
                            .try_into()
                            .unwrap(),
                    ) as usize;
                    cursor += 2;
                    let name = hostname(payload.get(cursor..cursor + n).ok_or_else(fail)?)?;
                    cursor += n;
                    if names.contains(&name) {
                        return Err(fail());
                    }
                    names.push(name);
                }
                if cursor != payload.len() {
                    return Err(fail());
                }
                if kind == 4 {
                    PeerName::Possible {
                        names,
                        more: flags == 1,
                    }
                } else {
                    PeerName::Ambiguous {
                        names,
                        more: flags == 1,
                    }
                }
            }
            _ => return Err(fail()),
        };
    }
    if at != ext.len() {
        return Err(fail());
    }
    Ok(peers)
}
pub fn peers(app: &AppSelector) -> io::Result<Peers> {
    peers_scoped(app, TrafficScope::All)
}
pub fn peers_scoped(app: &AppSelector, scope: TrafficScope) -> io::Result<Peers> {
    let mut req = Vec::new();
    selector(&mut req, app)?;
    let op = if scope == TrafficScope::Network {
        PEERS_NETWORK_OP
    } else {
        3
    };
    let possible_op = if scope == TrafficScope::Network {
        PEERS_NETWORK_DNS_POSSIBLE_OP
    } else {
        PEERS_DNS_POSSIBLE_OP
    };
    if let Ok(body) = request(Endpoint::Collector, possible_op, &req)
        && let Ok(peers) = decode_peers_dns(&body)
    {
        return Ok(peers);
    }
    let names_op = if scope == TrafficScope::Network {
        PEERS_NETWORK_DNS_NAMES_OP
    } else {
        PEERS_DNS_NAMES_OP
    };
    if let Ok(body) = request(Endpoint::Collector, names_op, &req)
        && let Ok(peers) = decode_peers_dns(&body)
    {
        return Ok(peers);
    }
    let dns_op = if scope == TrafficScope::Network {
        PEERS_NETWORK_DNS_OP
    } else {
        PEERS_DNS_OP
    };
    if let Ok(body) = request(Endpoint::Collector, dns_op, &req)
        && let Ok(peers) = decode_peers_dns(&body)
    {
        return Ok(peers);
    }
    // Older services or optional enrichment failure retain the original IP rows.
    decode_peers(&request(Endpoint::Collector, op, &req)?)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Ord, PartialOrd)]
pub enum CountryId {
    Unknown,
    Local,
    Loopback,
    Country([u8; 2]),
}
impl CountryId {
    fn parse(n: u16) -> Option<Self> {
        Some(match n {
            0 => Self::Unknown,
            1 => Self::Local,
            2 => Self::Loopback,
            3..=678 => Self::Country([b'A' + ((n - 3) / 26) as u8, b'A' + ((n - 3) % 26) as u8]),
            _ => return None,
        })
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CountryRow {
    pub country: CountryId,
    pub traffic: [u64; 3],
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CountryTotals {
    pub start: i64,
    pub end: i64,
    pub source_resolution: i64,
    pub observed: u64,
    pub complete: u64,
    pub total: [u64; 3],
    pub unclassified: [u64; 3],
    pub rows: Vec<CountryRow>,
}
pub fn decode_countries(
    b: &[u8],
    start: i64,
    end: i64,
    step: i64,
    network: bool,
) -> io::Result<CountryTotals> {
    if start < 0
        || end <= start
        || end - start > 366 * 86400
        || step <= 0
        || start % step != 0
        || end % step != 0
        || b.len() < 76
    {
        return Err(fail());
    }
    let source_resolution = i64at(b, 0)?;
    let observed = u64at(b, 8)?;
    let complete = u64at(b, 16)?;
    if !matches!(source_resolution, 1 | 5 | 60 | 3600)
        || step % source_resolution != 0
        || observed > (end - start) as u64
        || complete > observed
    {
        return Err(fail());
    }
    let total = [u64at(b, 24)?, u64at(b, 32)?, u64at(b, 40)?];
    let unclassified = [u64at(b, 48)?, u64at(b, 56)?, u64at(b, 64)?];
    if total
        .iter()
        .zip(unclassified)
        .any(|(a, b)| a.checked_add(b).is_none())
    {
        return Err(fail());
    }
    let count = u32at(b, 72)? as usize;
    if count > 679 || b.len() != 76 + 26 * count {
        return Err(fail());
    }
    let mut rows = Vec::with_capacity(count);
    let mut seen = std::collections::HashSet::new();
    let mut sums = [0u64; 3];
    for i in 0..count {
        let at = 76 + 26 * i;
        let country = CountryId::parse(u16::from_le_bytes(b[at..at + 2].try_into().unwrap()))
            .ok_or_else(fail)?;
        if !seen.insert(country) || (network && country == CountryId::Loopback) {
            return Err(fail());
        }
        let traffic = [u64at(b, at + 2)?, u64at(b, at + 10)?, u64at(b, at + 18)?];
        for (sum, n) in sums.iter_mut().zip(traffic) {
            *sum = sum.checked_add(n).ok_or_else(fail)?;
        }
        rows.push(CountryRow { country, traffic });
    }
    if sums != total || (observed == 0 && total != [0; 3]) {
        return Err(fail());
    }
    Ok(CountryTotals {
        start,
        end,
        source_resolution,
        observed,
        complete,
        total,
        unclassified,
        rows,
    })
}
pub fn countries_scoped(
    start: i64,
    end: i64,
    step: i64,
    app: &AppSelector,
    scope: TrafficScope,
) -> io::Result<CountryTotals> {
    let mut req = Vec::new();
    for n in [start, end, step] {
        req.extend(n.to_le_bytes());
    }
    selector(&mut req, app)?;
    let network = scope == TrafficScope::Network;
    let op = if network {
        COUNTRIES_NETWORK_OP
    } else {
        COUNTRIES_OP
    };
    decode_countries(
        &request(Endpoint::Collector, op, &req)?,
        start,
        end,
        step,
        network,
    )
}
#[cfg(test)]
mod tests {
    use super::*;

    fn sample_peer_reply() -> Vec<u8> {
        let mut b = vec![];
        for n in [10u64, 14, 4, 3, 100, 200, 10, 10, 20, 1] {
            b.extend(n.to_le_bytes());
        }
        b.extend(2u32.to_le_bytes());
        b.extend([6, 4, 192, 0, 2, 1]);
        b.extend([0; 12]);
        b.extend(443u16.to_le_bytes());
        for n in [30u64, 50, 2] {
            b.extend(n.to_le_bytes());
        }
        b.extend([17, 6]);
        b.extend(
            "2001:db8::1"
                .parse::<std::net::Ipv6Addr>()
                .unwrap()
                .octets(),
        );
        b.extend(53u16.to_le_bytes());
        for n in [60u64, 130, 7] {
            b.extend(n.to_le_bytes());
        }
        b
    }
    #[test]
    fn country_decode_validates_totals_coverage_and_scope() {
        let mut b = Vec::new();
        for n in [5u64, 10, 8, 10, 20, 3, 4, 5, 1] {
            b.extend(n.to_le_bytes());
        }
        b.extend(1u32.to_le_bytes());
        b.extend((3 + 20 * 26 + 18u16).to_le_bytes());
        for n in [10u64, 20, 3] {
            b.extend(n.to_le_bytes());
        }
        let d = decode_countries(&b, 0, 20, 5, true).unwrap();
        assert_eq!(d.rows[0].country, CountryId::Country(*b"US"));
        assert_eq!(d.unclassified, [4, 5, 1]);
        assert_eq!(d.total, [10, 20, 3]);
        let mut bad = b.clone();
        bad[76] = 2;
        bad[77] = 0;
        assert!(decode_countries(&bad, 0, 20, 5, true).is_err());
        assert!(decode_countries(&b[..b.len() - 1], 0, 20, 5, true).is_err());
        bad = b.clone();
        bad[24] = 99;
        assert!(decode_countries(&bad, 0, 20, 5, true).is_err());
    }
    #[test]
    fn peer_decode_checks_address_coverage_and_accounting() {
        let good = sample_peer_reply();
        let p = decode_peers(&good).unwrap();
        assert_eq!((p.start, p.end, p.observed, p.complete), (10, 14, 4, 3));
        assert_eq!(p.total, [100, 200, 10]);
        assert_eq!(p.other, [10, 20, 1]);
        assert_eq!(p.rows[0].address.to_string(), "192.0.2.1:443");
        assert_eq!(p.rows[1].address.to_string(), "[2001:db8::1]:53");
        assert_eq!(p.rows[0].transport, Transport::Tcp);
        assert_eq!(p.rows[1].transport, Transport::Udp);
        for offset in [0usize, 8, 16, 24, 32, 56, 80, 84, 85, 90, 104] {
            let mut bad = good.clone();
            bad[offset] = 255;
            assert!(decode_peers(&bad).is_err(), "offset {offset}");
        }
        assert!(decode_peers(&good[..good.len() - 1]).is_err());
        let mut duplicate = good.clone();
        duplicate.copy_within(84..104, 128);
        assert!(decode_peers(&duplicate).is_err());
        let mut overflow = good.clone();
        overflow[56..64].copy_from_slice(&u64::MAX.to_le_bytes());
        assert!(decode_peers(&overflow).is_err());
    }

    #[test]
    fn dns_extension_keeps_exact_peer_totals_and_rejects_bad_names_or_indices() {
        let mut multi = sample_peer_reply();
        multi.extend(1u16.to_le_bytes());
        let mut payload = vec![1, 2];
        for n in [b"one.test", b"two.test"] {
            payload.extend((n.len() as u16).to_le_bytes());
            payload.extend(n);
        }
        multi.extend([0, 0, 3]);
        multi.extend((payload.len() as u16).to_le_bytes());
        multi.extend(&payload);
        let rows = decode_peers_dns(&multi).unwrap().rows;
        assert_eq!(
            rows[0].name,
            PeerName::Ambiguous {
                names: vec!["one.test".into(), "two.test".into()],
                more: true
            }
        );
        let mut duplicate = multi.clone();
        let end = duplicate.len();
        duplicate[end - 8..].copy_from_slice(b"one.test");
        assert!(decode_peers_dns(&duplicate).is_err());
        multi.pop();
        assert!(decode_peers_dns(&multi).is_err());
        let mut b = sample_peer_reply();
        let base = b.len();
        b.extend(2u16.to_le_bytes());
        b.extend([0, 0, 1, 9, 0]);
        b.extend(b"host.test");
        b.extend([1, 0, 2, 0, 0]);
        let p = decode_peers_dns(&b).unwrap();
        assert_eq!(p.total, [100, 200, 10]);
        assert_eq!(p.rows[0].name, PeerName::Observed("host.test".into()));
        assert_eq!(
            p.rows[1].name,
            PeerName::Ambiguous {
                names: Vec::new(),
                more: false
            }
        );
        for offset in [base, base + 2, base + 4, base + 5, base + 7, base + 16] {
            let mut bad = b.clone();
            bad[offset] = 255;
            assert!(decode_peers_dns(&bad).is_err(), "offset {offset}");
        }
        let mut duplicate = b.clone();
        duplicate[base + 16] = 0;
        assert!(decode_peers_dns(&duplicate).is_err());
        assert!(decode_peers_dns(&b[..b.len() - 1]).is_err());
        assert_eq!(
            decode_peers(&b[..base]).unwrap().rows[0].name,
            PeerName::Unknown
        );
    }
    #[test]
    fn graph_rejects_bad_counts_and_coverage() {
        let mut b = Vec::new();
        b.extend(1i64.to_le_bytes());
        b.extend(1i64.to_le_bytes());
        b.extend(1u32.to_le_bytes());
        for x in [10u64, 12, 18, 3, 12, 18, 1, 1] {
            b.extend(x.to_le_bytes());
        }
        assert_eq!(decode_graph(&b, 10, 11, 1).unwrap().points[0].rx, 18);
        b[76..84].copy_from_slice(&2u64.to_le_bytes());
        assert!(decode_graph(&b, 10, 11, 1).is_err());
    }
    #[test]
    fn app_decode_checks_conservation_and_shape() {
        let mut b = Vec::new();
        for n in [1u64, 1, 1, 10, 20, 3, 2, 4, 1] {
            b.extend(n.to_le_bytes());
        }
        b.extend(1u32.to_le_bytes());
        b.extend(9u16.to_le_bytes());
        b.extend(b"app:hello");
        for n in [8u64, 16, 2] {
            b.extend(n.to_le_bytes());
        }
        assert_eq!(
            decode_apps(&b, 10, 11, 1).unwrap().rows[0].traffic,
            [8, 16, 2]
        );
        b[24] = 11;
        assert!(decode_apps(&b, 10, 11, 1).is_err());
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PolicyStore {
    Local,
    Effective,
}
#[derive(Clone, Debug)]
pub struct RuleRow {
    pub id: String,
    pub name: String,
    pub source: String,
    pub group: String,
    pub app: String,
    pub package: String,
    pub source_type: u32,
    pub enabled: u32,
    pub direction: u32,
    pub action: u32,
    pub profiles: u32,
    pub editable: bool,
}
fn row_string(b: &[u8], at: &mut usize) -> io::Result<String> {
    let len =
        u16::from_le_bytes(b.get(*at..*at + 2).ok_or_else(fail)?.try_into().unwrap()) as usize;
    *at += 2;
    if len > 4096 {
        return Err(fail());
    }
    let s = std::str::from_utf8(b.get(*at..*at + len).ok_or_else(fail)?)
        .map_err(|_| fail())?
        .to_owned();
    *at += len;
    if s.contains('\0') {
        return Err(fail());
    }
    Ok(s)
}
fn parse_rule(b: &[u8]) -> io::Result<RuleRow> {
    if b.len() < 21 || b[20] > 1 {
        return Err(fail());
    }
    let mut at = 21;
    let r = RuleRow {
        source_type: u32at(b, 0)?,
        enabled: u32at(b, 4)?,
        direction: u32at(b, 8)?,
        action: u32at(b, 12)?,
        profiles: u32at(b, 16)?,
        editable: b[20] == 1,
        id: row_string(b, &mut at)?,
        name: row_string(b, &mut at)?,
        source: row_string(b, &mut at)?,
        group: row_string(b, &mut at)?,
        app: row_string(b, &mut at)?,
        package: row_string(b, &mut at)?,
    };
    if at != b.len() || r.id.is_empty() {
        return Err(fail());
    }
    Ok(r)
}
fn rule_page(b: &[u8]) -> io::Result<(u64, usize, usize, Vec<RuleRow>)> {
    if b.len() < 20 {
        return Err(fail());
    }
    let generation = u64at(b, 0)?;
    let total = u32at(b, 8)? as usize;
    let offset = u32at(b, 12)? as usize;
    let count = u32at(b, 16)? as usize;
    if generation == 0
        || total > 16384
        || offset > total
        || count > 128
        || offset + count > total
        || (offset < total && count == 0)
    {
        return Err(fail());
    }
    let mut rows = Vec::with_capacity(count);
    let mut at = 20;
    for _ in 0..count {
        let len = u32at(b, at)? as usize;
        at += 4;
        if len > 25000 {
            return Err(fail());
        }
        rows.push(parse_rule(b.get(at..at + len).ok_or_else(fail)?)?);
        at += len;
    }
    if at != b.len() {
        return Err(fail());
    }
    Ok((generation, total, offset, rows))
}
fn transient_policy_read(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::TimedOut
        || error.raw_os_error() == Some(231)
        || (error.kind() == io::ErrorKind::WouldBlock
            && matches!(
                error.to_string().as_str(),
                "Policy lookup timeout"
                    | "Policy inventory deadline"
                    | "Stale policy snapshot"
                    | "Policy snapshot expired"
                    | "No policy snapshot"
                    | "Policy inventory already active"
            ))
}
fn inventory_first_page(
    store: PolicyStore,
    send: impl Fn(u8, &[u8]) -> io::Result<Vec<u8>>,
    budget: std::time::Duration,
) -> io::Result<Vec<u8>> {
    let selector = [if store == PolicyStore::Local { 0 } else { 1 }];
    let deadline = std::time::Instant::now() + budget;
    let token = match send(33, &selector) {
        Ok(b) => b,
        Err(e)
            if e.kind() == io::ErrorKind::WouldBlock
                && e.to_string() == "Unknown firewall request" =>
        {
            return send(12, &selector);
        }
        Err(e) => return Err(e),
    };
    let token: [u8; 16] = token.as_slice().try_into().map_err(|_| fail())?;
    if token == [0; 16] {
        return Err(fail());
    }
    loop {
        if std::time::Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "Windows Firewall inventory is still loading",
            ));
        }
        // Read-only polling may safely retry the same token after transport
        // delays. Never start a second native job for a pending token.
        let reply = match send(34, &token) {
            Ok(b) => b,
            Err(e) if e.kind() == io::ErrorKind::TimedOut || e.raw_os_error() == Some(231) => {
                std::thread::sleep(std::time::Duration::from_millis(100));
                continue;
            }
            Err(e) => return Err(e),
        };
        if reply.get(1..17) != Some(token.as_slice()) {
            return Err(fail());
        }
        match reply.first() {
            Some(0) if reply.len() == 17 => {
                std::thread::sleep(std::time::Duration::from_millis(100))
            }
            Some(1) if reply.len() >= 37 => return Ok(reply[17..].to_vec()),
            _ => return Err(fail()),
        }
    }
}
pub fn firewall_rules(store: PolicyStore) -> io::Result<Vec<RuleRow>> {
    let first = firewall_rules_once(store);
    // A transient read failure never triggers a write. Restart the inventory
    // once; rule mutations retain their strict, explicit, one-shot semantics.
    match first {
        Err(ref e) if transient_policy_read(e) => {
            std::thread::sleep(std::time::Duration::from_millis(250));
            firewall_rules_once(store)
        }
        result => result,
    }
}
#[cfg(test)]
#[test]
fn inventory_slow_read_retries_only_existing_token() {
    use std::{cell::Cell, time::Duration};
    let token = [5; 16];
    let starts = Cell::new(0);
    let polls = Cell::new(0);
    let mut page = 1u64.to_le_bytes().to_vec();
    page.extend([0; 12]);
    let result = inventory_first_page(
        PolicyStore::Local,
        |kind, body| match kind {
            33 => {
                starts.set(starts.get() + 1);
                assert_eq!(body, [0]);
                Ok(token.to_vec())
            }
            34 => {
                assert_eq!(body, &token);
                let n = polls.get();
                polls.set(n + 1);
                match n {
                    0 => Err(io::Error::new(io::ErrorKind::TimedOut, "slow pipe")),
                    1 => Ok([&[0][..], &token].concat()),
                    _ => Ok([&[1][..], &token, page.as_slice()].concat()),
                }
            }
            _ => panic!("Unexpected operation"),
        },
        Duration::from_secs(2),
    )
    .unwrap();
    assert_eq!(starts.get(), 1);
    assert_eq!(polls.get(), 3);
    assert_eq!(result, page);
    assert!(transient_policy_read(&io::Error::new(
        io::ErrorKind::WouldBlock,
        "Policy lookup timeout"
    )));
    assert!(!transient_policy_read(&io::Error::new(
        io::ErrorKind::PermissionDenied,
        "Denied"
    )));
}
fn firewall_rules_once(store: PolicyStore) -> io::Result<Vec<RuleRow>> {
    let result = (|| {
        let b = inventory_first_page(
            store,
            |kind, body| request(Endpoint::Firewall, kind, body),
            std::time::Duration::from_secs(20),
        )?;
        let (generation, total, offset, mut rows) = rule_page(&b)?;
        if offset != 0 {
            return Err(fail());
        }
        while rows.len() < total {
            let mut body = generation.to_le_bytes().to_vec();
            let expected = rows.len();
            body.extend((expected as u32).to_le_bytes());
            let b = request(Endpoint::Firewall, 13, &body)?;
            let (g, n, offset, more) = rule_page(&b)?;
            if g != generation || n != total || offset != expected {
                return Err(fail());
            }
            rows.extend(more);
        }
        let mut ids = std::collections::HashSet::new();
        if rows.iter().any(|r| !ids.insert(&r.id)) {
            return Err(fail());
        }
        Ok(rows)
    })();
    if result.is_err() {
        let _ = request(Endpoint::Firewall, 14, &[]);
    }
    result
}
#[derive(Clone, Debug)]
pub struct RuleReview {
    pub enabled: u32,
    pub direction: u32,
    pub action: u32,
    pub label: String,
    pub path: String,
    pub version: String,
}
fn decode_review(b: &[u8]) -> io::Result<RuleReview> {
    let s = std::str::from_utf8(b).map_err(|_| fail())?;
    let lines: Vec<_> = s.lines().collect();
    if lines.len() != 4 {
        return Err(fail());
    }
    let fields: Vec<_> = lines[0].split_whitespace().collect();
    if fields.len() != 3 {
        return Err(fail());
    }
    let num = |j: usize, prefix: &str| {
        fields[j]
            .strip_prefix(prefix)
            .ok_or_else(fail)?
            .parse::<u32>()
            .map_err(|_| fail())
    };
    let field = |j: usize, prefix: &str| {
        lines[j]
            .strip_prefix(prefix)
            .map(str::to_owned)
            .ok_or_else(fail)
    };
    let r = RuleReview {
        enabled: num(0, "state=")?,
        direction: num(1, "direction=")?,
        action: num(2, "action=")?,
        label: field(1, "label=")?,
        path: field(2, "path=")?,
        version: field(3, "version=")?,
    };
    if !matches!(r.enabled, 1 | 2)
        || !matches!(r.direction, 1 | 2)
        || !matches!(r.action, 2 | 4)
        || r.version.len() != 64
        || !r.version.bytes().all(|x| x.is_ascii_hexdigit())
    {
        return Err(fail());
    }
    Ok(r)
}
pub fn review_rule(id: &str) -> io::Result<RuleReview> {
    decode_review(&request(Endpoint::Firewall, 5, id.as_bytes())?)
}
pub fn set_rule(id: &str, token: &str, enabled: bool) -> io::Result<RuleReview> {
    decode_review(&request(
        Endpoint::Firewall,
        if enabled { 6 } else { 7 },
        format!("{id}\n{token}").as_bytes(),
    )?)
}

#[derive(Clone, Debug)]
pub struct RuleProfileReview {
    pub enabled: u32,
    pub direction: u32,
    pub action: u32,
    pub label: String,
    pub path: String,
    /// Native CIM profile bits; 0 represents Any.
    pub profiles: u32,
    pub version: String,
}
fn decode_profile_review(b: &[u8]) -> io::Result<RuleProfileReview> {
    let s = std::str::from_utf8(b).map_err(|_| fail())?;
    let (base, profiles) = s
        .trim_end_matches('\n')
        .rsplit_once("\nprofiles=")
        .ok_or_else(fail)?;
    let profiles = profiles.parse::<u32>().map_err(|_| fail())?;
    if profiles > 7 {
        return Err(fail());
    }
    let r = decode_review(base.as_bytes())?;
    Ok(RuleProfileReview {
        enabled: r.enabled,
        direction: r.direction,
        action: r.action,
        label: r.label,
        path: r.path,
        profiles,
        version: r.version,
    })
}
#[cfg(test)]
#[test]
fn profile_review_wire_strict() {
    let token = "12".repeat(32);
    let base = format!(
        "state=1 direction=2 action=4\nlabel=Fixture\npath=C:\\fixture.exe\nversion={token}\n"
    );
    for mask in 0..=7 {
        let r = decode_profile_review(format!("{base}profiles={mask}\n").as_bytes()).unwrap();
        assert_eq!(r.profiles, mask);
        assert_eq!(r.version, token);
        assert_eq!(r.path, "C:\\fixture.exe");
    }
    for malformed in [
        base.clone(),
        format!("{base}profiles=8\n"),
        format!("{base}profiles=2\nextra=x\n"),
        format!("{base}profiles=bogus\n"),
        format!("{base}profiles=2\nprofiles=4\n"),
    ] {
        assert!(decode_profile_review(malformed.as_bytes()).is_err());
    }
}
pub fn review_profile_rule(id: &str) -> io::Result<RuleProfileReview> {
    profile_job_with(
        31,
        id.as_bytes(),
        |kind, b| request(Endpoint::Firewall, kind, b),
        std::time::Duration::from_secs(20),
    )
}
/// Change only the profile mask of the exact reviewed local Windows rule.
/// The desired UI mask must be nonzero. On error, refresh actual state before retry.
pub fn set_rule_profiles(
    id: &str,
    token: &str,
    current_raw_mask: u32,
    desired_mask: u32,
) -> io::Result<RuleProfileReview> {
    if current_raw_mask > 7 || !(1..=7).contains(&desired_mask) {
        return Err(fail());
    }
    profile_edit_with(
        format!("{id}\n{token}\n{current_raw_mask}\n{desired_mask}").as_bytes(),
        |kind, b| request(Endpoint::Firewall, kind, b),
        std::time::Duration::from_secs(20),
    )
}
fn profile_edit_with(
    body: &[u8],
    send: impl Fn(u8, &[u8]) -> io::Result<Vec<u8>>,
    budget: std::time::Duration,
) -> io::Result<RuleProfileReview> {
    profile_job_with(29, body, send, budget)
}
/// Permanently remove one exact reviewed local persistent rule. A successful
/// return means the broker verified that the exact identity is absent.
pub fn delete_rule(id: &str, token: &str, expected_raw: u32) -> io::Result<()> {
    if expected_raw > 7 {
        return Err(fail());
    }
    let result = profile_job_raw(
        32,
        format!("{id}\n{token}\n{expected_raw}").as_bytes(),
        |kind, b| request(Endpoint::Firewall, kind, b),
        std::time::Duration::from_secs(20),
    )?;
    if result == b"deleted" {
        Ok(())
    } else {
        Err(io::Error::other(
            "Rule removal outcome unverified; refresh actual state",
        ))
    }
}
fn profile_job_with(
    start_kind: u8,
    body: &[u8],
    send: impl Fn(u8, &[u8]) -> io::Result<Vec<u8>>,
    budget: std::time::Duration,
) -> io::Result<RuleProfileReview> {
    decode_profile_review(&profile_job_raw(start_kind, body, send, budget)?)
}
fn profile_job_raw(
    start_kind: u8,
    body: &[u8],
    send: impl Fn(u8, &[u8]) -> io::Result<Vec<u8>>,
    budget: std::time::Duration,
) -> io::Result<Vec<u8>> {
    let deadline = std::time::Instant::now() + budget;
    let editing = matches!(start_kind, 29 | 32);
    let uncertain = || {
        io::Error::other(if editing {
            "Profile edit outcome unverified; refresh actual state before retry"
        } else {
            "Windows Firewall review did not finish; refresh rules and try again"
        })
    };
    // Never fall back to a write or repeat start, even if the response is lost.
    let start = send(start_kind, body).map_err(|e| {
        io::Error::other(if editing {
            format!("Profile edit not confirmed; refresh actual state: {e}")
        } else {
            format!("Could not start rule review: {e}")
        })
    })?;
    let token: [u8; 16] = start.as_slice().try_into().map_err(|_| uncertain())?;
    if token == [0; 16] {
        return Err(uncertain());
    }
    loop {
        if std::time::Instant::now() >= deadline {
            return Err(uncertain());
        }
        let reply = send(30, &token);
        if !editing
            && reply.as_ref().is_err_and(|e| {
                e.kind() == io::ErrorKind::TimedOut || e.raw_os_error() == Some(231)
            })
        {
            std::thread::sleep(std::time::Duration::from_millis(100));
            continue;
        }
        let result = reply.map_err(|e| {
            io::Error::other(format!(
                "{}: {e}",
                if editing {
                    "Profile edit outcome unverified; refresh actual state"
                } else {
                    "Rule review interrupted"
                }
            ))
        })?;
        if result.get(1..17) != Some(token.as_slice()) {
            return Err(uncertain());
        }
        match result.first() {
            Some(0) if result.len() == 17 => std::thread::sleep(
                std::time::Duration::from_millis(100)
                    .min(deadline.saturating_duration_since(std::time::Instant::now())),
            ),
            Some(1) if result.len() > 17 => return Ok(result[17..].to_vec()),
            Some(status @ (2 | 3)) if (18..=1617).contains(&result.len()) => {
                let message = std::str::from_utf8(&result[17..]).map_err(|_| uncertain())?;
                return Err(io::Error::other(if !editing {
                    format!("Could not review Windows rule: {message}")
                } else if *status == 2 {
                    format!("Profile edit rejected: {message}")
                } else {
                    format!("Profile edit outcome unverified; refresh actual state: {message}")
                }));
            }
            _ => return Err(uncertain()),
        }
    }
}
#[cfg(test)]
#[test]
fn profile_edit_poll_is_token_bound_and_never_retries_write() {
    use std::{cell::Cell, time::Duration};
    let token = [9; 16];
    let called = Cell::new(0);
    let reply = format!(
        "state=1 direction=2 action=4\nlabel=fixture\npath=C:\\fixture.exe\nversion={}\nprofiles=4\n",
        "1".repeat(64)
    );
    let result = profile_edit_with(
        b"request",
        |kind, b| {
            let n = called.get();
            called.set(n + 1);
            match n {
                0 => {
                    assert_eq!(kind, 29);
                    assert_eq!(b, b"request");
                    Ok(token.to_vec())
                }
                1 => {
                    assert_eq!(kind, 30);
                    assert_eq!(b, &token);
                    Ok([&[0][..], &token].concat())
                }
                _ => {
                    assert_eq!(kind, 30);
                    assert_eq!(b, &token);
                    Ok([&[1][..], &token, reply.as_bytes()].concat())
                }
            }
        },
        Duration::from_secs(1),
    )
    .unwrap();
    assert_eq!(result.profiles, 4);
    for (status, expected) in [(2, "rejected"), (3, "unverified")] {
        let err = profile_edit_with(
            b"request",
            |kind, _| match kind {
                29 => Ok(token.to_vec()),
                30 => Ok([&[status][..], &token, b"fixture diagnostic"].concat()),
                _ => panic!(),
            },
            Duration::from_secs(1),
        )
        .unwrap_err();
        assert!(err.to_string().contains(expected));
    }
    let attempts = Cell::new(0);
    assert!(
        profile_edit_with(
            b"request",
            |kind, _| {
                if kind == 29 {
                    attempts.set(attempts.get() + 1);
                    Ok(token.to_vec())
                } else {
                    Ok([&[1][..], &[8; 16], reply.as_bytes()].concat())
                }
            },
            Duration::from_secs(1)
        )
        .is_err()
    );
    assert_eq!(attempts.get(), 1);
    attempts.set(0);
    assert!(
        profile_edit_with(
            b"request",
            |kind, _| {
                if kind == 29 {
                    attempts.set(attempts.get() + 1);
                    Ok(token.to_vec())
                } else {
                    Ok([&[0][..], &token].concat())
                }
            },
            Duration::from_millis(10)
        )
        .is_err()
    );
    assert_eq!(attempts.get(), 1);
}
#[cfg(test)]
#[test]
fn profile_review_uses_read_only_start_and_token_bound_poll() {
    use std::{cell::Cell, time::Duration};
    let token = [9; 16];
    let calls = Cell::new(0);
    let reply = format!(
        "state=1 direction=1 action=2\nlabel=fixture\npath=C:\\fixture.exe\nversion={}\nprofiles=4\n",
        "1".repeat(64)
    );
    let result = profile_job_with(
        31,
        b"fixture",
        |kind, body| {
            let n = calls.get();
            calls.set(n + 1);
            match n {
                0 => {
                    assert_eq!(kind, 31);
                    assert_eq!(body, b"fixture");
                    Ok(token.to_vec())
                }
                1 => {
                    assert_eq!(kind, 30);
                    assert_eq!(body, &token);
                    Ok([&[0][..], &token].concat())
                }
                _ => {
                    assert_eq!(kind, 30);
                    assert_eq!(body, &token);
                    Ok([&[1][..], &token, reply.as_bytes()].concat())
                }
            }
        },
        Duration::from_secs(1),
    )
    .unwrap();
    assert_eq!(result.profiles, 4);
    assert_eq!(calls.get(), 3);
}
#[derive(Clone, Debug)]
pub struct RuleStatus {
    pub label: String,
    pub reason: String,
    pub conflicts: Vec<String>,
}
pub fn rule_status(id: &str, source: &str) -> io::Result<RuleStatus> {
    let b = request(Endpoint::Firewall, 15, format!("{id}\n{source}").as_bytes())?;
    let s = std::str::from_utf8(&b).map_err(|_| fail())?;
    let mut lines = s.lines();
    let label = lines.next().ok_or_else(fail)?;
    if !matches!(
        label,
        "Active" | "Disabled" | "Superseded" | "Partially overridden" | "Unknown / conditional"
    ) {
        return Err(fail());
    }
    let reason = lines.next().ok_or_else(fail)?.to_owned();
    let conflicts = lines.map(str::to_owned).collect::<Vec<_>>();
    if conflicts.len() > 12 || reason.len() > 4096 {
        return Err(fail());
    }
    Ok(RuleStatus {
        label: label.into(),
        reason,
        conflicts,
    })
}

// New read-only kind 21. Legacy inventory/status formats remain untouched.
fn encode_full_block_selector(row: &RuleRow) -> io::Result<Vec<u8>> {
    if !matches!(row.direction, 1 | 2) || row.enabled != 1 || row.action != 4 {
        return Err(fail());
    }
    if row.id.len() > 240
        || !row
            .id
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_.:-{}".contains(&c))
        || row.source.len() > 700
    {
        return Err(fail());
    }
    let mut b = vec![row.direction as u8];
    b.extend(row.source_type.to_le_bytes());
    for s in [&row.id, &row.source, &row.app] {
        if s.is_empty() || s.len() > u16::MAX as usize || s.contains(['\0', '\r', '\n']) {
            return Err(fail());
        }
        b.extend((s.len() as u16).to_le_bytes());
        b.extend(s.as_bytes());
    }
    if b.len() >= REQUEST_MAX {
        return Err(fail());
    }
    Ok(b)
}
fn decode_full_block_proofs(b: &[u8], count: usize) -> io::Result<Vec<bool>> {
    if b.len() != count || b.iter().any(|v| *v > 1) {
        return Err(fail());
    }
    Ok(b.iter().map(|v| *v == 1).collect())
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FullBlockProof {
    NotFull,
    Proven,
    Indeterminate,
}
fn decode_full_block_results(b: &[u8], count: usize) -> io::Result<Vec<FullBlockProof>> {
    if b.len() != count {
        return Err(fail());
    }
    b.iter()
        .map(|v| match v {
            0 => Ok(FullBlockProof::NotFull),
            1 => Ok(FullBlockProof::Proven),
            2 => Ok(FullBlockProof::Indeterminate),
            _ => Err(fail()),
        })
        .collect()
}
/// Positional proofs of a currently enforced, unrestricted exact application
/// block in the requested direction. False means no proof, not an allow verdict.
/// At most eight rows; split frames to stay within the existing transport cap.
pub fn full_block_proofs(rows: &[RuleRow]) -> io::Result<Vec<bool>> {
    full_block_proofs_with(rows, |b| request(Endpoint::Firewall, 21, b))
}
/// Tri-state exact-provider proof, distinguishing an indeterminate result from
/// a known non-full block. Never implies an allow verdict.
pub fn full_block_results(rows: &[RuleRow]) -> io::Result<Vec<FullBlockProof>> {
    full_block_results_with(rows, |b| request(Endpoint::Firewall, 22, b))
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FullBlockResultRow {
    pub id: String,
    pub source: String,
    pub source_type: u32,
    pub app: String,
    pub direction: u32,
    pub profiles: u32,
    pub proof: FullBlockProof,
}
/// Complete bounded snapshot of supported enabled exact-application block rules.
/// Missing selectors are not proof; callers must match exact identity fields.
pub fn bulk_full_block_results() -> io::Result<Vec<FullBlockResultRow>> {
    bulk_full_block_results_with(
        |kind, b| request(Endpoint::Firewall, kind, b),
        std::time::Duration::from_secs(10),
    )
}
fn bulk_full_block_results_with(
    send: impl Fn(u8, &[u8]) -> io::Result<Vec<u8>>,
    budget: std::time::Duration,
) -> io::Result<Vec<FullBlockResultRow>> {
    let deadline = std::time::Instant::now() + budget;
    let start = match send(24, &[]) {
        Ok(v) => v,
        // Exact legacy dispatch error only. Never retry slow/failed modern
        // work through a second native query or silently infer a proof.
        Err(e)
            if e.kind() == io::ErrorKind::WouldBlock
                && e.to_string() == "Unknown firewall request" =>
        {
            return decode_bulk_full_block_results(&send(23, &[])?);
        }
        Err(e) => return Err(e),
    };
    let token: [u8; 16] = start.as_slice().try_into().map_err(|_| fail())?;
    if token == [0; 16] {
        return Err(fail());
    }
    loop {
        let now = std::time::Instant::now();
        if now >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "Bulk firewall proof deadline",
            ));
        }
        let b = send(25, &token)?;
        if std::time::Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "Bulk firewall proof deadline",
            ));
        }
        if b.get(1..17) != Some(token.as_slice()) {
            return Err(fail());
        }
        match b.first() {
            Some(0) if b.len() == 17 => std::thread::sleep(
                std::time::Duration::from_millis(250)
                    .min(deadline.saturating_duration_since(std::time::Instant::now())),
            ),
            Some(1) => return decode_bulk_full_block_results(&b[17..]),
            _ => return Err(fail()),
        }
    }
}
fn decode_bulk_full_block_results(b: &[u8]) -> io::Result<Vec<FullBlockResultRow>> {
    if b.len() > 96 * 1024 || b.len() < 2 {
        return Err(fail());
    }
    let count = u16::from_le_bytes(b[..2].try_into().unwrap()) as usize;
    if count > 256 {
        return Err(fail());
    }
    let mut at = 2;
    let mut rows = Vec::with_capacity(count);
    let mut ids = std::collections::HashSet::new();
    for _ in 0..count {
        let h = b.get(at..at + 10).ok_or_else(fail)?;
        let proof = decode_full_block_results(&h[..1], 1)?[0];
        let direction = u32::from(h[1]);
        let source_type = u32at(h, 2)?;
        let profiles = u32at(h, 6)?;
        at += 10;
        let id = row_string(b, &mut at)?;
        let source = row_string(b, &mut at)?;
        let app = row_string(b, &mut at)?;
        if (proof == FullBlockProof::Proven && !matches!(profiles, 0 | 7))
            || !matches!(direction, 1 | 2)
            || id.is_empty()
            || id.len() > 240
            || !id
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"_.:-{}".contains(&c))
            || source.is_empty()
            || source.len() > 700
            || app.is_empty()
            || app.len() > 1020
            || source.contains(['\r', '\n'])
            || app.contains(['\r', '\n'])
            || !ids.insert(id.clone())
        {
            return Err(fail());
        }
        rows.push(FullBlockResultRow {
            id,
            source,
            source_type,
            app,
            direction,
            profiles,
            proof,
        });
    }
    if at != b.len() {
        return Err(fail());
    }
    Ok(rows)
}
const POLICY_CACHE_PAGE: usize = 192 * 1024;
const POLICY_CACHE_BYTES: usize = 2 * 1024 * 1024;
const POLICY_CACHE_HARD: std::time::Duration = std::time::Duration::from_secs(45);
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CachedProfilePolicy {
    pub active: u32,
    pub all_enabled: bool,
    pub block_all_inbound: bool,
    pub default_allow: [u32; 2],
}
#[derive(Clone, Debug)]
pub struct CachedOwnerProof {
    pub app: String,
    pub block: Option<DirectionalBlock>,
}
#[derive(Clone, Debug)]
pub struct CachedPolicySnapshot {
    pub generation: [u8; 16],
    pub age: std::time::Duration,
    pub rows: Vec<RuleRow>,
    pub proofs: Vec<FullBlockResultRow>,
    pub profile: CachedProfilePolicy,
    pub owners: Vec<CachedOwnerProof>,
}
#[derive(Clone, Debug)]
pub enum CachedPolicyRead {
    Pending,
    Unchanged { age: std::time::Duration },
    Ready(CachedPolicySnapshot),
}
/// Fast immutable broker cache. This does not launch a native scan; the broker
/// independently prewarms and verifies its generation. No stale data is returned.
pub fn cached_policy_snapshot() -> io::Result<Option<CachedPolicySnapshot>> {
    match cached_policy_snapshot_since(None)? {
        CachedPolicyRead::Pending => Ok(None),
        CachedPolicyRead::Ready(p) => Ok(Some(p)),
        CachedPolicyRead::Unchanged { .. } => Err(fail()),
    }
}
pub fn cached_policy_snapshot_since(generation: Option<[u8; 16]>) -> io::Result<CachedPolicyRead> {
    cached_policy_snapshot_with(generation, |kind, b| request(Endpoint::Firewall, kind, b))
}
fn cached_policy_snapshot_with(
    generation: Option<[u8; 16]>,
    send: impl Fn(u8, &[u8]) -> io::Result<Vec<u8>>,
) -> io::Result<CachedPolicyRead> {
    let start = std::time::Instant::now();
    let b = send(26, generation.as_ref().map(|v| v.as_slice()).unwrap_or(&[]))?;
    if b == [0] {
        return Ok(CachedPolicyRead::Pending);
    }
    let token: [u8; 16] = b.get(1..17).ok_or_else(fail)?.try_into().unwrap();
    if token == [0; 16] {
        return Err(fail());
    }
    let first_age = std::time::Duration::from_millis(u64::from(u32at(&b, 17)?));
    if b[0] == 2 {
        if b.len() != 21 || Some(token) != generation {
            return Err(fail());
        }
        let age = first_age.saturating_add(start.elapsed());
        return if age < POLICY_CACHE_HARD {
            Ok(CachedPolicyRead::Unchanged { age })
        } else {
            Ok(CachedPolicyRead::Pending)
        };
    }
    let total = u32at(&b, 21)? as usize;
    if b[0] != 1
        || total == 0
        || total > POLICY_CACHE_BYTES
        || u32at(&b, 25)? != 0
        || b.len() != 29 + total.min(POLICY_CACHE_PAGE)
    {
        return Err(fail());
    }
    let mut data = Vec::with_capacity(total);
    data.extend(&b[29..]);
    let mut age = first_age;
    while data.len() < total {
        let offset = data.len();
        let mut selector = token.to_vec();
        selector.extend((offset as u32).to_le_bytes());
        let b = send(27, &selector)?;
        if b == [0] {
            return Ok(CachedPolicyRead::Pending);
        }
        if b.first() != Some(&1)
            || b.get(1..17) != Some(token.as_slice())
            || u32at(&b, 21)? as usize != total
            || u32at(&b, 25)? as usize != offset
            || b.len() != 29 + (total - offset).min(POLICY_CACHE_PAGE)
        {
            return Err(fail());
        }
        let next_age = std::time::Duration::from_millis(u64::from(u32at(&b, 17)?));
        if next_age < age {
            return Err(fail());
        }
        age = next_age;
        data.extend(&b[29..]);
    }
    // Account conservatively for IPC and page assembly time. Re-reading an
    // unchanged generation must never extend its verification lifetime.
    age = age.max(first_age.saturating_add(start.elapsed()));
    if age >= POLICY_CACHE_HARD {
        return Ok(CachedPolicyRead::Pending);
    }
    Ok(CachedPolicyRead::Ready(decode_cached_policy(
        token, age, &data,
    )?))
}
fn decode_cached_policy(
    generation: [u8; 16],
    age: std::time::Duration,
    b: &[u8],
) -> io::Result<CachedPolicySnapshot> {
    if b.len() > POLICY_CACHE_BYTES || b.len() < 18 {
        return Err(fail());
    }
    let active = u32at(b, 0)?;
    if !(1..=7).contains(&active) || b[4] > 1 || b[5] > 1 {
        return Err(fail());
    }
    let default_allow = [u32at(b, 6)?, u32at(b, 10)?];
    if default_allow.iter().any(|v| v & !active != 0) {
        return Err(fail());
    }
    let profile = CachedProfilePolicy {
        active,
        all_enabled: b[4] == 1,
        block_all_inbound: b[5] == 1,
        default_allow,
    };
    let count = u32at(b, 14)? as usize;
    if count > 4096 {
        return Err(fail());
    }
    let mut at = 18;
    let mut rows = Vec::with_capacity(count);
    let mut ids = std::collections::HashMap::new();
    for _ in 0..count {
        let n = u32at(b, at)? as usize;
        at += 4;
        let row = parse_rule(b.get(at..at + n).ok_or_else(fail)?)?;
        at += n;
        if row.editable || ids.insert(row.id.clone(), rows.len()).is_some() {
            return Err(fail());
        }
        rows.push(row);
    }
    let n = u32at(b, at)? as usize;
    at += 4;
    let proofs = decode_bulk_full_block_results(b.get(at..at + n).ok_or_else(fail)?)?;
    at += n;
    for proof in &proofs {
        let row = rows
            .get(*ids.get(&proof.id).ok_or_else(fail)?)
            .ok_or_else(fail)?;
        if row.enabled != 1
            || row.action != 4
            || row.source != proof.source
            || row.source_type != proof.source_type
            || !row.app.eq_ignore_ascii_case(&proof.app)
            || row.direction != proof.direction
            || row.profiles != proof.profiles
        {
            return Err(fail());
        }
    }
    let count =
        u16::from_le_bytes(b.get(at..at + 2).ok_or_else(fail)?.try_into().unwrap()) as usize;
    at += 2;
    if count > 256 {
        return Err(fail());
    }
    let mut owners = Vec::with_capacity(count);
    let mut paths = std::collections::HashSet::new();
    for _ in 0..count {
        let app = row_string(b, &mut at)?;
        if app.is_empty()
            || !paths.insert(app.to_ascii_lowercase())
            || !rows.iter().any(|r| {
                r.app.eq_ignore_ascii_case(&app)
                    && (r.group.starts_with("fluorite-managed-")
                        || r.name.starts_with("fluorite-managed-"))
            })
        {
            return Err(fail());
        }
        let block = match b.get(at).ok_or_else(fail)? {
            255 => None,
            m if *m <= 3 => Some(DirectionalBlock {
                inbound: *m & 1 != 0,
                outbound: *m & 2 != 0,
            }),
            _ => return Err(fail()),
        };
        at += 1;
        owners.push(CachedOwnerProof { app, block });
    }
    if at != b.len() {
        return Err(fail());
    }
    Ok(CachedPolicySnapshot {
        generation,
        age,
        rows,
        proofs,
        profile,
        owners,
    })
}
fn full_block_proofs_with(
    rows: &[RuleRow],
    send: impl Fn(&[u8]) -> io::Result<Vec<u8>>,
) -> io::Result<Vec<bool>> {
    batch_full_block(rows, send, false, decode_full_block_proofs)
}
fn full_block_results_with(
    rows: &[RuleRow],
    send: impl Fn(&[u8]) -> io::Result<Vec<u8>>,
) -> io::Result<Vec<FullBlockProof>> {
    batch_full_block(
        rows,
        send,
        FullBlockProof::Indeterminate,
        decode_full_block_results,
    )
}
fn batch_full_block<T: Copy>(
    rows: &[RuleRow],
    send: impl Fn(&[u8]) -> io::Result<Vec<u8>>,
    fallback: T,
    decode: impl Fn(&[u8], usize) -> io::Result<Vec<T>>,
) -> io::Result<Vec<T>> {
    if rows.len() > 8 {
        return Err(fail());
    }
    let mut result = vec![fallback; rows.len()];
    let mut b = vec![0u8];
    let mut indices = Vec::new();
    let flush = |b: &[u8], indices: &[usize], result: &mut [T]| -> io::Result<()> {
        for (&idx, proof) in indices.iter().zip(decode(&send(b)?, indices.len())?) {
            result[idx] = proof;
        }
        Ok(())
    };
    for (idx, row) in rows.iter().enumerate() {
        let Ok(selector) = encode_full_block_selector(row) else {
            continue;
        };
        if b.len() + selector.len() > REQUEST_MAX {
            flush(&b, &indices, &mut result)?;
            b = vec![0];
            indices.clear();
        }
        b.extend(selector);
        b[0] += 1;
        indices.push(idx);
    }
    if b[0] != 0 {
        flush(&b, &indices, &mut result)?;
    }
    Ok(result)
}
#[cfg(test)]
mod full_block_tests {
    use super::*;
    fn sample() -> RuleRow {
        RuleRow {
            id: "test-rule".into(),
            name: "".into(),
            source: "PersistentStore".into(),
            group: "".into(),
            app: r"C:\test.exe".into(),
            package: "".into(),
            source_type: 1,
            enabled: 1,
            direction: 2,
            action: 4,
            profiles: 0,
            editable: false,
        }
    }
    #[test]
    fn skips_invalid_rows_and_splits_bounded_frames() {
        let mut huge = sample();
        huge.app = "x".repeat(2048);
        let mut unsupported = sample();
        unsupported.id = "bad'identifier".into();
        let mut long = sample();
        long.app = format!(r"C:\{}.exe", "x".repeat(700));
        let calls = std::cell::Cell::new(0);
        let result = full_block_proofs_with(&[long.clone(), huge, unsupported, long], |b| {
            calls.set(calls.get() + 1);
            assert!(b.len() <= REQUEST_MAX);
            assert_eq!(b[0], 1);
            Ok(vec![1])
        })
        .unwrap();
        assert_eq!(result, [true, false, false, true]);
        assert_eq!(calls.get(), 2);
        assert!(
            full_block_proofs_with(&vec![sample(); 9], |_| panic!("over limit must not send"))
                .is_err()
        );
    }
    #[test]
    fn policy_cache_wire_checks_generation_age_and_complete_payload() {
        let mut payload = Vec::new();
        payload.extend(6u32.to_le_bytes());
        payload.extend([1, 0]);
        payload.extend(0u32.to_le_bytes());
        payload.extend(6u32.to_le_bytes());
        payload.extend(0u32.to_le_bytes()); // rule count
        payload.extend(2u32.to_le_bytes());
        payload.extend([0, 0]); // proof payload
        payload.extend(0u16.to_le_bytes()); // owners
        let token = [4u8; 16];
        let mut first = vec![1];
        first.extend(token);
        first.extend(500u32.to_le_bytes());
        first.extend((payload.len() as u32).to_le_bytes());
        first.extend(0u32.to_le_bytes());
        first.extend(&payload);
        let result = cached_policy_snapshot_with(None, |kind, b| {
            assert_eq!(kind, 26);
            assert!(b.is_empty());
            Ok(first.clone())
        })
        .unwrap();
        let CachedPolicyRead::Ready(s) = result else {
            panic!("missing snapshot");
        };
        assert_eq!(s.generation, token);
        assert_eq!(s.profile.active, 6);
        assert_eq!(s.profile.default_allow, [0, 6]);
        assert!(s.rows.is_empty());
        assert!(s.age >= std::time::Duration::from_millis(500));
        let unchanged = [&[2u8][..], &token, &600u32.to_le_bytes()].concat();
        assert!(matches!(
            cached_policy_snapshot_with(Some(token), |kind, b| {
                assert_eq!(kind, 26);
                assert_eq!(b, &token);
                Ok(unchanged.clone())
            })
            .unwrap(),
            CachedPolicyRead::Unchanged { .. }
        ));
        assert!(cached_policy_snapshot_with(Some([9; 16]), |_, _| Ok(unchanged.clone())).is_err());
        assert!(matches!(
            cached_policy_snapshot_with(None, |_, _| Ok(vec![0])).unwrap(),
            CachedPolicyRead::Pending
        ));
        let mut old = first.clone();
        old[17..21].copy_from_slice(&45000u32.to_le_bytes());
        assert!(matches!(
            cached_policy_snapshot_with(None, |_, _| Ok(old.clone())).unwrap(),
            CachedPolicyRead::Pending
        ));
        for n in 0..first.len() {
            assert!(cached_policy_snapshot_with(None, |_, _| Ok(first[..n].to_vec())).is_err());
        }
        let mut bad = first.clone();
        bad[21..25].copy_from_slice(&((POLICY_CACHE_BYTES + 1) as u32).to_le_bytes());
        assert!(cached_policy_snapshot_with(None, |_, _| Ok(bad.clone())).is_err());
        payload[4] = 2;
        assert!(decode_cached_policy(token, std::time::Duration::ZERO, &payload).is_err());
    }
    #[test]
    fn async_bulk_wrapper_checks_token_and_only_legacy_error_falls_back() {
        let token = [9u8; 16];
        let calls = std::cell::Cell::new(0);
        let result = bulk_full_block_results_with(
            |kind, body| {
                let n = calls.get();
                calls.set(n + 1);
                match n {
                    0 => {
                        assert_eq!(kind, 24);
                        assert!(body.is_empty());
                        Ok(token.to_vec())
                    }
                    1 => {
                        assert_eq!(kind, 25);
                        assert_eq!(body, &token);
                        Ok([&[0u8][..], &token].concat())
                    }
                    _ => {
                        assert_eq!(kind, 25);
                        assert_eq!(body, &token);
                        Ok([&[1u8][..], &token, &[0, 0]].concat())
                    }
                }
            },
            std::time::Duration::from_secs(1),
        )
        .unwrap();
        assert!(result.is_empty());
        assert_eq!(calls.get(), 3);
        let result = bulk_full_block_results_with(
            |kind, body| {
                assert!(body.is_empty());
                match kind {
                    24 => Err(io::Error::new(
                        io::ErrorKind::WouldBlock,
                        "Unknown firewall request",
                    )),
                    23 => Ok(vec![0, 0]),
                    _ => panic!("unexpected fallback"),
                }
            },
            std::time::Duration::from_secs(1),
        )
        .unwrap();
        assert!(result.is_empty());
        assert!(
            bulk_full_block_results_with(
                |kind, _| {
                    assert_eq!(kind, 24);
                    Err(io::Error::new(
                        io::ErrorKind::WouldBlock,
                        "Bulk firewall proof deadline",
                    ))
                },
                std::time::Duration::from_secs(1)
            )
            .is_err()
        );
        assert!(
            bulk_full_block_results_with(
                |kind, _| match kind {
                    24 => Ok(token.to_vec()),
                    25 => Ok([&[1u8][..], &[8u8; 16], &[0, 0]].concat()),
                    _ => panic!(),
                },
                std::time::Duration::from_secs(1)
            )
            .is_err()
        );
        assert!(
            bulk_full_block_results_with(
                |kind, _| match kind {
                    24 => Ok(token.to_vec()),
                    25 => Ok([&[0u8][..], &token, &[0]].concat()),
                    _ => panic!(),
                },
                std::time::Duration::from_secs(1)
            )
            .is_err()
        );
        assert!(
            bulk_full_block_results_with(
                |kind, _| match kind {
                    24 => Ok(token.to_vec()),
                    25 => Ok([&[0u8][..], &token].concat()),
                    _ => panic!(),
                },
                std::time::Duration::from_millis(20)
            )
            .is_err()
        );
    }
    #[test]
    fn bulk_snapshot_decode_strict_identity_and_bounds() {
        let mut body = vec![1, 0, 1, 2];
        body.extend(1u32.to_le_bytes());
        body.extend(0u32.to_le_bytes());
        for s in ["exact-rule", "PersistentStore", r"C:\test.exe"] {
            body.extend((s.len() as u16).to_le_bytes());
            body.extend(s.as_bytes());
        }
        let rows = decode_bulk_full_block_results(&body).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].proof, FullBlockProof::Proven);
        assert_eq!(rows[0].direction, 2);
        assert_eq!(rows[0].id, "exact-rule");
        assert_eq!(rows[0].source, "PersistentStore");
        assert_eq!(rows[0].app, r"C:\test.exe");
        for n in 0..body.len() {
            assert!(decode_bulk_full_block_results(&body[..n]).is_err());
        }
        assert!(decode_bulk_full_block_results(&[0, 0]).unwrap().is_empty());
        let mut bad = body.clone();
        bad[2] = 3;
        assert!(decode_bulk_full_block_results(&bad).is_err());
        bad = body.clone();
        bad[3] = 3;
        assert!(decode_bulk_full_block_results(&bad).is_err());
        bad = body.clone();
        bad[8] = 1; // Profiles restricted; cannot be Proven
        assert!(decode_bulk_full_block_results(&bad).is_err());
        bad[2] = 0; // Same restriction is a valid non-full verdict
        assert_eq!(
            decode_bulk_full_block_results(&bad).unwrap()[0].proof,
            FullBlockProof::NotFull
        );
        bad = body.clone();
        bad[0] = 2;
        bad.extend(&body[2..]);
        assert!(decode_bulk_full_block_results(&bad).is_err());
        bad = body.clone();
        bad.push(0);
        assert!(decode_bulk_full_block_results(&bad).is_err());
        assert!(decode_bulk_full_block_results(&vec![0; 96 * 1024 + 1]).is_err());
        assert!(decode_bulk_full_block_results(&[1, 1]).is_err());
    }
    #[test]
    fn tri_state_proofs_are_strict_and_invalid_is_indeterminate() {
        use FullBlockProof::*;
        assert_eq!(
            decode_full_block_results(&[0, 1, 2], 3).unwrap(),
            [NotFull, Proven, Indeterminate]
        );
        assert!(decode_full_block_results(&[3], 1).is_err());
        assert!(decode_full_block_results(&[1], 2).is_err());
        let mut bad = sample();
        bad.id = "bad'".into();
        let got = full_block_results_with(&[sample(), bad, sample()], |b| {
            assert_eq!(b[0], 2);
            Ok(vec![1, 0])
        })
        .unwrap();
        assert_eq!(got, [Proven, Indeterminate, NotFull]);
    }
    #[test]
    fn decoding_is_positional_and_strict() {
        assert_eq!(decode_full_block_proofs(&[1, 0], 2).unwrap(), [true, false]);
        assert!(decode_full_block_proofs(&[1], 2).is_err());
        assert!(decode_full_block_proofs(&[1, 2], 2).is_err());
        assert!(full_block_proofs(&[]).unwrap().is_empty());
    }
}
pub const YEAR: i64 = 366 * 86400;
fn decode_retention(b: &[u8]) -> io::Result<i64> {
    if b.len() != 8 {
        return Err(fail());
    }
    let n = i64at(b, 0)?;
    if !(3600..=YEAR).contains(&n) {
        return Err(fail());
    }
    Ok(n)
}
pub fn retention() -> io::Result<i64> {
    decode_retention(&request(Endpoint::Collector, 7, &[])?)
}
pub fn set_retention(expected: i64, desired: i64) -> io::Result<i64> {
    if !(3600..=YEAR).contains(&expected) || !(3600..=YEAR).contains(&desired) {
        return Err(fail());
    }
    let b = [expected.to_le_bytes(), desired.to_le_bytes()].concat();
    let value = decode_retention(&request(Endpoint::Collector, 8, &b)?)?;
    if value != desired {
        return Err(fail());
    }
    Ok(value)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ManagedBlock {
    None,
    Blocked,
    Partial,
}
#[derive(Clone, Copy, Debug)]
pub enum AppBlockOperation {
    Status,
    Block,
    Remove,
}
pub fn app_block(path: &str, op: AppBlockOperation) -> io::Result<ManagedBlock> {
    let kind = match op {
        AppBlockOperation::Status => 1,
        AppBlockOperation::Block => 2,
        AppBlockOperation::Remove => 3,
    };
    let reply = request(Endpoint::Firewall, kind, path.as_bytes())?;
    match reply.as_slice() {
        [0] => Ok(ManagedBlock::None),
        [1] => Ok(ManagedBlock::Blocked),
        [2] => Ok(ManagedBlock::Partial),
        _ => Err(fail()),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DirectionalBlock {
    pub inbound: bool,
    pub outbound: bool,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DirectionalOperation {
    Status,
    BlockInbound,
    UnblockInbound,
    BlockOutbound,
    UnblockOutbound,
}
pub fn directional_block(path: &str, op: DirectionalOperation) -> io::Result<DirectionalBlock> {
    let kind = match op {
        DirectionalOperation::Status => 16,
        DirectionalOperation::BlockInbound => 17,
        DirectionalOperation::UnblockInbound => 18,
        DirectionalOperation::BlockOutbound => 19,
        DirectionalOperation::UnblockOutbound => 20,
    };
    let reply = request(Endpoint::Firewall, kind, path.as_bytes())?;
    match reply.as_slice() {
        [mask] if *mask <= 3 => Ok(DirectionalBlock {
            inbound: mask & 1 != 0,
            outbound: mask & 2 != 0,
        }),
        _ => Err(fail()),
    }
}

#[cfg(test)]
#[test]
fn dns_privacy_settings_are_strict() {
    for retention in 0..=3 {
        for reverse in [false, true] {
            let p = DnsSettings { retention, reverse };
            assert_eq!(
                DnsSettings::decode(&p.encode()).is_ok(),
                retention != 0 || !reverse
            );
        }
    }
    assert!(DnsSettings::decode(&[4, 0]).is_err());
    assert!(DnsSettings::decode(&[1, 2]).is_err());
}
