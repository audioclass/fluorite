//! Conservative scope comparison. It describes rule overlap, not a live
//! WFP authorization decision. Unsupported predicates stay unknown.
use std::net::IpAddr;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Overlap {
    Disjoint,
    Covered,
    Partial,
    Unknown,
}

#[derive(Clone, Debug)]
pub struct Ranges(Vec<(u128, u128)>);
impl Ranges {
    fn new(mut spans: Vec<(u128, u128)>) -> Option<Self> {
        if spans.len() > 512 || spans.iter().any(|(a, b)| a > b) {
            return None;
        }
        spans.sort_unstable();
        let mut merged: Vec<(u128, u128)> = Vec::new();
        for (a, b) in spans {
            if let Some(last) = merged.last_mut()
                && a <= last.1.saturating_add(1)
            {
                last.1 = last.1.max(b);
                continue;
            }
            merged.push((a, b));
        }
        Some(Self(merged))
    }
    fn compare(&self, block: &Self) -> Overlap {
        let mut covered = true;
        let mut overlap = false;
        for &(a, b) in &self.0 {
            let mut contains = false;
            for &(c, d) in &block.0 {
                overlap |= a <= d && c <= b;
                contains |= c <= a && d >= b;
            }
            covered &= contains;
        }
        if !overlap {
            Overlap::Disjoint
        } else if covered {
            Overlap::Covered
        } else {
            Overlap::Partial
        }
    }
}

fn combine(parts: &[Overlap]) -> Overlap {
    if parts.contains(&Overlap::Disjoint) {
        Overlap::Disjoint
    } else if parts.contains(&Overlap::Unknown) {
        Overlap::Unknown
    } else if parts.contains(&Overlap::Partial) {
        Overlap::Partial
    } else {
        Overlap::Covered
    }
}
fn any(values: &[String]) -> bool {
    values.is_empty() || (values.len() == 1 && values[0].eq_ignore_ascii_case("Any"))
}
pub fn ports(values: &[String]) -> Option<Ranges> {
    if any(values) {
        return Ranges::new(vec![(0, 65535)]);
    }
    let mut spans = Vec::new();
    for s in values {
        let (a, b) = s.split_once('-').unwrap_or((s, s));
        spans.push((
            a.parse::<u16>().ok()? as u128,
            b.parse::<u16>().ok()? as u128,
        ));
    }
    Ranges::new(spans)
}
#[derive(Clone, Debug)]
pub struct Addresses {
    v4: Ranges,
    v6: Ranges,
}
fn addr(s: &str) -> Option<(bool, u128)> {
    match s.parse::<IpAddr>().ok()? {
        IpAddr::V4(ip) => Some((false, u32::from(ip) as u128)),
        IpAddr::V6(ip) if ip.to_ipv4_mapped().is_none() => Some((true, u128::from(ip))),
        _ => None,
    }
}
pub fn addresses(values: &[String]) -> Option<Addresses> {
    if any(values) {
        return Some(Addresses {
            v4: Ranges::new(vec![(0, u32::MAX as u128)])?,
            v6: Ranges::new(vec![(0, u128::MAX)])?,
        });
    }
    let (mut v4, mut v6) = (Vec::new(), Vec::new());
    for s in values {
        let (is_v6, start, end) = if let Some((a, b)) = s.split_once('-') {
            let (f, a) = addr(a)?;
            let (g, b) = addr(b)?;
            if f != g {
                return None;
            }
            (f, a, b)
        } else if let Some((a, prefix)) = s.split_once('/') {
            let (f, a) = addr(a)?;
            let bits = if f { 128 } else { 32 };
            let p = prefix.parse::<u32>().ok()?;
            if p > bits {
                return None;
            }
            let host = bits - p;
            let mask = if host == 128 {
                u128::MAX
            } else {
                (1u128 << host) - 1
            };
            (f, a & !mask, a | mask)
        } else {
            let (f, a) = addr(s)?;
            (f, a, a)
        };
        if is_v6 {
            v6.push((start, end));
        } else {
            v4.push((start, end));
        }
    }
    Some(Addresses {
        v4: Ranges::new(v4)?,
        v6: Ranges::new(v6)?,
    })
}
impl Addresses {
    fn compare(&self, block: &Self) -> Overlap {
        let comparisons = [(&self.v4, &block.v4), (&self.v6, &block.v6)]
            .into_iter()
            .filter(|(a, _)| !a.0.is_empty())
            .map(|(a, b)| a.compare(b))
            .collect::<Vec<_>>();
        if comparisons.iter().all(|x| *x == Overlap::Disjoint) {
            Overlap::Disjoint
        } else if comparisons.iter().all(|x| *x == Overlap::Covered) {
            Overlap::Covered
        } else {
            Overlap::Partial
        }
    }
}
#[derive(Clone, Debug)]
pub enum Application {
    Any,
    Exact(String),
    Unknown,
}
impl Application {
    fn compare(&self, block: &Self) -> Overlap {
        match (self, block) {
            (Self::Unknown, _) | (_, Self::Unknown) => Overlap::Unknown,
            (_, Self::Any) => Overlap::Covered,
            (Self::Any, Self::Exact(_)) => Overlap::Partial,
            (Self::Exact(a), Self::Exact(b)) if a.eq_ignore_ascii_case(b) => Overlap::Covered,
            (Self::Exact(_), Self::Exact(_)) => Overlap::Disjoint,
        }
    }
}
pub fn profiles(raw: u32) -> Option<u32> {
    if raw == 0 {
        Some(7)
    } else if raw <= 7 {
        Some(raw)
    } else {
        None
    }
}
pub fn protocol(raw: &str) -> Option<u32> {
    if raw.eq_ignore_ascii_case("Any") || raw == "256" {
        Some(256)
    } else if raw.eq_ignore_ascii_case("TCP") || raw == "6" {
        Some(6)
    } else if raw.eq_ignore_ascii_case("UDP") || raw == "17" {
        Some(17)
    } else {
        None
    }
}
#[derive(Clone, Debug)]
pub struct Scope {
    pub app: Application,
    pub direction: u32,
    pub profiles: Option<u32>,
    pub protocol: Option<u32>,
    pub local_ports: Option<Ranges>,
    pub remote_ports: Option<Ranges>,
    pub local_addr: Option<Addresses>,
    pub remote_addr: Option<Addresses>,
    /// True only if all remaining provider predicates are understood and
    /// unrestricted (service, package, interfaces, security, dynamic transport).
    pub simple: bool,
}
impl Scope {
    /// Coverage of an unrestricted, exact application-direction block.
    pub fn app_block_coverage(&self, path: &str, direction: u32) -> Overlap {
        match &self.app {
            Application::Unknown => return Overlap::Unknown,
            Application::Any => return Overlap::Partial,
            Application::Exact(a) if !a.eq_ignore_ascii_case(path) => return Overlap::Disjoint,
            Application::Exact(_) => {}
        }
        let target = Self {
            app: Application::Exact(path.into()),
            direction,
            profiles: profiles(0),
            protocol: protocol("Any"),
            local_ports: ports(&[]),
            remote_ports: ports(&[]),
            local_addr: addresses(&[]),
            remote_addr: addresses(&[]),
            simple: true,
        };
        target.compare(self)
    }
    pub fn compare(&self, block: &Self) -> Overlap {
        let direction = match (self.direction, block.direction) {
            (1 | 2, 1 | 2) if self.direction == block.direction => Overlap::Covered,
            (1 | 2, 1 | 2) => Overlap::Disjoint,
            _ => Overlap::Unknown,
        };
        let profiles = match (self.profiles, block.profiles) {
            (Some(a), Some(b)) if a & b == 0 => Overlap::Disjoint,
            (Some(a), Some(b)) if a & b == a => Overlap::Covered,
            (Some(_), Some(_)) => Overlap::Partial,
            _ => Overlap::Unknown,
        };
        let protocol = match (self.protocol, block.protocol) {
            (Some(_), Some(256)) => Overlap::Covered,
            (Some(256), Some(_)) => Overlap::Partial,
            (Some(a), Some(b)) if a == b => Overlap::Covered,
            (Some(_), Some(_)) => Overlap::Disjoint,
            _ => Overlap::Unknown,
        };
        let ranges = |a: &Option<Ranges>, b: &Option<Ranges>| match (a, b) {
            (Some(a), Some(b)) => a.compare(b),
            _ => Overlap::Unknown,
        };
        let ips = |a: &Option<Addresses>, b: &Option<Addresses>| match (a, b) {
            (Some(a), Some(b)) => a.compare(b),
            _ => Overlap::Unknown,
        };
        // Unknown/negated predicates must never manufacture either a positive
        // coverage or a disjoint verdict from potentially inverted fields.
        if !self.simple || !block.simple {
            return Overlap::Unknown;
        }
        combine(&[
            self.app.compare(&block.app),
            direction,
            profiles,
            protocol,
            ranges(&self.local_ports, &block.local_ports),
            ranges(&self.remote_ports, &block.remote_ports),
            ips(&self.local_addr, &block.local_addr),
            ips(&self.remote_addr, &block.remote_addr),
        ])
    }
}
impl Scope {
    pub fn describe(&self) -> String {
        fn intervals(r: &Ranges, render: impl Fn(u128) -> String) -> String {
            let max = 5;
            let mut values =
                r.0.iter()
                    .take(max)
                    .map(|&(a, b)| {
                        if a == b {
                            render(a)
                        } else {
                            format!("{}-{}", render(a), render(b))
                        }
                    })
                    .collect::<Vec<_>>();
            if r.0.len() > max {
                values.push(format!("+{} ranges", r.0.len() - max));
            }
            values.join(", ")
        }
        let port = |v: &Option<Ranges>| {
            v.as_ref()
                .map(|r| {
                    if r.0 == [(0, 65535)] {
                        "Any".into()
                    } else {
                        intervals(r, |n| n.to_string())
                    }
                })
                .unwrap_or_else(|| "Unknown".into())
        };
        let address = |v: &Option<Addresses>| {
            v.as_ref()
                .map(|a| {
                    if a.v4.0 == [(0, u32::MAX as u128)] && a.v6.0 == [(0, u128::MAX)] {
                        "Any".into()
                    } else {
                        [
                            intervals(&a.v4, |n| std::net::Ipv4Addr::from(n as u32).to_string()),
                            intervals(&a.v6, |n| std::net::Ipv6Addr::from(n).to_string()),
                        ]
                        .into_iter()
                        .filter(|s| !s.is_empty())
                        .collect::<Vec<_>>()
                        .join(", ")
                    }
                })
                .unwrap_or_else(|| "Unknown".into())
        };
        let profiles = self
            .profiles
            .map(|p| {
                [(1, "Domain"), (2, "Private"), (4, "Public")]
                    .into_iter()
                    .filter(|(n, _)| p & n != 0)
                    .map(|(_, s)| s)
                    .collect::<Vec<_>>()
                    .join("/")
            })
            .unwrap_or_else(|| "Unknown".into());
        format!(
            "{} | {} | {} | protocol {} | local {} ports {} | remote {} ports {}",
            match &self.app {
                Application::Any => "Any application",
                Application::Exact(a) => a,
                Application::Unknown => "Unknown application",
            },
            if self.direction == 1 {
                "Inbound"
            } else if self.direction == 2 {
                "Outbound"
            } else {
                "Unknown direction"
            },
            profiles,
            match self.protocol {
                Some(6) => "TCP",
                Some(17) => "UDP",
                Some(256) => "Any",
                _ => "Unknown",
            },
            address(&self.local_addr),
            port(&self.local_ports),
            address(&self.remote_addr),
            port(&self.remote_ports)
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn values(x: &[&str]) -> Vec<String> {
        x.iter().map(|s| s.to_string()).collect()
    }
    fn scope() -> Scope {
        Scope {
            app: Application::Exact(r"C:\app.exe".into()),
            direction: 2,
            profiles: profiles(0),
            protocol: protocol("TCP"),
            local_ports: ports(&[]),
            remote_ports: ports(&[]),
            local_addr: addresses(&[]),
            remote_addr: addresses(&[]),
            simple: true,
        }
    }
    #[test]
    fn full_app_block_requires_every_predicate() {
        let fully = |s: &Scope, path, dir| s.app_block_coverage(path, dir) == Overlap::Covered;
        let path = r"C:\app.exe";
        let mut full = scope();
        full.protocol = protocol("Any");
        assert!(fully(&full, path, 2));
        assert!(!fully(&full, path, 1));
        assert!(!fully(&full, r"C:\other.exe", 2));
        let mut narrower = full.clone();
        narrower.profiles = profiles(2);
        assert!(!fully(&narrower, path, 2));
        narrower = full.clone();
        narrower.protocol = protocol("TCP");
        assert!(!fully(&narrower, path, 2));
        narrower = full.clone();
        narrower.remote_ports = ports(&values(&["443"]));
        assert!(!fully(&narrower, path, 2));
        narrower = full.clone();
        narrower.local_addr = addresses(&values(&["LocalSubnet"]));
        assert!(!fully(&narrower, path, 2));
        narrower = full.clone();
        narrower.remote_addr = addresses(&values(&["192.0.2.0/24"]));
        assert!(!fully(&narrower, path, 2));
        narrower = full.clone();
        // Non-any service/package/interface/security or unknown predicate.
        narrower.simple = false;
        assert!(!fully(&narrower, path, 2));
        narrower = full.clone();
        narrower.app = Application::Any;
        assert!(!fully(&narrower, path, 2));
        narrower.app = Application::Unknown;
        assert!(!fully(&narrower, path, 2));
    }
    #[test]
    fn complete_and_partial() {
        let a = scope();
        let mut b = a.clone();
        assert_eq!(a.compare(&b), Overlap::Covered);
        b.remote_ports = ports(&values(&["80", "443"]));
        assert_eq!(a.compare(&b), Overlap::Partial);
        assert_eq!(b.compare(&a), Overlap::Covered);
        b.profiles = profiles(2);
        assert_eq!(a.compare(&b), Overlap::Partial);
    }
    #[test]
    fn disjoint_dimensions() {
        let mut a = scope();
        let mut b = a.clone();
        a.profiles = profiles(1);
        b.profiles = profiles(4);
        assert_eq!(a.compare(&b), Overlap::Disjoint);
        b.profiles = profiles(0);
        b.direction = 1;
        assert_eq!(a.compare(&b), Overlap::Disjoint);
        b.direction = 2;
        b.protocol = protocol("UDP");
        assert_eq!(a.compare(&b), Overlap::Disjoint);
    }
    #[test]
    fn union_of_intervals() {
        let a = ports(&values(&["80-100"])).unwrap();
        let b = ports(&values(&["80-90", "91-100"])).unwrap();
        assert_eq!(a.compare(&b), Overlap::Covered);
        let gap = ports(&values(&["80-90", "92-100"])).unwrap();
        assert_eq!(a.compare(&gap), Overlap::Partial);
        assert!(ports(&values(&["RPC"])).is_none());
    }
    #[test]
    fn literal_cidr_family_and_unknown() {
        let a = addresses(&values(&["192.168.1.0/24"])).unwrap();
        let b = addresses(&values(&["192.168.0.0/16"])).unwrap();
        assert_eq!(a.compare(&b), Overlap::Covered);
        assert_eq!(b.compare(&a), Overlap::Partial);
        assert_eq!(
            a.compare(&addresses(&values(&["::/0"])).unwrap()),
            Overlap::Disjoint
        );
        assert!(addresses(&values(&["LocalSubnet"])).is_none());
        assert!(addresses(&values(&["::ffff:192.168.1.1"])).is_none());
        assert!(addresses(&values(&["10.0.0.0/33"])).is_none());
    }
    #[test]
    fn unsupported_and_any_application() {
        let a = scope();
        let mut b = a.clone();
        b.simple = false;
        assert_eq!(a.compare(&b), Overlap::Unknown);
        b.simple = true;
        b.app = Application::Unknown;
        assert_eq!(a.compare(&b), Overlap::Unknown);
        b.app = Application::Any;
        assert_eq!(a.compare(&b), Overlap::Covered);
        assert_eq!(b.compare(&a), Overlap::Partial);
        b.app = Application::Exact("C:\\other.exe".into());
        assert_eq!(a.compare(&b), Overlap::Disjoint);
    }
}
