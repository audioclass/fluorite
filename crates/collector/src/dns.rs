//! Untrusted, bounded DNS Client event-3008 decoding and same-lifetime evidence.
//! This is not a DNS cache: event 3008 supplies no TTL. Only recent successful
//! A/AAAA observations may explain a measured peer, without asserting identity.
use crate::attribution::{Interval, Lifetime, lookup_interval};
use std::{
    collections::{HashMap, VecDeque},
    net::IpAddr,
    sync::Arc,
};
use windows_sys::{Win32::System::Diagnostics::Etw::EVENT_RECORD, core::GUID};

pub(crate) const PROVIDER: GUID = GUID::from_u128(0x1c95126e_7eea_49a9_a3fe_a378b03ddb4d);
pub(crate) const EVENT_ID: u16 = 3008;
pub(crate) static GENERATION: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
pub(crate) static ENABLED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(true);
const MAX_ANSWERS: usize = 16;
const MAX_OBSERVATIONS: usize = 2048;
const MAX_NAMES_PER_PEER: usize = 16;
const RECENT_SECONDS: i64 = 30;
#[derive(Clone, Debug)]
pub(crate) struct Answer {
    pub(crate) pid: u32,
    pub(crate) at: i64,
    pub(crate) hostname: String,
    pub(crate) addresses: Vec<IpAddr>,
}
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) enum Evidence {
    #[default]
    Unknown,
    Name(Arc<str>),
    Ambiguous {
        names: [Option<Arc<str>>; 8],
        more: bool,
    },
}
impl Evidence {
    fn add_name(&mut self, name: Arc<str>) {
        match self {
            Self::Unknown => *self = Self::Name(name),
            Self::Name(old) if old == &name => {}
            Self::Name(old) => {
                *self = Self::Ambiguous {
                    names: [
                        Some(old.clone()),
                        Some(name),
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                    ],
                    more: false,
                }
            }
            Self::Ambiguous { names, more } => {
                if names.iter().flatten().any(|n| n == &name) {
                    return;
                }
                if let Some(empty) = names.iter_mut().find(|n| n.is_none()) {
                    *empty = Some(name);
                } else {
                    *more = true;
                }
            }
        }
    }
    pub(crate) fn merge(&mut self, other: Self) {
        match other {
            Self::Unknown => {}
            Self::Name(n) => self.add_name(n),
            Self::Ambiguous { names, more } => {
                for n in names.into_iter().flatten() {
                    self.add_name(n);
                }
                if more && let Self::Ambiguous { more, .. } = self {
                    *more = true;
                }
            }
        }
    }
}
pub(crate) fn hostname(value: &str) -> Option<String> {
    let value = value.strip_suffix('.').unwrap_or(value);
    if value.is_empty() || value.len() > 253 || value.parse::<IpAddr>().is_ok() {
        return None;
    }
    if !value.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label.as_bytes()[0].is_ascii_alphanumeric()
            && label.as_bytes()[label.len() - 1].is_ascii_alphanumeric()
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    }) {
        return None;
    }
    Some(value.to_ascii_lowercase())
}
fn addresses(value: &str, typ: u32) -> Option<Vec<IpAddr>> {
    if !matches!(typ, 1 | 28) || value.len() > 2048 {
        return None;
    }
    // Qualified event v0 emits semicolon-terminated addresses and CNAME
    // records formatted "type: 5 canonical.name;". Keep the original query
    // name, not its canonical alias. Reject other record types or ordering.
    let mut out = Vec::new();
    let mut aliases = Vec::new();
    let list = value.strip_suffix(';')?;
    for token in list.split(';') {
        let token = token.trim();
        if let Some(alias) = token.strip_prefix("type: 5 ") {
            let alias = hostname(alias)?;
            if !out.is_empty() || aliases.len() >= 8 || aliases.contains(&alias) {
                return None;
            }
            aliases.push(alias);
            continue;
        }
        let ip = token.parse::<IpAddr>().ok()?;
        if (typ == 1 && !ip.is_ipv4()) || (typ == 28 && !ip.is_ipv6()) {
            return None;
        }
        if out.len() >= MAX_ANSWERS {
            return None;
        }
        if !out.contains(&ip) {
            out.push(ip);
        }
    }
    if out.is_empty() { None } else { Some(out) }
}
fn utf16(value: &[u8]) -> Option<String> {
    if value.is_empty() || !value.len().is_multiple_of(2) {
        return None;
    }
    let mut w: Vec<u16> = value
        .as_chunks::<2>()
        .0
        .iter()
        .map(|b| u16::from_le_bytes(*b))
        .collect();
    if w.last() == Some(&0) {
        w.pop();
    }
    if w.contains(&0) {
        return None;
    }
    String::from_utf16(&w).ok()
}
pub(crate) fn decode(record: &EVENT_RECORD) -> Option<Answer> {
    let h = &record.EventHeader;
    if h.EventDescriptor.Id != EVENT_ID
        || h.EventDescriptor.Version != 0
        || h.ProcessId == 0
        || h.TimeStamp <= 0
    {
        return None;
    }
    let prop = crate::process_etw::property;
    let mut number = [0u8; 4];
    let status = u32::from_le_bytes(
        prop(record, "QueryStatus", &mut number)
            .ok()?
            .try_into()
            .ok()?,
    );
    if status != 0 {
        return None;
    }
    let typ = u32::from_le_bytes(
        prop(record, "QueryType", &mut number)
            .ok()?
            .try_into()
            .ok()?,
    );
    if !matches!(typ, 1 | 28) {
        return None;
    }
    let mut text = [0u8; 4096];
    let name = hostname(&utf16(prop(record, "QueryName", &mut text).ok()?)?)?;
    let ips = addresses(&utf16(prop(record, "QueryResults", &mut text).ok()?)?, typ)?;
    Some(Answer {
        pid: h.ProcessId,
        at: h.TimeStamp,
        hostname: name,
        addresses: ips,
    })
}
/// Optional metadata kept independently of byte accounting. A failed or full
/// DNS cache may hide a hostname; it may never modify observed traffic.
type Observations = VecDeque<(i64, Arc<str>)>;
#[derive(Default)]
pub(crate) struct RecentDns {
    answers: HashMap<(u32, IpAddr), Observations>,
    count: usize,
    uncertain_until: i64,
}
impl RecentDns {
    pub(crate) fn has_answers(&self) -> bool {
        !self.answers.is_empty()
    }
    pub(crate) fn clear_on_loss(&mut self, now: i64, freq: i64) {
        self.answers.clear();
        self.count = 0;
        self.uncertain_until = now.saturating_add(RECENT_SECONDS.saturating_mul(freq));
    }
    pub(crate) fn prune(&mut self, before: i64, freq: i64) {
        let cutoff = before.saturating_sub(RECENT_SECONDS.saturating_mul(freq));
        self.answers.retain(|_, v| {
            v.retain(|(at, _)| *at >= cutoff);
            !v.is_empty()
        });
        self.count = self.answers.values().map(|v| v.len()).sum();
    }
    pub(crate) fn insert(&mut self, answer: Answer, now: i64, freq: i64) -> bool {
        if freq <= 0
            || answer.at > now
            || answer.at < now.saturating_sub(RECENT_SECONDS.saturating_mul(freq))
        {
            return true;
        }
        let hostname: Arc<str> = answer.hostname.into();
        for ip in answer.addresses {
            let ip = match ip {
                IpAddr::V6(v) => v.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
                _ => ip,
            };
            let key = (answer.pid, ip);
            let duplicate = self
                .answers
                .get(&key)
                .is_some_and(|v| v.iter().any(|(at, n)| *at == answer.at && n == &hostname));
            if duplicate {
                continue;
            }
            if self.count >= MAX_OBSERVATIONS
                || self
                    .answers
                    .get(&key)
                    .is_some_and(|v| v.len() >= MAX_NAMES_PER_PEER)
            {
                // Dropping a candidate could turn an ambiguous result into a
                // misleading single name. Fail closed for the full evidence window.
                self.clear_on_loss(now, freq);
                return false;
            }
            self.answers
                .entry(key)
                .or_default()
                .push_back((answer.at, hostname.clone()));
            self.count += 1;
        }
        true
    }
    pub(crate) fn evidence(
        &self,
        life: &Lifetime,
        ip: IpAddr,
        at: i64,
        freq: i64,
        intervals: &HashMap<u32, Vec<Interval>>,
    ) -> Evidence {
        if freq <= 0 || at < self.uncertain_until {
            return Evidence::Unknown;
        }
        let mut out = Evidence::Unknown;
        let ip = match ip {
            IpAddr::V6(v) => v.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
            _ => ip,
        };
        if let Some(values) = self.answers.get(&(life.pid, ip)) {
            for (observed, name) in values {
                if *observed <= at
                    && *observed >= at.saturating_sub(RECENT_SECONDS.saturating_mul(freq))
                    && lookup_interval(intervals, life.pid, *observed)
                        .is_some_and(|owner| owner == life)
                {
                    out.merge(Evidence::Name(name.clone()));
                }
            }
        }
        out
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::attribution::{Action, Transition, intervals};
    fn t(time: i64, key: u64, action: Action, label: &str) -> Transition {
        Transition {
            pid: 42,
            time,
            key,
            action,
            label: Some(label.into()),
        }
    }
    fn ans(at: i64, name: &str) -> Answer {
        Answer {
            pid: 42,
            at,
            hostname: name.into(),
            addresses: vec!["192.0.2.42".parse().unwrap()],
        }
    }
    #[test]
    fn ambiguous_names_are_distinct_and_bounded() {
        let mut evidence = Evidence::default();
        for i in 0..12 {
            evidence.merge(Evidence::Name(format!("host{i}.test").into()));
        }
        evidence.merge(Evidence::Name("host0.test".into()));
        assert!(
            matches!(evidence,Evidence::Ambiguous{names,more:true} if names.iter().flatten().count()==8 && names[0].as_deref()==Some("host0.test"))
        );
    }
    #[test]
    fn strict_native_format() {
        assert_eq!(hostname("GitHub.COM.").as_deref(), Some("github.com"));
        for n in [
            "",
            "a..b",
            "https://foo",
            "bad name",
            "192.0.2.42",
            "-a.test",
            "a.test..",
            "foo\u{0000}bar",
        ] {
            assert!(hostname(n).is_none(), "{n:?}");
        }
        assert_eq!(addresses("192.0.2.42;", 1).unwrap().len(), 1);
        assert_eq!(addresses("2001:db8::42;", 28).unwrap().len(), 1);
        assert_eq!(addresses("192.0.2.42;192.0.2.43;", 1).unwrap().len(), 2);
        assert_eq!(
            addresses("type: 5 canonical.test;192.0.2.42;", 1)
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            addresses("type: 5 canonical.test;type: 5 next.test;2001:db8::42;", 28)
                .unwrap()
                .len(),
            1
        );
        assert!(addresses("type: 5 alias.test;", 1).is_none());
        assert!(addresses("192.0.2.42;type: 5 alias.test;", 1).is_none());
        assert!(addresses("type: 5 alias.test;type: 5 alias.test;192.0.2.42;", 1).is_none());
        assert!(addresses("type: 15 alias.test;192.0.2.42;", 1).is_none());
        for a in [
            "192.0.2.42",
            "evil192.0.2.42;",
            "192.0.2.42;hostname.test;",
            "192.0.2.42;;",
            "2001:db8::42;",
        ] {
            assert!(addresses(a, 1).is_none(), "{a}");
        }
    }
    #[test]
    fn exact_lifetime_and_time_or_ambiguous() {
        let m = intervals(vec![
            t(10, 1, Action::Start, "C:\\a.exe"),
            t(100, 1, Action::End, "C:\\a.exe"),
            t(102, 2, Action::Start, "C:\\a.exe"),
        ]);
        let old = lookup_interval(&m, 42, 20).unwrap();
        let new = lookup_interval(&m, 42, 110).unwrap();
        let ip = "192.0.2.42".parse().unwrap();
        let mut r = RecentDns::default();
        r.insert(ans(20, "a.test"), 20, 1);
        assert_eq!(
            r.evidence(old, ip, 21, 1, &m),
            Evidence::Name("a.test".into())
        );
        assert_eq!(r.evidence(old, ip, 19, 1, &m), Evidence::Unknown);
        assert_eq!(r.evidence(old, ip, 51, 1, &m), Evidence::Unknown);
        r.insert(ans(22, "b.test"), 22, 1);
        let proof = r.evidence(old, ip, 23, 1, &m);
        assert!(matches!(proof,Evidence::Ambiguous{names,more:false}
            if names.iter().flatten().map(AsRef::as_ref).collect::<Vec<&str>>()==["a.test","b.test"]));
        r.insert(ans(98, "old.test"), 98, 1);
        assert_eq!(r.evidence(new, ip, 110, 1, &m), Evidence::Unknown);
        r.insert(ans(109, "new.test"), 110, 1);
        assert_eq!(
            r.evidence(new, ip, 110, 1, &m),
            Evidence::Name("new.test".into())
        );
        r.clear_on_loss(111, 1);
        r.insert(ans(112, "new.test"), 112, 1);
        assert_eq!(r.evidence(new, ip, 113, 1, &m), Evidence::Unknown);
    }
    #[test]
    fn capacity_does_not_convert_ambiguity_to_single_name() {
        let m = intervals(vec![t(1, 1, Action::Start, "C:\\a.exe")]);
        let life = lookup_interval(&m, 42, 5).unwrap();
        let ip = "192.0.2.42".parse().unwrap();
        let mut r = RecentDns::default();
        for at in 2..=18 {
            r.insert(ans(at, &format!("name{at}.test")), at, 1);
        }
        assert_eq!(r.evidence(life, ip, 19, 1, &m), Evidence::Unknown);
        r.prune(60, 1);
        assert_eq!(r.count, 0);
    }
}
