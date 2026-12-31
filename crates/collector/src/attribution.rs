//! Bounded capture-window process lifetime reconciliation. Event timestamps,
//! rather than arrival order or current PID ownership, determine attribution.
//! This is a diagnostic foundation; an event label is not a durable app key.
use crate::net::Direction;
use std::collections::HashMap;

const MAX_NETWORK: usize = 262_144;
const MAX_LIFECYCLE: usize = 8_192;
const MAX_LABEL: usize = 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum Action {
    Start,
    End,
    Rundown,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Transition {
    pub pid: u32,
    pub time: i64,
    pub key: u64,
    pub action: Action,
    pub label: Option<String>,
}

#[derive(Clone, Copy, Debug)]
pub struct Network {
    pub pid: u32,
    pub time: i64,
    pub direction: Direction,
    pub bytes: u32,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Totals {
    pub sent: u64,
    pub received: u64,
    pub events: u64,
}
impl Totals {
    pub(crate) fn add(&mut self, n: Network) {
        match n.direction {
            Direction::Send => self.sent += u64::from(n.bytes),
            Direction::Receive => self.received += u64::from(n.bytes),
        }
        self.events += 1;
    }
    pub fn merge(&mut self, other: Self) {
        self.sent += other.sent;
        self.received += other.received;
        self.events += other.events;
    }
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct Lifetime {
    pub pid: u32,
    pub start: i64,
    pub key: u64, // session-local correlation only; never persisted
    pub label: String,
}

pub(crate) struct Interval {
    pub(crate) lifetime: Lifetime,
    pub(crate) end: Option<i64>,
}

/// A completed diagnostic capture can reconcile the event stream in order
/// without making optimistic assumptions about the arrival of process events.
pub(crate) fn intervals(mut transitions: Vec<Transition>) -> HashMap<u32, Vec<Interval>> {
    transitions.sort_unstable_by_key(|e| (e.pid, e.time));
    let mut result: HashMap<u32, Vec<Interval>> = HashMap::new();
    let mut active: Option<Interval> = None;
    let mut current_pid = None;
    let mut i = 0;
    while i < transitions.len() {
        let event = &transitions[i];
        if current_pid != Some(event.pid) {
            if let Some(a) = active.take() {
                result.entry(a.lifetime.pid).or_default().push(a);
            }
            current_pid = Some(event.pid);
        }
        let mut end = i + 1;
        while end < transitions.len()
            && transitions[end].pid == event.pid
            && transitions[end].time == event.time
        {
            end += 1;
        }
        let ambiguous = transitions[i + 1..end].iter().any(|other| other != event);
        let group = &transitions[i..end];
        i = end;
        if ambiguous {
            // Don't guess the current owner after conflicting transitions.
            // Only preserve an earlier lifetime if this group actually
            // contains its end; otherwise the closing boundary is unknown.
            if let Some(mut a) = active.take()
                && group
                    .iter()
                    .any(|t| t.action == Action::End && t.key == a.lifetime.key)
            {
                a.end = Some(event.time);
                result.entry(event.pid).or_default().push(a);
            }
            continue;
        }
        match event.action {
            Action::End => {
                if active.as_ref().is_some_and(|a| a.lifetime.key == event.key) {
                    let mut a = active.take().unwrap();
                    a.end = Some(event.time);
                    result.entry(event.pid).or_default().push(a);
                }
                // A stale end for a different key cannot close a new owner.
            }
            Action::Start | Action::Rundown => {
                if event.action == Action::Rundown
                    && active.as_ref().is_some_and(|a| {
                        a.lifetime.key == event.key
                            && Some(a.lifetime.label.as_str()) == event.label.as_deref()
                    })
                {
                    // Startup rundown can duplicate an already-observed start.
                    continue;
                }
                // New owner without a matching end: the previous lifetime's
                // closing boundary is not known. Discard that interval rather
                // than invent its duration. Earlier closed lifetimes remain.
                active = None;
                if let Some(label) = event
                    .label
                    .as_ref()
                    .filter(|s| !s.is_empty() && s.len() <= MAX_LABEL)
                {
                    active = Some(Interval {
                        lifetime: Lifetime {
                            pid: event.pid,
                            start: event.time,
                            key: event.key,
                            label: label.clone(),
                        },
                        end: None,
                    });
                }
            }
        }
    }
    if let Some(a) = active {
        result.entry(a.lifetime.pid).or_default().push(a);
    }
    result
}

pub(crate) fn lookup_interval(
    by_pid: &HashMap<u32, Vec<Interval>>,
    pid: u32,
    time: i64,
) -> Option<&Lifetime> {
    let xs = by_pid.get(&pid)?;
    let index = xs.partition_point(|x| x.lifetime.start < time);
    let candidate = index.checked_sub(1).map(|i| &xs[i])?;
    if candidate.end.is_some_and(|end| time >= end) {
        None
    } else {
        Some(&candidate.lifetime)
    }
}

pub struct Audit {
    pub(crate) transitions: Vec<Transition>,
    pub(crate) network: Vec<Network>,
    pub(crate) overflow: Totals,
    pub metadata_errors: u64,
    pub labels_unavailable: u64,
    pub lifecycle_overflow: u64,
    network_limit: usize,
    lifecycle_limit: usize,
    pub rundown: u64,
    pub starts: u64,
    pub ends: u64,
}
impl Audit {
    pub fn new() -> Self {
        Self::with_limits(MAX_NETWORK, MAX_LIFECYCLE)
    }
    fn with_limits(network_limit: usize, lifecycle_limit: usize) -> Self {
        Self {
            transitions: Vec::new(),
            network: Vec::new(),
            overflow: Totals::default(),
            metadata_errors: 0,
            labels_unavailable: 0,
            lifecycle_overflow: 0,
            network_limit,
            lifecycle_limit,
            rundown: 0,
            starts: 0,
            ends: 0,
        }
    }
    pub fn process(&mut self, t: Transition) {
        if t.action != Action::End && t.label.is_none() {
            self.labels_unavailable += 1;
        }
        match t.action {
            Action::Start => self.starts += 1,
            Action::End => self.ends += 1,
            Action::Rundown => self.rundown += 1,
        }
        if self.transitions.len() < self.lifecycle_limit {
            self.transitions.push(t);
        } else {
            self.lifecycle_overflow += 1;
        }
    }
    pub fn network(&mut self, n: Network) {
        if self.network.len() < self.network_limit {
            self.network.push(n);
        } else {
            self.overflow.add(n);
        }
    }
    /// If lifecycle evidence was lost anywhere in this bounded window, do not
    /// claim any labels for the window. Channel loss is separately reported.
    pub fn reconcile(self, etw_lost: bool) -> Attribution {
        let metadata_unreliable =
            etw_lost || self.metadata_errors != 0 || self.lifecycle_overflow != 0;
        let by_pid = if metadata_unreliable {
            HashMap::new()
        } else {
            intervals(self.transitions)
        };
        let mut result = Attribution {
            known: HashMap::new(),
            unknown: self.overflow,
            overflow: self.overflow,
            metadata_unreliable,
            metadata_errors: self.metadata_errors,
            labels_unavailable: self.labels_unavailable,
            lifecycle_overflow: self.lifecycle_overflow,
            rundown: self.rundown,
            starts: self.starts,
            ends: self.ends,
        };
        for n in self.network {
            let lifetime = by_pid.get(&n.pid).and_then(|xs| {
                // Exact boundary timestamps are unknown, including start and
                // end boundaries. This avoids assuming an order inside a tick.
                let index = xs.partition_point(|x| x.lifetime.start < n.time);
                let candidate = index.checked_sub(1).map(|i| &xs[i])?;
                if candidate.end.is_some_and(|end| n.time >= end) {
                    None
                } else {
                    Some(&candidate.lifetime)
                }
            });
            if let Some(lifetime) = lifetime {
                // A lifetime can only enter the map once; avoid copying strings
                // or allocating on repeated network observations.
                if let Some(bucket) = result.known.get_mut(lifetime) {
                    bucket.add(n);
                } else {
                    let mut bucket = Totals::default();
                    bucket.add(n);
                    result.known.insert(lifetime.clone(), bucket);
                }
            } else {
                result.unknown.add(n);
            }
        }
        result
    }
}

pub struct Attribution {
    pub known: HashMap<Lifetime, Totals>,
    pub unknown: Totals,
    pub overflow: Totals,
    pub metadata_unreliable: bool,
    pub metadata_errors: u64,
    pub labels_unavailable: u64,
    pub lifecycle_overflow: u64,
    pub rundown: u64,
    pub starts: u64,
    pub ends: u64,
}
impl Attribution {
    pub fn totals(&self) -> Totals {
        let mut total = self.unknown;
        for count in self.known.values() {
            total.merge(*count);
        }
        total
    }
    pub fn known_totals(&self) -> Totals {
        let mut total = Totals::default();
        for count in self.known.values() {
            total.merge(*count);
        }
        total
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn event(pid: u32, time: i64, key: u64, action: Action, label: &str) -> Transition {
        Transition {
            pid,
            time,
            key,
            action,
            label: Some(label.to_owned()),
        }
    }
    fn net(pid: u32, time: i64, bytes: u32) -> Network {
        Network {
            pid,
            time,
            bytes,
            direction: Direction::Send,
        }
    }
    fn lookup(r: &Attribution, label: &str) -> u64 {
        r.known
            .iter()
            .filter(|(k, _)| k.label == label)
            .map(|(_, x)| x.sent)
            .sum()
    }
    #[test]
    fn reuse_and_delayed_delivery_conserve_bytes() {
        let mut a = Audit::new();
        a.process(event(42, 30, 2, Action::Start, "B.exe"));
        a.network(net(42, 31, 23));
        a.process(event(42, 20, 1, Action::End, "A.exe"));
        a.network(net(42, 19, 11));
        a.network(net(42, 25, 17));
        a.process(event(42, 10, 1, Action::Start, "A.exe"));
        let r = a.reconcile(false);
        assert_eq!(lookup(&r, "A.exe"), 11);
        assert_eq!(lookup(&r, "B.exe"), 23);
        assert_eq!(r.unknown.sent, 17);
        assert_eq!(r.totals().sent, 51);
    }
    #[test]
    fn startup_rundown_boundaries_and_duplicates() {
        let mut a = Audit::new();
        let t = event(42, 10, 1, Action::Rundown, "already.exe");
        a.process(t.clone());
        a.process(t);
        a.network(net(42, 9, 1));
        a.network(net(42, 10, 2));
        a.network(net(42, 11, 4));
        a.process(event(42, 20, 1, Action::End, "already.exe"));
        a.network(net(42, 20, 8));
        let r = a.reconcile(false);
        assert_eq!(lookup(&r, "already.exe"), 4);
        assert_eq!(r.unknown.sent, 11);
        assert_eq!(r.totals().sent, 15);
    }
    #[test]
    fn conflicting_same_tick_and_stale_end() {
        let mut a = Audit::new();
        a.process(event(42, 10, 1, Action::Start, "A.exe"));
        a.process(event(42, 20, 1, Action::End, "A.exe"));
        a.process(event(42, 20, 2, Action::Start, "B.exe"));
        a.network(net(42, 21, 5)); // conflicting tick: unknown
        a.process(event(42, 30, 3, Action::Start, "C.exe"));
        a.process(event(42, 40, 2, Action::End, "B.exe")); // stale
        a.network(net(42, 41, 7));
        let r = a.reconcile(false);
        assert_eq!(r.unknown.sent, 5);
        assert_eq!(lookup(&r, "C.exe"), 7);
    }
    #[test]
    fn no_missing_end_guess() {
        let mut a = Audit::new();
        a.process(event(42, 10, 1, Action::Start, "A.exe"));
        a.network(net(42, 19, 9));
        a.process(event(42, 30, 2, Action::Start, "B.exe"));
        a.network(net(42, 31, 3));
        let r = a.reconcile(false);
        assert_eq!(lookup(&r, "A.exe"), 0);
        assert_eq!(r.unknown.sent, 9);
        assert_eq!(lookup(&r, "B.exe"), 3);
    }
    #[test]
    fn overflow_and_metadata_loss_are_unknown_not_discarded() {
        let mut a = Audit::with_limits(1, 1);
        a.process(event(42, 10, 1, Action::Start, "A.exe"));
        a.network(net(42, 11, 7));
        a.network(net(42, 12, 13));
        a.process(event(42, 20, 1, Action::End, "A.exe"));
        let r = a.reconcile(false);
        assert!(r.metadata_unreliable);
        assert_eq!(r.unknown.sent, 20);
        assert_eq!(r.overflow.sent, 13);
        assert_eq!(r.totals().sent, 20);
    }
    #[test]
    fn reported_etw_loss_invalidates_labels() {
        let mut a = Audit::new();
        a.process(event(1, 1, 1, Action::Start, "A.exe"));
        a.network(net(1, 2, 9));
        assert_eq!(a.reconcile(true).unknown.sent, 9);
    }
    #[test]
    fn network_cap_preserves_known_and_unknown_totals() {
        let mut a = Audit::with_limits(1, 4);
        a.process(event(42, 10, 1, Action::Start, "A.exe"));
        a.network(net(42, 11, 7));
        a.network(net(42, 12, 13));
        let r = a.reconcile(false);
        assert_eq!(lookup(&r, "A.exe"), 7);
        assert_eq!(r.unknown.sent, 13);
        assert_eq!(r.totals().sent, 20);
    }
}
