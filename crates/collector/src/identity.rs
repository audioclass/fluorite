//! Path evidence is tied to a lifetime by event time, not by a PID looked
//! up long after a packet. Native process-start events provide Unicode
//! image evidence even when the process exits before ETW flushes.
use crate::{
    attribution::{Action, Audit, Lifetime, Totals, Transition, intervals, lookup_interval},
    process_etw::property,
};
use std::{collections::HashMap, io};
use windows_sys::{
    Win32::{
        Foundation::{CloseHandle, HANDLE, WAIT_TIMEOUT},
        Storage::FileSystem::{GetLogicalDrives, QueryDosDeviceW},
        System::{
            Diagnostics::Etw::EVENT_RECORD,
            Performance::{QueryPerformanceCounter, QueryPerformanceFrequency},
            Threading::{
                GetProcessId, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
                QueryFullProcessImageNameW, WaitForSingleObject,
            },
        },
    },
    core::GUID,
};
pub const PROVIDER: GUID = GUID::from_u128(0x22fb2cd6_0e7b_422b_a0c7_2fad1fd0e716);
pub const PROCESS_KEYWORD: u64 = 0x10;
const MAX_EVIDENCE: usize = 8192;
const MAX_PATH_BYTES: usize = 1020;
const PATH_BUFFER: usize = 32768;
pub(crate) fn qpc() -> io::Result<i64> {
    let mut value = 0;
    if unsafe { QueryPerformanceCounter(&mut value) } == 0 || value <= 0 {
        return Err(io::Error::other("QPC unavailable"));
    }
    Ok(value)
}
pub(crate) fn frequency() -> io::Result<i64> {
    let mut freq = 0;
    if unsafe { QueryPerformanceFrequency(&mut freq) } == 0 || freq <= 0 {
        return Err(io::Error::other("QPC frequency unavailable"));
    }
    Ok(freq)
}
struct Handle(HANDLE);
impl Drop for Handle {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.0);
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Observation {
    pub pid: u32,
    pub at: i64,
    pub path: String,
}
/// A live object with this PID was confirmed non-signaled on both sides
/// of the recorded monotonic instant. The path is never attached to the
/// triggering event's PID alone: reconciliation uses the actual instant.
pub(crate) fn observe(pid: u32) -> Option<Observation> {
    if pid == 0 {
        return None;
    }
    let h = Handle(unsafe {
        OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
            0,
            pid,
        )
    });
    if h.0.is_null()
        || unsafe { GetProcessId(h.0) } != pid
        || unsafe { WaitForSingleObject(h.0, 0) } != WAIT_TIMEOUT
    {
        return None;
    }
    let mut text = vec![0u16; PATH_BUFFER];
    let mut n = text.len() as u32;
    let at = qpc().ok()?;
    if unsafe { QueryFullProcessImageNameW(h.0, 0, text.as_mut_ptr(), &mut n) } == 0
        || n == 0
        || n as usize >= text.len()
        || unsafe { WaitForSingleObject(h.0, 0) } != WAIT_TIMEOUT
    {
        return None;
    }
    let path = normalize_dos(&String::from_utf16(&text[..n as usize]).ok()?)?;
    Some(Observation { pid, at, path })
}
/// Preserve Unicode and case in the filename and all directory components.
/// Avoid broad case folding (Windows directories can be case-sensitive).
/// Only drive prefixes are normalized; unrecognized namespaces stay Unknown.
pub fn normalize_dos(path: &str) -> Option<String> {
    let path = path
        .strip_prefix(r"\\?\")
        .or_else(|| path.strip_prefix(r"\??\"))
        .unwrap_or(path);
    let b = path.as_bytes();
    if b.len() < 4
        || !b[0].is_ascii_alphabetic()
        || b[1] != b':'
        || b[2] != b'\\'
        || path.len() > MAX_PATH_BYTES
        || path.chars().any(|c| c.is_control())
        || path[3..]
            .split('\\')
            .any(|p| p.is_empty() || p == "." || p == "..")
    {
        return None;
    }
    let mut normalized = String::with_capacity(path.len());
    normalized.push(b[0].to_ascii_uppercase() as char);
    normalized.push_str(&path[1..]);
    Some(normalized)
}
#[derive(Default)]
pub(crate) struct DeviceMap {
    drives: Vec<(String, char)>,
}
impl DeviceMap {
    pub(crate) fn load() -> Self {
        let bits = unsafe { GetLogicalDrives() };
        let mut drives = Vec::new();
        for i in 0..26 {
            if bits & (1 << i) == 0 {
                continue;
            }
            let letter = (b'A' + i) as char;
            let name = [letter as u16, ':' as u16, 0];
            let mut buffer = [0u16; 4096];
            let n =
                unsafe { QueryDosDeviceW(name.as_ptr(), buffer.as_mut_ptr(), buffer.len() as u32) };
            if n == 0 {
                continue;
            }
            let Some(end) = buffer.iter().position(|x| *x == 0) else {
                continue;
            };
            if let Ok(value) = String::from_utf16(&buffer[..end])
                && value.starts_with(r"\Device\HarddiskVolume")
            {
                drives.push((value, letter));
            }
        }
        Self { drives }
    }
    pub(crate) fn normalize(&self, path: &str) -> Option<String> {
        if let Some(p) = normalize_dos(path) {
            return Some(p);
        }
        let mut result = None;
        for (device, letter) in &self.drives {
            let Some(prefix) = path.get(..device.len()) else {
                continue;
            };
            let Some(tail) = path.get(device.len()..) else {
                continue;
            };
            if !prefix.eq_ignore_ascii_case(device) || !tail.starts_with('\\') {
                continue;
            }
            let candidate = normalize_dos(&format!("{letter}:{tail}"))?;
            if result.is_some() {
                return None;
            } // ambiguous drive mapping
            result = Some(candidate);
        }
        result
    }
}
pub(crate) fn decode_modern(
    record: &EVENT_RECORD,
    map: &DeviceMap,
) -> io::Result<Option<Transition>> {
    let action = match record.EventHeader.EventDescriptor.Id {
        1 => Action::Start,
        2 => Action::End,
        _ => return Ok(None),
    };
    decode_process_transition(record, map, action)
}

/// Manifest-only candidate: event 15 is an observation during rundown,
/// not an assertion that the process was alive since the capture began.
pub(crate) fn decode_manifest(
    record: &EVENT_RECORD,
    map: &DeviceMap,
) -> io::Result<Option<Transition>> {
    let d = record.EventHeader.EventDescriptor;
    let action = match d.Id {
        1 if d.Version <= 4 => Action::Start,
        2 if d.Version <= 2 => Action::End,
        15 if d.Version <= 2 => Action::Rundown,
        1 | 2 | 15 => return Err(io::Error::other("Unsupported manifest process version")),
        _ => return Ok(None),
    };
    decode_process_transition(record, map, action)
}

fn decode_process_transition(
    record: &EVENT_RECORD,
    map: &DeviceMap,
    action: Action,
) -> io::Result<Option<Transition>> {
    let time = record.EventHeader.TimeStamp;
    if time <= 0 {
        return Err(io::Error::other("Invalid modern process timestamp"));
    }
    let mut number = [0; 8];
    let pid = u32::from_le_bytes(
        property(record, "ProcessID", &mut number)?
            .try_into()
            .map_err(|_| io::Error::other("Modern PID width"))?,
    );
    if pid == 0 {
        return Ok(None);
    }
    let key = u64::from_le_bytes(
        property(record, "CreateTime", &mut number)?
            .try_into()
            .map_err(|_| io::Error::other("Modern creation time width"))?,
    );
    if key == 0 {
        return Err(io::Error::other("Modern creation key zero"));
    }
    let label = if action != Action::End {
        let mut buffer = [0u8; 4096];
        property(record, "ImageName", &mut buffer)
            .ok()
            .and_then(|raw| {
                if !raw.len().is_multiple_of(2) {
                    return None;
                }
                let mut chars = raw
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|b| u16::from_le_bytes(*b))
                    .collect::<Vec<_>>();
                if chars.last() == Some(&0) {
                    chars.pop();
                }
                if chars.contains(&0) {
                    return None;
                }
                map.normalize(&String::from_utf16(&chars).ok()?)
            })
    } else {
        None
    };
    Ok(Some(Transition {
        pid,
        time,
        key,
        action,
        label,
    }))
}

/// A rundown can establish an as-yet-unseen lifetime, but must not
/// overwrite a prior start/exit for that PID. In particular, a delayed
/// enumeration record must never revive an already-exited process.
/// At an identical timestamp keep all records so the interval model can
/// conservatively reject an ambiguous boundary.
pub(crate) fn manifest_intervals(
    mut events: Vec<Transition>,
) -> HashMap<u32, Vec<crate::attribution::Interval>> {
    events.sort_unstable_by_key(|e| (e.pid, e.time));
    let mut last = None;
    let mut first_time = 0;
    events.retain(|e| {
        if last != Some(e.pid) {
            last = Some(e.pid);
            first_time = e.time;
        }
        e.action != Action::Rundown || e.time == first_time
    });
    intervals(events)
}

pub struct Evidence {
    observations: Vec<Observation>,
    modern: Vec<Transition>,
    map: DeviceMap,
    pub observation_failed: u64,
    pub modern_errors: u64,
    pub modern_unavailable: u64,
    pub modern_starts: u64,
    pub modern_ends: u64,
    pub overflow: u64,
    pub first_error: Option<String>,
}
impl Evidence {
    pub fn new() -> Self {
        Self {
            observations: Vec::new(),
            modern: Vec::new(),
            map: DeviceMap::load(),
            observation_failed: 0,
            modern_errors: 0,
            modern_unavailable: 0,
            modern_starts: 0,
            modern_ends: 0,
            overflow: 0,
            first_error: None,
        }
    }
    pub fn observe_classic(&mut self, event: &Transition) {
        if event.action == Action::End {
            return;
        }
        if self.observations.len() >= MAX_EVIDENCE {
            self.overflow += 1;
            return;
        }
        if let Some(o) = observe(event.pid) {
            self.observations.push(o)
        } else {
            self.observation_failed += 1;
        }
    }
    pub fn modern_event(&mut self, record: &EVENT_RECORD) {
        match decode_modern(record, &self.map) {
            Ok(Some(event)) => {
                if event.action == Action::Start {
                    self.modern_starts += 1;
                    if event.label.is_none() {
                        self.modern_unavailable += 1;
                    }
                }
                if event.action == Action::End {
                    self.modern_ends += 1;
                }
                if self.modern.len() < MAX_EVIDENCE {
                    self.modern.push(event)
                } else {
                    self.overflow += 1;
                }
            }
            Ok(None) => {}
            Err(e) => {
                self.modern_errors += 1;
                if self.first_error.is_none() {
                    self.first_error = Some(format!(
                        "modern event ID {}, version {}: {e}",
                        record.EventHeader.EventDescriptor.Id,
                        record.EventHeader.EventDescriptor.Version
                    ));
                }
            }
        }
    }
    pub fn report(self, audit: Audit, lost: bool) -> Report {
        let valid = !lost
            && audit.metadata_errors == 0
            && audit.lifecycle_overflow == 0
            && self.overflow == 0;
        let resolver = Resolver::new(
            if valid { audit.transitions } else { vec![] },
            if valid && self.modern_errors == 0 {
                self.modern
            } else {
                vec![]
            },
            self.observations,
            frequency().map(|f| f / 100).unwrap_or(0),
        );
        let mut result = Report {
            known: HashMap::new(),
            unknown: audit.overflow,
            overflow: audit.overflow,
            conflicts: 0,
            modern_bytes: 0,
            observation_bytes: 0,
            modern_starts: self.modern_starts,
            modern_ends: self.modern_ends,
            modern_unavailable: self.modern_unavailable,
            modern_errors: self.modern_errors,
            observation_failed: self.observation_failed,
            first_error: self.first_error,
            valid,
        };
        for n in audit.network {
            match resolver.path(n.pid, n.time) {
                Choice::Path(path, modern) => {
                    result
                        .known
                        .entry((n.pid, path.to_owned()))
                        .or_default()
                        .add(n);
                    if modern {
                        result.modern_bytes += u64::from(n.bytes)
                    } else {
                        result.observation_bytes += u64::from(n.bytes)
                    }
                }
                Choice::Conflict => {
                    result.conflicts += 1;
                    result.unknown.add(n);
                }
                Choice::Unknown => result.unknown.add(n),
            }
        }
        result
    }
}
pub(crate) fn lifetimes(
    mut events: Vec<Transition>,
) -> HashMap<u32, Vec<crate::attribution::Interval>> {
    for event in &mut events {
        if event.action != Action::End {
            event.label = Some("@lifetime".into());
        }
    }
    intervals(events)
}
pub(crate) fn bind_observations(
    classic: &HashMap<u32, Vec<crate::attribution::Interval>>,
    observations: Vec<Observation>,
) -> HashMap<Lifetime, Option<String>> {
    let mut bound = HashMap::<Lifetime, Option<String>>::new();
    for obs in observations {
        if let Some(life) = lookup_interval(classic, obs.pid, obs.at) {
            bound
                .entry(life.clone())
                .and_modify(|path| {
                    if path.as_deref() != Some(&obs.path) {
                        *path = None;
                    }
                })
                .or_insert(Some(obs.path));
        }
    }
    bound
}
pub(crate) enum Choice<'a> {
    Path(&'a str, bool),
    Conflict,
    Unknown,
}
pub(crate) fn choose<'a>(
    handle: Option<&'a Option<String>>,
    modern: Option<&'a str>,
) -> Choice<'a> {
    match (handle, modern) {
        (Some(None), _) => Choice::Conflict,
        (Some(Some(h)), Some(m)) if h != m => Choice::Conflict,
        (_, Some(m)) => Choice::Path(m, true),
        (Some(Some(h)), None) => Choice::Path(h, false),
        _ => Choice::Unknown,
    }
}
/// Match two start records only when a unique classic Start is within
/// the narrow corroboration window. A modern path is not allowed to float
/// to a later lifetime merely because its stop event was absent. If rapid
/// reuse makes pairing ambiguous, live-object evidence or Unknown wins.
pub(crate) struct Resolver {
    classic: HashMap<u32, Vec<crate::attribution::Interval>>,
    modern: HashMap<u32, Vec<crate::attribution::Interval>>,
    observations: HashMap<Lifetime, Option<String>>,
    paired: HashMap<Lifetime, Lifetime>,
}
impl Resolver {
    pub(crate) fn new(
        classic_events: Vec<Transition>,
        modern_events: Vec<Transition>,
        observations: Vec<Observation>,
        tolerance: i64,
    ) -> Self {
        let classic = lifetimes(classic_events.clone());
        let modern = intervals(modern_events);
        let observations = bind_observations(&classic, observations);
        let mut starts = HashMap::<u32, Vec<(i64, u64)>>::new();
        for e in classic_events.iter().filter(|e| e.action == Action::Start) {
            starts.entry(e.pid).or_default().push((e.time, e.key));
        }
        for times in starts.values_mut() {
            times.sort_unstable();
            times.dedup();
        }
        let mut paired = HashMap::new();
        if tolerance > 0 {
            for (pid, ys) in &modern {
                let Some(times) = starts.get(pid) else {
                    continue;
                };
                let Some(xs) = classic.get(pid) else { continue };
                for y in ys {
                    let mut near = times
                        .iter()
                        .filter(|(at, _)| at.abs_diff(y.lifetime.start) <= tolerance as u64);
                    let Some(&(at, key)) = near.next() else {
                        continue;
                    };
                    if near.next().is_some() {
                        continue;
                    }
                    if let Some(x) = xs
                        .iter()
                        .find(|i| i.lifetime.start == at && i.lifetime.key == key)
                    {
                        paired.insert(y.lifetime.clone(), x.lifetime.clone());
                    }
                }
            }
        }
        Self {
            classic,
            modern,
            observations,
            paired,
        }
    }
    pub(crate) fn path(&self, pid: u32, time: i64) -> Choice<'_> {
        let Some(life) = lookup_interval(&self.classic, pid, time) else {
            return Choice::Unknown;
        };
        let direct = lookup_interval(&self.modern, pid, time)
            .filter(|m| self.paired.get(*m) == Some(life))
            .map(|m| m.label.as_str());
        choose(self.observations.get(life), direct)
    }
}
pub struct Report {
    pub known: HashMap<(u32, String), Totals>,
    pub unknown: Totals,
    pub overflow: Totals,
    pub conflicts: u64,
    pub modern_bytes: u64,
    pub observation_bytes: u64,
    pub modern_starts: u64,
    pub modern_ends: u64,
    pub modern_unavailable: u64,
    pub modern_errors: u64,
    pub observation_failed: u64,
    pub first_error: Option<String>,
    pub valid: bool,
}
impl Report {
    pub fn totals(&self) -> Totals {
        let mut t = self.unknown;
        for v in self.known.values() {
            t.merge(*v);
        }
        t
    }
}
/// Two disposable copies have the same executable basename but different
/// Unicode parent paths. The fixture is limited to the existing loopback
/// protocol test and removes only files/directories it created.
pub struct Fixture {
    root: std::path::PathBuf,
    first: std::path::PathBuf,
    second: std::path::PathBuf,
}
impl Fixture {
    pub fn new() -> io::Result<Self> {
        let e = std::env::current_exe()?;
        let root = std::env::temp_dir().join(format!(
            "fluorite-identity-{}-{}",
            std::process::id(),
            qpc()?
        ));
        std::fs::create_dir(&root)?;
        let first = root.join("測試-a").join("fixture.exe");
        let second = root.join("検証-b").join("fixture.exe");
        let f = Self {
            root,
            first,
            second,
        };
        std::fs::create_dir(f.first.parent().unwrap())?;
        std::fs::create_dir(f.second.parent().unwrap())?;
        std::fs::copy(&e, &f.first)?;
        std::fs::copy(&e, &f.second)?;
        Ok(f)
    }
    pub fn paths(&self) -> [&std::path::Path; 4] {
        [&self.first, &self.second, &self.first, &self.second]
    }
    pub fn expected(&self) -> io::Result<[String; 4]> {
        let normalize = |p: &std::path::Path| -> io::Result<String> {
            let p = p
                .to_str()
                .ok_or_else(|| io::Error::other("Non-Unicode fixture path"))?;
            normalize_dos(p).ok_or_else(|| io::Error::other("Unrecognized fixture path"))
        };
        Ok([
            normalize(&self.first)?,
            normalize(&self.second)?,
            normalize(&self.first)?,
            normalize(&self.second)?,
        ])
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        for p in [&self.first, &self.second] {
            let _ = std::fs::remove_file(p);
            let _ = std::fs::remove_dir(p.parent().unwrap());
        }
        let _ = std::fs::remove_dir(&self.root);
    }
}
pub fn audit(capture: &mut crate::etw::Capture) -> io::Result<(Report, bool)> {
    let audit = capture
        .audit
        .take()
        .ok_or_else(|| io::Error::other("Missing lifetime audit"))?;
    let evidence = capture
        .identity
        .take()
        .ok_or_else(|| io::Error::other("Missing path evidence"))?;
    let result = evidence.report(
        audit,
        capture.events_lost != 0 || capture.realtime_buffers_lost != 0,
    );
    let total = result.totals();
    let conserved = total.sent == capture.stats.sent.bytes
        && total.received == capture.stats.received.bytes
        && total.events == capture.stats.sent.events + capture.stats.received.events;
    println!(
        "Unicode provider: {} starts, {} ends, {} path unavailable, {} schema errors; {} live observations unavailable",
        result.modern_starts,
        result.modern_ends,
        result.modern_unavailable,
        result.modern_errors,
        result.observation_failed
    );
    if let Some(ref error) = result.first_error {
        println!("First schema error: {error}");
    }
    println!(
        "Path evidence: {} modern-event bytes, {} live-object bytes, {} unknown TX/RX bytes, {} conflicts, {} overflow events; totals conserved: {conserved}",
        result.modern_bytes,
        result.observation_bytes,
        result.unknown.sent + result.unknown.received,
        result.conflicts,
        result.overflow.events
    );
    let coverage = (result.modern_bytes + result.observation_bytes) as f64
        / (total.sent + total.received).max(1) as f64
        * 100.;
    println!("Verified full-path byte coverage: {coverage:.2}%");
    let clean =
        conserved && result.valid && result.modern_errors == 0 && result.overflow.events == 0;
    Ok((result, clean))
}
pub fn verify(
    capture: &mut crate::etw::Capture,
    cases: &[crate::traffic::TestCase],
    expected: &[String; 4],
) -> io::Result<bool> {
    let (r, clean) = audit(capture)?;
    let parent = std::env::current_exe()?;
    let parent_path = parent
        .to_str()
        .and_then(normalize_dos)
        .ok_or_else(|| io::Error::other("Unrecognized parent path"))?;
    let mut success = clean;
    let mut sum = 0;
    for (case, path) in cases.iter().zip(expected) {
        let got = r
            .known
            .get(&(case.client_pid, path.clone()))
            .copied()
            .unwrap_or_default();
        let match_bytes =
            got.sent == case.expected_each_way && got.received == case.expected_each_way;
        println!(
            "Short-lived Unicode-path fixture: expected each direction {}, exact full-path TX/RX {}/{}: {}",
            case.expected_each_way,
            got.sent,
            got.received,
            if match_bytes { "MATCH" } else { "DIFFERENCE" }
        );
        success &= match_bytes;
        sum += case.expected_each_way;
    }
    let parent_got = r
        .known
        .get(&(std::process::id(), parent_path))
        .copied()
        .unwrap_or_default();
    let parent_ok = parent_got.sent == sum && parent_got.received == sum;
    println!(
        "Startup-process exact full path: expected each direction {sum}, TX/RX {}/{}: {}",
        parent_got.sent,
        parent_got.received,
        if parent_ok { "MATCH" } else { "DIFFERENCE" }
    );
    Ok(success && parent_ok && r.modern_starts >= 4 && r.modern_ends >= 4)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn unicode_is_preserved_and_untrusted_paths_refused() {
        let a = normalize_dos(r"c:\測試\App.exe").unwrap();
        assert_eq!(a, r"C:\測試\App.exe");
        assert_ne!(a, normalize_dos(r"C:\測試\app.exe").unwrap());
        assert_eq!(normalize_dos(r"\\?\C:\測試\App.exe"), Some(a));
        assert!(normalize_dos("App.exe").is_none());
        assert!(normalize_dos(r"C:\a\..\App.exe").is_none());
        let map = DeviceMap {
            drives: vec![(r"\Device\HarddiskVolume12".into(), 'C')],
        };
        assert_eq!(
            map.normalize(r"\Device\HarddiskVolume12\測試\App.exe")
                .unwrap(),
            r"C:\測試\App.exe"
        );
        assert!(
            map.normalize(r"\Device\HarddiskVolume123\App.exe")
                .is_none()
        );
    }
    #[test]
    fn late_handle_lookup_cannot_name_recycled_pid() {
        let t = |time, key, action| Transition {
            pid: 42,
            time,
            key,
            action,
            label: None,
        };
        let lives = lifetimes(vec![
            t(10, 1, Action::Start),
            t(20, 1, Action::End),
            t(30, 2, Action::Start),
        ]);
        let bound = bind_observations(
            &lives,
            vec![Observation {
                pid: 42,
                at: 35,
                path: r"C:\B.exe".into(),
            }],
        );
        let early = lookup_interval(&lives, 42, 19).unwrap();
        let late = lookup_interval(&lives, 42, 36).unwrap();
        assert!(matches!(choose(bound.get(early), None), Choice::Unknown));
        assert!(matches!(
            choose(bound.get(late), None),
            Choice::Path(r"C:\B.exe", false)
        ));
    }
    #[test]
    fn stale_modern_start_does_not_follow_reused_pid() {
        let t = |time, key, action, label| Transition {
            pid: 8,
            time,
            key,
            action,
            label,
        };
        let r = Resolver::new(
            vec![
                t(100, 1, Action::Start, None),
                t(200, 1, Action::End, None),
                t(300, 2, Action::Start, None),
            ],
            vec![t(101, 77, Action::Start, Some(r"C:\A.exe".into()))],
            vec![],
            10,
        );
        assert!(matches!(r.path(8, 150), Choice::Path(r"C:\A.exe", true)));
        assert!(matches!(r.path(8, 350), Choice::Unknown));
    }
    #[test]
    fn close_start_candidates_are_not_guessed() {
        let t = |time, key, action, label| Transition {
            pid: 8,
            time,
            key,
            action,
            label,
        };
        let r = Resolver::new(
            vec![
                t(100, 1, Action::Start, None),
                t(103, 1, Action::End, None),
                t(105, 2, Action::Start, None),
            ],
            vec![t(104, 77, Action::Start, Some(r"C:\A.exe".into()))],
            vec![],
            10,
        );
        assert!(matches!(r.path(8, 110), Choice::Unknown));
    }
    #[test]
    fn conflicting_unicode_path_evidence_is_unknown() {
        let a = Some(r"C:\A\app.exe".into());
        assert!(matches!(
            choose(Some(&a), Some(r"C:\B\app.exe")),
            Choice::Conflict
        ));
    }
}

#[cfg(test)]
mod manifest_lifetime_tests {
    use super::*;

    fn e(time: i64, key: u64, action: Action, path: Option<&str>) -> Transition {
        Transition {
            pid: 42,
            time,
            key,
            action,
            label: path.map(str::to_owned),
        }
    }

    #[test]
    fn enumeration_does_not_backdate_or_resurrect_owners() {
        let a = r"C:\first\same.exe";
        let b = r"C:\second\same.exe";
        let by_pid = manifest_intervals(vec![
            e(25, 2, Action::Start, Some(b)),
            e(10, 1, Action::Rundown, Some(a)),
            e(20, 1, Action::End, None),
            e(30, 1, Action::Rundown, Some(a)),
            e(35, 1, Action::End, None),
            e(40, 2, Action::End, None),
        ]);
        assert!(lookup_interval(&by_pid, 42, 9).is_none());
        assert_eq!(lookup_interval(&by_pid, 42, 15).unwrap().label, a);
        assert!(lookup_interval(&by_pid, 42, 22).is_none());
        assert_eq!(lookup_interval(&by_pid, 42, 36).unwrap().label, b);
        assert!(lookup_interval(&by_pid, 42, 40).is_none());
    }

    #[test]
    fn unresolvable_path_or_ambiguous_start_stays_unknown() {
        let a = r"C:\first\same.exe";
        let b = r"C:\second\same.exe";
        let by_pid = manifest_intervals(vec![
            e(10, 1, Action::Start, None),
            e(15, 1, Action::Rundown, Some(a)),
            e(20, 1, Action::End, None),
            e(25, 2, Action::Start, Some(b)),
            e(25, 3, Action::Rundown, Some(a)),
        ]);
        assert!(lookup_interval(&by_pid, 42, 16).is_none());
        // A later rundown is ignored; a properly timestamped start is usable.
        assert_eq!(lookup_interval(&by_pid, 42, 26).unwrap().label, b);
        let ambiguous = manifest_intervals(vec![
            e(10, 1, Action::Rundown, Some(a)),
            e(10, 2, Action::Start, Some(b)),
        ]);
        assert!(lookup_interval(&ambiguous, 42, 11).is_none());
    }
}
