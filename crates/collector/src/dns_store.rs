//! Optional local IP/name hints. Not connection history, not identity.
use crate::dns::{Answer, ENABLED, GENERATION, hostname};
use fluorite_ipc::model::DnsSettings;
use std::{
    collections::HashMap,
    fs, io,
    net::IpAddr,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, atomic::Ordering},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use windows_sys::Win32::Storage::FileSystem::{
    MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW,
};
const CAP: usize = 4096;
const PER_IP: usize = 8;
const MAX_FILE: u64 = 2 * 1024 * 1024;
type Names = HashMap<IpAddr, Vec<(String, i64)>>;
struct State {
    settings: DnsSettings,
    names: Names,
    count: usize,
    dirty: bool,
}
pub(crate) struct Store {
    dir: PathBuf,
    state: Mutex<State>,
}
fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}
fn ip_norm(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v) => v.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        _ => ip,
    }
}
impl State {
    fn new(settings: DnsSettings) -> Self {
        Self {
            settings,
            names: HashMap::new(),
            count: 0,
            dirty: false,
        }
    }
    fn prune(&mut self, at: i64) {
        let cutoff = at.saturating_sub(self.settings.ttl());
        self.names.retain(|_, rows| {
            rows.retain(|(_, seen)| *seen >= cutoff && *seen <= at);
            !rows.is_empty()
        });
        let count = self.names.values().map(Vec::len).sum();
        self.dirty |= count != self.count;
        self.count = count;
    }
    fn insert(&mut self, ip: IpAddr, name: &str, at: i64) {
        if self.settings.retention == 0 {
            return;
        }
        let ip = ip_norm(ip);
        if let Some(rows) = self.names.get_mut(&ip) {
            if let Some(row) = rows.iter_mut().find(|(n, _)| n == name) {
                if at > row.1 {
                    row.1 = at;
                    self.dirty = true;
                }
                return;
            }
            if rows.len() >= PER_IP {
                // Oldest hint may be replaced; the result is always only possible.
                if let Some(row) = rows.iter_mut().min_by_key(|(_, t)| *t)
                    && at >= row.1
                {
                    *row = (name.to_owned(), at);
                    self.dirty = true;
                }
                return;
            }
        }
        if self.count >= CAP {
            // Only optional hints are evicted. Never convert them into proof.
            let mut old = self
                .names
                .iter()
                .map(|(ip, v)| (*ip, v.iter().map(|(_, t)| *t).max().unwrap_or_default()))
                .collect::<Vec<_>>();
            old.sort_unstable_by_key(|(_, t)| *t);
            for (ip, _) in old {
                if let Some(rows) = self.names.remove(&ip) {
                    self.count -= rows.len();
                }
                if self.count <= CAP - 128 {
                    break;
                }
            }
        }
        self.names
            .entry(ip)
            .or_default()
            .push((name.to_owned(), at));
        self.count += 1;
        self.dirty = true;
    }
    fn hints(&self, ip: IpAddr, at: i64) -> Vec<String> {
        self.names
            .get(&ip_norm(ip))
            .into_iter()
            .flatten()
            .filter(|(_, seen)| *seen <= at && *seen >= at.saturating_sub(self.settings.ttl()))
            .map(|(n, _)| n.clone())
            .collect()
    }
}
fn read(dir: &Path) -> io::Result<State> {
    let path = dir.join("dns-state.txt");
    match fs::metadata(&path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Ok(State::new(DnsSettings::default()));
        }
        Err(e) => return Err(e),
        Ok(m) if m.len() > MAX_FILE => return Err(io::Error::other("DNS state too large")),
        _ => {}
    }
    let data = fs::read_to_string(path)?;
    let mut lines = data.lines();
    let header = lines
        .next()
        .ok_or_else(|| io::Error::other("Missing DNS header"))?;
    let mut h = header.split('\t');
    if h.next() != Some("FLU-DNS-1") {
        return Err(io::Error::other("Unknown DNS state"));
    }
    let parse = |s: Option<&str>| {
        s.and_then(|s| s.parse::<u8>().ok())
            .ok_or_else(|| io::Error::other("Invalid DNS preference"))
    };
    let settings = DnsSettings::decode(&[parse(h.next())?, parse(h.next())?])?;
    if h.next().is_some() {
        return Err(io::Error::other("Invalid DNS preference"));
    }
    let mut state = State::new(settings);
    let at = now();
    if settings.retention >= 2 {
        for line in lines.take(CAP) {
            let mut fields = line.split('\t');
            if let (Some(ip), Some(name), Some(seen)) =
                (fields.next(), fields.next(), fields.next())
                && fields.next().is_none()
                && let (Ok(ip), Some(name), Ok(seen)) =
                    (ip.parse::<IpAddr>(), hostname(name), seen.parse::<i64>())
                && seen <= at
                && seen >= at.saturating_sub(settings.ttl())
            {
                state.insert(ip, &name, seen);
            }
        }
    }
    state.dirty = settings.retention >= 2;
    Ok(state)
}
fn persist(dir: &Path, state: &State) -> io::Result<()> {
    use std::io::Write;
    use std::os::windows::ffi::OsStrExt;
    let tmp = dir.join("dns-state.tmp");
    let target = dir.join("dns-state.txt");
    let file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(&tmp)?;
    let mut file = std::io::BufWriter::new(file);
    writeln!(
        file,
        "FLU-DNS-1\t{}\t{}",
        state.settings.retention,
        u8::from(state.settings.reverse)
    )?;
    if state.settings.retention >= 2 {
        for (ip, rows) in &state.names {
            for (name, seen) in rows {
                writeln!(file, "{ip}\t{name}\t{seen}")?;
            }
        }
    }
    file.flush()?;
    file.get_ref().sync_all()?;
    drop(file);
    let wide = |p: &Path| p.as_os_str().encode_wide().chain([0]).collect::<Vec<u16>>();
    if unsafe {
        MoveFileExW(
            wide(&tmp).as_ptr(),
            wide(&target).as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
impl Store {
    pub(crate) fn open(dir: PathBuf) -> Arc<Self> {
        // An uncommitted scratch file never represents the chosen privacy setting.
        let _ = fs::remove_file(dir.join("dns-state.tmp"));
        let state = read(&dir).unwrap_or_else(|_| {
            State::new(DnsSettings {
                retention: 0,
                reverse: false,
            })
        });
        ENABLED.store(state.settings.retention != 0, Ordering::Release);
        let this = Arc::new(Self {
            dir,
            state: Mutex::new(state),
        });
        // Only optional cache I/O; never wait on this from the capture loop.
        let weak = Arc::downgrade(&this);
        let _ = std::thread::Builder::new()
            .name("fluorite-dns-retention".into())
            .stack_size(128 * 1024)
            .spawn(move || {
                loop {
                    std::thread::sleep(Duration::from_secs(30));
                    let Some(store) = weak.upgrade() else {
                        break;
                    };
                    if let Ok(mut state) = store.state.lock() {
                        state.prune(now());
                        if state.dirty
                            && state.settings.retention >= 2
                            && persist(&store.dir, &state).is_ok()
                        {
                            state.dirty = false;
                        }
                    }
                }
            });
        this
    }
    pub(crate) fn generation(&self) -> u64 {
        GENERATION.load(Ordering::Acquire)
    }
    pub(crate) fn enabled(&self) -> bool {
        ENABLED.load(Ordering::Acquire)
    }
    pub(crate) fn get(&self) -> io::Result<DnsSettings> {
        self.state
            .lock()
            .map(|s| s.settings)
            .map_err(|_| io::Error::other("DNS settings unavailable"))
    }
    pub(crate) fn set(
        &self,
        expected: DnsSettings,
        desired: DnsSettings,
    ) -> io::Result<DnsSettings> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| io::Error::other("DNS settings unavailable"))?;
        if state.settings != expected {
            return Err(io::Error::other("DNS preferences changed"));
        }
        if desired == expected {
            return Ok(desired);
        }
        // Mode change purges prior hints, including disk, before acknowledging.
        // For reverse-only changes preserve the passive mapping.
        let mut next = State::new(desired);
        if expected.retention == desired.retention {
            next.names = state.names.clone();
            next.count = state.count;
            next.prune(now());
        }
        persist(&self.dir, &next)?;
        *state = next;
        GENERATION.fetch_add(1, Ordering::AcqRel);
        ENABLED.store(desired.retention != 0, Ordering::Release);
        Ok(desired)
    }
    pub(crate) fn record(&self, answer: &Answer, seen: i64, generation: u64) {
        if let Ok(mut state) = self.state.try_lock() {
            if generation != self.generation() || state.settings.retention == 0 {
                return;
            }
            let at = now();
            if seen > at || seen < at.saturating_sub(state.settings.ttl()) {
                return;
            }
            for &ip in &answer.addresses {
                state.insert(ip, &answer.hostname, seen);
            }
        }
    }
    pub(crate) fn hints(&self, ip: IpAddr) -> Vec<String> {
        self.state
            .lock()
            .map(|s| s.hints(ip, now()))
            .unwrap_or_default()
    }
}
impl Drop for Store {
    fn drop(&mut self) {
        if let Ok(state) = self.state.get_mut()
            && state.settings.retention >= 2
            && state.dirty
        {
            state.prune(now());
            let _ = persist(&self.dir, state);
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn hints_are_bounded_and_expire() {
        let mut s = State::new(DnsSettings::default());
        let ip = "192.0.2.1".parse().unwrap();
        s.insert(ip, "first.test", 100);
        assert_eq!(s.hints(ip, 1000), ["first.test"]);
        assert!(s.hints(ip, 1001).is_empty());
        for i in 0..10 {
            s.insert(ip, &format!("name{i}.test"), 200 + i);
        }
        assert_eq!(s.hints(ip, 210).len(), PER_IP);
        for i in 0..5000 {
            s.insert(
                IpAddr::V4(std::net::Ipv4Addr::from(i)),
                "hint.test",
                300 + i64::from(i),
            );
        }
        assert!(s.count <= CAP);
    }
    #[test]
    fn durable_cache_obeys_retention_and_memory_never_writes_names() {
        let dir = std::env::temp_dir().join(format!(
            "fluorite-dns-test-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&dir).unwrap();
        let at = now();
        let mut s = State::new(DnsSettings {
            retention: 2,
            reverse: false,
        });
        let ip = "192.0.2.1".parse().unwrap();
        s.insert(ip, "kept.test", at);
        s.insert(ip, "expired.test", at - 86401);
        persist(&dir, &s).unwrap();
        assert_eq!(read(&dir).unwrap().hints(ip, at), ["kept.test"]);
        s.settings = DnsSettings::default();
        persist(&dir, &s).unwrap();
        let text = fs::read_to_string(dir.join("dns-state.txt")).unwrap();
        assert!(!text.contains("kept.test") && !text.contains("192.0.2.1"));
        assert!(read(&dir).unwrap().hints(ip, at).is_empty());
        s.settings = DnsSettings {
            retention: 0,
            reverse: false,
        };
        persist(&dir, &s).unwrap();
        assert_eq!(read(&dir).unwrap().settings, s.settings);
        assert!(!dir.join("dns-state.tmp").exists());
        fs::remove_file(dir.join("dns-state.txt")).unwrap();
        fs::remove_dir(dir).unwrap();
    }
    #[test]
    fn off_keeps_no_hints() {
        let mut s = State::new(DnsSettings {
            retention: 0,
            reverse: false,
        });
        s.insert("192.0.2.1".parse().unwrap(), "hidden.test", 100);
        assert_eq!(s.count, 0);
    }
}
