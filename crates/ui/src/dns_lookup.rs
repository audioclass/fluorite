//! Foreground-only, opt-in reverse DNS. At most one query in flight; never run
//! a resolver on collector/repaint threads. PTR is not observed domain evidence.
use super::*;
use model::{DnsSettings, PeerName, Peers};
use std::{
    collections::HashSet,
    net::IpAddr,
    sync::{
        Mutex, OnceLock,
        atomic::{AtomicU8, Ordering},
    },
};
use windows_sys::Win32::NetworkManagement::Dns::*;
const CAP: usize = 512;
static POLICY: AtomicU8 = AtomicU8::new(1);
fn bits(p: DnsSettings) -> u8 {
    p.retention | (u8::from(p.reverse) << 3)
}
pub(super) fn display_enabled() -> bool {
    POLICY.load(Ordering::Acquire) & 7 != 0
}
pub(super) fn reverse_enabled() -> bool {
    POLICY.load(Ordering::Acquire) & 8 != 0
}
struct State {
    policy: DnsSettings,
    generation: u64,
    cache: HashMap<IpAddr, (Instant, Option<String>)>,
    pending: HashSet<IpAddr>,
}
struct Resolver {
    state: Arc<Mutex<State>>,
    tx: SyncSender<(IpAddr, u64)>,
}
static RESOLVER: OnceLock<Resolver> = OnceLock::new();
fn sync_policy(policy: DnsSettings) {
    POLICY.store(bits(policy), Ordering::Release);
    if let Some(r) = RESOLVER.get()
        && let Ok(mut state) = r.state.lock()
        && state.policy != policy
    {
        state.policy = policy;
        state.generation = state.generation.wrapping_add(1);
        state.cache.clear();
        state.pending.clear();
    }
}
fn reverse_name(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v) => {
            let [a, b, c, d] = v.octets();
            format!("{d}.{c}.{b}.{a}.in-addr.arpa.")
        }
        IpAddr::V6(v) => {
            let mut s = String::new();
            for b in v.octets().into_iter().rev() {
                s.push_str(&format!("{:x}.{:x}.", b & 15, b >> 4));
            }
            s.push_str("ip6.arpa.");
            s
        }
    }
}
fn normalize(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v) => v.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        _ => ip,
    }
}
fn public(ip: IpAddr) -> bool {
    matches!(
        fluorite_geo::classify(ip),
        fluorite_geo::Classification::Country(_)
    )
}
fn hostname(s: &str) -> Option<String> {
    let s = s.strip_suffix('.').unwrap_or(s);
    if s.len() > 253 || s.is_empty() || s.parse::<IpAddr>().is_ok() {
        return None;
    }
    if !s.split('.').all(|v| {
        !v.is_empty()
            && v.len() <= 63
            && v.as_bytes()[0].is_ascii_alphanumeric()
            && v.as_bytes()[v.len() - 1].is_ascii_alphanumeric()
            && v.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    }) {
        return None;
    }
    Some(s.to_ascii_lowercase())
}
unsafe fn wide_text(p: *const u16) -> Option<String> {
    if p.is_null() {
        return None;
    }
    for n in 0..=253 {
        if unsafe { *p.add(n) } == 0 {
            return String::from_utf16(unsafe { std::slice::from_raw_parts(p, n) }).ok();
        }
    }
    None
}
fn query(ip: IpAddr) -> (Option<String>, Duration) {
    let q = reverse_name(ip);
    let wide = q.encode_utf16().chain([0]).collect::<Vec<_>>();
    let mut result = std::ptr::null_mut();
    let status = unsafe {
        DnsQuery_W(
            wide.as_ptr(),
            DNS_TYPE_PTR,
            DNS_QUERY_NO_NETBT | DNS_QUERY_NO_MULTICAST | DNS_QUERY_TREAT_AS_FQDN,
            std::ptr::null_mut(),
            &mut result,
            std::ptr::null_mut(),
        )
    };
    let mut names = HashSet::new();
    let mut ttl = 900;
    if status == 0 {
        // Windows returns a parsed Unicode list; binding uses DNS_RECORDA for
        // ABI compatibility. Only answer-section PTR records for exact owner.
        let mut p = result.cast::<DNS_RECORDW>();
        for _ in 0..64 {
            let Some(r) = (unsafe { p.as_ref() }) else {
                break;
            };
            if r.wType == DNS_TYPE_PTR
                && r.wDataLength as usize >= size_of::<DNS_PTR_DATAW>()
                && unsafe { r.Flags.DW } & 3 == 1
                && unsafe { wide_text(r.pName) }.is_some_and(|s| {
                    s.trim_end_matches('.')
                        .eq_ignore_ascii_case(q.trim_end_matches('.'))
                })
                && let Some(name) =
                    unsafe { wide_text(r.Data.PTR.pNameHost) }.and_then(|s| hostname(&s))
            {
                names.insert(name);
                ttl = ttl.min(r.dwTtl);
            }
            p = r.pNext;
        }
    }
    if !result.is_null() {
        unsafe { DnsFree(result.cast(), DnsFreeRecordList) };
    }
    if names.len() == 1 {
        (
            names.into_iter().next(),
            // A zero TTL is still a valid last-lookup observation, not a DNS cache entry.
            // Keep it just long enough to render a subsequent snapshot.
            Duration::from_secs(u64::from(ttl.clamp(15, 900))),
        )
    } else {
        (None, Duration::from_secs(120))
    }
}
fn resolver(policy: DnsSettings) -> &'static Resolver {
    RESOLVER.get_or_init(|| {
        let state = Arc::new(Mutex::new(State {
            policy,
            generation: 0,
            cache: HashMap::new(),
            pending: HashSet::new(),
        }));
        let (tx, rx) = mpsc::sync_channel::<(IpAddr, u64)>(32);
        let s = state.clone();
        std::thread::Builder::new()
            .name("fluorite-ptr".into())
            .stack_size(256 * 1024)
            .spawn(move || {
                while let Ok((ip, generation)) = rx.recv() {
                    // Never trust an old UI snapshot to grant consent. Confirm the
                    // current installed service preference before each outgoing call.
                    let allowed = model::dns_settings()
                        .ok()
                        .is_some_and(|p| p.retention != 0 && p.reverse);
                    let current = s
                        .lock()
                        .ok()
                        .is_some_and(|v| v.generation == generation && v.policy.reverse);
                    let answer = if allowed && current && reverse_enabled() {
                        Some(query(ip))
                    } else {
                        None
                    };
                    if let Ok(mut v) = s.lock()
                        && v.generation == generation
                    {
                        v.pending.remove(&ip);
                        if let Some((name, ttl)) = answer
                            && v.policy.reverse
                        {
                            if v.cache.len() >= CAP
                                && let Some(old) =
                                    v.cache.iter().min_by_key(|(_, x)| x.0).map(|(ip, _)| *ip)
                            {
                                v.cache.remove(&old);
                            }
                            v.cache.insert(ip, (Instant::now() + ttl, name));
                        }
                    }
                    std::thread::sleep(Duration::from_millis(250));
                }
            })
            .ok();
        Resolver { state, tx }
    })
}
pub(super) fn enrich(peers: &mut Peers) {
    let Ok(policy) = model::dns_settings() else {
        // No confirmed preference: fail closed for name presentation and lookup.
        sync_policy(DnsSettings {
            retention: 0,
            reverse: false,
        });
        return;
    };
    sync_policy(policy);
    if policy.retention == 0 {
        for row in &mut peers.rows {
            row.name = PeerName::Unknown;
        }
        return;
    }
    if !policy.reverse {
        return;
    }
    let resolver = resolver(policy);
    let Ok(mut s) = resolver.state.lock() else {
        return;
    };
    let now = Instant::now();
    s.cache.retain(|_, (until, _)| *until > now);
    for row in &mut peers.rows {
        if row.name != PeerName::Unknown {
            continue;
        }
        let ip = normalize(row.address.ip());
        if !public(ip) {
            continue;
        }
        if let Some((_, name)) = s.cache.get(&ip) {
            if let Some(name) = name {
                row.name = PeerName::Reverse(name.clone());
            }
        } else if !s.pending.contains(&ip) && resolver.tx.try_send((ip, s.generation)).is_ok() {
            s.pending.insert(ip);
        }
    }
}
enum Job {
    Read,
    Set(DnsSettings, DnsSettings),
}
pub(super) struct SettingsView {
    current: Option<DnsSettings>,
    desired: DnsSettings,
    busy: bool,
    error: Option<String>,
    tx: Option<SyncSender<Job>>,
    rx: Option<Receiver<Result<DnsSettings, String>>>,
    demo: bool,
}
fn label(n: u8) -> &'static str {
    match n {
        0 => "Off",
        1 => "Memory only · 15 min",
        2 => "Save for 24 hours",
        3 => "Save for 7 days",
        _ => "Unknown",
    }
}
impl SettingsView {
    pub(super) fn new(demo: bool) -> Self {
        let (tx, rx) = if demo {
            (None, None)
        } else {
            let (tx, jobs) = mpsc::sync_channel(1);
            let (out, rx) = mpsc::sync_channel(1);
            std::thread::spawn(move || {
                while let Ok(job) = jobs.recv() {
                    let result = match job {
                        Job::Read => model::dns_settings(),
                        Job::Set(a, b) => model::set_dns_settings(a, b),
                    }
                    .map_err(|e| e.to_string());
                    if let Ok(p) = result {
                        sync_policy(p);
                    }
                    if out.send(result).is_err() {
                        break;
                    }
                }
            });
            (Some(tx), Some(rx))
        };
        let mut view = Self {
            current: demo.then_some(DnsSettings::default()),
            desired: DnsSettings::default(),
            busy: false,
            error: None,
            tx,
            rx,
            demo,
        };
        view.send(Job::Read);
        view
    }
    fn send(&mut self, job: Job) {
        if !self.busy
            && let Some(tx) = &self.tx
            && tx.try_send(job).is_ok()
        {
            self.busy = true;
            self.error = None;
        }
    }
    pub(super) fn ui(&mut self, ui: &mut egui::Ui) {
        if let Some(result) = self.rx.as_ref().and_then(|r| r.try_recv().ok()) {
            self.busy = false;
            match result {
                Ok(p) => {
                    self.current = Some(p);
                    self.desired = p;
                }
                Err(e) => {
                    self.current = None;
                    self.error = Some(e);
                }
            }
        }
        panel().show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.heading("DNS privacy");
            if let Some(current) = self.current {
                ui.add_enabled_ui(!self.busy && !self.demo, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        egui::ComboBox::from_id_salt("dns-retention")
                            .selected_text(label(self.desired.retention))
                            .show_ui(ui, |ui| {
                                for n in 0..=3 {
                                    ui.selectable_value(&mut self.desired.retention, n, label(n));
                                }
                            });
                        if self.desired.retention == 0 {
                            self.desired.reverse = false;
                        }
                        ui.add_enabled_ui(self.desired.retention != 0, |ui| {
                            ui.checkbox(
                                &mut self.desired.reverse,
                                "Reverse DNS for unnamed public IPs",
                            );
                        });
                    });
                    ui.horizontal(|ui| {
                        if ui
                            .add_enabled(
                                current != self.desired,
                                egui::Button::new("Apply DNS settings"),
                            )
                            .clicked()
                        {
                            self.send(Job::Set(current, self.desired));
                        }
                        if ui.button("Refresh DNS settings").clicked() {
                            self.send(Job::Read);
                        }
                    });
                    if self.desired.reverse {
                        ui.label(muted(
                            "Uses your configured DNS resolver. PTR results stay in memory.",
                        ));
                    }
                    if self.desired.retention >= 2 {
                        ui.label(muted(
                            "Saves a limited local IP/name cache, not a connection log.",
                        ));
                    }
                    if current.retention != self.desired.retention {
                        ui.label(muted("Changing retention clears the previous name cache."));
                    }
                });
            } else {
                ui.label(muted("DNS settings unavailable."));
                if ui
                    .add_enabled(
                        !self.busy && !self.demo,
                        egui::Button::new("Refresh DNS settings"),
                    )
                    .clicked()
                {
                    self.send(Job::Read);
                }
            }
            if self.busy {
                ui.spinner();
                ui.ctx().request_repaint_after(Duration::from_millis(100));
            }
            if let Some(e) = &self.error {
                ui.label(RichText::new(e).color(AMBER));
            }
        });
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reverse_names_and_safe_labels() {
        assert_eq!(
            reverse_name("8.8.4.4".parse().unwrap()),
            "4.4.8.8.in-addr.arpa."
        );
        let v = reverse_name("2001:db8::1".parse().unwrap());
        assert!(v.starts_with("1.0.0.0."));
        assert!(v.ends_with("8.b.d.0.1.0.0.2.ip6.arpa."));
        assert_eq!(hostname("Example.COM.").as_deref(), Some("example.com"));
        assert!(hostname("https://evil.test").is_none());
        assert!(hostname("8.8.8.8").is_none());
        for ip in [
            "127.0.0.1",
            "192.168.1.1",
            "::1",
            "fc00::1",
            "192.0.2.1",
            "224.0.0.1",
        ] {
            assert!(!public(ip.parse().unwrap()));
        }
    }
}

#[cfg(test)]
#[test]
#[ignore = "Controlled public PTR qualification; explicitly run only on isolated test machine"]
fn native_ptr_public_fixture() {
    assert!(
        std::env::var("COMPUTERNAME")
            .unwrap_or_default()
            .eq_ignore_ascii_case("Windows11-Lab")
    );
    assert_eq!(std::env::var("FLUORITE_PTR_TEST").as_deref(), Ok("1"));
    let (name, ttl) = query("8.8.8.8".parse().unwrap());
    println!(
        "Public fixture PTR available: {}; TTL {}",
        name.is_some(),
        ttl.as_secs()
    );
    assert!(name.is_some());
}
