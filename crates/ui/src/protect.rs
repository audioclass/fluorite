use super::*;
use std::collections::HashMap;
use std::os::windows::fs::MetadataExt;
use std::path::{Component, Path};
use std::sync::{Arc, Mutex};
use windows_sys::Win32::{
    Graphics::Gdi::*,
    Storage::FileSystem::*,
    UI::{
        Shell::ExtractIconExW,
        WindowsAndMessaging::{DI_NORMAL, DestroyIcon, DrawIconEx},
    },
};

pub(super) const QUICK_CONTROL_MAX_WIDTH: f32 = 110.0;
const VISIBLE_LIMIT: usize = 36;
const ROW_HEIGHT: f32 = 30.0;
const COLUMN_GAP: f32 = 10.0;
const META_LIMIT: usize = 512;
const META_WARM_BUDGET: Duration = Duration::from_millis(350);
#[derive(Clone, Default)]
pub(super) struct Meta {
    pub(super) title: String,
    pub(super) version: String,
    pub(super) company: String,
    pub(super) icon: Option<egui::ColorImage>,
}
fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}
fn local_exe(path: &str) -> bool {
    // Metadata is decorative, never a policy identity. Reject remote/device paths
    // and reparse components before resource reads in this unprivileged worker.
    let b = path.as_bytes();
    if b.len() < 7
        || !b[0].is_ascii_alphabetic()
        || &b[1..3] != b":\\"
        || !path.to_ascii_lowercase().ends_with(".exe")
        || path.contains('\0')
        || path[3..].contains(':')
        || path.chars().any(char::is_control)
    {
        return false;
    }
    let root = [b[0] as u16, 58, 92, 0];
    if unsafe { GetDriveTypeW(root.as_ptr()) } != 3 {
        return false;
    }
    let mut cur = std::path::PathBuf::new();
    for part in Path::new(path).components() {
        match part {
            Component::Prefix(_) | Component::RootDir => {
                cur.push(part.as_os_str());
            }
            Component::Normal(_) => {
                cur.push(part.as_os_str());
                if std::fs::symlink_metadata(&cur)
                    .ok()
                    .is_none_or(|m| m.file_attributes() & 0x400 != 0)
                {
                    return false;
                }
            }
            _ => return false,
        }
    }
    std::fs::metadata(path).is_ok_and(|m| m.is_file())
}
pub(super) fn metadata(path: &str) -> Meta {
    let mut m = Meta {
        title: name(path),
        ..Default::default()
    };
    if !local_exe(path) {
        return m;
    }
    let w = wide(path);
    let mut ignored = 0;
    let len = unsafe { GetFileVersionInfoSizeW(w.as_ptr(), &mut ignored) };
    if (1..=262144).contains(&len) {
        let mut buf = vec![0u8; len as usize];
        if unsafe { GetFileVersionInfoW(w.as_ptr(), 0, len, buf.as_mut_ptr().cast()) } != 0 {
            let query = |key: &str, char_width: usize| -> Option<Vec<u8>> {
                let k = wide(key);
                let mut ptr = std::ptr::null_mut();
                let mut n = 0u32;
                if unsafe { VerQueryValueW(buf.as_ptr().cast(), k.as_ptr(), &mut ptr, &mut n) } == 0
                {
                    return None;
                }
                let start = (ptr as usize).checked_sub(buf.as_ptr() as usize)?;
                let count = (n as usize).checked_mul(char_width)?;
                Some(buf.get(start..start.checked_add(count)?)?.to_vec())
            };
            let translation = query(r"\VarFileInfo\Translation", 1);
            let mut langs = Vec::new();
            if let Some(t) = translation {
                for c in t.as_chunks::<4>().0.iter().take(8) {
                    langs.push(format!(
                        "{:04x}{:04x}",
                        u16::from_le_bytes([c[0], c[1]]),
                        u16::from_le_bytes([c[2], c[3]])
                    ));
                }
            }
            langs.push("040904b0".into());
            langs.push("040904e4".into());
            let get = |field: &str| -> String {
                for lang in &langs {
                    if let Some(bytes) = query(&format!(r"\StringFileInfo\{lang}\{field}"), 2) {
                        let s = String::from_utf16_lossy(
                            &bytes
                                .as_chunks::<2>()
                                .0
                                .iter()
                                .take(256)
                                .map(|x| u16::from_le_bytes([x[0], x[1]]))
                                .take_while(|&x| x != 0)
                                .collect::<Vec<_>>(),
                        );
                        let s = s
                            .chars()
                            .filter(|c| !c.is_control())
                            .collect::<String>()
                            .trim()
                            .to_owned();
                        if !s.is_empty() {
                            return s;
                        }
                    }
                }
                String::new()
            };
            let title = get("FileDescription");
            if !title.is_empty() {
                m.title = title;
            }
            m.version = get("FileVersion");
            m.company = get("CompanyName");
        }
    }
    m.icon = icon(&w);
    m
}
fn icon(path: &[u16]) -> Option<egui::ColorImage> {
    const N: i32 = 32;
    unsafe {
        let mut icon = std::ptr::null_mut();
        if ExtractIconExW(path.as_ptr(), 0, &mut icon, std::ptr::null_mut(), 1) != 1
            || icon.is_null()
        {
            return None;
        }
        let dc = CreateCompatibleDC(std::ptr::null_mut());
        if dc.is_null() {
            DestroyIcon(icon);
            return None;
        }
        let mut info: BITMAPINFO = std::mem::zeroed();
        info.bmiHeader.biSize = std::mem::size_of::<BITMAPINFOHEADER>() as u32;
        info.bmiHeader.biWidth = N;
        info.bmiHeader.biHeight = -N;
        info.bmiHeader.biPlanes = 1;
        info.bmiHeader.biBitCount = 32;
        let mut bits = std::ptr::null_mut();
        let bmp = CreateDIBSection(
            dc,
            &info,
            DIB_RGB_COLORS,
            &mut bits,
            std::ptr::null_mut(),
            0,
        );
        let result = if !bmp.is_null() && !bits.is_null() {
            let old = SelectObject(dc, bmp);
            if old.is_null() || old as isize == -1 {
                None
            } else {
                let data = std::slice::from_raw_parts_mut(bits.cast::<u8>(), (N * N * 4) as usize);
                data.fill(0);
                let ok = DrawIconEx(dc, 0, 0, icon, N, N, 0, std::ptr::null_mut(), DI_NORMAL) != 0;
                let alpha = data.as_chunks::<4>().0.iter().any(|p| p[3] > 0);
                let rgba = data
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .flat_map(|p| {
                        [
                            p[2],
                            p[1],
                            p[0],
                            if alpha {
                                p[3]
                            } else if p[..3] != [0, 0, 0] {
                                255
                            } else {
                                0
                            },
                        ]
                    })
                    .collect::<Vec<_>>();
                SelectObject(dc, old);
                ok.then(|| {
                    egui::ColorImage::from_rgba_premultiplied([N as usize, N as usize], &rgba)
                })
            }
        } else {
            None
        };
        if !bmp.is_null() {
            DeleteObject(bmp);
        }
        DeleteDC(dc);
        DestroyIcon(icon);
        result
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RequestMode {
    Catalog,
    Quick,
}
struct Request {
    mode: RequestMode,
    visible: Option<Vec<String>>,
    sort: AppSort,
    range: Range,
    scope: TrafficScope,
    action: Option<(String, AppAction)>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AppAction {
    Direction(model::DirectionalOperation),
    BlockBoth,
}
fn execute_app_action(
    path: &str,
    action: AppAction,
    direction: impl FnOnce(
        &str,
        model::DirectionalOperation,
    ) -> std::io::Result<model::DirectionalBlock>,
    pair: impl FnOnce(&str, model::AppBlockOperation) -> std::io::Result<model::ManagedBlock>,
) -> std::io::Result<()> {
    match action {
        AppAction::Direction(op) => direction(path, op).map(|_| ()),
        AppAction::BlockBoth => {
            // One preflighted paired broker operation. Its response must
            // confirm both owned exact rules were verified after the write.
            // Never emulate with two independent directional writes.
            if pair(path, model::AppBlockOperation::Block)? != model::ManagedBlock::Blocked {
                return Err(std::io::Error::other(
                    "Both firewall blocks could not be verified",
                ));
            }
            Ok(())
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RecentActivity {
    Observed,
    NoneAttributed,
    Unknown,
}
impl RecentActivity {
    const ALL: [(Option<Self>, &'static str); 4] = [
        (None, "All"),
        (Some(Self::Observed), "Recent traffic"),
        (Some(Self::NoneAttributed), "Quiet"),
        (Some(Self::Unknown), "Unknown activity"),
    ];
    fn label(self, fixed: bool) -> &'static str {
        match self {
            Self::Observed => {
                if fixed {
                    "Range traffic"
                } else {
                    "Live traffic"
                }
            }
            Self::NoneAttributed => {
                if fixed {
                    "No traffic"
                } else {
                    "Quiet"
                }
            }
            Self::Unknown => "Unknown activity",
        }
    }
}
#[cfg(test)]
fn classify_recent(recent: Option<&Apps>, key: &str) -> RecentActivity {
    classify_activity(recent, key, 40)
}
fn classify_activity(recent: Option<&Apps>, key: &str, seconds: u64) -> RecentActivity {
    let Some(recent) = recent else {
        return RecentActivity::Unknown;
    };
    let row = recent.rows.iter().find(|r| r.key == key);
    if row.is_some_and(|r| r.traffic != [0; 3]) {
        RecentActivity::Observed
    } else if recent.complete == seconds
        && recent.observed == seconds
        && (row.is_some() || recent.other == [0; 3])
    {
        // This only asserts nothing was attributed to the exact path; unknown
        // identity traffic and process state remain independent.
        RecentActivity::NoneAttributed
    } else {
        RecentActivity::Unknown
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct DirectionRules {
    allow_profiles: u32,
    deny: bool,
    conditional: bool,
    package_condition: bool,
    allow_count: u16,
    deny_count: u16,
    owned_candidate: bool,
    owned: bool,
    external_full: bool,
    loading: bool,
    indeterminate: bool,
    // Absolute validity survives a stalled policy worker.
    proof_until: Option<Instant>,
    full_until: Option<Instant>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DirectionLabel {
    Allowed,
    Blocked,
    ProfileLimited(u32),
    Restricted,
    Conditional,
    WindowsDefault,
    Loading,
    Unknown,
}
impl DirectionRules {
    fn label(self, valid: bool, policy: Option<ProfilePolicy>, index: usize) -> DirectionLabel {
        self.label_at(valid, policy, index, Instant::now())
    }
    fn label_at(
        self,
        valid: bool,
        policy: Option<ProfilePolicy>,
        index: usize,
        now: Instant,
    ) -> DirectionLabel {
        if self.indeterminate || self.proof_until.is_some_and(|until| now >= until) {
            DirectionLabel::Unknown
        } else if self.loading {
            DirectionLabel::Loading
        } else if !valid {
            DirectionLabel::Unknown
        } else if let Some(p) = policy {
            if (self.external_full || self.owned && self.owned_candidate) && p.all_enabled {
                DirectionLabel::Blocked
            } else if !p.all_enabled || (index == 0 && p.block_all_inbound) {
                DirectionLabel::Conditional
            } else if self.deny || self.owned {
                DirectionLabel::Restricted
            } else if self.conditional {
                DirectionLabel::Conditional
            } else {
                let covered = p.active & (self.allow_profiles | p.default_allow[index]);
                if covered == p.active {
                    DirectionLabel::Allowed
                } else if covered != 0 {
                    // A named profile is an exception within that profile's
                    // scope, not an unrestricted permit. If defaults also
                    // contribute to partial coverage, use generic wording.
                    let mask = if p.default_allow[index] & p.active == 0 {
                        covered
                    } else {
                        0
                    };
                    DirectionLabel::ProfileLimited(mask)
                } else {
                    // An allow for only inactive profiles is not active
                    // coverage. Respect current Windows defaults.
                    DirectionLabel::WindowsDefault
                }
            }
        } else {
            DirectionLabel::Unknown
        }
    }
    fn reason(self, valid: bool, policy: Option<ProfilePolicy>, index: usize) -> String {
        let label = self.label(valid, policy, index);
        let Some(p) = policy.filter(|_| {
            valid && !matches!(label, DirectionLabel::Loading | DirectionLabel::Unknown)
        }) else {
            return label.explanation().to_owned();
        };
        let active = profile_names(p.active);
        let defaults = profile_names(p.active & p.default_allow[index]);
        match label {
            DirectionLabel::ProfileLimited(_) => {
                let covered =
                    profile_names(p.active & (self.allow_profiles | p.default_allow[index]));
                format!(
                    "Allow coverage is limited to {covered}; currently active: {active}. Windows default allows on {defaults} (blocks other active profiles). Existing rule exceptions may further restrict ports, addresses or services. Review Advanced for exact scopes."
                )
            }
            DirectionLabel::WindowsDefault
                if self.allow_profiles != 0 && self.allow_profiles & p.active == 0 =>
            {
                format!(
                    "Existing allow rules apply only to inactive {} profiles. Currently active: {active}. Windows defaults/general rules apply here, not the inactive exception.",
                    profile_names(self.allow_profiles)
                )
            }
            DirectionLabel::Restricted => {
                let condition = if self.package_condition {
                    " Package-specific conditions also exist."
                } else {
                    ""
                };
                format!(
                    "{} enabled deny and {} enabled allow rules in this direction. Scope-specific restrictions or conflicting rules may apply.{condition} Review Advanced for exact rule scopes.",
                    self.deny_count, self.allow_count
                )
            }
            DirectionLabel::Conditional => {
                let reason = if !p.all_enabled {
                    "A currently active Windows firewall profile is disabled."
                } else if index == 0 && p.block_all_inbound {
                    "Windows is configured to block all inbound traffic on an active profile."
                } else if self.package_condition {
                    "A package-specific rule has additional scope constraints."
                } else {
                    "Unsupported or conditional rule scope."
                };
                format!("{reason} Active profiles: {active}. Review Advanced for exact details.")
            }
            _ => label.explanation().to_owned(),
        }
    }
}
impl DirectionLabel {
    fn caption(self) -> &'static str {
        match self {
            Self::Allowed => "Allowed",
            Self::Blocked => "Blocked",
            Self::ProfileLimited(1) => "Domain only",
            Self::ProfileLimited(2) => "Private only",
            Self::ProfileLimited(4) => "Public only",
            Self::ProfileLimited(_) => "Profile-limited",
            Self::Restricted => "Restricted",
            Self::Conditional => "Conditional",
            Self::WindowsDefault => "Windows default",
            Self::Loading => "Loading",
            Self::Unknown => "Unknown",
        }
    }
    fn color(self) -> Color32 {
        match self {
            Self::Allowed => MINT,
            Self::Blocked => Color32::from_rgb(245, 125, 132),
            Self::ProfileLimited(_) | Self::Restricted | Self::Conditional => AMBER,
            _ => MUTED,
        }
    }
    fn explanation(self) -> &'static str {
        match self {
            Self::Allowed => {
                "Allowed by current Windows defaults or existing app rules within their original scopes. Other Windows restrictions may still apply."
            }
            Self::Blocked => {
                "Verified app-wide Windows block in this direction. Other Windows policy still applies; review existing rules to change a non-fluorite block."
            }
            Self::ProfileLimited(_) => {
                "Allow exceptions are limited to particular network profiles and their original rule scopes. Review Advanced for exact rules."
            }
            Self::Restricted => {
                "Existing Windows deny or scope restrictions. Review Advanced for exact rules."
            }
            Self::Conditional => {
                "Windows profile or package conditions affect this direction. Review Advanced for exact rules."
            }
            Self::WindowsDefault => {
                "No applicable active-profile allow exception in this direction. Windows default and general rules apply."
            }
            Self::Loading => "Checking current Windows rules.",
            Self::Unknown => "Windows rule scope could not be verified.",
        }
    }
}
fn profile_names(mask: u32) -> String {
    let names: Vec<_> = [(1, "Domain"), (2, "Private"), (4, "Public")]
        .into_iter()
        .filter_map(|(bit, name)| (mask & bit != 0).then_some(name))
        .collect();
    if names.is_empty() {
        "none".into()
    } else {
        names.join(" + ")
    }
}
fn summary_rules(rules: &[model::RuleRow]) -> HashMap<String, [DirectionRules; 2]> {
    let mut summary = HashMap::<String, [DirectionRules; 2]>::new();
    for r in rules.iter().filter(|r| r.enabled == 1) {
        let idx = match r.direction {
            1 => 0,
            2 => 1,
            _ => continue,
        };
        if r.app.is_empty() || !matches!(r.action, 2 | 4) {
            continue;
        }
        let entry = &mut summary.entry(r.app.to_ascii_lowercase()).or_default()[idx];
        if !r.package.is_empty() {
            entry.conditional = true;
            entry.package_condition = true;
        }
        if r.action == 2 {
            entry.allow_count = entry.allow_count.saturating_add(1);
            match r.profiles {
                0 | 2147483647 => entry.allow_profiles |= 7,
                1..=7 => entry.allow_profiles |= r.profiles,
                _ => entry.conditional = true,
            }
        } else {
            entry.deny = true;
            entry.deny_count = entry.deny_count.saturating_add(1);
            // A marker alone proves nothing; verify exact ownership via broker.
            entry.owned_candidate |=
                r.group.starts_with("fluorite-managed-") || r.name.starts_with("fluorite-managed-");
        }
    }
    summary
}
#[derive(Clone, Copy, Debug)]
struct ProfilePolicy {
    active: u32,
    all_enabled: bool,
    block_all_inbound: bool,
    default_allow: [u32; 2],
}
fn profile_policy() -> Option<ProfilePolicy> {
    use windows::Win32::{
        Foundation::VARIANT_TRUE,
        NetworkManagement::WindowsFirewall::*,
        System::Com::{
            CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx,
            CoUninitialize,
        },
    };
    struct Apartment;
    impl Drop for Apartment {
        fn drop(&mut self) {
            unsafe { CoUninitialize() }
        }
    }
    unsafe {
        CoInitializeEx(None, COINIT_MULTITHREADED).ok().ok()?;
        let _apartment = Apartment;
        let policy: INetFwPolicy2 =
            CoCreateInstance(&NetFwPolicy2, None, CLSCTX_INPROC_SERVER).ok()?;
        let active = u32::try_from(policy.CurrentProfileTypes().ok()?).ok()?;
        if !(1..=7).contains(&active) {
            return None;
        }
        let mut p = ProfilePolicy {
            active,
            all_enabled: true,
            block_all_inbound: false,
            default_allow: [0; 2],
        };
        for mask in [1, 2, 4] {
            if active & mask == 0 {
                continue;
            }
            let profile = NET_FW_PROFILE_TYPE2(mask as i32);
            p.all_enabled &= policy.get_FirewallEnabled(profile).ok()? == VARIANT_TRUE;
            p.block_all_inbound |= policy.get_BlockAllInboundTraffic(profile).ok()? == VARIANT_TRUE;
            for (i, action) in [
                policy.get_DefaultInboundAction(profile).ok()?,
                policy.get_DefaultOutboundAction(profile).ok()?,
            ]
            .into_iter()
            .enumerate()
            {
                if action == NET_FW_ACTION_ALLOW {
                    p.default_allow[i] |= mask;
                } else if action != NET_FW_ACTION_BLOCK {
                    return None;
                }
            }
        }
        Some(p)
    }
}
struct App {
    row: AppRow,
    path: String,
    meta: Meta,
    activity: RecentActivity,
    rules: [DirectionRules; 2],
    traffic_listed: bool,
}
struct Response {
    apps: Vec<App>,
    policy_ok: bool,
    profile: Option<ProfilePolicy>,
}
struct QuickResponse {
    // Exact requested paths, not just apps with recent traffic or rules.
    rules: HashMap<String, [DirectionRules; 2]>,
    policy_ok: bool,
    profile: Option<ProfilePolicy>,
    fetched: Instant,
}
enum ReplyData {
    Catalog(Response),
    Quick(QuickResponse),
}
struct WorkerReply {
    mode: RequestMode,
    range: Range,
    scope: TrafficScope,
    data: Result<ReplyData, String>,
    action_completed: bool,
    action_error: Option<String>,
}
fn matches_search(app: &App, needle: &str) -> bool {
    needle.is_empty()
        || app.row.key.to_lowercase().contains(needle)
        || app.meta.title.to_lowercase().contains(needle)
}
fn exact_rule_paths(rules: &[model::RuleRow]) -> HashMap<String, String> {
    rules
        .iter()
        .filter_map(|r| {
            let path = &r.app;
            let b = path.as_bytes();
            // Pure lexical filter; the broker independently performs all validation.
            if r.enabled == 1
                && r.package.is_empty()
                && b.len() >= 7
                && b.len() <= 1020
                && b[0].is_ascii_alphabetic()
                && &b[1..3] == b":\\"
                && path.to_ascii_lowercase().ends_with(".exe")
                && !path[3..].contains(':')
                && !path.chars().any(char::is_control)
            {
                Some((path.to_ascii_lowercase(), path.clone()))
            } else {
                None
            }
        })
        .collect()
}
fn add_rule_only_apps(
    apps: &mut Vec<App>,
    paths: &HashMap<String, String>,
    rules: &HashMap<String, [DirectionRules; 2]>,
    recent: Option<&Apps>,
    seconds: u64,
) {
    let known: std::collections::HashSet<_> =
        apps.iter().map(|a| a.path.to_ascii_lowercase()).collect();
    for (key, path) in paths {
        if known.contains(key) {
            continue;
        }
        let row = AppRow {
            key: format!("app:{path}"),
            traffic: [0; 3],
        };
        apps.push(App {
            activity: classify_activity(recent, &row.key, seconds),
            row,
            path: path.clone(),
            meta: Meta {
                title: name(path),
                ..Default::default()
            },
            rules: rules.get(key).copied().unwrap_or_default(),
            traffic_listed: false,
        });
    }
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum AppSort {
    #[default]
    Name,
    NameDesc,
    Download,
    Upload,
    Total,
    Events,
    RuleStatus,
}
impl AppSort {
    const ALL: [Self; 7] = [
        Self::Name,
        Self::NameDesc,
        Self::Download,
        Self::Upload,
        Self::Total,
        Self::Events,
        Self::RuleStatus,
    ];
    fn label(self) -> &'static str {
        match self {
            Self::Name => "Name (A–Z)",
            Self::NameDesc => "Name (Z–A)",
            Self::Download => "Download",
            Self::Upload => "Upload",
            Self::Total => "Total traffic",
            Self::Events => "Events",
            Self::RuleStatus => "Rule status",
        }
    }
    fn compare(
        self,
        a: &App,
        b: &App,
        valid: bool,
        profile: Option<ProfilePolicy>,
    ) -> std::cmp::Ordering {
        let names = || {
            a.meta
                .title
                .to_lowercase()
                .cmp(&b.meta.title.to_lowercase())
        };
        let order = match self {
            Self::Name => names(),
            Self::NameDesc => names().reverse(),
            Self::RuleStatus => {
                let rank = |app: &App| {
                    aggregate_status(
                        app.rules[0].label(valid, profile, 0),
                        app.rules[1].label(valid, profile, 1),
                    )
                    .2
                };
                rank(a).cmp(&rank(b))
            }
            Self::Download | Self::Upload | Self::Total | Self::Events => {
                let by = match self {
                    Self::Download => connections::Sort::Download,
                    Self::Upload => connections::Sort::Upload,
                    Self::Events => connections::Sort::Events,
                    _ => connections::Sort::Total,
                };
                // Missing recent traffic is not a measured zero.
                b.traffic_listed
                    .cmp(&a.traffic_listed)
                    .then_with(|| by.amount(b.row.traffic).cmp(&by.amount(a.row.traffic)))
            }
        };
        // Deterministic ties even for paths differing only in ASCII case.
        order
            .then_with(|| {
                a.path
                    .to_ascii_lowercase()
                    .cmp(&b.path.to_ascii_lowercase())
            })
            .then_with(|| a.path.cmp(&b.path))
    }
}
fn sort_apps(apps: &mut [App], sort: AppSort, valid: bool, profile: Option<ProfilePolicy>) {
    apps.sort_unstable_by(|a, b| sort.compare(a, b, valid, profile));
}
fn quick_paths(paths: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(VISIBLE_LIMIT);
    for path in paths {
        let b = path.as_bytes();
        if !(7..=1020).contains(&b.len())
            || !b[0].is_ascii_alphabetic()
            || &b[1..3] != b":\\"
            || !path.to_ascii_lowercase().ends_with(".exe")
            || path[3..].contains(':')
            || path.chars().any(char::is_control)
            || Path::new(path)
                .components()
                .any(|p| matches!(p, Component::CurDir | Component::ParentDir))
            || out.contains(path)
        {
            continue;
        }
        out.push(path.clone());
        if out.len() == VISIBLE_LIMIT {
            break;
        }
    }
    out.sort_unstable();
    out
}
fn quick_rules(
    paths: &[String],
    policy: Option<&HashMap<String, [DirectionRules; 2]>>,
    mut verify: impl FnMut(&str) -> Option<model::DirectionalBlock>,
) -> HashMap<String, [DirectionRules; 2]> {
    quick_paths(paths)
        .into_iter()
        .map(|path| {
            let mut rules = policy
                .and_then(|p| p.get(&path.to_ascii_lowercase()))
                .copied()
                .unwrap_or_default();
            if rules.iter().any(|r| r.owned_candidate)
                && let Some(owned) = verify(&path)
            {
                rules[0].owned = owned.inbound;
                rules[1].owned = owned.outbound;
            }
            (path, rules)
        })
        .collect()
}
// Native policy can take several seconds per selector. Never put this work on
// the traffic/history lane. The latest demand wins, and the worker publishes
// every individual result. It is idle when no policy UI is listening.
const INVENTORY_REFRESH: Duration = Duration::from_secs(15);
const INVENTORY_VALID: Duration = Duration::from_secs(23);
const PROOF_REFRESH: Duration = Duration::from_secs(30);
const PROOF_VALID: Duration = Duration::from_secs(45);
const RETRY_PROOF: Duration = Duration::from_secs(8);
#[derive(Clone)]
struct PolicySnapshot {
    summary: HashMap<String, [DirectionRules; 2]>,
    paths: HashMap<String, String>,
    profile: Option<ProfilePolicy>,
    fetched: Instant,
    valid_until: Instant,
    ok: bool,
}
#[derive(Default)]
struct PolicySlot {
    wanted: Vec<String>,
    touched: Option<Instant>,
    revision: u64,
    blocked: bool,
    snapshot: Option<Arc<PolicySnapshot>>,
}
type SharedPolicy = Arc<Mutex<PolicySlot>>;
#[derive(Clone, Copy)]
struct TimedProof<T> {
    value: T,
    at: Instant,
}
fn proof_candidate(r: &model::RuleRow) -> bool {
    r.enabled == 1
        && r.action == 4
        && matches!(r.direction, 1 | 2)
        && matches!(r.profiles, 0 | 7 | 2147483647)
        && r.package.is_empty()
        && !quick_paths(std::slice::from_ref(&r.app)).is_empty()
}
fn rule_key(r: &model::RuleRow) -> String {
    format!("{r:?}")
}
fn retain_current_proofs(
    rows: &[model::RuleRow],
    proofs: &mut HashMap<String, TimedProof<model::FullBlockProof>>,
) {
    let keys: std::collections::HashSet<_> = rows.iter().map(rule_key).collect();
    proofs.retain(|k, _| keys.contains(k));
}
fn visible_priority<'a>(
    rows: &'a [model::RuleRow],
    wanted: &[String],
    proofs: &HashMap<String, TimedProof<model::FullBlockProof>>,
) -> Vec<&'a model::RuleRow> {
    let mut visible: Vec<_> = rows
        .iter()
        .filter(|r| proof_candidate(r) && wanted.iter().any(|p| p.eq_ignore_ascii_case(&r.app)))
        .collect();
    visible.sort_by_key(|r| proofs.get(&rule_key(r)).map(|p| p.at));
    visible
}
fn proof_due<T>(
    proof: Option<&TimedProof<T>>,
    now: Instant,
    uncertain: impl FnOnce(&T) -> bool,
) -> bool {
    proof.is_none_or(|p| {
        now.saturating_duration_since(p.at)
            >= if uncertain(&p.value) {
                RETRY_PROOF
            } else {
                PROOF_REFRESH
            }
    })
}
fn min_deadline(a: Option<Instant>, b: Option<Instant>) -> Option<Instant> {
    match (a, b) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (Some(a), None) | (None, Some(a)) => Some(a),
        _ => None,
    }
}
fn policy_summary(
    rows: &[model::RuleRow],
    proofs: &HashMap<String, TimedProof<model::FullBlockProof>>,
    owners: &HashMap<String, TimedProof<Option<model::DirectionalBlock>>>,
) -> HashMap<String, [DirectionRules; 2]> {
    policy_summary_at(rows, proofs, owners, Instant::now())
}
fn policy_summary_at(
    rows: &[model::RuleRow],
    proofs: &HashMap<String, TimedProof<model::FullBlockProof>>,
    owners: &HashMap<String, TimedProof<Option<model::DirectionalBlock>>>,
    now: Instant,
) -> HashMap<String, [DirectionRules; 2]> {
    use model::FullBlockProof::*;
    let mut summary = summary_rules(rows);
    for row in rows.iter().filter(|r| proof_candidate(r)) {
        let Some(entry) = summary.get_mut(&row.app.to_ascii_lowercase()) else {
            continue;
        };
        let d = &mut entry[(row.direction - 1) as usize];
        match proofs.get(&rule_key(row)) {
            None => d.loading = true,
            Some(p) if now >= p.at + PROOF_VALID => d.indeterminate = true,
            Some(p) => match p.value {
                Proven => {
                    let deadline = p.at + PROOF_VALID;
                    d.external_full = true;
                    d.full_until = Some(d.full_until.map_or(deadline, |until| until.max(deadline)));
                }
                NotFull => d.proof_until = min_deadline(d.proof_until, Some(p.at + PROOF_VALID)),
                Indeterminate => d.indeterminate = true,
            },
        }
    }
    for (path, pair) in &mut summary {
        for (i, d) in pair.iter_mut().enumerate() {
            let mut owner_until = None;
            if d.owned_candidate {
                match owners.get(path) {
                    None => d.loading = true,
                    Some(p) if now >= p.at + PROOF_VALID => d.indeterminate = true,
                    Some(p) => match p.value {
                        Some(owner) => {
                            d.owned = if i == 0 {
                                owner.inbound
                            } else {
                                owner.outbound
                            };
                            owner_until = Some(p.at + PROOF_VALID);
                        }
                        None => d.indeterminate = true,
                    },
                }
            }
            // A known full deny proves the direction; extra uncertain denies
            // do not negate it. Ownership is separate, and a marker must have
            // current proof before any owner-specific operation is exposed.
            if d.owned {
                d.loading = false;
                d.indeterminate = false;
                d.proof_until = owner_until;
            } else if d.external_full && (!d.owned_candidate || owner_until.is_some()) {
                d.loading = false;
                d.indeterminate = false;
                d.proof_until = min_deadline(d.full_until, owner_until);
            } else {
                d.proof_until = min_deadline(d.proof_until, owner_until);
            }
        }
    }
    summary
}
// Kind 23 is a complete bounded native scope snapshot. Reconcile its
// exact identities against the separately read compact effective inventory;
// never infer a verdict from absent selectors or a just-matching app name.
type ScopeKey = (String, String, u32, String, u32, u32);
fn compact_scope_key(row: &model::RuleRow) -> ScopeKey {
    (
        row.id.clone(),
        row.source.clone(),
        row.source_type,
        row.app.to_ascii_lowercase(),
        row.direction,
        row.profiles,
    )
}
fn bulk_scope_key(row: &model::FullBlockResultRow) -> ScopeKey {
    (
        row.id.clone(),
        row.source.clone(),
        row.source_type,
        row.app.to_ascii_lowercase(),
        row.direction,
        row.profiles,
    )
}
fn candidate_signature(rows: &[model::RuleRow]) -> Vec<String> {
    let mut keys: Vec<_> = rows
        .iter()
        .filter(|r| {
            r.enabled == 1 && r.action == 4 && matches!(r.direction, 1 | 2) && !r.app.is_empty()
        })
        .map(rule_key)
        .collect();
    keys.sort_unstable();
    keys
}
fn reconcile_bulk(
    rows: &[model::RuleRow],
    bulk: &[model::FullBlockResultRow],
    at: Instant,
) -> Option<HashMap<String, TimedProof<model::FullBlockProof>>> {
    let mut compact = HashMap::new();
    for row in rows.iter().filter(|r| {
        r.enabled == 1 && r.action == 4 && matches!(r.direction, 1 | 2) && !r.app.is_empty()
    }) {
        // A duplicate exact identity cannot provide unambiguous scope proof.
        if compact.insert(compact_scope_key(row), row).is_some() {
            return None;
        }
    }
    let mut seen = std::collections::HashSet::new();
    let mut proofs = HashMap::new();
    for result in bulk {
        let key = bulk_scope_key(result);
        if !seen.insert(key.clone()) {
            return None;
        }
        let row = compact.get(&key)?;
        // Partial-profile, package, or unsupported rows may also be returned.
        // They are never promoted to app-wide proof.
        if proof_candidate(row) {
            proofs.insert(
                rule_key(row),
                TimedProof {
                    value: result.proof,
                    at,
                },
            );
        }
    }
    if proofs.len() != rows.iter().filter(|r| proof_candidate(r)).count() {
        return None;
    }
    Some(proofs)
}
const BULK_BACKOFF: Duration = Duration::from_secs(60);
// The async job may occupy ten seconds even though its IPC polls are short.
// Budget the subsequent inventory call too; never extend the old inventory
// hard deadline just because a bulk job is still in progress.
const BULK_JOB_MAX: Duration = Duration::from_secs(10);
const INVENTORY_MARGIN: Duration = Duration::from_secs(4);
fn bulk_inventory_ready(fetched: Instant, now: Instant) -> bool {
    now.saturating_duration_since(fetched) + BULK_JOB_MAX + INVENTORY_MARGIN < INVENTORY_VALID
}
#[derive(Default)]
struct BulkGate {
    // Unsupported/incomplete/transport failures do not hammer the broker.
    retry_at: Option<Instant>,
    // A permanent candidate mismatch uses exact verification until the
    // compact candidate inventory actually changes, not every 15s.
    rejected_signature: Option<Vec<String>>,
}
impl BulkGate {
    fn can_attempt(&self, due: bool, signature: &[String], now: Instant) -> bool {
        due && self.retry_at.is_none_or(|t| now >= t)
            && self.rejected_signature.as_deref() != Some(signature)
    }
}
fn policy_epoch_current(shared: &SharedPolicy, epoch: u64) -> bool {
    let slot = shared.lock().unwrap();
    slot.revision == epoch && !slot.blocked
}
fn publish_policy_snapshot(
    shared: &SharedPolicy,
    epoch: u64,
    snapshot: PolicySnapshot,
    ctx: &egui::Context,
) -> bool {
    let mut slot = shared.lock().unwrap();
    if slot.revision != epoch || slot.blocked {
        return false;
    }
    slot.snapshot = Some(Arc::new(snapshot));
    ctx.request_repaint();
    true
}
const CACHE_POLL: Duration = Duration::from_secs(1);
fn unavailable_policy(now: Instant) -> PolicySnapshot {
    PolicySnapshot {
        summary: HashMap::new(),
        paths: HashMap::new(),
        profile: None,
        fetched: now,
        valid_until: now + PROOF_VALID,
        ok: false,
    }
}
fn snapshot_start(request_started: Instant, age: Duration, now: Instant) -> Option<Instant> {
    if age >= PROOF_VALID {
        return None;
    }
    // The supplied age is measured at the broker. Anchoring it to the
    // earlier local request start (and rounding conservatively) cannot
    // extend the native verification lifetime while pages travel over IPC.
    let fetched = request_started.checked_sub(age + Duration::from_millis(1))?;
    (now < fetched + PROOF_VALID).then_some(fetched)
}
fn hydrate_cached(
    snapshot: model::CachedPolicySnapshot,
    request_started: Instant,
    now: Instant,
) -> Option<PolicySnapshot> {
    if snapshot.generation == [0; 16] {
        return None;
    }
    let fetched = snapshot_start(request_started, snapshot.age, now)?;
    let p = snapshot.profile;
    if !(1..=7).contains(&p.active) || p.default_allow.iter().any(|mask| mask & !p.active != 0) {
        return None;
    }
    let profile = ProfilePolicy {
        active: p.active,
        all_enabled: p.all_enabled,
        block_all_inbound: p.block_all_inbound,
        default_allow: p.default_allow,
    };
    let proofs = reconcile_bulk(&snapshot.rows, &snapshot.proofs, fetched)?;
    let compact = summary_rules(&snapshot.rows);
    let mut owners = HashMap::new();
    for owner in snapshot.owners {
        let key = owner.app.to_ascii_lowercase();
        // Never infer ownership from a name/group marker. The broker supplies
        // an exact independent readback; mismatched/duplicate paths reject.
        if !compact
            .get(&key)
            .is_some_and(|directions| directions.iter().any(|d| d.owned_candidate))
            || owners
                .insert(
                    key,
                    TimedProof {
                        value: owner.block,
                        at: fetched,
                    },
                )
                .is_some()
        {
            return None;
        }
    }
    // A missing marker proof is explicitly uncertain, never an inferred
    // permit or ownership. Other complete, exact app proofs can still render.
    for (key, dirs) in compact {
        if dirs.iter().any(|d| d.owned_candidate) {
            owners.entry(key).or_insert(TimedProof {
                value: None,
                at: fetched,
            });
        }
    }
    let summary = policy_summary_at(&snapshot.rows, &proofs, &owners, now);
    Some(PolicySnapshot {
        summary,
        paths: exact_rule_paths(&snapshot.rows),
        profile: Some(profile),
        fetched,
        valid_until: fetched + PROOF_VALID,
        ok: true,
    })
}
#[derive(Default)]
struct CachedHydrator {
    generation: Option<[u8; 16]>,
    ready: Option<PolicySnapshot>,
    published: bool,
}
impl CachedHydrator {
    fn fault(&mut self, now: Instant) -> PolicySnapshot {
        self.published = false;
        unavailable_policy(now)
    }
    fn read(
        &mut self,
        response: model::CachedPolicyRead,
        started: Instant,
        now: Instant,
    ) -> Option<PolicySnapshot> {
        use model::CachedPolicyRead::*;
        match response {
            Pending => {
                let had =
                    self.generation.take().is_some() || self.ready.is_some() || self.published;
                self.ready = None;
                self.published = false;
                // Initial pending remains Loading (no prior snapshot). Dirty
                // or expired generations cannot keep an earlier verdict.
                had.then(|| unavailable_policy(now))
            }
            Ready(snapshot) => {
                self.generation = Some(snapshot.generation);
                self.ready = hydrate_cached(snapshot, started, now);
                self.published = self.ready.is_some();
                Some(
                    self.ready
                        .clone()
                        .unwrap_or_else(|| unavailable_policy(now)),
                )
            }
            Unchanged { age } => {
                let Some(fetched) = snapshot_start(started, age, now) else {
                    return Some(self.fault(now));
                };
                let Some(cached) = &mut self.ready else {
                    return Some(self.fault(now));
                };
                let deadline = fetched + PROOF_VALID;
                let tightened = deadline < cached.valid_until;
                if tightened {
                    cached.valid_until = deadline;
                    for dirs in cached.summary.values_mut() {
                        for d in dirs {
                            d.proof_until = min_deadline(d.proof_until, Some(deadline));
                            if d.full_until.is_some() {
                                d.full_until = min_deadline(d.full_until, Some(deadline));
                            }
                        }
                    }
                }
                if now >= cached.valid_until {
                    return Some(self.fault(now));
                }
                let publish = !self.published || tightened;
                self.published = true;
                publish.then(|| cached.clone())
            }
        }
    }
}
fn old_broker(error: &std::io::Error) -> bool {
    error.kind() == std::io::ErrorKind::WouldBlock
        && error.to_string() == "Unknown firewall request"
}
fn policy_worker(ctx: egui::Context, shared: &SharedPolicy) {
    let weak = Arc::downgrade(shared);
    std::thread::spawn(move || {
        let mut revision = None;
        let mut rows = Vec::new();
        let mut profile = None;
        let mut inventory_at: Option<Instant> = None;
        let mut inventory_ok = false;
        let mut proofs: HashMap<String, TimedProof<model::FullBlockProof>> = HashMap::new();
        let mut owners = HashMap::new();
        let mut bulk_gate = BulkGate::default();
        let mut signature = Vec::new();
        let mut cached_mode = true;
        let mut hydrator = CachedHydrator::default();
        let mut cache_next = Instant::now();
        while let Some(shared) = weak.upgrade() {
            let (wanted, active, epoch) = {
                let slot = shared.lock().unwrap();
                (
                    slot.wanted.clone(),
                    !slot.blocked
                        && slot
                            .touched
                            .is_some_and(|t| t.elapsed() < Duration::from_secs(8)),
                    slot.revision,
                )
            };
            if !active {
                drop(shared);
                std::thread::sleep(Duration::from_millis(200));
                continue;
            }
            if revision != Some(epoch) {
                revision = Some(epoch);
                inventory_at = None;
                proofs.clear();
                owners.clear();
                hydrator = CachedHydrator::default();
                cache_next = Instant::now();
            }
            if cached_mode {
                let started = Instant::now();
                if started < cache_next {
                    drop(shared);
                    std::thread::sleep(Duration::from_millis(100));
                    continue;
                }
                let mut response = model::cached_policy_snapshot_since(hydrator.generation);
                if response.as_ref().is_err_and(|e| {
                    e.kind() == std::io::ErrorKind::WouldBlock
                        && e.to_string() == "Policy cache generation changed"
                }) {
                    response = model::cached_policy_snapshot_since(None);
                }
                let now = Instant::now();
                cache_next = now + CACHE_POLL;
                if !policy_epoch_current(&shared, epoch) {
                    continue;
                }
                match response {
                    Ok(response) => {
                        if let Some(snapshot) = hydrator.read(response, started, now) {
                            publish_policy_snapshot(&shared, epoch, snapshot, &ctx);
                        }
                    }
                    Err(error) if old_broker(&error) => {
                        // Only the explicit unsupported operation response
                        // negotiates the old native read path. A busy/pending
                        // new broker must never trigger duplicate native work.
                        cached_mode = false;
                    }
                    Err(_) => {
                        publish_policy_snapshot(&shared, epoch, hydrator.fault(now), &ctx);
                    }
                }
                continue;
            }
            let refreshed = inventory_at.is_none_or(|at| at.elapsed() >= INVENTORY_REFRESH);
            if refreshed {
                let result = model::firewall_rules(model::PolicyStore::Effective);
                profile = profile_policy();
                inventory_at = Some(Instant::now());
                inventory_ok = result.is_ok() && profile.is_some();
                if let Ok(new_rows) = result {
                    let keys: std::collections::HashSet<_> =
                        new_rows.iter().map(rule_key).collect();
                    // Keep the per-rule progress when compact inventory is
                    // unchanged, but expire/reprove each individual scope.
                    // A compact rule is not a scope fingerprint.
                    if rows
                        .iter()
                        .map(rule_key)
                        .collect::<std::collections::HashSet<_>>()
                        != keys
                    {
                        owners.clear();
                    }
                    retain_current_proofs(&new_rows, &mut proofs);
                    signature = candidate_signature(&new_rows);
                    rows = new_rows;
                } else {
                    rows.clear();
                    signature.clear();
                    proofs.clear();
                    owners.clear();
                }
            }
            if inventory_ok {
                let visible =
                    |r: &model::RuleRow| wanted.iter().any(|p| p.eq_ignore_ascii_case(&r.app));
                // First-time proofs outrank retries within the current viewport.
                let next_rules = visible_priority(&rows, &wanted, &proofs);
                // Verify ownership before exposing an operation on a marker.
                let compact = summary_rules(&rows);
                let now = Instant::now();
                let owners_due = wanted
                    .iter()
                    .filter(|p| {
                        compact
                            .get(&p.to_ascii_lowercase())
                            .is_some_and(|d| d.iter().any(|x| x.owned_candidate))
                            && proof_due(owners.get(&p.to_ascii_lowercase()), now, Option::is_none)
                    })
                    .min_by_key(|p| {
                        owners
                            .get(&p.to_ascii_lowercase())
                            .map(|v: &TimedProof<Option<model::DirectionalBlock>>| v.at)
                    });
                let mut due = next_rules.into_iter().filter(|r| {
                    proof_due(proofs.get(&rule_key(r)), now, |v| {
                        *v == model::FullBlockProof::Indeterminate
                    })
                });
                let mut due_rows = due.next().into_iter().cloned().collect::<Vec<_>>();
                if let Some(first) = due_rows.first() {
                    // No more than two scoped native lookups per request;
                    // don't fill the second slot with background work when a
                    // visible app is the priority.
                    if let Some(second) = due.next().filter(|r| visible(r) == visible(first)) {
                        due_rows.push(second.clone());
                    }
                }
                // Publish the new inventory (with Loading placeholders) before
                // waiting for the potentially slow native scope request.
                let publish = |proofs: &HashMap<_, _>, owners: &HashMap<_, _>| {
                    publish_policy_snapshot(
                        &shared,
                        epoch,
                        PolicySnapshot {
                            summary: policy_summary(&rows, proofs, owners),
                            paths: exact_rule_paths(&rows),
                            profile,
                            fetched: inventory_at.unwrap(),
                            valid_until: inventory_at.unwrap() + INVENTORY_VALID,
                            ok: inventory_ok,
                        },
                        &ctx,
                    );
                };
                if refreshed || owners_due.is_some() || !due_rows.is_empty() {
                    publish(&proofs, &owners);
                }
                // A single eligible bulk refresh resolves all candidates,
                // including hidden rows, at once. Only one in-flight request.
                // If unavailable or mismatched, fall back to the existing
                // visible exact-pair scheduler with hard expiry intact.
                if bulk_gate.can_attempt(!due_rows.is_empty(), &signature, now) {
                    let started = Instant::now();
                    if !bulk_inventory_ready(inventory_at.unwrap(), started) {
                        // Publish still-valid prior data, then refresh the
                        // compact inventory before the slow bulk job. No
                        // generation reset or proof lifetime extension.
                        inventory_at = None;
                        continue;
                    }
                    let result = model::bulk_full_block_results();
                    let at = Instant::now();
                    // A user action/review may have invalidated this epoch
                    // during a slow native read. Do not publish it.
                    if !policy_epoch_current(&shared, epoch) {
                        continue;
                    }
                    match result {
                        // The underlying job may have captured its snapshot
                        // before the final poll: use the conservative start
                        // timestamp for the new hard proof deadline.
                        Ok(bulk) => match reconcile_bulk(&rows, &bulk, started) {
                            Some(next) => {
                                proofs = next;
                                bulk_gate.retry_at = None;
                                bulk_gate.rejected_signature = None;
                                publish(&proofs, &owners);
                            }
                            None => {
                                // Snapshot mismatch is evidence the current
                                // compact inventory may be outdated. Re-read
                                // once, then use exact fallback for this
                                // candidate signature rather than looping.
                                bulk_gate.rejected_signature = Some(signature.clone());
                                proofs.clear();
                                owners.clear();
                                publish_policy_snapshot(
                                    &shared,
                                    epoch,
                                    PolicySnapshot {
                                        summary: HashMap::new(),
                                        paths: HashMap::new(),
                                        profile: None,
                                        fetched: at,
                                        valid_until: at + INVENTORY_VALID,
                                        ok: false,
                                    },
                                    &ctx,
                                );
                                inventory_at = None;
                            }
                        },
                        Err(_) => {
                            bulk_gate.retry_at = Some(at + BULK_BACKOFF);
                            // On a failed renewal the due verdict is no longer
                            // confirmed. Mark it unknown and schedule exact
                            // verification immediately; absent first proofs
                            // remain Loading until the fallback has answered.
                            for proof in proofs.values_mut() {
                                proof.value = model::FullBlockProof::Indeterminate;
                                proof.at = at.checked_sub(RETRY_PROOF).unwrap_or(at);
                            }
                            publish(&proofs, &owners);
                        }
                    }
                    continue;
                }
                let owner_first = owners_due.filter(|path| {
                    due_rows.first().is_none_or(|row| {
                        owners.get(&path.to_ascii_lowercase()).map(|p| p.at)
                            <= proofs.get(&rule_key(row)).map(|p| p.at)
                    })
                });
                if let Some(path) = owner_first {
                    let value =
                        model::directional_block(path, model::DirectionalOperation::Status).ok();
                    owners.insert(
                        path.to_ascii_lowercase(),
                        TimedProof {
                            value,
                            at: Instant::now(),
                        },
                    );
                } else if !due_rows.is_empty() {
                    let results = model::full_block_results(&due_rows)
                        .ok()
                        .filter(|values| values.len() == due_rows.len())
                        .unwrap_or_else(|| {
                            vec![model::FullBlockProof::Indeterminate; due_rows.len()]
                        });
                    for (rule, value) in due_rows.iter().zip(results) {
                        proofs.insert(
                            rule_key(rule),
                            TimedProof {
                                value,
                                at: Instant::now(),
                            },
                        );
                    }
                } else {
                    drop(shared);
                    std::thread::sleep(Duration::from_millis(300));
                    continue;
                }
                publish(&proofs, &owners);
            } else {
                let mut slot = shared.lock().unwrap();
                if refreshed && slot.revision == epoch && !slot.blocked {
                    slot.snapshot = Some(Arc::new(PolicySnapshot {
                        summary: HashMap::new(),
                        paths: HashMap::new(),
                        profile: None,
                        fetched: inventory_at.unwrap(),
                        valid_until: inventory_at.unwrap() + INVENTORY_VALID,
                        ok: false,
                    }));
                    ctx.request_repaint();
                }
                drop(slot);
                std::thread::sleep(Duration::from_millis(500));
            }
        }
    });
}
fn warm_catalog_metadata(
    cache: &mut HashMap<String, Meta>,
    apps: &mut [App],
    mut load: impl FnMut(&str) -> Meta,
) {
    if cache.len() >= META_LIMIT {
        let known: std::collections::HashSet<_> = apps.iter().map(|a| a.row.key.as_str()).collect();
        cache.retain(|key, _| known.contains(key.as_str()));
    }
    let started = Instant::now();
    for app in apps.iter_mut() {
        if !cache.contains_key(&app.row.key)
            && cache.len() < META_LIMIT
            && started.elapsed() < META_WARM_BUDGET
        {
            cache.insert(app.row.key.clone(), load(&app.path));
        }
        if let Some(meta) = cache.get(&app.row.key) {
            app.meta = meta.clone();
        }
    }
}
fn worker(
    ctx: egui::Context,
    shared: SharedPolicy,
) -> (SyncSender<Request>, Receiver<WorkerReply>) {
    let (tx, rx) = mpsc::sync_channel::<Request>(1);
    let (out, results) = mpsc::sync_channel(1);
    std::thread::spawn(move || {
        let mut cache: HashMap<String, Meta> = HashMap::new();
        // Preserve catalog identities while the broker refreshes its policy.
        // These are paths only, never cached permissions. A valid inventory
        // replaces the membership, including intentionally deleted rules.
        let mut known_rule_paths = HashMap::new();
        while let Ok(req) = rx.recv() {
            let action_error = req.action.as_ref().and_then(|(path, op)| {
                execute_app_action(path, *op, model::directional_block, model::app_block)
                    .err()
                    .map(|e| e.to_string())
            });
            let snapshot = shared.lock().unwrap().snapshot.clone();
            let policy = snapshot
                .as_ref()
                .filter(|s| s.ok && Instant::now() < s.valid_until)
                .map(|s| &s.summary);
            let profile = snapshot.as_ref().and_then(|s| s.profile);
            if policy.is_some()
                && let Some(s) = &snapshot
            {
                known_rule_paths.clone_from(&s.paths);
            }
            let mut fetch = || -> Result<ReplyData, String> {
                if req.mode == RequestMode::Quick {
                    let rules =
                        quick_rules(req.visible.as_deref().unwrap_or_default(), policy, |_| None);
                    return Ok(ReplyData::Quick(QuickResponse {
                        rules,
                        policy_ok: policy.is_some(),
                        profile,
                        fetched: Instant::now(),
                    }));
                }
                let (state, end) = model::live_state().map_err(|e| e.to_string())?;
                if state != LiveState::Available {
                    return Err("Traffic collector is not available".into());
                }
                let end = end.ok_or("Awaiting finalized traffic")?;
                let (start, aligned, step) = req.range.bounds(end);
                let list = model::apps_scoped(start, aligned, step, req.scope)
                    .map_err(|e| e.to_string())?;
                let fixed = matches!(req.range, Range::Fixed(_));
                let recent = if fixed {
                    None
                } else {
                    model::apps_scoped(end.saturating_sub(40), end, 1, req.scope).ok()
                };
                let sample = if fixed { Some(&list) } else { recent.as_ref() };
                let seconds = if fixed { (aligned - start) as u64 } else { 40 };
                let mut apps: Vec<_> = list
                    .rows
                    .iter()
                    .cloned()
                    .filter_map(|row| {
                        let AppSelector::Path(path) = row.selector() else {
                            return None;
                        };
                        let meta = cache.get(&row.key).cloned().unwrap_or_else(|| Meta {
                            title: name(&path),
                            ..Default::default()
                        });
                        let rules = policy
                            .as_ref()
                            .and_then(|p| p.get(&path.to_ascii_lowercase()))
                            .copied()
                            .unwrap_or_default();
                        Some(App {
                            activity: classify_activity(sample, &row.key, seconds),
                            row,
                            path,
                            meta,
                            rules,
                            traffic_listed: true,
                        })
                    })
                    .collect();
                // Long-range history is aligned to its resolution. Preserve apps
                // observed in the current live tail, without counting that traffic
                // toward the selected historical window or claiming a measured zero.
                if let Some(recent) = &recent {
                    let recent_paths: HashMap<_, _> = recent
                        .rows
                        .iter()
                        .filter_map(|r| {
                            if let AppSelector::Path(path) = r.selector() {
                                Some((path.to_ascii_lowercase(), path))
                            } else {
                                None
                            }
                        })
                        .collect();
                    let empty = HashMap::new();
                    add_rule_only_apps(
                        &mut apps,
                        &recent_paths,
                        policy.unwrap_or(&empty),
                        Some(recent),
                        40,
                    );
                }
                let empty = HashMap::new();
                add_rule_only_apps(
                    &mut apps,
                    &known_rule_paths,
                    policy.unwrap_or(&empty),
                    sample,
                    seconds,
                );
                for app in &mut apps {
                    if let Some(meta) = cache.get(&app.row.key) {
                        app.meta = meta.clone();
                    }
                }
                sort_apps(&mut apps, req.sort, policy.is_some(), profile);
                // Warm the entire bounded catalog in one foreground pass on
                // ordinary machines. Continue on the regular cadence for very
                // large or slow catalogs, independent of scrolling.
                warm_catalog_metadata(&mut cache, &mut apps, metadata);
                Ok(ReplyData::Catalog(Response {
                    apps,
                    policy_ok: policy.is_some(),
                    profile,
                }))
            };
            if out
                .send(WorkerReply {
                    mode: req.mode,
                    range: req.range,
                    scope: req.scope,
                    data: fetch(),
                    action_completed: req.action.is_some(),
                    action_error,
                })
                .is_err()
            {
                break;
            }
            ctx.request_repaint();
        }
    });
    (tx, results)
}

// The header and virtualized rows share exact column geometry. No stacked
// metadata or content-driven row height, even on narrow/DPI-scaled windows.
fn table_cells(rect: egui::Rect) -> [egui::Rect; 7] {
    let usable = (rect.width() - 6.0 * COLUMN_GAP).max(1.0);
    let min = [166.0, 74.0, 101.0, 101.0, 78.0, 65.0, 65.0];
    let weight = [0.49, 0.10, 0.03, 0.03, 0.17, 0.09, 0.09];
    let min_total = min.iter().sum::<f32>();
    let extra = (usable - min_total).max(0.0);
    let fit = (usable / min_total).min(1.0);
    let mut x = rect.left();
    std::array::from_fn(|i| {
        let width = min[i] * fit + extra * weight[i];
        let cell =
            egui::Rect::from_min_size(egui::pos2(x, rect.top()), Vec2::new(width, rect.height()));
        x += width + COLUMN_GAP;
        cell
    })
}
fn cell_ui(ui: &mut egui::Ui, index: usize, rect: egui::Rect) -> egui::Ui {
    let mut child = ui.new_child(
        egui::UiBuilder::new()
            .id_salt(index)
            .max_rect(rect)
            .layout(egui::Layout::left_to_right(egui::Align::Center)),
    );
    child.set_clip_rect(ui.clip_rect().intersect(rect));
    child
}
fn cell_label(ui: &mut egui::Ui, value: RichText) -> egui::Response {
    ui.add(egui::Label::new(value).wrap_mode(egui::TextWrapMode::Truncate))
}
fn app_title_color(activity: RecentActivity) -> Color32 {
    match activity {
        RecentActivity::Observed => MINT,
        RecentActivity::NoneAttributed => TEXT,
        RecentActivity::Unknown => MUTED,
    }
}
pub enum Navigation {
    None,
    Rules(Option<String>),
    Details(String, String),
    RemoveRules {
        path: String,
        exact: Option<String>,
    },
    Profiles {
        path: String,
        direction: u32,
        desired: Option<u32>,
        exact: Option<String>,
    },
}
#[derive(Clone, PartialEq)]
struct ScrollQuery {
    sort: AppSort,
    activity: Option<RecentActivity>,
    range: Range,
    scope: TrafficScope,
    search: String,
}
#[derive(Default)]
struct StableRowOrder {
    query: Option<ScrollQuery>,
    revision: u64,
    paths: Vec<String>,
}
impl StableRowOrder {
    fn apply(
        &mut self,
        rows: &mut Vec<&App>,
        query: &ScrollQuery,
        revision: u64,
        scrolling: bool,
        valid: bool,
        profile: Option<ProfilePolicy>,
    ) {
        let compare = |a: &&App, b: &&App| query.sort.compare(a, b, valid, profile);
        if self.query.as_ref() != Some(query)
            || self.paths.is_empty()
            || (!scrolling && self.revision != revision)
        {
            rows.sort_unstable_by(compare);
        } else {
            // Keep the existing absolute row order while scrolling or while
            // the current sample is unchanged. New paths are appended in
            // deterministic order; removed paths disappear without reshuffle.
            let rank: HashMap<_, _> = self
                .paths
                .iter()
                .enumerate()
                .map(|(i, p)| (p.as_str(), i))
                .collect();
            rows.sort_unstable_by(|a, b| {
                match (rank.get(a.path.as_str()), rank.get(b.path.as_str())) {
                    (Some(x), Some(y)) => x.cmp(y),
                    (Some(_), None) => std::cmp::Ordering::Less,
                    (None, Some(_)) => std::cmp::Ordering::Greater,
                    (None, None) => compare(a, b),
                }
            });
        }
        // If data arrived during a scroll, consume its revision without
        // queuing a surprise resort the instant the wheel stops. The next
        // ordinary sample can update the sort normally.
        self.revision = revision;
        if self.query.as_ref() != Some(query) {
            self.query = Some(query.clone());
        }
        if rows.len() != self.paths.len() || rows.iter().zip(&self.paths).any(|(a, b)| a.path != *b)
        {
            self.paths = rows.iter().map(|a| a.path.clone()).collect();
        }
    }
}
struct ScrollAnchor {
    query: ScrollQuery,
    membership: (usize, u64),
    policy_ready: bool,
    offset: f32,
    nearby: Vec<String>,
}
fn path_membership<'a>(paths: impl Iterator<Item = &'a str>) -> (usize, u64) {
    use std::hash::{Hash, Hasher};
    paths.fold((0, 0u64), |(count, sig), path| {
        let mut h = std::collections::hash_map::DefaultHasher::new();
        path.hash(&mut h);
        (count + 1, sig.wrapping_add(h.finish()))
    })
}
fn membership_signature(rows: &[&App]) -> (usize, u64) {
    path_membership(rows.iter().map(|a| a.path.as_str()))
}
impl ScrollAnchor {
    fn capture(
        query: ScrollQuery,
        membership: (usize, u64),
        policy_ready: bool,
        rows: &[&App],
        offset: f32,
        stride: f32,
    ) -> Self {
        let start = ((offset.max(0.) / stride).floor() as usize).min(rows.len().saturating_sub(1));
        let nearby = rows
            .iter()
            .skip(start)
            .take(12)
            .map(|a| a.path.clone())
            .collect();
        Self {
            query,
            membership,
            policy_ready,
            offset,
            nearby,
        }
    }
    fn restore(
        &self,
        query: &ScrollQuery,
        membership: (usize, u64),
        policy_ready: bool,
        rows: &[&App],
        stride: f32,
    ) -> Option<f32> {
        if &self.query != query
            || self.offset <= 0.
            || (self.membership == membership && self.policy_ready == policy_ready)
        {
            return None;
        }
        // The previous top app is preferred; if deleted, anchor the following
        // surviving app. If the whole neighborhood disappears, retain the
        // previous numeric position, clamped by egui to the new content.
        let index = self
            .nearby
            .iter()
            .find_map(|path| rows.iter().position(|a| &a.path == path));
        Some(index.map_or(self.offset, |i| {
            i as f32 * stride + self.offset.rem_euclid(stride)
        }))
    }
}
pub struct ProtectView {
    policy: Option<SharedPolicy>,
    policy_catalog_at: Option<Instant>,
    policy_catalog_membership: Option<(usize, u64)>,
    sparks: Option<app_overview::SparkCache>,
    tx: Option<SyncSender<Request>>,
    rx: Option<Receiver<WorkerReply>>,
    waiting: bool,
    next: Instant,
    data: Option<Response>,
    error: Option<String>,
    quick: Option<QuickResponse>,
    quick_visible: Vec<String>,
    quick_next: Instant,
    quick_error: Option<String>,
    sort: AppSort,
    range: Range,
    scope: TrafficScope,
    search: String,
    activity_filter: Option<RecentActivity>,
    visible: Vec<String>,
    scroll_anchor: Option<ScrollAnchor>,
    row_order: StableRowOrder,
    catalog_revision: u64,
    scroll_hold_until: Instant,
    action_waiting: bool,
    action_error: Option<String>,
    force_policy: bool,
    textures: HashMap<String, egui::TextureHandle>,
    demo: bool,
}
impl ProtectView {
    pub fn new(ctx: egui::Context, demo: bool) -> Self {
        let (tx, rx, policy) = if demo {
            (None, None, None)
        } else {
            let shared = Arc::new(Mutex::new(PolicySlot::default()));
            policy_worker(ctx.clone(), &shared);
            let (t, r) = worker(ctx, shared.clone());
            (Some(t), Some(r), Some(shared))
        };
        let data = demo.then(|| {
            let s = demo_snapshot(Range::Live, &AppSelector::All);
            let apps = s
                .apps
                .rows
                .into_iter()
                .map(|row| {
                    let AppSelector::Path(path) = row.selector() else {
                        unreachable!()
                    };
                    let title = name(&path).trim_end_matches(".exe").to_owned();
                    App {
                        row,
                        path,
                        meta: Meta {
                            title,
                            ..Default::default()
                        },
                        activity: RecentActivity::Observed,
                        rules: [DirectionRules::default(); 2],
                        traffic_listed: true,
                    }
                })
                .collect::<Vec<_>>();
            Response {
                apps,
                policy_ok: true,
                profile: Some(ProfilePolicy {
                    active: 2,
                    all_enabled: true,
                    block_all_inbound: false,
                    default_allow: [0, 2],
                }),
            }
        });
        Self {
            policy,
            policy_catalog_at: None,
            policy_catalog_membership: None,
            sparks: None,
            tx,
            rx,
            waiting: false,
            next: Instant::now(),
            data,
            error: None,
            quick: None,
            quick_visible: Vec::new(),
            quick_next: Instant::now(),
            quick_error: None,
            sort: AppSort::default(),
            range: Range::Live,
            scope: TrafficScope::Network,
            search: String::new(),
            activity_filter: None,
            visible: Vec::new(),
            scroll_anchor: None,
            row_order: StableRowOrder::default(),
            catalog_revision: 0,
            scroll_hold_until: Instant::now(),
            action_waiting: false,
            action_error: None,
            force_policy: false,
            textures: HashMap::new(),
            demo,
        }
    }
    pub fn set_window(&mut self, range: Range, scope: TrafficScope) {
        if (self.range, self.scope) == (range, scope) {
            return;
        }
        self.range = range;
        self.scope = scope;
        self.next = Instant::now();
        self.error = None;
        if self.demo {
            let sample = demo_snapshot(range, &AppSelector::All).apps;
            if let Some(data) = &mut self.data {
                for app in &mut data.apps {
                    if let Some(row) = sample.rows.iter().find(|r| r.key == app.row.key) {
                        app.row.traffic = row.traffic;
                    }
                    app.activity = if matches!(range, Range::Fixed(_)) {
                        classify_activity(Some(&sample), &app.row.key, range.values().0 as u64)
                    } else {
                        RecentActivity::Observed
                    };
                }
            }
        } else {
            // Do not present previous-window totals as the newly selected range.
            self.data = None;
        }
    }

    pub fn resume_catalog(&mut self) {
        // Navigation is not a firewall mutation. Use the still-valid broker
        // snapshot while the ordinary worker resumes its verification.
        self.next = Instant::now();
    }
    pub fn refresh_policy(&mut self) {
        self.force_policy = true;
        self.next = Instant::now();
        self.quick_next = Instant::now();
        self.invalidate_policy();
    }

    fn invalidate_policy(&mut self) {
        if let Some(shared) = &self.policy {
            let mut slot = shared.lock().unwrap();
            slot.revision = slot.revision.wrapping_add(1);
            slot.snapshot = None;
            slot.blocked = self.action_waiting;
        }
        if let Some(d) = &mut self.data {
            d.policy_ok = false;
        }
        if let Some(d) = &mut self.quick {
            d.policy_ok = false;
        }
    }

    fn poll_replies(&mut self) {
        while let Some(v) = self.rx.as_ref().and_then(|rx| rx.try_recv().ok()) {
            if v.action_completed {
                self.action_waiting = false;
                self.action_error = v.action_error;
                if let Some(shared) = &self.policy {
                    let mut slot = shared.lock().unwrap();
                    slot.blocked = false;
                    slot.snapshot = None;
                    slot.revision = slot.revision.wrapping_add(1);
                }
            } else {
                self.waiting = false;
            }
            if v.mode == RequestMode::Catalog && (v.range, v.scope) != (self.range, self.scope) {
                self.next = Instant::now();
                continue;
            }
            match v.data {
                Ok(ReplyData::Catalog(mut d)) => {
                    if self.force_policy || self.action_waiting {
                        d.policy_ok = false;
                    }
                    self.data = Some(d);
                    self.catalog_revision = self.catalog_revision.wrapping_add(1);
                    self.error = None;
                }
                Ok(ReplyData::Quick(mut d)) => {
                    if self.force_policy || self.action_waiting {
                        d.policy_ok = false;
                    }
                    self.quick = Some(d);
                    self.quick_error = None;
                }
                Err(e) => match v.mode {
                    RequestMode::Catalog => {
                        self.error = Some(e);
                        if let Some(d) = &mut self.data {
                            d.policy_ok = false;
                        }
                    }
                    RequestMode::Quick => {
                        self.quick_error = Some(e);
                        if let Some(d) = &mut self.quick {
                            d.policy_ok = false;
                        }
                    }
                },
            }
        }
    }

    fn update_policy(&mut self, mode: RequestMode) {
        let Some(shared) = &self.policy else { return };
        let (snapshot, pending) = {
            let mut slot = shared.lock().unwrap();
            slot.wanted = match mode {
                RequestMode::Catalog => self.visible.clone(),
                RequestMode::Quick => self.quick_visible.clone(),
            };
            slot.touched = Some(Instant::now());
            let snapshot = slot
                .snapshot
                .clone()
                .filter(|s| Instant::now() < s.valid_until);
            let pending = slot.snapshot.is_none() || slot.blocked;
            (snapshot, pending)
        };
        let current = snapshot.as_ref().filter(|s| s.ok && !self.action_waiting);
        let rules_for = |path: &str| {
            if let Some(s) = current {
                s.summary
                    .get(&path.to_ascii_lowercase())
                    .copied()
                    .unwrap_or_default()
            } else {
                [DirectionRules {
                    loading: pending,
                    indeterminate: !pending,
                    ..Default::default()
                }; 2]
            }
        };
        if mode == RequestMode::Catalog
            && let Some(s) = current
            && Some(s.fetched) != self.policy_catalog_at
        {
            self.policy_catalog_at = Some(s.fetched);
            let membership = path_membership(s.paths.keys().map(String::as_str));
            if Some(membership) != self.policy_catalog_membership {
                self.policy_catalog_membership = Some(membership);
                self.next = Instant::now();
            }
        }
        if let Some(d) = &mut self.data {
            d.policy_ok = current.is_some();
            d.profile = current.and_then(|s| s.profile);
            for app in &mut d.apps {
                app.rules = rules_for(&app.path);
            }
        }
        if mode == RequestMode::Quick {
            self.quick = Some(QuickResponse {
                rules: self
                    .quick_visible
                    .iter()
                    .map(|p| (p.clone(), rules_for(p)))
                    .collect(),
                policy_ok: current.is_some(),
                profile: current.and_then(|s| s.profile),
                fetched: Instant::now(),
            });
        }
        self.force_policy = false;
    }
    fn poll_mode(&mut self, mode: RequestMode) {
        self.poll_replies();
        self.update_policy(mode);
        if self.policy.is_some() && mode == RequestMode::Quick {
            return;
        }
        let next = match mode {
            RequestMode::Catalog => self.next,
            RequestMode::Quick => self.quick_next,
        };
        if !self.waiting
            && !self.action_waiting
            && Instant::now() >= next
            && (mode == RequestMode::Catalog || !self.quick_visible.is_empty())
            && let Some(tx) = &self.tx
        {
            let visible = match mode {
                RequestMode::Catalog => self.data.as_ref().map(|_| self.visible.clone()),
                RequestMode::Quick => Some(self.quick_visible.clone()),
            };
            self.waiting = tx
                .try_send(Request {
                    mode,
                    visible,
                    sort: self.sort,
                    range: self.range,
                    scope: self.scope,
                    action: None,
                })
                .is_ok();
            if self.waiting {
                self.force_policy = false;
            }
            let next = Instant::now() + Duration::from_secs(3);
            match mode {
                RequestMode::Catalog => self.next = next,
                RequestMode::Quick => self.quick_next = next,
            }
        }
    }

    fn show_action_notice(&self, ui: &mut egui::Ui) {
        if self.action_waiting {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label(muted("Updating firewall."));
            });
        }
        if let Some(e) = &self.action_error {
            ui.label(RichText::new(format!("Could not change firewall rule: {e}")).color(AMBER));
        }
    }

    fn submit_action(&mut self, ui: &mut egui::Ui, mode: RequestMode, action: (String, AppAction)) {
        if self.demo || self.action_waiting {
            return;
        }
        // Submit at selection time, never defer a write until a later view.
        // Both modes use the same bounded authenticated broker.
        let visible = match mode {
            RequestMode::Catalog => self.visible.clone(),
            RequestMode::Quick => {
                let mut paths = vec![action.0.clone()];
                paths.extend(self.quick_visible.iter().cloned());
                quick_paths(&paths)
            }
        };
        if self.tx.as_ref().is_some_and(|tx| {
            tx.try_send(Request {
                mode,
                visible: Some(visible),
                sort: self.sort,
                range: self.range,
                scope: self.scope,
                action: Some(action),
            })
            .is_ok()
        }) {
            self.action_waiting = true;
            self.action_error = None;
            self.force_policy = false;
            self.invalidate_policy();
            self.next = Instant::now();
            self.quick_next = Instant::now();
        } else {
            self.action_error = Some("Busy; choose the action again.".into());
        }
        ui.ctx().request_repaint();
    }

    /// Read only current profile/rule status for a bounded exact-path set.
    /// No history, graph, or metadata requests, even for paths with no traffic.
    pub fn quick_poll(&mut self, ui: &mut egui::Ui, paths: &[String]) {
        let paths = quick_paths(paths);
        if self.quick_visible != paths {
            self.quick_visible = paths;
            self.quick_next = Instant::now();
            if self.demo {
                let rules = self
                    .quick_visible
                    .iter()
                    .map(|path| {
                        let rules = self
                            .data
                            .as_ref()
                            .and_then(|d| d.apps.iter().find(|a| &a.path == path))
                            .map_or([DirectionRules::default(); 2], |a| a.rules);
                        (path.clone(), rules)
                    })
                    .collect();
                self.quick = Some(QuickResponse {
                    rules,
                    policy_ok: true,
                    profile: self.data.as_ref().and_then(|d| d.profile),
                    fetched: Instant::now(),
                });
            }
        }
        self.poll_mode(RequestMode::Quick);
        self.show_action_notice(ui);
    }

    fn quick_status(&self, path: &str) -> ([DirectionRules; 2], bool, Option<ProfilePolicy>) {
        if self.quick_visible.iter().any(|p| p == path)
            && let Some(d) = &self.quick
            && let Some(rules) = d.rules.get(path)
        {
            let available =
                d.policy_ok && (self.demo || d.fetched.elapsed() < Duration::from_secs(8));
            return (*rules, available, d.profile);
        }
        (
            [DirectionRules {
                loading: self.policy.is_some(),
                ..Default::default()
            }; 2],
            false,
            None,
        )
    }

    fn render_direction_controls(
        &mut self,
        ui: &mut egui::Ui,
        path: &str,
        stacked: bool,
    ) -> Navigation {
        let (rules, valid, profile) = self.quick_status(path);
        let enabled = valid && !self.action_waiting && !self.demo;
        let mut requested = None;
        let mut advanced = false;
        let mut remove_rules = false;
        let mut profile_edit = None;
        ui.push_id(("quick-directions", path), |ui| {
            let mut row = |ui: &mut egui::Ui, index: usize| {
                ui.label(muted(if index == 0 { "Inbound" } else { "Outbound" }).size(12.0));
                let label = rules[index].label(valid, profile, index);
                if let Some(choice) = direction_menu(
                    ui,
                    index,
                    label,
                    rules[index].owned,
                    enabled && !matches!(label, DirectionLabel::Loading | DirectionLabel::Unknown),
                    can_block_both(
                        enabled,
                        [
                            rules[0].label(valid, profile, 0),
                            rules[1].label(valid, profile, 1),
                        ],
                    ),
                    &rules[index].reason(valid, profile, index),
                ) {
                    match choice {
                        DirectionChoice::Operation(op) => requested = Some((path.to_owned(), op)),
                        DirectionChoice::Advanced => advanced = true,
                        DirectionChoice::RemoveRules => remove_rules = true,
                        DirectionChoice::Profiles(mask) => {
                            profile_edit = Some(((index + 1) as u32, mask))
                        }
                    }
                }
            };
            if stacked {
                for i in 0..2 {
                    ui.horizontal(|ui| row(ui, i));
                }
            } else {
                ui.horizontal_wrapped(|ui| {
                    row(ui, 0);
                    ui.add_space(8.0);
                    row(ui, 1);
                });
            }
            if ui
                .add_enabled(enabled, egui::Button::new("Remove rules…"))
                .clicked()
            {
                remove_rules = true;
            }
            if ui.small_button("Review existing rules").clicked() {
                advanced = true;
            }
        });
        if let Some(action) = requested {
            self.submit_action(ui, RequestMode::Quick, action);
            if stacked {
                ui.close();
            }
        }
        if remove_rules {
            return Navigation::RemoveRules {
                path: path.to_owned(),
                exact: None,
            };
        }
        if let Some((direction, desired)) = profile_edit {
            if stacked {
                ui.close();
            }
            return Navigation::Profiles {
                path: path.to_owned(),
                direction,
                desired,
                exact: None,
            };
        }
        if advanced {
            if stacked {
                ui.close();
            }
            Navigation::Rules(Some(path.to_owned()))
        } else {
            Navigation::None
        }
    }

    /// Dedicated app details use the same directional controls and action path.
    pub fn direction_controls(&mut self, ui: &mut egui::Ui, path: &str) -> Navigation {
        self.render_direction_controls(ui, path, false)
    }

    /// Compact aggregate status menu for each visible app. The popup contains
    /// the same directional controls as the dedicated app view.
    pub fn quick_control(&mut self, ui: &mut egui::Ui, path: &str) -> Navigation {
        let (rules, valid, profile) = self.quick_status(path);
        let inward = rules[0].label(valid, profile, 0);
        let outward = rules[1].label(valid, profile, 1);
        let (caption, color, _) = aggregate_status(inward, outward);
        let why = self.quick_error.clone();
        let enabled = valid && !self.action_waiting && !self.demo;
        let mut requested = None;
        let mut advanced = false;
        let mut remove_rules = false;
        let mut profile_edit = None;
        ui.push_id(("quick-control", path), |ui| {
            let response = egui::ComboBox::from_id_salt("aggregate")
                .selected_text(RichText::new(caption).color(color).strong().size(12.0))
                .width(ui.available_width().clamp(1.0, QUICK_CONTROL_MAX_WIDTH))
                .wrap_mode(egui::TextWrapMode::Truncate)
                .icon(move |ui, rect, _, open| {
                    let c = rect.center();
                    let dy = if open { -1.0 } else { 1.0 };
                    ui.painter().add(egui::Shape::line(vec![
                        c + Vec2::new(-3.5, -2.0 * dy),
                        c + Vec2::new(0.0, 1.5 * dy),
                        c + Vec2::new(3.5, -2.0 * dy),
                    ], Stroke::new(1.4, color)));
                })
                .show_ui(ui, |ui| {
                    use model::DirectionalOperation as Op;
                    ui.set_min_width(220.0);
                    for (i, (direction, label, rule)) in [
                        ("Inbound", inward, rules[0]),
                        ("Outbound", outward, rules[1]),
                    ].into_iter().enumerate() {
                        ui.horizontal(|ui| {
                            ui.label(muted(direction).strong());
                            ui.label(RichText::new(label.caption()).color(label.color())).on_hover_text(rule.reason(valid,profile,i));
                        });
                        if label==DirectionLabel::Blocked && !rule.owned {
                            if ui.add_enabled(enabled,egui::Button::new(format!("Allow {direction} (review existing block)")))
                                .on_hover_text("Existing Windows rule: review its exact scope and explicitly edit it in Advanced. No automatic removal.")
                                .clicked(){advanced=true;ui.close();}
                            ui.separator();
                            continue;
                        }
                        let (action, op, help) = if rule.owned {
                            (format!("Allow {direction} (restore permissions)"),
                             if i == 0 {Op::UnblockInbound} else {Op::UnblockOutbound},
                             "Remove only fluorite's directional block. Existing Windows rules are unchanged.")
                        } else {
                            (format!("Block {direction}"),
                             if i == 0 {Op::BlockInbound} else {Op::BlockOutbound},
                             "Block this application's selected direction on all profiles.")
                        };
                        if ui.add_enabled(enabled && !matches!(label, DirectionLabel::Loading | DirectionLabel::Unknown), egui::Button::new(action)).on_hover_text(help).clicked() {
                            requested = Some(AppAction::Direction(op));
                            ui.close();
                        }
                        if !rule.owned && !matches!(label,DirectionLabel::Blocked|DirectionLabel::Loading|DirectionLabel::Unknown) {
                            // Keep the compact aggregate menu from doubling in height.
                            if matches!(label,DirectionLabel::ProfileLimited(_))
                                && ui.add_enabled(enabled,egui::Button::new("Allowed (all profiles)")).clicked(){
                                profile_edit=Some(((i+1) as u32,Some(7)));ui.close();
                            }
                            ui.add_enabled_ui(enabled,|ui|{
                                ui.menu_button("Network profiles…",|ui|{
                                    if let Some(mask)=profile_choices(ui,enabled){
                                        profile_edit=Some(((i+1) as u32,mask));ui.close();
                                    }
                                });
                            });
                        }
                        ui.separator();
                    }
                    if ui.add_enabled(can_block_both(enabled,[inward,outward]),egui::Button::new(BLOCK_BOTH_LABEL))
                        .on_hover_text(BLOCK_BOTH_HELP).clicked(){
                        requested=Some(AppAction::BlockBoth);ui.close();
                    }
                    if ui.add_enabled(enabled,egui::Button::new("Remove rules…")).clicked() {remove_rules=true;ui.close();}
                    if ui.button("Review existing rules").clicked() {
                        advanced = true;
                        ui.close();
                    }
                });
            response.response.on_hover_text(format!(
                "Inbound: {} | Outbound: {}. {}",
                inward.caption(), outward.caption(),
                if valid { "Review this application's rules." } else {
                    why.as_deref().unwrap_or("Effective rules unavailable or awaiting refresh.")
                },
            ));
        });
        if let Some(op) = requested {
            self.submit_action(ui, RequestMode::Quick, (path.to_owned(), op));
        }
        if remove_rules {
            return Navigation::RemoveRules {
                path: path.to_owned(),
                exact: None,
            };
        }
        if let Some((direction, desired)) = profile_edit {
            return Navigation::Profiles {
                path: path.to_owned(),
                direction,
                desired,
                exact: None,
            };
        }
        if advanced {
            Navigation::Rules(Some(path.to_owned()))
        } else {
            Navigation::None
        }
    }

    pub fn ui(&mut self, ui: &mut egui::Ui) -> Navigation {
        self.poll_mode(RequestMode::Catalog);
        if ui.input(|i| {
            i.events
                .iter()
                .any(|e| matches!(e, egui::Event::MouseWheel { .. }))
                || i.pointer.primary_down()
        }) {
            self.scroll_hold_until = Instant::now() + Duration::from_millis(350);
        }
        if let Some(data) = &self.data {
            let sparks = self
                .sparks
                .get_or_insert_with(|| app_overview::SparkCache::new(ui.ctx().clone(), self.demo));
            let eligible = data
                .apps
                .iter()
                .filter(|a| a.activity == RecentActivity::Observed)
                .map(|a| a.row.key.clone());
            let visible: Vec<_> = self.visible.iter().map(|p| format!("app:{p}")).collect();
            sparks.poll(self.scope, self.range, eligible, &visible);
        }
        let fixed = matches!(self.range, Range::Fixed(_));
        let mut nav = Navigation::None;
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.label(text("Firewall").size(27.0).strong());
                if let Some(e) = &self.action_error {
                    ui.label(
                        RichText::new("Firewall change failed")
                            .color(AMBER)
                            .size(13.0),
                    )
                    .on_hover_text(e);
                } else if let Some(e) = &self.error {
                    ui.label(
                        RichText::new("Traffic data temporarily unavailable")
                            .color(AMBER)
                            .size(13.0),
                    )
                    .on_hover_text(e);
                } else if self.action_waiting {
                    ui.label(muted("Updating firewall...").size(13.0));
                } else if self.data.as_ref().is_some_and(|d| {
                    !d.policy_ok
                        && d.apps
                            .iter()
                            .any(|a| a.rules.iter().any(|r| r.indeterminate))
                }) {
                    ui.label(
                        RichText::new("Rules temporarily unavailable")
                            .color(AMBER)
                            .size(13.0),
                    );
                } else {
                    ui.label(muted("Application controls").size(13.0));
                }
            });
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.button("Advanced Windows rules →").clicked() {
                    nav = Navigation::Rules(None)
                }
            });
        });
        ui.add_space(8.0);
        let mut chosen = None;
        let mut requested = None;
        let mut advanced = None;
        let mut remove_rules = None;
        let mut profile_edit = None;
        let busy = self.action_waiting;
        panel().show(ui,|ui|{
            ui.horizontal_wrapped(|ui|{
                ui.label(text("Applications").size(19.0).strong());
                ui.label(muted(format!("Traffic · {}", self.range.label())).size(12.0));

                egui::ComboBox::from_id_salt("firewall-sort")
                    .selected_text(format!("Sort: {}", self.sort.label()))
                    .show_ui(ui, |ui| {
                        for sort in AppSort::ALL {
                            ui.selectable_value(&mut self.sort, sort, sort.label());
                        }
                    });

                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center),|ui|{
                    ui.add(egui::TextEdit::singleline(&mut self.search).hint_text("Search applications").desired_width(220.0));
                });
            });
            ui.horizontal_wrapped(|ui| {
                ui.label(muted(if fixed{"RANGE ACTIVITY"}else{"LIVE ACTIVITY"}).size(11.0).strong());
                for (state,_) in RecentActivity::ALL {
                    let label=state.map_or("All",|state|state.label(fixed));
                    ui.selectable_value(&mut self.activity_filter,state,label).on_hover_text(if fixed{"Based on measured app traffic within the selected interval, not whether a process is running."}else{"Based on the last 40 seconds of measured app traffic, not whether a process is running."});
                }
            });
            ui.add_space(8.0);
            if let Some(d)=&self.data{

                if self.textures.len()>=META_LIMIT {
                    let present:std::collections::HashSet<_>=d.apps.iter().filter(|a|a.meta.icon.is_some()).map(|a|a.path.as_str()).collect();
                    self.textures.retain(|path,_|present.contains(path.as_str()));
                }
                let needle = self.search.trim().to_lowercase();
                let mut rows: Vec<_> = d.apps.iter().filter(|a| matches_search(a,&needle) && self.activity_filter.is_none_or(|state| a.activity==state)).collect();
                let query=ScrollQuery{sort:self.sort,activity:self.activity_filter,range:self.range,scope:self.scope,search:needle.clone()};
                self.row_order.apply(&mut rows,&query,self.catalog_revision,Instant::now()<self.scroll_hold_until,d.policy_ok,d.profile);
                // Reserve the same width for the header and scroller, including
                // the scroll bar gutter. Each row is one horizontally aligned line.
                let table_width = (ui.available_width() - 12.0).max(1.0);
                let (head, _) = ui.allocate_exact_size(Vec2::new(table_width, 22.0), egui::Sense::hover());
                for (i,(rect,heading)) in table_cells(head).into_iter().zip(["APPLICATION","VERSION","INBOUND","OUTBOUND",if fixed{"RANGE TRAFFIC"}else{"LIVE TRAFFIC"},"DOWNLOAD","UPLOAD"]).enumerate() {
                    let mut cell=cell_ui(ui,i,rect);
                    let color=match i {5=>MINT,6=>LILAC,_=>MUTED};
                    cell_label(&mut cell,RichText::new(heading).color(color).size(10.5).strong())
                        .on_hover_text(match i {4=>if fixed{"Measured traffic within the selected interval."}else{"Live: last 40 seconds of activity."},5|6=>"Measured bytes in the selected timeframe and traffic scope.",_=>heading});
                }
                ui.separator();
                let mut visible = Vec::new();
                if rows.is_empty() {
                    ui.label(muted(if d.apps.is_empty() {"No known applications."} else {"No retained applications match this search."}));
                } else {
                    let footer = 14.0;
                    let available = (ui.clip_rect().bottom() - ui.cursor().top() - footer).max(1.0);
                    let stride=ROW_HEIGHT+ui.spacing().item_spacing.y;
                    let membership=membership_signature(&rows);
                    let mut scroll=egui::ScrollArea::vertical().id_salt("protect-scroll").auto_shrink([false,true]).max_height(available).min_scrolled_height(0.0);
                    if let Some(offset)=self.scroll_anchor.as_ref().and_then(|a|a.restore(&query,membership,d.policy_ok,&rows,stride)){
                        scroll=scroll.vertical_scroll_offset(offset);
                    }
                    let output=scroll.show_rows(ui, ROW_HEIGHT, rows.len(), |ui, range| {
                        for i in range {
                            let a = rows[i];
                            if visible.len() < VISIBLE_LIMIT {visible.push(a.path.clone());}
                            ui.push_id(&a.path, |ui| {
                                let (row,_) = ui.allocate_exact_size(Vec2::new(table_width.min(ui.available_width()), ROW_HEIGHT),egui::Sense::hover());
                                let bg = if i % 2 == 1 { ELEVATED.gamma_multiply(0.40) } else { Color32::TRANSPARENT };
                                ui.painter().rect_filled(row,4.0,bg);
                                let rects=table_cells(row);
                                let mut name_ui=cell_ui(ui,0,rects[0]);
                                if let Some(image)=&a.meta.icon {
                                    let key=a.path.clone();
                                    let texture=self.textures.entry(key.clone()).or_insert_with(||name_ui.ctx().load_texture(key,image.clone(),egui::TextureOptions::LINEAR));
                                    name_ui.image((texture.id(),Vec2::splat(22.0)));
                                } else {
                                    let(r,_)=name_ui.allocate_exact_size(Vec2::splat(22.0),egui::Sense::hover());
                                    let tint=app_color(&a.path);name_ui.painter().rect_filled(r,5.0,tint.gamma_multiply(0.18));
                                    name_ui.painter().text(r.center(),egui::Align2::CENTER_CENTER,a.meta.title.chars().next().unwrap_or('?').to_uppercase().to_string(),FontId::proportional(13.0),tint);
                                }
                                let title=RichText::new(&a.meta.title).color(app_title_color(a.activity)).size(12.5);
                                if name_ui.add(egui::Button::selectable(false,title).wrap_mode(egui::TextWrapMode::Truncate))
                                    .on_hover_text(format!("{}\n{}\n{} - click for details",a.meta.title,a.path,a.activity.label(fixed))).clicked(){chosen=Some((a.path.clone(), a.meta.title.clone()))}
                                let mut version=cell_ui(ui,1,rects[1]);
                                let version_text=if a.meta.version.is_empty() {"-"}else{&a.meta.version};
                                cell_label(&mut version,muted(version_text).size(11.5)).on_hover_text(version_text);
                                for (i,rect) in rects[2..4].iter().enumerate() {
                                    let mut cell=cell_ui(ui,i+2,*rect);
                                    let label=a.rules[i].label(d.policy_ok,d.profile,i);
                                    if let Some(choice)=direction_menu(&mut cell,i,label,a.rules[i].owned,!busy&&d.policy_ok&&!self.demo&&!matches!(label,DirectionLabel::Loading|DirectionLabel::Unknown),can_block_both(!busy&&d.policy_ok&&!self.demo,[a.rules[0].label(d.policy_ok,d.profile,0),a.rules[1].label(d.policy_ok,d.profile,1)]),&a.rules[i].reason(d.policy_ok,d.profile,i)){
                                        match choice {
                                            DirectionChoice::Operation(op)=>requested=Some((a.path.clone(),op)),
                                            DirectionChoice::Advanced=>advanced=Some(a.path.clone()),
                                            DirectionChoice::RemoveRules=>remove_rules=Some(a.path.clone()),
                                            DirectionChoice::Profiles(mask)=>profile_edit=Some((a.path.clone(),(i+1) as u32,mask)),
                                        }
                                    }
                                }
                                let graph_rect=egui::Rect::from_center_size(rects[4].center(),Vec2::new(rects[4].width().min(158.0),22.0));
                                if a.activity==RecentActivity::Observed && let Some(sparks)=&self.sparks {sparks.paint_active(ui,graph_rect,&a.row.key);}
                                for (index,color,num) in [(5,MINT,a.row.traffic[1]),(6,LILAC,a.row.traffic[0])] {
                                    let mut cell=cell_ui(ui,index,rects[index]);
                                    let value=if a.traffic_listed {size(num)}else{"-".into()};
                                    cell_label(&mut cell,RichText::new(&value).size(11.5).color(if a.traffic_listed {color}else{MUTED}))
                                        .on_hover_text(if a.traffic_listed {format!("{num} bytes measured")}else{"No measured traffic in this window".to_owned()});
                                }
                            });
                        }
                    });
                    let offset=output.state.clamped_offset().y;
                    if self.scroll_anchor.as_ref().is_some_and(|a|(a.offset-offset).abs()>0.5) {
                        self.scroll_hold_until=Instant::now()+Duration::from_millis(350);
                    }
                    self.scroll_anchor=Some(ScrollAnchor::capture(query,membership,d.policy_ok,&rows,offset,stride));
                }
                if visible != self.visible {
                    self.visible = visible;
                    if let Some(shared)=&self.policy {shared.lock().unwrap().wanted=self.visible.clone();}
                    // Scrolling changes priority but never reloads the catalog.
                }

            }else{ui.spinner();ui.label(muted("Reading applications and effective policy…"));}
        });
        if let Some(action) = requested {
            self.submit_action(ui, RequestMode::Catalog, action);
        }
        if let Some(path) = advanced {
            nav = Navigation::Rules(Some(path));
        }
        if let Some(path) = remove_rules {
            nav = Navigation::RemoveRules { path, exact: None };
        }
        if let Some((path, direction, desired)) = profile_edit {
            nav = Navigation::Profiles {
                path,
                direction,
                desired,
                exact: None,
            };
        }
        if let Some((path, title)) = chosen {
            nav = Navigation::Details(path, title);
        }
        nav
    }
}
fn aggregate_status(
    inward: DirectionLabel,
    outward: DirectionLabel,
) -> (&'static str, Color32, u8) {
    use DirectionLabel::*;
    match (inward, outward) {
        (Loading, _) | (_, Loading) => ("Loading", MUTED, 5),
        (Unknown, _) | (_, Unknown) => ("Unknown", MUTED, 6),
        (Blocked, Blocked) => ("Blocked", Blocked.color(), 0),
        (Blocked, _) | (_, Blocked) => ("Restricted", Blocked.color(), 1),
        (Restricted, _) | (_, Restricted) => ("Restricted", AMBER, 2),
        (Conditional, _) | (_, Conditional) | (ProfileLimited(_), _) | (_, ProfileLimited(_)) => {
            ("Conditional", AMBER, 2)
        }
        (Allowed, Allowed) => ("Allowed", MINT, 4),
        _ => ("Default", MUTED, 3),
    }
}
fn can_block_both(enabled: bool, labels: [DirectionLabel; 2]) -> bool {
    enabled
        && labels
            .iter()
            .all(|l| !matches!(l, DirectionLabel::Loading | DirectionLabel::Unknown))
        && labels != [DirectionLabel::Blocked; 2]
}
const BLOCK_BOTH_LABEL: &str = "Block both directions";
const BLOCK_BOTH_HELP: &str = "Add fluorite's exact inbound and outbound block rules for this application on all profiles. Existing Windows rules are preserved.";
enum DirectionChoice {
    Operation(AppAction),
    Advanced,
    Profiles(Option<u32>),
    RemoveRules,
}
fn profile_choices(ui: &mut egui::Ui, enabled: bool) -> Option<Option<u32>> {
    for (label, mask, help) in [
        (
            "Allowed (all profiles)",
            Some(7),
            "Apply the selected existing allow rule(s) to all network profiles; other Windows rules still apply.",
        ),
        (
            "Private only",
            Some(2),
            "Limit the selected existing allow rule(s) to Private. Other permissions and Windows defaults are unchanged.",
        ),
        (
            "Public only",
            Some(4),
            "Limit the selected existing allow rule(s) to Public. Other permissions and Windows defaults are unchanged.",
        ),
        (
            "Custom profiles…",
            None,
            "Review exact allow rules and choose Domain, Private and/or Public.",
        ),
    ] {
        if ui
            .add_enabled(enabled, egui::Button::new(label))
            .on_hover_text(help)
            .clicked()
        {
            return Some(mask);
        }
    }
    None
}
fn direction_menu(
    ui: &mut egui::Ui,
    index: usize,
    label: DirectionLabel,
    owned: bool,
    enabled: bool,
    both_enabled: bool,
    reason: &str,
) -> Option<DirectionChoice> {
    use model::DirectionalOperation as Op;
    let mut choice = None;
    let caption = if label == DirectionLabel::WindowsDefault {
        "Default"
    } else {
        label.caption()
    };
    let trigger = RichText::new(caption)
        .color(label.color())
        .strong()
        .size(12.0);
    ui.add_enabled_ui(enabled, |ui| {
        ui.scope(|ui| {
            let tint = label.color();
            let width = ui.available_width().clamp(1.0,118.0);
            let style = ui.style_mut();
            style.visuals.widgets.inactive.bg_fill = tint.gamma_multiply(0.12);
            style.visuals.widgets.inactive.weak_bg_fill = tint.gamma_multiply(0.14);
            style.visuals.widgets.hovered.bg_fill = tint.gamma_multiply(0.24);
            style.visuals.widgets.hovered.weak_bg_fill = tint.gamma_multiply(0.24);
            egui::ComboBox::from_id_salt(("direction",index))
                .selected_text(trigger).width(width).wrap_mode(egui::TextWrapMode::Truncate)
                .icon(move |ui,rect,_,open| {
                    let c=rect.center();
                    let dy=if open {-1.0}else{1.0};
                    ui.painter().add(egui::Shape::line(vec![c+Vec2::new(-3.5,-2.0*dy),c+Vec2::new(0.0,1.5*dy),c+Vec2::new(3.5,-2.0*dy)],Stroke::new(1.4,tint)));
                })
                .show_ui(ui, |ui| {
                    let block = if index == 0 { Op::BlockInbound } else { Op::BlockOutbound };
                    let allow = if index == 0 { Op::UnblockInbound } else { Op::UnblockOutbound };
                    if owned {
                        if ui.button("Allow (restore permissions)").on_hover_text("Remove only fluorite's directional block. Existing Windows rules are unchanged.").clicked() {
                            choice = Some(DirectionChoice::Operation(AppAction::Direction(allow))); ui.close();
                        }
                    } else if label==DirectionLabel::Blocked {
                        if ui.button("Allow (review existing block)").on_hover_text("Existing Windows rule: review its exact scope before explicitly editing it. No automatic removal.").clicked(){
                            choice=Some(DirectionChoice::Advanced);ui.close();
                        }
                    } else {
                        if ui.button("Block").on_hover_text("Block this application's selected direction on all profiles.").clicked() {
                            choice = Some(DirectionChoice::Operation(AppAction::Direction(block))); ui.close();
                        }
                        if let Some(mask)=profile_choices(ui,enabled){
                            choice=Some(DirectionChoice::Profiles(mask));ui.close();
                        }
                        if matches!(label, DirectionLabel::ProfileLimited(_) | DirectionLabel::Restricted | DirectionLabel::Conditional | DirectionLabel::WindowsDefault) && ui.button("Review existing permissions").clicked() {
                            choice = Some(DirectionChoice::Advanced); ui.close();
                        }
                    }
                    if ui.add_enabled(both_enabled,egui::Button::new(BLOCK_BOTH_LABEL)).on_hover_text(BLOCK_BOTH_HELP).clicked() {
                        choice=Some(DirectionChoice::Operation(AppAction::BlockBoth));ui.close();
                    }
                    if ui.button("Remove rules…").on_hover_text("Review and remove selected local rules for this application.").clicked() {
                        choice=Some(DirectionChoice::RemoveRules);ui.close();
                    }
                    if ui.button("Advanced rules").clicked() {
                        choice = Some(DirectionChoice::Advanced); ui.close();
                    }
                }).response.on_hover_text(reason);
        });
    });
    choice
}
pub(super) fn spark(ui: &mut egui::Ui, r: egui::Rect, g: Option<&Graph>) -> egui::Response {
    // The chart is drawn inside its row, not a stacked widget.
    let response = ui.interact(
        r,
        ui.scope_id().with("recent-traffic"),
        egui::Sense::hover(),
    );
    let p = ui.painter_at(r);
    p.rect_filled(r, 4.0, ELEVATED);
    let Some(g) = g else {
        p.text(
            r.center(),
            egui::Align2::CENTER_CENTER,
            "-",
            FontId::proportional(10.0),
            MUTED,
        );
        return response;
    };
    let max = g
        .points
        .iter()
        .filter(|x| x.complete == g.step as u64)
        .map(|x| x.rx.max(x.tx))
        .max()
        .unwrap_or(1)
        .max(1) as f32;
    let span = g.points.len().saturating_sub(1).max(1) as f32;
    for (rx, col) in [(false, LILAC), (true, MINT)] {
        let mut run = Vec::new();
        for (i, v) in g.points.iter().enumerate() {
            if v.complete == g.step as u64 {
                run.push(egui::pos2(
                    r.left() + i as f32 / span * r.width(),
                    r.bottom()
                        - 2.0
                        - (r.height() - 4.0) * (if rx { v.rx } else { v.tx }) as f32 / max,
                ));
            } else if !run.is_empty() {
                render_segment(&p, &run, r.bottom(), col, true);
                run.clear();
            }
        }
        render_segment(&p, &run, r.bottom(), col, true);
    }
    response
}

#[cfg(test)]
#[test]
fn pinned_activity_respects_range_duration_instead_of_live_tail() {
    let sample = Apps {
        resolution: 5,
        observed: 300,
        complete: 300,
        total: [20, 30, 1],
        other: [0; 3],
        rows: vec![AppRow {
            key: "app:present".into(),
            traffic: [20, 30, 1],
        }],
    };
    assert_eq!(
        classify_activity(Some(&sample), "app:present", 300),
        RecentActivity::Observed
    );
    assert_eq!(
        classify_activity(Some(&sample), "app:absent", 300),
        RecentActivity::NoneAttributed
    );
    assert_eq!(
        classify_activity(Some(&sample), "app:absent", 600),
        RecentActivity::Unknown
    );
    assert_eq!(
        classify_recent(Some(&sample), "app:absent"),
        RecentActivity::Unknown
    );
}

#[cfg(test)]
#[test]
fn executable_metadata_is_local_and_bounded() {
    assert!(!local_exe(r"\\server\share\a.exe"));
    assert!(!local_exe(r"C:\test.exe:payload.exe"));
    assert!(!local_exe(r"C:\..\file.exe"));
    let path = format!(r"{}\System32\cmd.exe", std::env::var("WINDIR").unwrap());
    let info = metadata(&path);
    assert!(!info.title.is_empty());
    assert!(!info.version.is_empty());
    if let Some(icon) = info.icon {
        assert_eq!(icon.resolution(), [32, 32]);
    }
}

#[cfg(test)]
#[test]
fn protect_continuous_scroll_and_search_keep_exact_identity() {
    let ctx = egui::Context::default();
    let mut view = ProtectView::new(ctx.clone(), true);
    let mut apps: Vec<_> = (0..100)
        .rev()
        .map(|n| {
            let path = format!(r"C:\Example\app{n:03}.exe");
            App {
                row: AppRow {
                    key: format!("app:{path}"),
                    traffic: [10, 20, 3],
                },
                path,
                meta: Meta {
                    title: format!("Example {n:03}"),
                    ..Default::default()
                },
                activity: RecentActivity::Observed,
                rules: [DirectionRules::default(); 2],
                traffic_listed: true,
            }
        })
        .collect();
    sort_apps(&mut apps, AppSort::Name, false, None);
    assert!(apps[0].path.ends_with("app000.exe"));
    assert!(apps[99].path.ends_with("app099.exe"));
    view.data.as_mut().unwrap().apps = apps;
    let output = ctx.run_ui(
        egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                Vec2::new(850.0, 640.0),
            )),
            ..Default::default()
        },
        |ui| {
            assert!(matches!(view.ui(ui), Navigation::None));
        },
    );
    assert!(!output.shapes.is_empty());
    assert!(!view.visible.is_empty());
    assert!(view.visible.len() <= VISIBLE_LIMIT);
    assert_eq!(view.data.as_ref().unwrap().apps.len(), 100);
    output.drop_without_applying_deltas();
    assert_eq!(view.sparks.as_ref().unwrap().len(), 100);
    let before = view.visible[0].clone();
    let previous_key = format!("app:{before}");
    for _ in 0..8 {
        let output = ctx.run_ui(
            egui::RawInput {
                events: vec![
                    egui::Event::PointerMoved(egui::pos2(400.0, 420.0)),
                    egui::Event::MouseWheel {
                        unit: egui::MouseWheelUnit::Point,
                        phase: egui::TouchPhase::Move,
                        source: egui::MouseWheelSource::Unknown,
                        delta: egui::vec2(0.0, -160.0),
                        modifiers: egui::Modifiers::NONE,
                    },
                ],
                ..Default::default()
            },
            |ui| {
                view.ui(ui);
            },
        );
        output.drop_without_applying_deltas();
    }
    assert_ne!(
        view.visible[0], before,
        "scrolling must advance the continuous list"
    );
    let cache = view.sparks.as_ref().unwrap();
    assert_eq!(cache.len(), 100);
    assert!(cache.contains(&previous_key));
    assert!(cache.contains(&format!("app:{}", view.visible[0])));
    view.search = "app099".into();
    let output = ctx.run_ui(egui::RawInput::default(), |ui| {
        view.ui(ui);
    });
    assert_eq!(view.visible, [r"C:\Example\app099.exe"]);
    output.drop_without_applying_deltas();
    view.search = "Example 007".into();
    let output = ctx.run_ui(egui::RawInput::default(), |ui| {
        view.ui(ui);
    });
    assert_eq!(view.visible, [r"C:\Example\app007.exe"]);
    output.drop_without_applying_deltas();
}

#[cfg(test)]
#[test]
fn compact_rows_share_baseline_and_fit_window() {
    for width in [720.0, 850.0, 1320.0, 1900.0] {
        let row = egui::Rect::from_min_size(egui::Pos2::ZERO, Vec2::new(width, ROW_HEIGHT));
        let cells = table_cells(row);
        assert_eq!(cells[0].left(), row.left());
        assert!((cells.last().unwrap().right() - row.right()).abs() < 0.1);
        assert!(cells.windows(2).all(|w| w[0].right() < w[1].left()));
        assert!(cells.iter().all(|r| r.center().y == row.center().y));
    }
    fn shape_text(shape: &egui::Shape, target: &str) -> Option<egui::Rect> {
        match shape {
            egui::Shape::Text(t) if t.galley.text().starts_with(target) => {
                Some(t.galley.rect.translate(t.pos.to_vec2()))
            }
            egui::Shape::Vec(v) => v.iter().find_map(|s| shape_text(s, target)),
            _ => None,
        }
    }
    for width in [850.0, 1320.0] {
        let ctx = egui::Context::default();
        let mut view = ProtectView::new(ctx.clone(), true);
        let sample = |n: usize| {
            let path = format!(r"C:\Example\app{n:03}.exe");
            App {
                row: AppRow {
                    key: format!("app:{path}"),
                    traffic: [3000, 6000, 1],
                },
                path,
                meta: Meta {
                    title: format!("Sample App {n:03}"),
                    version: format!("9.8.7.{n:03}"),
                    ..Default::default()
                },
                activity: RecentActivity::Observed,
                rules: [DirectionRules {
                    allow_profiles: 2,
                    ..Default::default()
                }; 2],
                traffic_listed: true,
            }
        };
        view.data.as_mut().unwrap().apps = (0..100).map(sample).collect();
        let out = ctx.run_ui(
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    Vec2::new(width, 900.0),
                )),
                ..Default::default()
            },
            |ui| {
                view.ui(ui);
            },
        );
        let find = |t| {
            out.shapes
                .iter()
                .find_map(|s| shape_text(&s.shape, t))
                .unwrap_or_else(|| panic!("missing {t}"))
        };
        let first = find("Sample App 000");
        let version = find("9.8.7.000");
        let allowed = find("Allowed");
        let traffic = find("6.0 KB");
        assert!(first.right() < version.left() && version.right() < allowed.left());
        assert!((first.center().y - version.center().y).abs() < 4.0);
        assert!((first.center().y - allowed.center().y).abs() < 4.0);
        assert!((first.center().y - traffic.center().y).abs() < 4.0);
        assert!(view.visible.len() >= 16 && view.visible.len() <= VISIBLE_LIMIT);
        println!(
            "width={width}: {} visible rows; first row y={:.1}",
            view.visible.len(),
            first.center().y
        );
        out.drop_without_applying_deltas();
    }
    assert_eq!(app_title_color(RecentActivity::Observed), MINT);
    assert_ne!(app_title_color(RecentActivity::NoneAttributed), MINT);
}
#[cfg(test)]
#[test]
fn recent_activity_never_infers_closed_or_missing_traffic() {
    let mut a = Apps {
        resolution: 1,
        observed: 40,
        complete: 39,
        total: [10, 20, 1],
        other: [0; 3],
        rows: vec![AppRow {
            key: "app:C:\\Example\\observed.exe".into(),
            traffic: [10, 20, 1],
        }],
    };
    assert_eq!(
        classify_recent(Some(&a), &a.rows[0].key),
        RecentActivity::Observed
    );
    assert_eq!(
        classify_recent(Some(&a), "app:absent"),
        RecentActivity::Unknown
    );
    a.complete = 40;
    assert_eq!(
        classify_recent(Some(&a), "app:absent"),
        RecentActivity::NoneAttributed
    );
    a.other = [1, 0, 1];
    assert_eq!(
        classify_recent(Some(&a), "app:absent"),
        RecentActivity::Unknown
    );
    assert_eq!(classify_recent(None, "app:absent"), RecentActivity::Unknown);
}

#[cfg(test)]
mod direction_tests {
    use super::*;
    use model::RuleRow;
    fn rule(path: &str, direction: u32, action: u32, profiles: u32) -> RuleRow {
        RuleRow {
            id: String::new(),
            name: String::new(),
            source: String::new(),
            group: String::new(),
            app: path.into(),
            package: String::new(),
            source_type: 1,
            enabled: 1,
            direction,
            action,
            profiles,
            editable: false,
        }
    }
    fn private() -> Option<ProfilePolicy> {
        Some(ProfilePolicy {
            active: 2,
            all_enabled: true,
            block_all_inbound: false,
            default_allow: [0, 2],
        })
    }
    #[test]
    fn separate_protocol_profile_rules_become_one_app_direction() {
        let path = r"C:\Program Files\Example\app.exe";
        let other = r"C:\Program Files (x86)\Example\app.exe";
        let mut rules = vec![
            rule(path, 1, 2, 2),
            rule(path, 1, 2, 2),
            rule(path, 1, 2, 4),
            rule(path, 1, 2, 4),
            rule(other, 1, 4, 2),
        ];
        let summary = summary_rules(&rules);
        let d = summary[&path.to_ascii_lowercase()];
        assert_eq!(d[0].label(true, private(), 0), DirectionLabel::Allowed);
        assert_eq!(d[1].label(true, private(), 1), DirectionLabel::Allowed);
        assert_eq!(d[0].label(false, private(), 0), DirectionLabel::Unknown);
        assert_eq!(d[0].label(true, None, 0), DirectionLabel::Unknown);
        let domain = Some(ProfilePolicy {
            active: 1,
            all_enabled: true,
            block_all_inbound: false,
            default_allow: [0, 1],
        });
        assert_eq!(d[0].label(true, domain, 0), DirectionLabel::WindowsDefault);
        rules.push(rule(path, 1, 4, 2));
        assert_eq!(
            summary_rules(&rules)[&path.to_ascii_lowercase()][0].label(true, private(), 0),
            DirectionLabel::Restricted
        );
    }
    #[test]
    fn owned_block_must_be_verified_and_restore_preserves_remaining_restrictions() {
        let path = r"C:\Example\app.exe";
        let mut owned = rule(path, 1, 4, 0);
        owned.group = "fluorite-managed-test".into();
        let ordinary = rule(path, 1, 2, 2);
        let foreign = rule(path, 1, 4, 4);
        let mut d = summary_rules(&[owned.clone(), ordinary.clone(), foreign.clone()])
            [&path.to_ascii_lowercase()][0];
        assert_eq!(d.label(true, private(), 0), DirectionLabel::Restricted);
        d.owned = true;
        assert_eq!(d.label(true, private(), 0), DirectionLabel::Blocked);
        let d = summary_rules(&[ordinary.clone(), foreign])[&path.to_ascii_lowercase()][0];
        assert_eq!(d.label(true, private(), 0), DirectionLabel::Restricted);
        let d = summary_rules(&[ordinary])[&path.to_ascii_lowercase()][0];
        assert_eq!(d.label(true, private(), 0), DirectionLabel::Allowed);
        assert_eq!(
            DirectionRules::default().label(true, private(), 0),
            DirectionLabel::WindowsDefault
        );
    }
    #[test]
    fn inconsistent_profiles_and_block_all_inbound_are_not_green() {
        let rules = DirectionRules {
            allow_profiles: 2,
            ..Default::default()
        };
        let multiple = Some(ProfilePolicy {
            active: 6,
            all_enabled: true,
            block_all_inbound: false,
            default_allow: [0, 6],
        });
        assert_eq!(
            rules.label(true, multiple, 0),
            DirectionLabel::ProfileLimited(2)
        );
        let block_all = Some(ProfilePolicy {
            block_all_inbound: true,
            ..private().unwrap()
        });
        assert_eq!(rules.label(true, block_all, 0), DirectionLabel::Conditional);
        let disabled = Some(ProfilePolicy {
            all_enabled: false,
            ..private().unwrap()
        });
        assert_eq!(rules.label(true, disabled, 0), DirectionLabel::Conditional);
    }

    #[test]
    fn profile_limits_and_custom_reasons_are_specific_without_inventing_ports() {
        let path = r"C:\Example\profile.exe";
        let current = Some(ProfilePolicy {
            active: 6,
            all_enabled: true,
            block_all_inbound: false,
            default_allow: [0, 6],
        });
        for (mask, caption) in [(2, "Private only"), (4, "Public only")] {
            let allow = summary_rules(&[rule(path, 1, 2, mask)])[&path.to_ascii_lowercase()][0];
            let label = allow.label(true, current, 0);
            assert_eq!(label, DirectionLabel::ProfileLimited(mask));
            assert_eq!(label.caption(), caption);
            assert_eq!(label.color(), AMBER);
            let reason = allow.reason(true, current, 0);
            assert!(reason.contains("Private + Public") && reason.contains("may further restrict"));
        }
        let inactive = summary_rules(&[rule(path, 1, 2, 1)])[&path.to_ascii_lowercase()][0];
        assert_eq!(
            inactive.label(true, current, 0),
            DirectionLabel::WindowsDefault
        );
        assert!(
            inactive
                .reason(true, current, 0)
                .contains("inactive Domain")
        );
        let deny = summary_rules(&[rule(path, 1, 2, 2), rule(path, 1, 4, 2)])
            [&path.to_ascii_lowercase()][0];
        assert_eq!(deny.label(true, current, 0), DirectionLabel::Restricted);
        assert!(
            deny.reason(true, current, 0)
                .contains("1 enabled deny and 1 enabled allow")
        );
        let mut package = rule(path, 1, 2, 2);
        package.package = "example".into();
        let conditional = summary_rules(&[package])[&path.to_ascii_lowercase()][0];
        assert_eq!(
            conditional.label(true, current, 0),
            DirectionLabel::Conditional
        );
        assert!(
            conditional
                .reason(true, current, 0)
                .contains("package-specific")
        );
    }

    #[test]
    fn pending_and_indeterminate_proofs_never_become_custom() {
        let path = r"C:\Example\candidate.exe";
        let mut row = rule(path, 1, 4, 0);
        row.id = "candidate".into();
        let owners = HashMap::new();
        let mut proofs: HashMap<String, TimedProof<model::FullBlockProof>> = HashMap::new();
        let label =
            |proofs: &HashMap<_, _>| {
                policy_summary(&[row.clone()], proofs, &owners)[&path.to_ascii_lowercase()][0]
                    .label(true, private(), 0)
            };
        assert_eq!(label(&proofs), DirectionLabel::Loading);
        for (value, expected) in [
            (
                model::FullBlockProof::Indeterminate,
                DirectionLabel::Unknown,
            ),
            (model::FullBlockProof::NotFull, DirectionLabel::Restricted),
            (model::FullBlockProof::Proven, DirectionLabel::Blocked),
        ] {
            proofs.insert(
                rule_key(&row),
                TimedProof {
                    value,
                    at: Instant::now(),
                },
            );
            assert_eq!(label(&proofs), expected);
        }
        proofs.get_mut(&rule_key(&row)).unwrap().at =
            Instant::now() - PROOF_VALID - Duration::from_secs(1);
        assert_eq!(label(&proofs), DirectionLabel::Unknown);
    }

    fn bulk_fixture(r: &model::RuleRow, proof: model::FullBlockProof) -> model::FullBlockResultRow {
        model::FullBlockResultRow {
            id: r.id.clone(),
            source: r.source.clone(),
            source_type: r.source_type,
            app: r.app.clone(),
            direction: r.direction,
            profiles: r.profiles,
            proof,
        }
    }

    fn cached_fixture(row: &model::RuleRow, age: Duration) -> model::CachedPolicySnapshot {
        model::CachedPolicySnapshot {
            generation: [7; 16],
            age,
            rows: vec![row.clone()],
            proofs: vec![bulk_fixture(row, model::FullBlockProof::Proven)],
            profile: model::CachedProfilePolicy {
                active: 2,
                all_enabled: true,
                block_all_inbound: false,
                default_allow: [0, 2],
            },
            owners: Vec::new(),
        }
    }
    #[test]
    fn cached_generation_hydrates_immediately_and_never_extends_expiry() {
        use model::CachedPolicyRead::*;
        let row = rule(r"C:\Example\cached.exe", 1, 4, 0);
        let now = Instant::now();
        let age = Duration::from_secs(20);
        let mut h = CachedHydrator::default();
        assert!(
            h.read(Pending, now, now).is_none(),
            "initial pending should show Loading"
        );
        let ready = h.read(Ready(cached_fixture(&row, age)), now, now).unwrap();
        let key = row.app.to_ascii_lowercase();
        assert!(ready.ok);
        assert_eq!(
            ready.summary[&key][0].label_at(true, ready.profile, 0, now),
            DirectionLabel::Blocked
        );
        let deadline = ready.valid_until;
        assert!(deadline < now + Duration::from_secs(25));
        let later = now + Duration::from_secs(5);
        assert!(
            h.read(
                Unchanged {
                    age: age + Duration::from_secs(5)
                },
                later,
                later
            )
            .is_none(),
            "unchanged needs no rehydrate"
        );
        assert!(h.ready.as_ref().unwrap().valid_until <= deadline);
        let expired = h
            .read(Unchanged { age: PROOF_VALID }, deadline, deadline)
            .unwrap();
        assert!(!expired.ok);
        // A broker dirty/new generation cannot retain the old verdict.
        let dirty = h.read(Pending, later, later).unwrap();
        assert!(!dirty.ok && h.generation.is_none() && h.ready.is_none());
        assert!(h.read(Pending, later, later).is_none());
    }
    #[test]
    fn cached_profile_identity_and_owned_marker_validation_are_conservative() {
        let mut row = rule(r"C:\Example\owned.exe", 1, 4, 0);
        row.group = "fluorite-managed-test".into();
        let now = Instant::now();
        let mut snapshot = cached_fixture(&row, Duration::ZERO);
        snapshot.owners.push(model::CachedOwnerProof {
            app: row.app.clone(),
            block: Some(model::DirectionalBlock {
                inbound: true,
                outbound: false,
            }),
        });
        let good = hydrate_cached(snapshot.clone(), now, now).unwrap();
        assert!(good.summary[&row.app.to_ascii_lowercase()][0].owned);
        let mut bad = snapshot.clone();
        bad.profile.active = 0;
        assert!(hydrate_cached(bad, now, now).is_none());
        let mut bad = snapshot.clone();
        bad.proofs[0].app = r"C:\Other\owned.exe".into();
        assert!(hydrate_cached(bad, now, now).is_none());
        let mut bad = snapshot.clone();
        bad.owners[0].app = r"C:\Other\owned.exe".into();
        assert!(hydrate_cached(bad, now, now).is_none());
        let mut missing = snapshot;
        missing.owners.clear();
        let missing = hydrate_cached(missing, now, now).unwrap();
        assert_eq!(
            missing.summary[&row.app.to_ascii_lowercase()][0].label_at(
                true,
                missing.profile,
                0,
                now
            ),
            DirectionLabel::Unknown
        );
        assert!(!old_broker(&std::io::Error::other("Timeout")));
        assert!(old_broker(&std::io::Error::new(
            std::io::ErrorKind::WouldBlock,
            "Unknown firewall request"
        )));
    }
    #[test]
    fn bulk_exact_snapshot_reconciles_780_rules_and_warms_hidden_candidates() {
        use model::FullBlockProof::*;
        let now = Instant::now();
        let mut rows: Vec<_> = (0..780)
            .map(|i| {
                let path = format!(r"C:\Example\app{i:04}.exe");
                let mut r = rule(
                    &path,
                    if i % 2 == 0 { 1 } else { 2 },
                    if i < 6 { 4 } else { 2 },
                    0,
                );
                r.id = format!("rule-{i}");
                r
            })
            .collect();
        rows[6].action = 4;
        rows[6].profiles = 2; // known extra scoped row
        let mut bulk = rows[..6]
            .iter()
            .enumerate()
            .map(|(i, r)| bulk_fixture(r, [Proven, NotFull, Indeterminate][i % 3]))
            .collect::<Vec<_>>();
        bulk.push(bulk_fixture(&rows[6], NotFull));
        bulk[0].app = bulk[0].app.to_ascii_uppercase();
        let signature = candidate_signature(&rows);
        let gate = BulkGate::default();
        assert!(
            !gate.can_attempt(false, &signature, now),
            "no native snapshot without visible due work"
        );
        let visible = vec![rows[0].app.clone()];
        let owners = HashMap::new();
        let proofs = HashMap::new();
        let pending = policy_summary_at(&rows, &proofs, &owners, now);
        assert_eq!(
            pending[&rows[0].app.to_ascii_lowercase()][0].label_at(true, private(), 0, now),
            DirectionLabel::Loading
        );
        assert_eq!(visible_priority(&rows, &visible, &proofs).len(), 1);
        assert!(gate.can_attempt(true, &signature, now));
        let proofs = reconcile_bulk(&rows, &bulk, now).expect("complete exact snapshot");
        assert_eq!(
            proofs.len(),
            6,
            "all six visible and hidden candidates warmed in one result"
        );
        let summary = policy_summary_at(&rows, &proofs, &owners, now);
        for (i, r) in rows[..6].iter().enumerate() {
            let d = summary[&r.app.to_ascii_lowercase()][(r.direction - 1) as usize];
            assert_eq!(
                d.label_at(true, private(), (r.direction - 1) as usize, now),
                [
                    DirectionLabel::Blocked,
                    DirectionLabel::Restricted,
                    DirectionLabel::Unknown
                ][i % 3]
            );
        }
        assert!(!proof_due(
            proofs.get(&rule_key(&rows[0])),
            now + Duration::from_secs(10),
            |v| *v == Indeterminate
        ));
        assert!(proof_due(
            proofs.get(&rule_key(&rows[0])),
            now + PROOF_REFRESH,
            |v| *v == Indeterminate
        ));
        let d = summary[&rows[0].app.to_ascii_lowercase()][0];
        assert_eq!(
            d.label_at(true, private(), 0, now + PROOF_VALID),
            DirectionLabel::Unknown
        );
        // Missing, altered source/type/direction, or duplicate result cannot
        // be mistaken for a true scope result, even if basename matches.
        let mut invalid = bulk.clone();
        invalid.remove(0);
        assert!(reconcile_bulk(&rows, &invalid, now).is_none());
        let mut invalid = bulk.clone();
        invalid[0].source_type ^= 1;
        assert!(reconcile_bulk(&rows, &invalid, now).is_none());
        let mut invalid = bulk.clone();
        invalid[0].direction = 2;
        assert!(reconcile_bulk(&rows, &invalid, now).is_none());
        let mut invalid = bulk.clone();
        invalid.push(invalid[0].clone());
        assert!(reconcile_bulk(&rows, &invalid, now).is_none());
        let mut over = bulk.clone();
        over.push(bulk_fixture(
            &rule(r"C:\Other\app0000.exe", 1, 4, 0),
            Proven,
        ));
        assert!(reconcile_bulk(&rows, &over, now).is_none());
        // A failed or incompatible snapshot cannot trigger a stream of
        // repeated native bulk reads. Exact visible fallback remains possible.
        let gate = BulkGate {
            retry_at: Some(now + BULK_BACKOFF),
            rejected_signature: None,
        };
        assert!(!gate.can_attempt(true, &signature, now + Duration::from_secs(8)));
        assert!(gate.can_attempt(true, &signature, now + BULK_BACKOFF));
        let gate = BulkGate {
            retry_at: None,
            rejected_signature: Some(signature.clone()),
        };
        assert!(!gate.can_attempt(true, &signature, now + Duration::from_secs(3600)));
        rows[0].enabled = 0;
        assert!(gate.can_attempt(true, &candidate_signature(&rows), now));
    }

    #[test]
    fn slow_bulk_preflight_preserves_hard_inventory_margin_and_proof_age() {
        let start = Instant::now();
        assert!(bulk_inventory_ready(start - Duration::from_secs(8), start));
        assert!(!bulk_inventory_ready(start - Duration::from_secs(9), start));
        assert!(!bulk_inventory_ready(start - INVENTORY_REFRESH, start));
        let row = rule(r"C:\Example\slow.exe", 1, 4, 0);
        let finished = start + BULK_JOB_MAX;
        let proofs = reconcile_bulk(
            std::slice::from_ref(&row),
            &[bulk_fixture(&row, model::FullBlockProof::Proven)],
            start,
        )
        .unwrap();
        let d = policy_summary_at(
            std::slice::from_ref(&row),
            &proofs,
            &HashMap::new(),
            finished,
        )[&row.app.to_ascii_lowercase()][0];
        assert_eq!(
            d.label_at(true, private(), 0, finished),
            DirectionLabel::Blocked
        );
        assert_eq!(
            d.label_at(true, private(), 0, start + PROOF_VALID),
            DirectionLabel::Unknown,
            "ten-second polling duration must not extend the hard scope validity"
        );
        assert!(proof_due(
            proofs.get(&rule_key(&row)),
            start + PROOF_REFRESH,
            |v| *v == model::FullBlockProof::Indeterminate
        ));
    }

    #[test]
    fn bulk_publish_rejects_snapshot_from_slow_previous_generation_or_action() {
        let ctx = egui::Context::default();
        let shared = Arc::new(Mutex::new(PolicySlot::default()));
        let row = rule(r"C:\Example\app.exe", 1, 4, 0);
        let now = Instant::now();
        let proofs = reconcile_bulk(
            std::slice::from_ref(&row),
            &[bulk_fixture(&row, model::FullBlockProof::Proven)],
            now,
        )
        .unwrap();
        let snapshot = PolicySnapshot {
            summary: policy_summary_at(std::slice::from_ref(&row), &proofs, &HashMap::new(), now),
            paths: HashMap::new(),
            profile: private(),
            fetched: now,
            valid_until: now + INVENTORY_VALID,
            ok: true,
        };
        assert!(publish_policy_snapshot(&shared, 0, snapshot.clone(), &ctx));
        {
            let mut slot = shared.lock().unwrap();
            slot.revision = 1;
            slot.snapshot = None;
            slot.blocked = true;
        }
        assert!(!policy_epoch_current(&shared, 0));
        assert!(!publish_policy_snapshot(&shared, 0, snapshot.clone(), &ctx));
        assert!(!publish_policy_snapshot(&shared, 1, snapshot.clone(), &ctx));
        assert!(shared.lock().unwrap().snapshot.is_none());
        {
            let mut slot = shared.lock().unwrap();
            slot.blocked = false;
            slot.revision = 2;
        }
        assert!(!publish_policy_snapshot(&shared, 1, snapshot.clone(), &ctx));
        assert!(publish_policy_snapshot(&shared, 2, snapshot, &ctx));
    }

    #[test]
    fn renew_before_expiry_preserves_badge_but_hard_deadline_is_enforced_without_worker() {
        use model::FullBlockProof::*;
        let path = r"C:\Example\steady.exe";
        let row = rule(path, 1, 4, 0);
        let key = rule_key(&row);
        let now = Instant::now();
        let at = now - PROOF_REFRESH;
        let mut proofs = HashMap::from([(key.clone(), TimedProof { value: Proven, at })]);
        let owners = HashMap::new();
        let make = |proofs: &HashMap<_, _>, time| {
            policy_summary_at(std::slice::from_ref(&row), proofs, &owners, time)
                [&path.to_ascii_lowercase()][0]
        };
        assert!(proof_due(proofs.get(&key), now, |v| *v == Indeterminate));
        let before = make(&proofs, now);
        assert_eq!(
            before.label_at(true, private(), 0, now),
            DirectionLabel::Blocked
        );
        // Even if the worker is busy/rechecking, the previous still-valid
        // summary may render immediately, but must expire by itself.
        let limit = at + PROOF_VALID;
        assert_eq!(
            before.label_at(true, private(), 0, limit - Duration::from_millis(1)),
            DirectionLabel::Blocked
        );
        assert_eq!(
            before.label_at(true, private(), 0, limit),
            DirectionLabel::Unknown
        );
        assert_eq!(
            make(&proofs, limit).label_at(true, private(), 0, limit),
            DirectionLabel::Unknown
        );
        // Simulate an unchanged proof arriving before the deadline.
        let renewed = now + Duration::from_secs(2);
        proofs.insert(
            key.clone(),
            TimedProof {
                value: Proven,
                at: renewed,
            },
        );
        let after = make(&proofs, renewed);
        assert_eq!(
            after.label_at(true, private(), 0, limit),
            DirectionLabel::Blocked
        );
        assert!(!proof_due(
            proofs.get(&key),
            renewed + Duration::from_secs(10),
            |v| *v == Indeterminate
        ));
        // A new ambiguous/missing/failed proof invalidates immediately.
        proofs.insert(
            key.clone(),
            TimedProof {
                value: Indeterminate,
                at: renewed,
            },
        );
        assert_eq!(
            make(&proofs, renewed).label_at(true, private(), 0, renewed),
            DirectionLabel::Unknown
        );
        assert!(!proof_due(
            proofs.get(&key),
            renewed + RETRY_PROOF - Duration::from_millis(1),
            |v| *v == Indeterminate
        ));
        assert!(proof_due(proofs.get(&key), renewed + RETRY_PROOF, |v| *v
            == Indeterminate));
        proofs.insert(
            key,
            TimedProof {
                value: NotFull,
                at: renewed,
            },
        );
        let scoped = make(&proofs, renewed);
        assert_eq!(
            scoped.label_at(true, private(), 0, renewed),
            DirectionLabel::Restricted
        );
        assert_eq!(
            scoped.label_at(true, private(), 0, renewed + PROOF_VALID),
            DirectionLabel::Unknown
        );
    }

    #[test]
    fn positive_scope_and_ownership_have_independent_absolute_expiry() {
        use model::FullBlockProof::Proven;
        let path = r"C:\Example\managed.exe";
        let mut row = rule(path, 1, 4, 0);
        row.group = "fluorite-managed-test".into();
        let now = Instant::now();
        let proofs = HashMap::from([(
            rule_key(&row),
            TimedProof {
                value: Proven,
                at: now,
            },
        )]);
        let owners = HashMap::from([(
            path.to_ascii_lowercase(),
            TimedProof {
                value: Some(model::DirectionalBlock {
                    inbound: false,
                    outbound: false,
                }),
                at: now - Duration::from_secs(40),
            },
        )]);
        let d = policy_summary_at(std::slice::from_ref(&row), &proofs, &owners, now)
            [&path.to_ascii_lowercase()][0];
        assert_eq!(d.label_at(true, private(), 0, now), DirectionLabel::Blocked);
        assert!(!d.owned);
        assert_eq!(
            d.label_at(true, private(), 0, now + Duration::from_secs(5)),
            DirectionLabel::Unknown,
            "expired ownership verification cannot authorize an action on a marker"
        );
    }

    #[test]
    fn policy_proofs_prioritize_unseen_then_oldest_visible_and_drop_changed_rules() {
        let app = r"C:\Example\visible.exe";
        let other = r"C:\Example\hidden.exe";
        let mut rows = vec![rule(app, 1, 4, 0), rule(other, 1, 4, 0), rule(app, 2, 4, 0)];
        for (i, row) in rows.iter_mut().enumerate() {
            row.id = i.to_string();
        }
        let mut proofs = HashMap::new();
        let wanted = vec![app.to_owned()];
        assert!(visible_priority(&rows, &[], &proofs).is_empty());
        assert_eq!(visible_priority(&rows, &wanted, &proofs).len(), 2);
        proofs.insert(
            rule_key(&rows[0]),
            TimedProof {
                value: model::FullBlockProof::Proven,
                at: Instant::now() - Duration::from_secs(20),
            },
        );
        assert_eq!(visible_priority(&rows, &wanted, &proofs)[0].id, "2");
        proofs.insert(
            rule_key(&rows[2]),
            TimedProof {
                value: model::FullBlockProof::Proven,
                at: Instant::now(),
            },
        );
        assert_eq!(visible_priority(&rows, &wanted, &proofs)[0].id, "0");
        rows[0].enabled = 0;
        retain_current_proofs(&rows, &mut proofs);
        assert_eq!(proofs.len(), 1);
        assert_eq!(visible_priority(&rows, &wanted, &proofs)[0].id, "2");
    }

    #[test]
    fn blocked_application_stays_listed_without_recent_traffic() {
        let path = r"C:\Example\app.exe";
        let rules = vec![
            rule(path, 1, 4, 0),
            rule(path, 2, 4, 0),
            rule(r"C:\Other\other.exe", 1, 2, 2),
        ];
        let paths = exact_rule_paths(&rules);
        let summary = summary_rules(&rules);
        let mut apps = Vec::new();
        add_rule_only_apps(&mut apps, &paths, &summary, None, 40);
        assert_eq!(apps.len(), 2);
        assert!(apps.iter().all(|a| !a.traffic_listed));
        let app = apps.iter().find(|a| a.path == path).unwrap();
        assert_eq!(app.activity, RecentActivity::Unknown);
        assert!(matches_search(app, "app.exe"));
        add_rule_only_apps(&mut apps, &paths, &summary, None, 40);
        assert_eq!(apps.len(), 2);
    }

    // Exercise the actual menu with pointer events, not just the mapping.
    #[test]
    fn inline_dropdown_selects_exact_direction_without_modal() {
        use egui::{Event, Modifiers, PointerButton, Pos2, RawInput, Rect};
        fn text_pos(shapes: &[egui::epaint::ClippedShape], text: &str) -> Option<Pos2> {
            fn find(shape: &egui::Shape, text: &str) -> Option<Pos2> {
                match shape {
                    egui::Shape::Text(t) if t.galley.text().starts_with(text) => {
                        Some(t.pos + t.galley.rect.center().to_vec2())
                    }
                    egui::Shape::Vec(v) => v.iter().find_map(|s| find(s, text)),
                    _ => None,
                }
            }
            shapes.iter().find_map(|s| find(&s.shape, text))
        }
        fn frame(
            ctx: &egui::Context,
            index: usize,
            label: DirectionLabel,
            owned: bool,
            events: Vec<Event>,
        ) -> (egui::FullOutput, Option<DirectionChoice>) {
            let mut choice = None;
            let output = ctx.run_ui(
                RawInput {
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(600., 400.))),
                    events,
                    ..Default::default()
                },
                |ui| {
                    choice =
                        direction_menu(ui, index, label, owned, true, true, label.explanation());
                },
            );
            (output, choice)
        }
        for (index, label, owned, menu, expected) in [
            (
                0,
                DirectionLabel::Allowed,
                false,
                "Block",
                Some(AppAction::Direction(
                    model::DirectionalOperation::BlockInbound,
                )),
            ),
            (
                1,
                DirectionLabel::Allowed,
                false,
                "Block",
                Some(AppAction::Direction(
                    model::DirectionalOperation::BlockOutbound,
                )),
            ),
            (
                0,
                DirectionLabel::Blocked,
                true,
                "Allow (restore permissions)",
                Some(AppAction::Direction(
                    model::DirectionalOperation::UnblockInbound,
                )),
            ),
            (
                1,
                DirectionLabel::Blocked,
                true,
                "Allow (restore permissions)",
                Some(AppAction::Direction(
                    model::DirectionalOperation::UnblockOutbound,
                )),
            ),
            (
                0,
                DirectionLabel::Allowed,
                false,
                BLOCK_BOTH_LABEL,
                Some(AppAction::BlockBoth),
            ),
            (
                1,
                DirectionLabel::Allowed,
                false,
                BLOCK_BOTH_LABEL,
                Some(AppAction::BlockBoth),
            ),
            (
                0,
                DirectionLabel::Blocked,
                false,
                "Allow (review existing block)",
                None,
            ),
            (
                1,
                DirectionLabel::Blocked,
                false,
                "Allow (review existing block)",
                None,
            ),
        ] {
            let ctx = egui::Context::default();
            let click = |pos| {
                vec![
                    Event::PointerMoved(pos),
                    Event::PointerButton {
                        pos,
                        button: PointerButton::Primary,
                        pressed: true,
                        modifiers: Modifiers::NONE,
                    },
                    Event::PointerButton {
                        pos,
                        button: PointerButton::Primary,
                        pressed: false,
                        modifiers: Modifiers::NONE,
                    },
                ]
            };
            let (out, _) = frame(&ctx, index, label, owned, vec![]);
            let trigger = text_pos(&out.shapes, label.caption()).expect("visible menu trigger");
            out.drop_without_applying_deltas();
            let (out, choice) = frame(&ctx, index, label, owned, click(trigger));
            assert!(choice.is_none());
            out.drop_without_applying_deltas();
            let (out, _) = frame(&ctx, index, label, owned, vec![]);
            let item = text_pos(&out.shapes, menu).expect("visible menu choice");
            out.drop_without_applying_deltas();
            let (out, choice) = frame(&ctx, index, label, owned, click(item));
            match expected {
                Some(expected) => {
                    assert!(matches!(choice,Some(DirectionChoice::Operation(op)) if op==expected))
                }
                None => assert!(matches!(choice, Some(DirectionChoice::Advanced))),
            }
            out.drop_without_applying_deltas();
        }
    }

    #[test]
    fn paired_block_uses_one_existing_operation_and_requires_confirmed_readback() {
        use model::ManagedBlock::*;
        let exact = r"C:\Example\same.exe";
        for (status, success) in [(Blocked, true), (Partial, false), (None, false)] {
            let mut count = 0;
            let result = execute_app_action(
                exact,
                AppAction::BlockBoth,
                |_, _| panic!("sequential directional operation must never be invoked"),
                |path, op| {
                    count += 1;
                    assert_eq!(path, exact);
                    assert!(matches!(op, model::AppBlockOperation::Block));
                    Ok(status)
                },
            );
            assert_eq!(count, 1);
            assert_eq!(result.is_ok(), success);
        }
        let err = execute_app_action(
            exact,
            AppAction::BlockBoth,
            |_, _| panic!("not directional"),
            |_, _| Err(std::io::Error::other("injected paired failure")),
        )
        .unwrap_err();
        assert_eq!(err.to_string(), "injected paired failure");
        assert!(can_block_both(
            true,
            [DirectionLabel::Allowed, DirectionLabel::Restricted]
        ));
        assert!(can_block_both(
            true,
            [DirectionLabel::Blocked, DirectionLabel::Allowed]
        ));
        for labels in [
            [DirectionLabel::Allowed, DirectionLabel::Unknown],
            [DirectionLabel::Loading, DirectionLabel::Allowed],
            [DirectionLabel::Blocked, DirectionLabel::Blocked],
        ] {
            assert!(!can_block_both(true, labels));
        }
        assert!(!can_block_both(false, [DirectionLabel::Allowed; 2]));
    }

    #[test]
    fn verified_foreign_full_block_is_red_without_claiming_ownership() {
        let p = r"C:\Example\unowned.exe";
        let other = r"C:\Example\other.exe";
        let mut rows = vec![
            rule(p, 1, 4, 0),
            rule(p, 2, 4, 0),
            rule(other, 1, 4, 0),
            rule(p, 1, 4, 2),
        ];
        for (i, r) in rows.iter_mut().enumerate() {
            r.id = format!("rule{i}");
        }
        let mut proofs: HashMap<String, TimedProof<model::FullBlockProof>> = HashMap::new();
        let owners = HashMap::new();
        let summaries = policy_summary(&rows, &proofs, &owners);
        assert_eq!(
            summaries[&p.to_ascii_lowercase()][0].label(true, private(), 0),
            DirectionLabel::Loading
        );
        for row in &rows[..2] {
            proofs.insert(
                rule_key(row),
                TimedProof {
                    value: model::FullBlockProof::Proven,
                    at: Instant::now(),
                },
            );
        }
        proofs.insert(
            rule_key(&rows[2]),
            TimedProof {
                value: model::FullBlockProof::Indeterminate,
                at: Instant::now(),
            },
        );
        let summaries = policy_summary(&rows, &proofs, &owners);
        let d = summaries[&p.to_ascii_lowercase()];
        assert_eq!(d[0].label(true, private(), 0), DirectionLabel::Blocked);
        assert_eq!(d[1].label(true, private(), 1), DirectionLabel::Blocked);
        assert!(!d[0].owned && !d[1].owned);
        assert_eq!(
            aggregate_status(
                d[0].label(true, private(), 0),
                d[1].label(true, private(), 1)
            )
            .0,
            "Blocked"
        );
        assert_eq!(
            summaries[&other.to_ascii_lowercase()][0].label(true, private(), 0),
            DirectionLabel::Unknown
        );
        assert_eq!(
            d[0].label(
                true,
                Some(ProfilePolicy {
                    all_enabled: false,
                    ..private().unwrap()
                }),
                0
            ),
            DirectionLabel::Conditional
        );
        // A new inventory snapshot cannot inherit an earlier proof.
        let refreshed = summary_rules(&rows);
        assert_eq!(
            refreshed[&p.to_ascii_lowercase()][0].label(true, private(), 0),
            DirectionLabel::Restricted
        );
    }
    #[test]
    #[ignore = "read-only Windows profile inspection"]
    fn live_profile_read_is_available() {
        let p = profile_policy().expect("read active Windows profile");
        assert!((1..=7).contains(&p.active));
        println!("{p:?}");
        if let Ok(path) = std::env::var("FLUORITE_READ_ONLY_TEST_APP") {
            let rows =
                model::firewall_rules(model::PolicyStore::Effective).expect("read effective rules");
            let summary = summary_rules(&rows);
            let d = summary
                .get(&path.to_ascii_lowercase())
                .copied()
                .expect("exact app rules");
            println!(
                "Selected application inbound={:?}, outbound={:?}",
                d[0].label(true, Some(p), 0),
                d[1].label(true, Some(p), 1)
            );
            assert_eq!(d[0].label(true, Some(p), 0), DirectionLabel::Allowed);
            assert_eq!(d[1].label(true, Some(p), 1), DirectionLabel::Allowed);
        }
    }
}

#[cfg(test)]
#[test]
fn quick_mode_requests_exact_old_app_without_history_and_demo_renders_status() {
    let ctx = egui::Context::default();
    let mut view = ProtectView::new(ctx.clone(), true);
    let old = String::from(r"C:\Old\app.exe");
    let same = String::from(r"C:\Other\app.exe");
    let paths = vec![old.clone(), same.clone(), old.clone(), "bad".into()];
    let output = ctx.run_ui(egui::RawInput::default(), |ui| {
        view.quick_poll(ui, &paths);
        assert!(view.quick_status(&old).1);
        assert!(matches!(view.quick_control(ui, &old), Navigation::None));
        assert!(matches!(
            view.direction_controls(ui, &same),
            Navigation::None
        ));
    });
    assert_eq!(view.quick_visible.len(), 2);
    assert!(output.shapes.iter().any(|shape| match &shape.shape {
        egui::Shape::Text(t) => t.galley.text().contains("Inbound"),
        _ => false,
    }));
    output.drop_without_applying_deltas();

    // Fake channel: test actual UI request without invoking the OS broker.
    let (tx, rx) = mpsc::sync_channel(1);
    let (_reply_tx, reply_rx) = mpsc::sync_channel(1);
    view.demo = false;
    view.tx = Some(tx);
    view.rx = Some(reply_rx);
    view.quick_next = Instant::now();
    let output = ctx.run_ui(egui::RawInput::default(), |ui| view.quick_poll(ui, &paths));
    output.drop_without_applying_deltas();
    let req = rx.try_recv().unwrap();
    assert_eq!(req.mode, RequestMode::Quick);
    assert!(req.action.is_none());
    assert_eq!(req.visible.unwrap(), [old.clone(), same.clone()]);
    let mut called = false;
    let rules = quick_rules(&paths, None, |_| {
        called = true;
        None
    });
    assert!(!called);
    assert_eq!(rules.len(), 2);
    assert!(rules.contains_key(&old) && rules.contains_key(&same));
}

#[cfg(test)]
#[test]
fn overview_quick_popup_submits_exact_direction() {
    use egui::{Event, Modifiers, PointerButton, Pos2, RawInput, Rect};
    use model::DirectionalOperation as Op;
    fn find(shape: &egui::Shape, text: &str) -> Option<Pos2> {
        match shape {
            egui::Shape::Text(t) if t.galley.text() == text => {
                Some(t.pos + t.galley.rect.center().to_vec2())
            }
            egui::Shape::Vec(v) => v.iter().find_map(|s| find(s, text)),
            _ => None,
        }
    }
    let path = String::from(r"C:\Test\same.exe");
    let other = String::from(r"C:\Other\same.exe");
    for (index, owned, external, action, expected) in [
        (
            0,
            false,
            false,
            "Block Inbound",
            Some(AppAction::Direction(Op::BlockInbound)),
        ),
        (
            1,
            false,
            false,
            "Block Outbound",
            Some(AppAction::Direction(Op::BlockOutbound)),
        ),
        (
            0,
            true,
            false,
            "Allow Inbound (restore permissions)",
            Some(AppAction::Direction(Op::UnblockInbound)),
        ),
        (
            1,
            true,
            false,
            "Allow Outbound (restore permissions)",
            Some(AppAction::Direction(Op::UnblockOutbound)),
        ),
        (
            0,
            false,
            false,
            BLOCK_BOTH_LABEL,
            Some(AppAction::BlockBoth),
        ),
        (
            0,
            false,
            true,
            "Allow Inbound (review existing block)",
            None,
        ),
        (
            1,
            false,
            true,
            "Allow Outbound (review existing block)",
            None,
        ),
    ] {
        let ctx = egui::Context::default();
        let mut view = ProtectView::new(ctx.clone(), true);
        let (tx, rx) = mpsc::sync_channel(1);
        view.demo = false;
        view.tx = Some(tx);
        view.quick_visible = vec![path.clone(), other.clone()];
        let mut rules = [DirectionRules::default(); 2];
        rules[index].owned = owned;
        rules[index].owned_candidate = owned;
        rules[index].external_full = external;
        view.quick = Some(QuickResponse {
            rules: [
                (path.clone(), rules),
                (other.clone(), [DirectionRules::default(); 2]),
            ]
            .into_iter()
            .collect(),
            policy_ok: true,
            profile: Some(ProfilePolicy {
                active: 2,
                all_enabled: true,
                block_all_inbound: false,
                default_allow: [2, 2],
            }),
            fetched: Instant::now(),
        });
        if expected == Some(AppAction::BlockBoth) {
            let snapshot = model::CachedPolicySnapshot {
                generation: [8; 16],
                age: Duration::from_secs(3),
                rows: Vec::new(),
                proofs: Vec::new(),
                owners: Vec::new(),
                profile: model::CachedProfilePolicy {
                    active: 2,
                    all_enabled: true,
                    block_all_inbound: false,
                    default_allow: [2, 2],
                },
            };
            let now = Instant::now();
            let hydrated = hydrate_cached(snapshot, now, now).unwrap();
            let shared = Arc::new(Mutex::new(PolicySlot::default()));
            shared.lock().unwrap().snapshot = Some(Arc::new(hydrated));
            view.policy = Some(shared);
            view.update_policy(RequestMode::Quick);
        }
        let click = |pos| {
            vec![
                Event::PointerMoved(pos),
                Event::PointerButton {
                    pos,
                    button: PointerButton::Primary,
                    pressed: true,
                    modifiers: Modifiers::NONE,
                },
                Event::PointerButton {
                    pos,
                    button: PointerButton::Primary,
                    pressed: false,
                    modifiers: Modifiers::NONE,
                },
            ]
        };
        let mut frame = |events| {
            let mut nav = Navigation::None;
            let output = ctx.run_ui(
                RawInput {
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(600., 400.))),
                    events,
                    ..Default::default()
                },
                |ui| {
                    nav = view.quick_control(ui, &path);
                },
            );
            (output, nav)
        };
        let (out, _) = frame(vec![]);
        let caption = if owned || external {
            "Restricted"
        } else {
            "Allowed"
        };
        let trigger = out
            .shapes
            .iter()
            .find_map(|s| find(&s.shape, caption))
            .expect("aggregate status trigger");
        out.drop_without_applying_deltas();
        frame(click(trigger)).0.drop_without_applying_deltas();
        let (out, _) = frame(vec![]);
        let item = out
            .shapes
            .iter()
            .find_map(|s| find(&s.shape, action))
            .expect("explicit direction action");
        out.drop_without_applying_deltas();
        let (out, nav) = frame(click(item));
        out.drop_without_applying_deltas();
        if let Some(expected) = expected {
            assert!(matches!(nav, Navigation::None));
            let req = rx.try_recv().expect("explicit click submits one action");
            assert_eq!(req.mode, RequestMode::Quick);
            assert_eq!(req.action, Some((path.clone(), expected)));
        } else {
            assert!(matches!(nav,Navigation::Rules(Some(p)) if p==path));
        }
        assert!(rx.try_recv().is_err());
    }
}

#[cfg(test)]
#[test]
fn firewall_catalog_renders_while_native_inventory_is_stalled() {
    fn has(shape: &egui::Shape, value: &str) -> bool {
        match shape {
            egui::Shape::Text(t) => t.galley.text().contains(value),
            egui::Shape::Vec(v) => v.iter().any(|s| has(s, value)),
            _ => false,
        }
    }
    let ctx = egui::Context::default();
    let mut view = ProtectView::new(ctx.clone(), true);
    let shared = Arc::new(Mutex::new(PolicySlot::default()));
    view.policy = Some(shared.clone());
    view.demo = false;
    let app_name = view.data.as_ref().unwrap().apps[0].meta.title.clone();
    // No OS worker or real IPC. Traffic result exists, policy lane has not answered.
    let out = ctx.run_ui(
        egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                Vec2::new(1320., 900.),
            )),
            ..Default::default()
        },
        |ui| {
            view.ui(ui);
        },
    );
    assert!(out.shapes.iter().any(|s| has(&s.shape, &app_name)));
    assert!(out.shapes.iter().any(|s| has(&s.shape, "Loading")));
    assert!(!view.data.as_ref().unwrap().policy_ok);
    assert!(!view.visible.is_empty());
    let before = view.visible.clone();
    out.drop_without_applying_deltas();
    shared.lock().unwrap().snapshot = Some(Arc::new(PolicySnapshot {
        summary: HashMap::new(),
        paths: HashMap::new(),
        fetched: Instant::now(),
        valid_until: Instant::now() + INVENTORY_VALID,
        ok: true,
        profile: Some(ProfilePolicy {
            active: 2,
            all_enabled: true,
            block_all_inbound: false,
            default_allow: [2, 2],
        }),
    }));
    let out = ctx.run_ui(egui::RawInput::default(), |ui| {
        view.ui(ui);
    });
    assert!(out.shapes.iter().any(|s| has(&s.shape, "Allowed")));
    assert!(view.data.as_ref().unwrap().policy_ok);
    assert_eq!(
        view.visible, before,
        "policy loading must not change application viewport"
    );
    out.drop_without_applying_deltas();
    // The last inventory is still current during the refresh interval,
    // but a stalled read must yield Unknown at the absolute hard deadline.
    {
        let mut slot = shared.lock().unwrap();
        let snapshot = Arc::make_mut(slot.snapshot.as_mut().unwrap());
        snapshot.fetched = Instant::now() - INVENTORY_REFRESH;
        snapshot.valid_until = snapshot.fetched + INVENTORY_VALID;
    }
    let output = ctx.run_ui(egui::RawInput::default(), |ui| {
        view.ui(ui);
    });
    assert!(view.data.as_ref().unwrap().policy_ok);
    output.drop_without_applying_deltas();
    {
        let mut slot = shared.lock().unwrap();
        let snapshot = Arc::make_mut(slot.snapshot.as_mut().unwrap());
        snapshot.fetched = Instant::now() - INVENTORY_VALID;
        snapshot.valid_until = snapshot.fetched + INVENTORY_VALID;
    }
    let output = ctx.run_ui(egui::RawInput::default(), |ui| {
        view.ui(ui);
    });
    assert!(!view.data.as_ref().unwrap().policy_ok);
    assert!(view.data.as_ref().unwrap().apps.iter().all(|app| {
        app.rules
            .iter()
            .all(|r| r.label(false, None, 0) == DirectionLabel::Unknown)
    }));
    assert!(output.shapes.iter().any(|s| has(&s.shape, "Unknown")));
    output.drop_without_applying_deltas();
    view.refresh_policy();
    assert!(
        shared.lock().unwrap().snapshot.is_none(),
        "explicit external edit/review refresh invalidates the previous proof snapshot"
    );
}

#[cfg(test)]
#[test]
fn firewall_range_changes_totals_but_keeps_live_activity() {
    let ctx = egui::Context::default();
    let mut view = ProtectView::new(ctx, true);
    let before = view.data.as_ref().unwrap().apps[0].row.traffic;
    let activity = view.data.as_ref().unwrap().apps[0].activity;
    view.set_window(Range::Day, TrafficScope::Network);
    let expected = demo_snapshot(Range::Day, &AppSelector::All).apps.rows;
    let apps = &view.data.as_ref().unwrap().apps;
    assert_ne!(apps[0].row.traffic, before);
    for app in apps {
        assert_eq!(
            app.row.traffic,
            expected
                .iter()
                .find(|r| r.key == app.row.key)
                .unwrap()
                .traffic
        );
        assert_eq!(app.activity, activity);
    }
    assert_eq!(view.range, Range::Day);
    view.set_window(Range::Live, TrafficScope::Network);
    assert_eq!(view.data.as_ref().unwrap().apps[0].row.traffic, before);
}

#[cfg(test)]
#[test]
fn firewall_discards_old_window_reply_after_range_change() {
    let ctx = egui::Context::default();
    let mut view = ProtectView::new(ctx, true);
    view.demo = false;
    let (tx, rx) = mpsc::sync_channel(1);
    view.rx = Some(rx);
    view.waiting = true;
    view.set_window(Range::Day, TrafficScope::Network);
    tx.send(WorkerReply {
        mode: RequestMode::Catalog,
        range: Range::Live,
        scope: TrafficScope::Network,
        data: Ok(ReplyData::Catalog(Response {
            apps: Vec::new(),
            policy_ok: false,
            profile: None,
        })),
        action_completed: false,
        action_error: None,
    })
    .unwrap();
    view.poll_replies();
    assert!(view.data.is_none());
    assert!(!view.waiting);
    assert!(view.next <= Instant::now());
}

#[cfg(test)]
#[test]
fn firewall_spark_cache_only_includes_recent_activity_not_historical_totals() {
    let ctx = egui::Context::default();
    let mut view = ProtectView::new(ctx.clone(), true);
    let apps = &mut view.data.as_mut().unwrap().apps;
    apps[0].activity = RecentActivity::Observed;
    apps[1].activity = RecentActivity::NoneAttributed;
    apps[2].activity = RecentActivity::Unknown;
    let keys: Vec<_> = apps.iter().take(3).map(|a| a.row.key.clone()).collect();
    assert!(apps[1].row.traffic != [0; 3]);
    ctx.run_ui(egui::RawInput::default(), |ui| {
        view.ui(ui);
    })
    .drop_without_applying_deltas();
    let cache = view.sparks.as_ref().unwrap();
    assert!(cache.contains(&keys[0]));
    assert!(!cache.contains(&keys[1]));
    assert!(!cache.contains(&keys[2]));
    view.data.as_mut().unwrap().apps[0].activity = RecentActivity::NoneAttributed;
    view.data.as_mut().unwrap().apps[1].activity = RecentActivity::Observed;
    ctx.run_ui(egui::RawInput::default(), |ui| {
        view.ui(ui);
    })
    .drop_without_applying_deltas();
    let cache = view.sparks.as_ref().unwrap();
    assert!(!cache.contains(&keys[0]));
    assert!(cache.contains(&keys[1]));
}

#[cfg(test)]
#[test]
fn firewall_scroll_stays_anchored_when_rule_only_rows_disappear() {
    let ctx = egui::Context::default();
    let mut view = ProtectView::new(ctx.clone(), true);
    view.data.as_mut().unwrap().apps = (0..120)
        .map(|n| {
            let path = format!(r"C:\Example\app{n:03}.exe");
            App {
                row: AppRow {
                    key: format!("app:{path}"),
                    traffic: [0; 3],
                },
                meta: Meta {
                    title: format!("Application {n:03}"),
                    ..Default::default()
                },
                path,
                activity: RecentActivity::NoneAttributed,
                rules: [DirectionRules::default(); 2],
                traffic_listed: false,
            }
        })
        .collect();
    let frame = |view: &mut ProtectView, events| {
        ctx.run_ui(
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    Vec2::new(850., 640.),
                )),
                events,
                ..Default::default()
            },
            |ui| {
                view.ui(ui);
            },
        )
        .drop_without_applying_deltas();
    };
    frame(&mut view, vec![]);
    for _ in 0..9 {
        frame(
            &mut view,
            vec![
                egui::Event::PointerMoved(egui::pos2(400., 420.)),
                egui::Event::MouseWheel {
                    unit: egui::MouseWheelUnit::Point,
                    phase: egui::TouchPhase::Move,
                    source: egui::MouseWheelSource::Unknown,
                    delta: egui::vec2(0., -160.),
                    modifiers: egui::Modifiers::NONE,
                },
            ],
        );
    }
    frame(&mut view, vec![]);
    let anchor = view.scroll_anchor.as_ref().unwrap();
    assert!(anchor.offset > 200. && anchor.nearby.len() > 2);
    let removed = anchor.nearby[0].clone();
    let survivor = anchor.nearby[1].clone();
    let removed_index = view
        .data
        .as_ref()
        .unwrap()
        .apps
        .iter()
        .position(|a| a.path == removed)
        .unwrap();
    // Delete the top row plus several rows preceding it, as happens when
    // rule-only inventory is updated after a removal.
    let apps = &mut view.data.as_mut().unwrap().apps;
    apps.retain(|a| a.path != removed);
    apps.drain(0..removed_index.min(8));
    frame(&mut view, vec![]);
    let next = view.scroll_anchor.as_ref().unwrap();
    assert!(next.offset > 0.);
    assert!(
        view.visible.iter().take(4).any(|p| p == &survivor),
        "expected near {survivor}, got {:?}",
        view.visible
    );
    // Returning to a different search is intentional; it should not inherit
    // the old scroll anchor.
    view.search = "Application 119".into();
    frame(&mut view, vec![]);
    assert_eq!(view.visible, [r"C:\Example\app119.exe"]);
}

#[cfg(test)]
#[test]
#[ignore = "read-only aggregate metadata benchmark on explicitly supplied local paths"]
fn firewall_metadata_warm_cost() {
    let source = std::env::var("FLUORITE_META_BENCH_PATHS").expect("supply local paths");
    let paths: Vec<_> = source.lines().collect();
    assert!(paths.len() <= 1024);
    let start = Instant::now();
    let result: Vec<_> = paths.iter().map(|p| metadata(p)).collect();
    let bytes = result
        .iter()
        .map(|m| {
            m.title.len()
                + m.version.len()
                + m.company.len()
                + m.icon.as_ref().map_or(0, |i| i.pixels().len() * 4)
        })
        .sum::<usize>();
    println!(
        "Metadata paths={}, available_icons={}, payload_bytes={}, total_ms={}",
        result.len(),
        result.iter().filter(|m| m.icon.is_some()).count(),
        bytes,
        start.elapsed().as_millis()
    );
}

#[cfg(test)]
fn test_catalog_apps(count: usize) -> Vec<App> {
    (0..count)
        .map(|n| {
            let path = format!(r"C:\Example\app{n:03}.exe");
            App {
                row: AppRow {
                    key: format!("app:{path}"),
                    traffic: [n as u64, 0, 1],
                },
                meta: Meta {
                    title: name(&path),
                    ..Default::default()
                },
                path,
                activity: RecentActivity::Observed,
                rules: [DirectionRules::default(); 2],
                traffic_listed: true,
            }
        })
        .collect()
}

#[cfg(test)]
#[test]
fn firewall_warms_metadata_beyond_viewport_and_keeps_it_through_scroll() {
    let mut apps = test_catalog_apps(240);
    let mut cache = HashMap::new();
    let mut loads = 0;
    warm_catalog_metadata(&mut cache, &mut apps, |p| {
        loads += 1;
        Meta {
            title: format!("Friendly {}", name(p)),
            version: "1.0".into(),
            ..Default::default()
        }
    });
    assert_eq!(loads, 240);
    assert!(
        apps.iter()
            .all(|a| a.meta.title.starts_with("Friendly") && a.meta.version == "1.0")
    );
    apps.reverse();
    warm_catalog_metadata(&mut cache, &mut apps, |_| {
        panic!("scroll should not reload existing metadata")
    });
    assert_eq!(cache.len(), 240);
    // Capacity pressure may evict a departed identity, never another
    // still-catalogued application simply for scrolling out of sight.
    let mut apps = test_catalog_apps(META_LIMIT);
    warm_catalog_metadata(&mut cache, &mut apps, |p| Meta {
        title: name(p),
        ..Default::default()
    });
    assert_eq!(cache.len(), META_LIMIT);
    apps.reverse();
    warm_catalog_metadata(&mut cache, &mut apps, |_| {
        panic!("full catalog should remain warm")
    });
    assert_eq!(cache.len(), META_LIMIT);
}
#[cfg(test)]
#[test]
fn firewall_keeps_live_rank_during_scroll_and_until_next_sample() {
    let mut apps = test_catalog_apps(3);
    let query = ScrollQuery {
        sort: AppSort::Total,
        activity: None,
        range: Range::Live,
        scope: TrafficScope::Network,
        search: String::new(),
    };
    let mut order = StableRowOrder::default();
    let mut rows: Vec<_> = apps.iter().collect();
    order.apply(&mut rows, &query, 1, false, true, None);
    let first = rows[0].path.clone();
    assert!(first.ends_with("app002.exe"));
    drop(rows);
    apps[0].row.traffic[0] = 1000;
    let mut rows: Vec<_> = apps.iter().collect();
    order.apply(&mut rows, &query, 2, true, true, None);
    assert_eq!(rows[0].path, first);
    assert_eq!(
        rows.iter()
            .find(|a| a.path.ends_with("app000.exe"))
            .unwrap()
            .row
            .traffic[0],
        1000
    );
    order.apply(&mut rows, &query, 2, false, true, None);
    assert_eq!(
        rows[0].path, first,
        "no queued resort immediately after scrolling"
    );
    order.apply(&mut rows, &query, 3, false, true, None);
    assert!(
        rows[0].path.ends_with("app000.exe"),
        "next normal sample updates rank"
    );
}
#[cfg(test)]
#[test]
fn firewall_identical_rule_generation_does_not_reload_catalog() {
    let ctx = egui::Context::default();
    let mut view = ProtectView::new(ctx, true);
    let shared = Arc::new(Mutex::new(PolicySlot::default()));
    let make = |paths: HashMap<String, String>| {
        Arc::new(PolicySnapshot {
            summary: HashMap::new(),
            paths,
            profile: None,
            fetched: Instant::now(),
            valid_until: Instant::now() + PROOF_VALID,
            ok: true,
        })
    };
    let path = String::from(r"C:\Example\app.exe");
    let paths = HashMap::from([(path.to_ascii_lowercase(), path.clone())]);
    shared.lock().unwrap().snapshot = Some(make(paths.clone()));
    view.policy = Some(shared.clone());
    view.update_policy(RequestMode::Catalog);
    let future = Instant::now() + Duration::from_secs(10);
    view.next = future;
    shared.lock().unwrap().snapshot = Some(make(paths.clone()));
    view.update_policy(RequestMode::Catalog);
    assert_eq!(view.next, future);
    shared.lock().unwrap().snapshot = Some(make(HashMap::new()));
    view.update_policy(RequestMode::Catalog);
    assert!(view.next < future, "membership change must refresh");
}
