use super::*;
use std::collections::HashMap;
use std::os::windows::fs::MetadataExt;
use std::path::{Component, Path};
use windows_sys::Win32::{
    Graphics::Gdi::*,
    Storage::FileSystem::*,
    UI::{
        Shell::ExtractIconExW,
        WindowsAndMessaging::{DI_NORMAL, DestroyIcon, DrawIconEx},
    },
};

const INITIAL_ROWS: usize = 12;
const VISIBLE_LIMIT: usize = 24;
const META_LIMIT: usize = 192;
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
struct Request {
    visible: Option<Vec<String>>,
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
        (Some(Self::Observed), "Traffic in 40s"),
        (Some(Self::NoneAttributed), "No traffic attributed in 40s"),
        (Some(Self::Unknown), "Unknown activity"),
    ];
    fn label(self) -> &'static str {
        match self {
            Self::Observed => "Traffic in last 40s",
            Self::NoneAttributed => "No traffic attributed in 40s",
            Self::Unknown => "Recent activity unknown",
        }
    }
}
fn classify_recent(recent: Option<&Apps>, key: &str) -> RecentActivity {
    let Some(recent) = recent else {
        return RecentActivity::Unknown;
    };
    let row = recent.rows.iter().find(|r| r.key == key);
    if row.is_some_and(|r| r.traffic != [0; 3]) {
        RecentActivity::Observed
    } else if recent.complete == 40
        && recent.observed == 40
        && (row.is_some() || recent.other == [0; 3])
    {
        // This only asserts nothing was attributed to the exact path; unknown
        // identity traffic and process state remain independent.
        RecentActivity::NoneAttributed
    } else {
        RecentActivity::Unknown
    }
}

struct App {
    row: AppRow,
    path: String,
    meta: Meta,
    graph: Option<Graph>,
    activity: RecentActivity,
    rules: [usize; 4],
}
struct Response {
    apps: Vec<App>,
    unlisted: [u64; 3],
    unknown: [u64; 3],
    observed: u64,
    complete: u64,
    policy_ok: bool,
    end: i64,
}
fn matches_search(app: &App, needle: &str) -> bool {
    needle.is_empty()
        || app.row.key.to_lowercase().contains(needle)
        || app.meta.title.to_lowercase().contains(needle)
}
fn sort_apps(apps: &mut [App]) {
    // Stable exact-path order; traffic updates never move a row to another page.
    apps.sort_unstable_by(|a, b| {
        a.path
            .to_ascii_lowercase()
            .cmp(&b.path.to_ascii_lowercase())
            .then_with(|| a.path.cmp(&b.path))
    });
}
fn worker(ctx: egui::Context) -> (SyncSender<Request>, Receiver<Result<Response, String>>) {
    let (tx, rx) = mpsc::sync_channel::<Request>(1);
    let (out, results) = mpsc::sync_channel(1);
    std::thread::spawn(move || {
        let mut cache: HashMap<String, Meta> = HashMap::new();
        let mut policy: Option<(Instant, HashMap<String, [usize; 4]>)> = None;
        let mut policy_at: Option<Instant> = None;
        while let Ok(req) = rx.recv() {
            let mut fetch = || -> Result<Response, String> {
                let (state, end) = model::live_state().map_err(|e| e.to_string())?;
                if state != LiveState::Available {
                    return Err("Traffic collector is not available".into());
                }
                let end = end.ok_or("Awaiting finalized traffic")?;
                let list =
                    model::apps(end.saturating_sub(300), end, 1).map_err(|e| e.to_string())?;
                let recent = model::apps(end.saturating_sub(40), end, 1).ok();
                if policy_at.is_none_or(|t| t.elapsed() > Duration::from_secs(15)) {
                    policy_at = Some(Instant::now());
                    policy = model::firewall_rules(model::PolicyStore::Effective)
                        .ok()
                        .map(|rules| {
                            let mut summary = HashMap::new();
                            for r in rules.iter().filter(|r| r.enabled == 1) {
                                let idx = match (r.direction, r.action) {
                                    (1, 4) => 0,
                                    (1, 2) => 1,
                                    (2, 4) => 2,
                                    (2, 2) => 3,
                                    _ => continue,
                                };
                                let entry =
                                    summary.entry(r.app.to_ascii_lowercase()).or_insert([0; 4]);
                                entry[idx] += 1;
                            }
                            (Instant::now(), summary)
                        });
                }
                let unknown = list
                    .rows
                    .iter()
                    .find(|row| row.selector() == AppSelector::Unknown)
                    .map_or([0; 3], |r| r.traffic);
                let mut apps: Vec<_> = list
                    .rows
                    .into_iter()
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
                            .and_then(|(_, p)| p.get(&path.to_ascii_lowercase()))
                            .copied()
                            .unwrap_or([0; 4]);
                        Some(App {
                            activity: classify_recent(recent.as_ref(), &row.key),
                            row,
                            path,
                            meta,
                            graph: None,
                            rules,
                        })
                    })
                    .collect();
                sort_apps(&mut apps);
                // Never request more than the visible rows (or an initial viewport).
                // A slow/disconnected collector terminates the detail pass immediately.
                let mut graph_ok = true;
                let mut work_left = VISIBLE_LIMIT;
                for (i, a) in apps.iter_mut().enumerate() {
                    if work_left == 0 {
                        break;
                    }
                    let visible = req
                        .visible
                        .as_ref()
                        .map_or(i < INITIAL_ROWS, |rows| rows.iter().any(|p| p == &a.path));
                    if !visible {
                        continue;
                    }
                    work_left -= 1;
                    if !cache.contains_key(&a.row.key) {
                        if cache.len() >= META_LIMIT {
                            // Retain the current catalog to avoid wholesale cache churn.
                            cache.retain(|key, _| {
                                req.visible.as_ref().is_some_and(|rows| {
                                    rows.iter()
                                        .any(|p| key.strip_prefix("app:") == Some(p.as_str()))
                                })
                            });
                        }
                        cache.insert(a.row.key.clone(), metadata(&a.path));
                    }
                    a.meta = cache[&a.row.key].clone();
                    if graph_ok {
                        match model::graph(end.saturating_sub(40), end, 1, &a.row.selector()) {
                            Ok(graph) => a.graph = Some(graph),
                            Err(_) => graph_ok = false,
                        }
                    }
                }
                Ok(Response {
                    apps,
                    unlisted: list.other,
                    unknown,
                    observed: list.observed,
                    complete: list.complete,
                    policy_ok: policy.is_some(),
                    end,
                })
            };
            if out.send(fetch()).is_err() {
                break;
            }
            ctx.request_repaint();
        }
    });
    (tx, results)
}

pub enum Navigation {
    None,
    Rules(Option<String>),
    Destinations(String, String),
}
pub struct ProtectView {
    tx: Option<SyncSender<Request>>,
    rx: Option<Receiver<Result<Response, String>>>,
    waiting: bool,
    next: Instant,
    data: Option<Response>,
    error: Option<String>,
    search: String,
    activity_filter: Option<RecentActivity>,
    visible: Vec<String>,
    selected: Option<String>,
    block: Option<AppBlockView>,
    directions: Option<DirectionView>,
    textures: HashMap<String, egui::TextureHandle>,
    demo: bool,
}
impl ProtectView {
    pub fn new(ctx: egui::Context, demo: bool) -> Self {
        let (tx, rx) = if demo {
            (None, None)
        } else {
            let (t, r) = worker(ctx);
            (Some(t), Some(r))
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
                    let graph = Some(demo_snapshot(Range::Live, &row.selector()).graph);
                    App {
                        row,
                        path,
                        meta: Meta {
                            title,
                            ..Default::default()
                        },
                        graph,
                        activity: RecentActivity::Observed,
                        rules: [0, 0, 0, 0],
                    }
                })
                .collect::<Vec<_>>();
            Response {
                unlisted: [0; 3],
                unknown: [0; 3],
                observed: 300,
                complete: 300,
                apps,
                policy_ok: true,
                end: s.end,
            }
        });
        Self {
            tx,
            rx,
            waiting: false,
            next: Instant::now(),
            data,
            error: None,
            search: String::new(),
            activity_filter: None,
            visible: Vec::new(),
            selected: None,
            block: None,
            directions: None,
            textures: HashMap::new(),
            demo,
        }
    }
    pub fn ui(&mut self, ui: &mut egui::Ui) -> Navigation {
        if let Some(rx) = &self.rx
            && let Ok(v) = rx.try_recv()
        {
            self.waiting = false;
            match v {
                Ok(d) => {
                    self.data = Some(d);
                    self.error = None
                }
                Err(e) => self.error = Some(e),
            }
        }
        if !self.waiting
            && Instant::now() >= self.next
            && let Some(tx) = &self.tx
        {
            self.waiting = tx
                .try_send(Request {
                    visible: self.data.as_ref().map(|_| self.visible.clone()),
                })
                .is_ok();
            self.next = Instant::now() + Duration::from_secs(3);
        }
        let mut nav = Navigation::None;
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.label(text("Firewall").size(27.0).strong());
                ui.label(muted("Manage applications through Windows Defender Firewall. Recent activity includes localhost.").size(13.0));
            });
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.button("Advanced Windows rules →").clicked() {
                    nav = Navigation::Rules(None)
                }
            });
        });
        ui.add_space(8.0);
        if let Some(e) = &self.error {
            ui.label(RichText::new(format!("Last available data · {e}")).color(AMBER));
        }
        let mut chosen = None;
        let mut block_intent = false;
        panel().show(ui,|ui|{
            ui.horizontal(|ui|{
                ui.label(text("Recently active applications").size(19.0).strong());
                ui.label(muted("Traffic in last 5 minutes").size(12.0));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center),|ui|{
                    if ui.add(egui::TextEdit::singleline(&mut self.search).hint_text("Search executable / known title").desired_width(220.0)).changed(){self.next=Instant::now();}
                });
            });
            ui.label(muted("Rule indicators show exact app-specific effective-store rules, not a guarantee of connectivity. Select an app to review or change its rules.").size(12.0));
            ui.horizontal_wrapped(|ui| {
                ui.label(muted("ACTIVITY").size(11.0).strong());
                for (state,label) in RecentActivity::ALL {
                    ui.selectable_value(&mut self.activity_filter,state,label);
                }
            });
            ui.label(muted("40s activity is measured attribution, not whether the executable is running or closed.").size(11.0));
            ui.add_space(8.0);
            if let Some(d)=&self.data{
                if !d.policy_ok{ui.label(RichText::new("Effective rules unavailable").color(AMBER));}
                if self.textures.len()>META_LIMIT{self.textures.clear();}
                let needle = self.search.trim().to_lowercase();
                let rows: Vec<_> = d.apps.iter().filter(|a| matches_search(a,&needle) && self.activity_filter.is_none_or(|state| a.activity==state)).collect();
                ui.columns(5, |cols| {
                    for (col, heading) in cols.iter_mut().zip(["APPLICATION","INBOUND RULES","OUTBOUND RULES","RECENT TRAFFIC","ACTION"]) {
                        col.label(muted(heading).size(11.0).strong());
                    }
                });
                ui.separator();
                let mut visible = Vec::new();
                if rows.is_empty() {
                    ui.label(muted(if d.apps.is_empty() {"No listed applications with recent observed traffic."} else {"No retained applications match this search."}));
                } else {
                    egui::ScrollArea::vertical().id_salt("protect-scroll").max_height(520.0)
                    .show_rows(ui, 58.0, rows.len(), |ui, range| {
                        for i in range {
                            let a = rows[i];
                            if visible.len() < VISIBLE_LIMIT {visible.push(a.path.clone());}
                            let selected=self.selected.as_deref()==Some(&a.path);
                            ui.push_id(&a.path, |ui| {
                                ui.allocate_ui(Vec2::new(ui.available_width(),58.0), |ui| {
                                    ui.columns(5, |cols| {
                                        cols[0].horizontal(|ui|{
                                            if let Some(image)=&a.meta.icon{
                                                let key=a.path.clone();
                                                let texture=self.textures.entry(key.clone()).or_insert_with(||ui.ctx().load_texture(key,image.clone(),egui::TextureOptions::LINEAR));
                                                ui.image((texture.id(),Vec2::splat(29.0)));
                                            }else{
                                                let(r,_)=ui.allocate_exact_size(Vec2::splat(29.0),egui::Sense::hover());
                                                let tint=app_color(&a.path);ui.painter().rect_filled(r,7.0,tint.gamma_multiply(0.18));
                                                ui.painter().text(r.center(),egui::Align2::CENTER_CENTER,a.meta.title.chars().next().unwrap_or('?').to_uppercase().to_string(),FontId::proportional(17.0),tint);
                                            }
                                            ui.vertical(|ui|{
                                                if ui.add(egui::Button::selectable(selected,&a.meta.title).wrap_mode(egui::TextWrapMode::Truncate)).on_hover_text(&a.path).clicked(){chosen=Some(a.path.clone())}
                                                let detail=if a.meta.version.is_empty(){name(&a.path)}else{a.meta.version.clone()};
                                                ui.add(egui::Label::new(muted(&detail).size(11.0)).wrap_mode(egui::TextWrapMode::Truncate)).on_hover_text(detail);
                                                ui.add(egui::Label::new(RichText::new(a.activity.label()).size(10.0).color(if a.activity==RecentActivity::Observed { MINT } else { MUTED })).wrap_mode(egui::TextWrapMode::Truncate)).on_hover_text(a.activity.label());
                                            });
                                        });
                                        chips(&mut cols[1],d.policy_ok,a.rules[0],a.rules[1]);
                                        chips(&mut cols[2],d.policy_ok,a.rules[2],a.rules[3]);
                                        cols[3].vertical(|ui|{
                                            spark(ui,a.graph.as_ref());
                                            ui.label(muted(format!("↓ {}  ↑ {}",size(a.row.traffic[1]),size(a.row.traffic[0]))).size(10.0));
                                        });
                                        cols[4].vertical(|ui| {
                                            if ui.button("Block…").clicked(){chosen=Some(a.path.clone());block_intent=true;}
                                            if ui.button("Allow / review").clicked(){chosen=Some(a.path.clone());}
                                        });
                                    });
                                });
                            });
                        }
                    });
                }
                if visible != self.visible {
                    self.visible = visible;
                    self.next = Instant::now();
                }
                ui.label(muted(format!("{} of {} retained applications · {}s observed, {}s verified", rows.len(), d.apps.len(), d.observed, d.complete)).size(12.0));
                if d.unlisted != [0;3] || d.unknown != [0;3] {
                    ui.label(RichText::new(format!("Other unlisted: {} · Unknown attribution: {}", connections::total_size(d.unlisted), connections::total_size(d.unknown))).color(AMBER).size(11.0));
                }
                ui.label(muted(format!("Latest sample: {}s ago · process running/closed state not checked",std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs().saturating_sub(d.end as u64))).size(11.0));

            }else{ui.spinner();ui.label(muted("Reading applications and effective policy…"));}
        });
        if let Some(path) = chosen {
            self.selected = Some(path.clone());
            let mut b = AppBlockView::new(path.clone(), self.demo);
            b.confirm = block_intent;
            self.block = Some(b);
            self.directions = Some(DirectionView::new(
                path.clone(),
                ui.ctx().clone(),
                self.demo,
            ));
        }
        if let Some(path) = self.selected.clone() {
            let mut open = true;
            egui::Window::new("Application controls")
                .open(&mut open)
                .collapsible(false)
                .default_width(560.0)
                .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
                .show(ui.ctx(), |ui| {
                    if let Some(a) = self
                        .data
                        .as_ref()
                        .and_then(|d| d.apps.iter().find(|a| a.path == path))
                    {
                        ui.label(text(&a.meta.title).size(21.0).strong());
                        if !a.meta.company.is_empty() {
                            ui.label(muted(format!("{} · {}", a.meta.company, a.meta.version)));
                        }
                    }
                    if self.directions.as_mut().is_some_and(|d| d.ui(ui)) {
                        ui.add_space(8.0);
                    }
                    if self.directions.as_ref().is_none_or(|d| d.state.is_none())
                        && self.block.as_mut().is_some_and(|b| b.ui(ui))
                    {
                        nav = Navigation::Rules(Some(path.clone()));
                    }
                    if ui
                        .button("Recent destinations for this application")
                        .clicked()
                    {
                        let title = self
                            .data
                            .as_ref()
                            .and_then(|d| d.apps.iter().find(|a| a.path == path))
                            .map_or_else(|| name(&path), |a| a.meta.title.clone());
                        nav = Navigation::Destinations(path.clone(), title);
                    }
                    if ui
                        .button("Review existing rules for this application")
                        .clicked()
                    {
                        nav = Navigation::Rules(Some(path.clone()));
                    }
                });
            if !open || !matches!(nav, Navigation::None) {
                self.block = None;
                self.directions = None;
                self.selected = None;
            }
        }
        nav
    }
}
fn chips(ui: &mut egui::Ui, valid: bool, block: usize, allow: usize) {
    if !valid {
        ui.label(muted("Unknown"));
        return;
    }
    if block == 0 && allow == 0 {
        ui.label(muted("No specific rule").size(12.0));
        return;
    }
    ui.horizontal_wrapped(|ui| {
        if block > 0 {
            ui.label(
                RichText::new(format!("{block} block"))
                    .color(AMBER)
                    .size(12.0),
            );
        }
        if allow > 0 {
            ui.label(
                RichText::new(format!("{allow} allow"))
                    .color(MINT)
                    .size(12.0),
            );
        }
    });
}
fn spark(ui: &mut egui::Ui, g: Option<&Graph>) {
    let (r, _) = ui.allocate_exact_size(Vec2::new(112.0, 27.0), egui::Sense::hover());
    let p = ui.painter_at(r);
    p.rect_filled(r, 4.0, ELEVATED);
    let Some(g) = g else {
        p.text(
            r.center(),
            egui::Align2::CENTER_CENTER,
            "Detail pending",
            FontId::proportional(10.0),
            MUTED,
        );
        return;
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

struct DirectionView {
    tx: Option<SyncSender<model::DirectionalOperation>>,
    rx: Option<Receiver<Result<model::DirectionalBlock, String>>>,
    state: Option<model::DirectionalBlock>,
    pending: Option<model::DirectionalOperation>,
    busy: bool,
    error: Option<String>,
    demo: bool,
}
impl DirectionView {
    fn new(path: String, ctx: egui::Context, demo: bool) -> Self {
        let (tx, rx) = if demo {
            (None, None)
        } else {
            let (tx, rx) = mpsc::sync_channel(1);
            let (out, results) = mpsc::sync_channel(1);
            std::thread::spawn(move || {
                while let Ok(op) = rx.recv() {
                    let result = model::directional_block(&path, op).map_err(|e| e.to_string());
                    if out.send(result).is_err() {
                        break;
                    }
                    ctx.request_repaint();
                }
            });
            (Some(tx), Some(results))
        };
        let mut v = Self {
            tx,
            rx,
            state: demo.then_some(model::DirectionalBlock {
                inbound: false,
                outbound: false,
            }),
            pending: None,
            busy: false,
            error: None,
            demo,
        };
        v.submit(model::DirectionalOperation::Status);
        v
    }
    fn submit(&mut self, op: model::DirectionalOperation) {
        if !self.busy
            && !self.demo
            && let Some(tx) = &self.tx
            && tx.try_send(op).is_ok()
        {
            self.busy = true;
            self.error = None;
        }
    }
    fn ui(&mut self, ui: &mut egui::Ui) -> bool {
        if let Some(r) = self.rx.as_ref().and_then(|r| r.try_recv().ok()) {
            self.busy = false;
            match r {
                Ok(v) => {
                    self.state = Some(v);
                    self.error = None
                }
                Err(e) => {
                    self.state = None;
                    self.error = Some(e)
                }
            }
        }
        let Some(s) = self.state else {
            if self.busy {
                ui.spinner();
                ui.label(muted("Checking per-direction rules…"));
            } else {
                ui.label(muted(
                    "Direction-specific controls unavailable; use existing rule review.",
                ));
            }
            return false;
        };
        panel().show(ui,|ui|{
            ui.label(text("Connection controls").size(16.0).strong());
            ui.label(muted("Block creates an exact app-wide block in that direction. Remove block removes only fluorite’s own rule. Other Windows rules and default policy still apply."));
            for (label,blocked,block,remove) in [
                ("Inbound",s.inbound,model::DirectionalOperation::BlockInbound,model::DirectionalOperation::UnblockInbound),
                ("Outbound",s.outbound,model::DirectionalOperation::BlockOutbound,model::DirectionalOperation::UnblockOutbound),
            ] {
                ui.horizontal(|ui|{
                    ui.label(text(label).strong());
                    ui.label(RichText::new(if blocked{"fluorite block"}else{"No fluorite block"}).color(if blocked{AMBER}else{MUTED}));
                    if ui.add_enabled(!self.busy&&!self.demo,egui::Button::new(if blocked{"Remove block"}else{"Block…"})).clicked(){
                        self.pending=Some(if blocked{remove}else{block});
                    }
                });
            }
            if let Some(op)=self.pending{
                let label=match op{model::DirectionalOperation::BlockInbound=>"Block all inbound connections for this executable?",
                    model::DirectionalOperation::BlockOutbound=>"Block all outbound connections for this executable?",
                    model::DirectionalOperation::UnblockInbound=>"Remove fluorite's inbound block for this executable?",
                    model::DirectionalOperation::UnblockOutbound=>"Remove fluorite's outbound block for this executable?",
                    _=>"Read status?"};
                ui.label(RichText::new(label).color(AMBER));
                ui.horizontal(|ui|{
                    if ui.add_enabled(!self.busy,egui::Button::new("Confirm")).clicked(){self.pending=None;self.submit(op);}
                    if ui.button("Cancel").clicked(){self.pending=None;}
                });
            }
            if self.busy {ui.spinner();}
            if let Some(e)=&self.error{ui.label(RichText::new(e).color(AMBER));}
            if ui.add_enabled(!self.busy&&!self.demo,egui::Button::new("Refresh direction status")).clicked(){self.submit(model::DirectionalOperation::Status);}
        });
        true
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
                graph: None,
                activity: RecentActivity::Unknown,
                rules: [0; 4],
            }
        })
        .collect();
    sort_apps(&mut apps);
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
