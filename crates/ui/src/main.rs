#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
mod app_detail;
mod app_identity;
mod app_overview;
mod ask_prompt;
mod ask_setup;
mod connections;
mod country_view;
mod dns_lookup;
mod geo;
mod geo_map;
mod gl_probe;
mod live_tail;
mod overview;
mod profile_editor;
mod protect;
mod time_range;
mod window_chrome;
use eframe::egui::{self, Color32, FontId, RichText, Stroke, Vec2};
use fluorite_ipc::model::{self, AppRow, AppSelector, Apps, Graph, LiveState, Point, TrafficScope};
use std::{
    collections::HashMap,
    sync::{
        Arc,
        mpsc::{self, Receiver, SyncSender},
    },
    time::{Duration, Instant},
};

const BG: Color32 = Color32::from_rgb(13, 17, 25);
const PANEL: Color32 = Color32::from_rgb(20, 26, 37);
const ELEVATED: Color32 = Color32::from_rgb(26, 34, 48);
const BORDER: Color32 = Color32::from_rgb(42, 52, 69);
const TEXT: Color32 = Color32::from_rgb(227, 235, 246);
const MUTED: Color32 = Color32::from_rgb(143, 157, 176);
const MINT: Color32 = Color32::from_rgb(106, 223, 188);
const LILAC: Color32 = Color32::from_rgb(174, 139, 243);
const AMBER: Color32 = Color32::from_rgb(245, 185, 111);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Range {
    Live,
    Hour,
    Day,
    Month,
    Year,
    Fixed(time_range::FixedWindow),
}
impl Range {
    const ALL: [Self; 5] = [Self::Live, Self::Hour, Self::Day, Self::Month, Self::Year];
    fn label(self) -> &'static str {
        match self {
            Self::Live => "5m",
            Self::Hour => "1h",
            Self::Day => "24h",
            Self::Month => "30d",
            Self::Year => "1y",
            Self::Fixed(_) => "Custom",
        }
    }
    fn values(self) -> (i64, i64) {
        match self {
            Self::Live => (300, 1),
            Self::Hour => (3600, 5),
            Self::Day => (86400, 60),
            Self::Month => (30 * 86400, 3600),
            Self::Year => (366 * 86400, 10800),
            Self::Fixed(w) => (w.end - w.start, w.step),
        }
    }
    /// One interval definition for every shared traffic view, including when
    /// a custom date window remains pinned as the live watermark advances.
    fn bounds(self, raw_end: i64) -> (i64, i64, i64) {
        if let Self::Fixed(w) = self {
            return (w.start, w.end, w.step);
        }
        let (duration, step) = self.values();
        let end = raw_end - raw_end.rem_euclid(step);
        (end.saturating_sub(duration), end, step)
    }
}
struct ViewRequest {
    generation: u64,
    range: Range,
    app: AppSelector,
    scope: TrafficScope,
    metadata: bool,
}
#[derive(Clone)]
struct Snapshot {
    graph: Graph,
    apps: Apps,
    provisional: Option<fluorite_ipc::preview::ObservedTraffic>,
    app_meta: HashMap<String, Arc<protect::Meta>>,
    end: i64,
    watermark: i64,
    fetch_time: Instant,
    live: bool,
}
struct Reply {
    generation: u64,
    result: Result<Snapshot, String>,
}
fn fetch(
    req: &ViewRequest,
    cache: &mut HashMap<String, Arc<protect::Meta>>,
) -> Result<Snapshot, String> {
    let (state, end) = model::live_state().map_err(|e| e.to_string())?;
    let raw = end.ok_or_else(|| "Waiting for the first finalized sample".to_owned())?;
    let (start, end, step) = req.range.bounds(raw);
    if end > raw || start < 0 || end <= start {
        return Err("Waiting for finalized history".to_owned());
    }
    let history_error = |e: std::io::Error| {
        if matches!(req.range, Range::Fixed(_)) {
            format!(
                "Selected interval unavailable at this resolution. Try a broader or newer range. ({e})"
            )
        } else {
            e.to_string()
        }
    };
    let graph =
        model::graph_scoped(start, end, step, &req.app, req.scope).map_err(history_error)?;
    let apps = model::apps_scoped(start, end, step, req.scope).map_err(history_error)?;
    // Resource reads are foreground-worker only and limited per refresh.
    // Keep exact executable keys for queries and firewall actions.
    if cache.len() >= 192 {
        cache.retain(|key, _| apps.rows.iter().any(|row| &row.key == key));
    }
    let mut new_reads = 0;
    for row in &apps.rows {
        if !req.metadata || new_reads >= 4 || cache.len() >= 192 {
            break;
        }
        if !cache.contains_key(&row.key)
            && let AppSelector::Path(path) = row.selector()
        {
            cache.insert(row.key.clone(), Arc::new(protect::metadata(&path)));
            new_reads += 1;
        }
    }
    let app_meta = apps
        .rows
        .iter()
        .filter_map(|row| {
            cache
                .get(&row.key)
                .map(|meta| (row.key.clone(), Arc::clone(meta)))
        })
        .collect();

    Ok(Snapshot {
        graph,
        apps,
        provisional: None,
        app_meta,
        end,
        watermark: raw,
        fetch_time: Instant::now(),
        live: state == LiveState::Available,
    })
}
fn start_worker(ctx: egui::Context) -> (SyncSender<ViewRequest>, Receiver<Reply>) {
    let (tx, rx) = mpsc::sync_channel::<ViewRequest>(1);
    let (out, results) = mpsc::sync_channel(1);
    std::thread::spawn(move || {
        let mut cache = HashMap::new();
        while let Ok(req) = rx.recv() {
            let reply = Reply {
                generation: req.generation,
                result: fetch(&req, &mut cache),
            };
            if out.send(reply).is_err() {
                break;
            }
            ctx.request_repaint();
        }
    });
    (tx, results)
}
type PreviewReply = (u64, Option<fluorite_ipc::preview::ObservedTraffic>);
fn start_preview_worker(
    ctx: egui::Context,
) -> (SyncSender<(u64, TrafficScope)>, Receiver<PreviewReply>) {
    let (tx, rx) = mpsc::sync_channel(1);
    let (out, results) = mpsc::sync_channel(1);
    std::thread::spawn(move || {
        while let Ok((generation, scope)) = rx.recv() {
            // No history SQL, metadata lookups or app-attribution work on this path.
            let observed = fluorite_ipc::preview::observed_traffic_scoped(scope).ok();
            if out.send((generation, observed)).is_err() {
                break;
            }
            ctx.request_repaint();
        }
    });
    (tx, results)
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum Page {
    Traffic,
    Destinations,
    Firewall,
    Settings,
}
struct Fluorite {
    firewall: Option<FirewallView>,
    protect: Option<protect::ProtectView>,
    ask_setup: ask_setup::Setup,
    connections: Option<connections::ConnectionsView>,
    advanced_rules: bool,
    profile_editor: Option<profile_editor::ProfileEditor>,
    detail: Option<app_detail::AppDetail>,
    app_table: Option<app_overview::AppTable>,
    settings: Option<SettingsView>,
    page: Page,
    range: Range,
    range_editor: Option<time_range::RangeEditor>,
    drag_selection: Option<time_range::DragSelection>,
    scope: TrafficScope,
    selection: AppSelector,
    selected_name: Option<String>,
    generation: u64,
    waiting: bool,
    next: Instant,
    requests: Option<SyncSender<ViewRequest>>,
    results: Option<Receiver<Reply>>,
    preview_requests: Option<SyncSender<(u64, TrafficScope)>>,
    preview_results: Option<Receiver<PreviewReply>>,
    preview_waiting: bool,
    preview_next: Instant,
    observed: Option<fluorite_ipc::preview::ObservedTraffic>,
    snapshot: Option<Snapshot>,
    shift_at: Option<Instant>,
    smooth: bool,
    show_live_details: bool,
    error: Option<String>,
    demo: bool,
}
fn text(s: impl Into<String>) -> RichText {
    RichText::new(s).color(TEXT)
}
fn muted(s: impl Into<String>) -> RichText {
    RichText::new(s).color(MUTED)
}
fn name(key: &str) -> String {
    if key == "@unknown" {
        "Unknown application".into()
    } else {
        key.strip_prefix("app:")
            .unwrap_or(key)
            .rsplit(['\\', '/'])
            .next()
            .unwrap_or(key)
            .to_owned()
    }
}
fn size(v: u64) -> String {
    for (unit, n) in [
        ("TB", 1_000_000_000_000u64),
        ("GB", 1_000_000_000),
        ("MB", 1_000_000),
        ("KB", 1000),
    ] {
        if v >= n {
            return format!("{:.1} {unit}", v as f64 / n as f64);
        }
    }
    format!("{v} B")
}
fn rate(v: u64) -> String {
    format!("{}/s", size(v))
}
fn demo_snapshot(range: Range, selected: &AppSelector) -> Snapshot {
    let raw = time_range::now_seconds();
    let (start, end, step) = range.bounds(raw);
    let duration = end - start;
    let count = (duration / step) as usize;
    let mut points = Vec::with_capacity(count);
    for i in 0..count {
        let t = i as f64 / count.max(1) as f64;
        let burst = |center: f64, width: f64| (-((t - center) / width).powi(2)).exp();
        let rx = ((0.04
            + (0.5 + 0.5 * (i as f64 * 0.19).sin()) * 0.045
            + burst(0.22, 0.045) * 0.8
            + burst(0.54, 0.06) * 0.36
            + burst(0.80, 0.025) * 0.55)
            * 6_000_000.0) as u64;
        let tx = ((0.02
            + (0.5 + 0.5 * (i as f64 * 0.35).sin()) * 0.012
            + burst(0.44, 0.045) * 0.12
            + burst(0.79, 0.035) * 0.08)
            * 6_000_000.0) as u64;
        let factor = if matches!(selected, AppSelector::All) {
            1
        } else {
            4
        };
        points.push(Point {
            start: start + i as i64 * step,
            tx: tx * step as u64 / factor,
            rx: rx * step as u64 / factor,
            events: 125,
            peak_tx: tx / factor,
            peak_rx: rx / factor,
            observed: step as u64,
            complete: step as u64,
        });
    }
    let total = points.iter().fold([0u64; 3], |mut a, p| {
        a[0] += p.tx;
        a[1] += p.rx;
        a[2] += p.events;
        a
    });
    let mut rows = Vec::new();
    let mut other = total;
    let names = [
        "Browser",
        "Game client",
        "Cloud sync",
        "Voice chat",
        "System",
    ];
    for (i, label) in names.iter().enumerate() {
        let weight = [57, 19, 11, 7, 4][i];
        let traffic = total.map(|v| v * weight / 100);
        for k in 0..3 {
            other[k] -= traffic[k];
        }
        rows.push(AppRow {
            key: format!("app:C:\\Demo\\{label}.exe"),
            traffic,
        });
    }
    Snapshot {
        app_meta: HashMap::new(),
        provisional: (range == Range::Live && *selected == AppSelector::All)
            .then(|| live_tail::demo(end)),
        graph: Graph {
            step,
            resolution: step,
            points,
        },
        apps: Apps {
            resolution: step,
            observed: duration as u64,
            complete: duration as u64,
            total,
            other,
            rows,
        },
        end,
        watermark: raw,
        fetch_time: Instant::now(),
        live: true,
    }
}
impl Fluorite {
    fn new(cc: &eframe::CreationContext<'_>, demo: bool) -> Self {
        let mut visuals = egui::Visuals::dark();
        visuals.window_fill = BG;
        visuals.panel_fill = BG;
        visuals.override_text_color = Some(TEXT);
        visuals.widgets.inactive.bg_fill = ELEVATED;
        visuals.widgets.inactive.weak_bg_fill = ELEVATED;
        visuals.widgets.hovered.bg_fill = BORDER;
        visuals.widgets.active.bg_fill = BORDER;
        visuals.selection.bg_fill = Color32::from_rgb(63, 77, 92);
        cc.egui_ctx.set_theme(egui::ThemePreference::Dark);
        cc.egui_ctx.set_visuals(visuals);
        // Load the user's standard Windows UI font, not a bundled third-party font.
        if let Some(windir) = std::env::var_os("WINDIR")
            && let Ok(data) = std::fs::read(
                std::path::PathBuf::from(windir)
                    .join("Fonts")
                    .join("segoeui.ttf"),
            )
        {
            let mut fonts = egui::FontDefinitions::default();
            fonts.font_data.insert(
                "Segoe UI".into(),
                std::sync::Arc::new(egui::FontData::from_owned(data)),
            );
            fonts
                .families
                .entry(egui::FontFamily::Proportional)
                .or_default()
                .insert(0, "Segoe UI".into());
            cc.egui_ctx.set_fonts(fonts);
        }
        cc.egui_ctx.style_mut_of(egui::Theme::Dark, |s| {
            s.spacing.item_spacing = Vec2::new(10.0, 8.0);
            s.text_styles
                .insert(egui::TextStyle::Body, FontId::proportional(15.0));
            s.text_styles
                .insert(egui::TextStyle::Button, FontId::proportional(15.0));
        });
        let (requests, results) = if demo {
            (None, None)
        } else {
            let (t, r) = start_worker(cc.egui_ctx.clone());
            (Some(t), Some(r))
        };
        let (preview_requests, preview_results) = if demo {
            (None, None)
        } else {
            let (t, r) = start_preview_worker(cc.egui_ctx.clone());
            (Some(t), Some(r))
        };
        Self {
            page: if std::env::args().any(|v| v == "--protect") {
                Page::Firewall
            } else {
                Page::Traffic
            },
            firewall: None,
            protect: None,
            ask_setup: ask_setup::Setup::default(),
            connections: None,
            advanced_rules: false,
            profile_editor: None,
            detail: None,
            app_table: None,
            settings: None,
            range: Range::Live,
            range_editor: None,
            drag_selection: None,
            scope: TrafficScope::Network,
            selection: AppSelector::All,
            selected_name: None,
            generation: 0,
            waiting: false,
            next: Instant::now(),
            requests,
            results,
            preview_requests,
            preview_results,
            preview_waiting: false,
            preview_next: Instant::now(),
            observed: None,
            snapshot: demo.then(|| demo_snapshot(Range::Live, &AppSelector::All)),
            shift_at: None,
            smooth: true,
            show_live_details: false,
            error: None,
            demo,
        }
    }
    fn change(&mut self) {
        self.drag_selection = None;
        self.generation = self.generation.wrapping_add(1);
        self.next = Instant::now();
        self.snapshot = None;
        self.observed = None;
        self.preview_next = Instant::now();
        self.shift_at = None;
        self.error = None;
        if self.demo {
            self.snapshot = Some(demo_snapshot(self.range, &self.selection));
        }
    }
    fn poll(&mut self) {
        let preview_visible = self.page == Page::Traffic
            && self.range == Range::Live
            && self.selection == AppSelector::All;
        if !preview_visible {
            self.observed = None;
        }
        if let Some(rx) = &self.preview_results {
            while let Ok((generation, observed)) = rx.try_recv() {
                self.preview_waiting = false;
                if preview_visible && generation == self.generation {
                    self.observed = observed;
                }
            }
        }
        if preview_visible
            && !self.preview_waiting
            && Instant::now() >= self.preview_next
            && let Some(tx) = &self.preview_requests
        {
            self.preview_waiting = tx.try_send((self.generation, self.scope)).is_ok();
            self.preview_next = Instant::now() + Duration::from_millis(250);
        }
        if let Some(rx) = &self.results {
            while let Ok(reply) = rx.try_recv() {
                self.waiting = false;
                if reply.generation == self.generation {
                    match reply.result {
                        Ok(s) => {
                            if self.range == Range::Live
                                && s.live
                                && self
                                    .snapshot
                                    .as_ref()
                                    .is_some_and(|old| old.live && s.end == old.end + s.graph.step)
                            {
                                self.shift_at = Some(Instant::now());
                            } else if !s.live
                                || self.snapshot.as_ref().is_none_or(|old| old.end != s.end)
                            {
                                self.shift_at = None;
                            }
                            self.snapshot = Some(s);
                            self.error = None
                        }
                        Err(e) => self.error = Some(e),
                    }
                }
            }
        }
        if !self.waiting && Instant::now() >= self.next {
            if let Some(tx) = &self.requests {
                let r = ViewRequest {
                    generation: self.generation,
                    range: self.range,
                    app: if self.page == Page::Traffic {
                        self.selection.clone()
                    } else {
                        AppSelector::All
                    },
                    scope: self.scope,
                    metadata: self.page == Page::Traffic,
                };
                if tx.try_send(r).is_ok() {
                    self.waiting = true;
                }
            }
            self.next = Instant::now()
                + if self.range == Range::Live && self.page == Page::Traffic {
                    Duration::from_millis(500)
                } else if self.range == Range::Live {
                    Duration::from_secs(2)
                } else {
                    Duration::from_secs(5)
                };
        }
    }
    fn topbar(&mut self, ui: &mut egui::Ui) {
        egui::Frame::new()
            .fill(PANEL)
            .corner_radius(10.0)
            .inner_margin(12.0)
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal(|ui| {
                    let (rect, _) =
                        ui.allocate_exact_size(Vec2::new(30.0, 36.0), egui::Sense::hover());
                    let c = rect.center();
                    let top = c + Vec2::new(0.0, -15.0);
                    let right = c + Vec2::new(12.0, 0.0);
                    let bottom = c + Vec2::new(0.0, 15.0);
                    let left = c + Vec2::new(-12.0, 0.0);
                    ui.painter().add(egui::Shape::convex_polygon(
                        vec![top, right, bottom, left],
                        LILAC,
                        Stroke::NONE,
                    ));
                    ui.painter().add(egui::Shape::convex_polygon(
                        vec![top, right, c],
                        Color32::from_rgb(220, 200, 255),
                        Stroke::NONE,
                    ));
                    ui.painter().add(egui::Shape::convex_polygon(
                        vec![left, c, bottom],
                        Color32::from_rgb(102, 77, 160),
                        Stroke::NONE,
                    ));
                    let brand = ui
                        .label(RichText::new("fluorite").size(25.0).strong().color(TEXT))
                        .rect;
                    window_chrome::drag_region(ui, rect.union(brand), "brand-drag");
                    let compact = ui.available_width() < 730.0;
                    ui.add_space(if compact { 7.0 } else { 24.0 });
                    for (page, label) in [
                        (Page::Traffic, "Overview"),
                        (Page::Destinations, "Destinations"),
                        (Page::Firewall, "Firewall"),
                        (Page::Settings, "Settings"),
                    ] {
                        let selected = self.page == page;
                        let button = egui::Button::new(
                            RichText::new(label).size(15.0).strong().color(if selected {
                                LILAC
                            } else {
                                MUTED
                            }),
                        )
                        .fill(if selected { ELEVATED } else { PANEL })
                        .stroke(Stroke::new(if selected { 1.0 } else { 0.0 }, BORDER))
                        .min_size(Vec2::new(if compact { 78.0 } else { 94.0 }, 34.0));
                        if ui.add(button).clicked() {
                            let previous = self.page;
                            self.page = page;
                            self.drag_selection = None;
                            if page == Page::Destinations && previous == Page::Traffic {
                                let view = self.connections.get_or_insert_with(|| {
                                    connections::ConnectionsView::new(ui.ctx().clone(), self.demo)
                                });
                                view.select(self.selection.clone(), self.selected_name.clone());
                            }
                            if page == Page::Traffic && self.detail.is_some() {
                                self.detail = None;
                                self.selection = AppSelector::All;
                                self.selected_name = None;
                                self.change();
                            }
                            if page == Page::Firewall {
                                let was_advanced = self.advanced_rules;
                                self.advanced_rules = false;
                                if let Some(view) = &mut self.protect {
                                    if was_advanced {
                                        view.refresh_policy();
                                    } else if previous != page {
                                        view.resume_catalog();
                                    }
                                }
                            }
                            self.next = Instant::now();
                        }
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        window_chrome::controls(ui);
                        ui.add_space(6.);
                        ui.label(
                            RichText::new(if self.demo { "DEMO" } else { "LOCAL ONLY" })
                                .size(11.0)
                                .strong()
                                .color(if self.demo { AMBER } else { MINT }),
                        );
                        let (rect, _) =
                            ui.allocate_exact_size(Vec2::splat(9.0), egui::Sense::hover());
                        ui.painter().circle_filled(
                            rect.center(),
                            3.5,
                            if self.demo { AMBER } else { MINT },
                        );
                        window_chrome::drag_space(ui, 36.0);
                    });
                });
                ui.add_space(4.0);
                ui.separator();
                ui.horizontal_top(|ui| {
                    ui.spacing_mut().item_spacing.x=12.0;
                    let width=ui.available_width();
                    // Reserve the right column before laying out controls, so a
                    // pinned caption wraps within the left column at small widths.
                    let left=(width-304.0-ui.spacing().item_spacing.x).max(1.0);
                    ui.allocate_ui_with_layout(Vec2::new(left,34.0),egui::Layout::top_down(egui::Align::Min),|ui| {
                        ui.set_width(left);
                        ui.horizontal_wrapped(|ui| {
                            ui.spacing_mut().item_spacing.x=if left<700.0{4.0}else{8.0};
                    ui.label(muted("TIME").size(11.0).strong());
                    let mut range = self.range;
                    for r in Range::ALL {
                        if ui
                            .add(
                                egui::Button::selectable(range == r, r.label())
                                    .min_size(Vec2::new(38., 26.)),
                            )
                            .clicked()
                        {
                            range = r;
                        }
                    }
                    let custom = ui.add(
                        egui::Button::selectable(matches!(range, Range::Fixed(_)), "Custom…")
                            .min_size(Vec2::new(70., 26.))
                    ).on_hover_text("Select explicit start and end dates/times.");
                    if custom.clicked() {
                        let watermark = self.snapshot.as_ref().map(|s| s.watermark)
                            .unwrap_or_else(time_range::now_seconds);
                        self.range_editor = Some(time_range::RangeEditor::new(self.range, watermark));
                    }
                    let mut scope = self.scope;
                    scope_picker(ui, &mut scope, "global-traffic-scope");
                    if let Range::Fixed(window) = range {
                        ui.label(muted(time_range::range_caption(window)).size(11.0))
                            .on_hover_text("Pinned historical interval (local time). Choose a preset to return to the rolling time window.");
                    }
                    if range != self.range || scope != self.scope {
                        self.range = range;
                        self.scope = scope;
                        self.change();
                    }
                        });
                    });
                    let summary=self.snapshot.as_ref().map(|s|overview::Summary::from_apps(&s.apps,self.range));
                    overview::compact_totals(ui,summary,self.range);
                });
            });
    }
    fn open_detail(&mut self, ctx: &egui::Context, path: String, title: String) {
        let origin = self.page;
        self.selection = AppSelector::Path(path.clone());
        self.selected_name = Some(title.clone());
        self.detail = Some(app_detail::AppDetail::new(
            path,
            title,
            origin,
            ctx.clone(),
            self.demo,
        ));
        self.page = Page::Traffic;
        self.change();
    }
    fn leave_detail(&mut self, origin: Page) {
        self.detail = None;
        self.selection = AppSelector::All;
        self.selected_name = None;
        self.page = origin;
        self.advanced_rules = false;
        self.change();
    }
    fn app_navigation(&mut self, ctx: &egui::Context, nav: protect::Navigation) {
        match nav {
            protect::Navigation::None => {}
            protect::Navigation::RemoveRules { path, exact } => {
                if !self.demo {
                    self.profile_editor = Some(profile_editor::ProfileEditor::new_remove(
                        ctx.clone(),
                        path,
                        exact,
                    ));
                }
            }
            protect::Navigation::Profiles {
                path,
                direction,
                desired,
                exact,
            } => {
                if !self.demo {
                    self.profile_editor = Some(profile_editor::ProfileEditor::new(
                        ctx.clone(),
                        path,
                        direction,
                        desired,
                        exact,
                    ));
                }
            }
            protect::Navigation::Details(path, title) => self.open_detail(ctx, path, title),
            protect::Navigation::Rules(path) => {
                let fw = self
                    .firewall
                    .get_or_insert_with(|| FirewallView::new(self.demo));
                fw.filter = path.unwrap_or_default();
                fw.selected = None;
                fw.review = None;
                fw.status = None;
                fw.refresh();
                self.advanced_rules = true;
                self.page = Page::Firewall;
            }
        }
    }
    fn open_selected_destinations(&mut self, ctx: &egui::Context) {
        let view = self
            .connections
            .get_or_insert_with(|| connections::ConnectionsView::new(ctx.clone(), self.demo));
        view.select(self.selection.clone(), self.selected_name.clone());
        self.page = Page::Destinations;
    }
    fn traffic(&mut self, ui: &mut egui::Ui, body_height: f32) {
        let content_top = ui.cursor().top();
        if let Some(detail) = &mut self.detail {
            let origin = detail.origin;
            let back = if origin == Page::Firewall {
                "Back to Firewall"
            } else {
                "Back to Overview"
            };
            if ui.button(back).clicked() {
                self.leave_detail(origin);
                return;
            }
            let protect = self
                .protect
                .get_or_insert_with(|| protect::ProtectView::new(ui.ctx().clone(), self.demo));
            let nav = detail.header(ui, protect);
            if !matches!(nav, protect::Navigation::None) {
                self.app_navigation(ui.ctx(), nav);
                return;
            }
            ui.add_space(6.);
        }
        let (badge, color) = if self.demo {
            ("DEMO DATA", AMBER)
        } else if self.error.is_some() {
            ("UNAVAILABLE", AMBER)
        } else if self
            .snapshot
            .as_ref()
            .is_some_and(|s| s.live && s.fetch_time.elapsed() < Duration::from_secs(7))
        {
            ("COLLECTING", MINT)
        } else {
            ("CONNECTING", MUTED)
        };
        let snapshot = self.snapshot.as_ref();
        let summary = snapshot.map(|s| overview::Summary::from_graph(&s.graph));
        let fast_live = self.range == Range::Live && self.selection == AppSelector::All;
        let observed = snapshot.and_then(|s| {
            if !fast_live {
                None
            } else if self.demo {
                s.provisional.as_ref()
            } else if s.live && self.error.is_none() {
                self.observed.as_ref()
            } else {
                None
            }
        });
        let live = if self.range == Range::Live {
            snapshot.map(|s| {
                if let Some(rates) = live_tail::compact_rates(observed, s.end, self.demo) {
                    (rates.0, rates.1, "observed")
                } else {
                    (
                        latest_rate(&s.graph, true),
                        latest_rate(&s.graph, false),
                        "verified",
                    )
                }
            })
        } else {
            None
        };
        if self.detail.is_some() {
            overview::header_for(
                ui,
                "Application traffic",
                summary,
                self.range,
                live.as_ref()
                    .map(|(rx, tx, kind)| (rx.as_str(), tx.as_str(), *kind)),
                (badge, color),
            );
        } else {
            ui.horizontal(|ui| {
                ui.label(text("Traffic overview").size(25.0).strong());
                if let Some((rx, tx, kind)) = &live {
                    ui.label(RichText::new(format!("LIVE DOWN {rx}")).color(MINT))
                        .on_hover_text(format!("Current {kind} rate"));
                    ui.label(RichText::new(format!("LIVE UP {tx}")).color(LILAC))
                        .on_hover_text(format!("Current {kind} rate"));
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.label(RichText::new(badge).color(color).size(11.0).strong());
                });
            });
        }
        if self.page == Page::Destinations {
            return;
        }
        ui.add_space(3.0);
        let snapshot = self.snapshot.clone();
        if let Some(s) = snapshot {
            let summary = overview::Summary::from_graph(&s.graph);
            let fast_live = self.range == Range::Live && self.selection == AppSelector::All;
            let mut selected_window = None;
            panel().inner_margin(10.0).show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(text(if self.detail.is_some() {"Application activity"}else{"Network activity"}).strong().size(19.0))
                        .on_hover_text(format!("Verified {}-second samples. Missing data is not zero traffic.", s.graph.step));
                    ui.checkbox(&mut self.smooth, "Smooth").on_hover_text("Live display uses a weighted six-second span. Exact measured values and history are unchanged.");
                    ui.label(muted("Drag to select").size(11.0))
                        .on_hover_text("Click and drag across the chart to pin that time window. Choose any preset to return to rolling history.");
                    if fast_live {
                        let toggle = ui.toggle_value(&mut self.show_live_details, "Live details");
                        toggle.on_hover_text("Show the provisional 250 ms observations separate from verified history.");
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.label(RichText::new("Upload").color(LILAC));
                        ui.label(RichText::new("Download").color(MINT));
                    });
                });
                overview::coverage_warning(ui, summary);
                if self.scope == TrafficScope::Network && summary.observed < summary.elapsed {
                    ui.label(muted("Earlier traffic may not have a network-only breakdown. Choose All traffic to see older totals.").size(11.0));
                }
                let shift = if self.range == Range::Live && self.error.is_none() && s.live {
                    self.shift_at.map_or(0.0, |start| {
                        let t = (start.elapsed().as_secs_f32() / 0.28).min(1.0);
                        if t < 1.0 {
                            ui.ctx().request_repaint_after(Duration::from_millis(33));
                        }
                        1.0 - t
                    })
                } else {
                    0.0
                };
                selected_window = draw_graph(
                    ui, &s.graph, self.smooth, shift, self.range, &mut self.drag_selection,
                );
            });
            if let Some(window) = selected_window {
                self.range = Range::Fixed(window);
                self.change();
                return;
            }
            if fast_live && self.show_live_details {
                let observed = if self.demo {
                    s.provisional.as_ref()
                } else if s.live && self.error.is_none() {
                    self.observed.as_ref()
                } else {
                    None
                };
                egui::Window::new("Live details")
                    .open(&mut self.show_live_details)
                    .collapsible(false)
                    .default_width(600.)
                    .show(ui.ctx(), |ui| {
                        live_tail::ui(ui, observed, s.end, self.demo);
                    });
            }
            if let Some(err) = &self.error {
                ui.label(
                    RichText::new(format!("Showing last available data · {err}")).color(AMBER),
                );
            }
            if self.error.is_none()
                && !self.demo
                && (!s.live || s.fetch_time.elapsed() >= Duration::from_secs(7))
            {
                ui.label(
                    RichText::new("Showing recorded data while collection is unavailable.")
                        .color(AMBER)
                        .size(12.0),
                );
            }
            ui.add_space(4.0);
            if let Some(detail) = &mut self.detail {
                let open = detail.destinations(ui, self.scope);
                if open {
                    self.open_selected_destinations(ui.ctx());
                }
            } else {
                let mut nav = protect::Navigation::None;
                let table = self.app_table.get_or_insert_with(|| {
                    app_overview::AppTable::new(ui.ctx().clone(), self.demo)
                });
                let protection = self
                    .protect
                    .get_or_insert_with(|| protect::ProtectView::new(ui.ctx().clone(), self.demo));
                panel().inner_margin(10.).show(ui, |ui| {
                    let max = overview::apps_height(body_height, ui.cursor().top() - content_top);
                    nav = table.ui(ui, &s, self.scope, self.range, max, protection);
                });
                if s.apps.complete < summary.complete {
                    ui.label(
                        RichText::new("Some application history is incomplete.")
                            .color(AMBER)
                            .size(11.0),
                    );
                }
                self.app_navigation(ui.ctx(), nav);
            }
        } else {
            panel().show(ui, |ui| {
                ui.add_space(35.0);
                ui.heading("Waiting for network data");
                ui.label(muted(
                    self.error
                        .as_deref()
                        .unwrap_or("Connecting to the authorized collector service…"),
                ));
                ui.add_space(30.0);
            });
            if let Some(detail) = &mut self.detail
                && detail.destinations(ui, self.scope)
            {
                self.open_selected_destinations(ui.ctx());
            }
        }
    }
    fn other_page(&mut self, ui: &mut egui::Ui) {
        match self.page {
            Page::Destinations => {
                let view = self.connections.get_or_insert_with(|| {
                    connections::ConnectionsView::new(ui.ctx().clone(), self.demo)
                });
                view.set_scope(self.scope);
                view.set_window(
                    self.range,
                    self.snapshot.as_ref().map(|s| s.end),
                    self.snapshot.as_ref().map(|s| &s.apps),
                );
                view.ui(ui);
                let scope = view.scope();
                if scope != self.scope {
                    self.scope = scope;
                    self.change();
                }
            }
            Page::Firewall => {
                let demo = self.demo;
                if self.advanced_rules {
                    if ui.button("← Applications").clicked() {
                        self.advanced_rules = false;
                        if let Some(protect) = &mut self.protect {
                            protect.refresh_policy();
                        }
                    }
                    let fw = self.firewall.get_or_insert_with(|| FirewallView::new(demo));
                    fw.ui(ui);
                    if let Some(row) = fw.remove_request.take() {
                        self.app_navigation(
                            ui.ctx(),
                            protect::Navigation::RemoveRules {
                                path: row.app,
                                exact: Some(row.id),
                            },
                        );
                    } else if let Some(row) = fw.profile_request.take() {
                        self.app_navigation(
                            ui.ctx(),
                            protect::Navigation::Profiles {
                                path: row.app,
                                direction: row.direction,
                                desired: None,
                                exact: Some(row.id),
                            },
                        );
                    }
                } else {
                    let view = self
                        .protect
                        .get_or_insert_with(|| protect::ProtectView::new(ui.ctx().clone(), demo));
                    if !demo {
                        self.ask_setup.bar(ui);
                    }
                    view.set_window(self.range, self.scope);
                    let nav = view.ui(ui);
                    self.app_navigation(ui.ctx(), nav);
                }
            }
            Page::Settings => {
                let demo = self.demo;
                self.settings
                    .get_or_insert_with(|| SettingsView::new(demo))
                    .ui(ui);
            }
            Page::Traffic => {}
        }
    }
}
fn scope_picker(ui: &mut egui::Ui, scope: &mut TrafficScope, id: &'static str) {
    egui::ComboBox::from_id_salt(id)
        .selected_text(match scope { TrafficScope::Network => "Network only", TrafficScope::All => "All traffic" })
        .width(112.0)
        .show_ui(ui, |ui| {
            ui.selectable_value(scope, TrafficScope::Network, "Network only (no localhost)");
            ui.selectable_value(scope, TrafficScope::All, "All traffic (with localhost)");
        }).response.on_hover_text("Network only excludes explicit localhost/loopback traffic. LAN and VPN traffic are still included.");
}
fn panel() -> egui::Frame {
    egui::Frame::new()
        .fill(PANEL)
        .stroke(Stroke::new(1.0, BORDER))
        .corner_radius(10.0)
        .inner_margin(14.0)
}
fn latest_rate(graph: &Graph, rx: bool) -> String {
    graph
        .points
        .last()
        .filter(|p| p.complete == graph.step as u64)
        .map_or_else(
            || "Unavailable".into(),
            |p| rate((if rx { p.rx } else { p.tx }) / graph.step.max(1) as u64),
        )
}
fn app_color(key: &str) -> Color32 {
    let hash = key
        .bytes()
        .fold(0u32, |h, b| h.wrapping_mul(31).wrapping_add(b as u32));
    [
        LILAC,
        MINT,
        AMBER,
        Color32::from_rgb(113, 174, 250),
        Color32::from_rgb(237, 149, 186),
    ][(hash % 5) as usize]
}
fn usage_bar(ui: &mut egui::Ui, values: [u64; 3], total: [u64; 3]) {
    let overall = (total[0] as u128 + total[1] as u128).max(1) as f64;
    let down = (values[1] as f64 / overall).clamp(0.0, 1.0) as f32;
    let up = (values[0] as f64 / overall).clamp(0.0, 1.0 - down as f64) as f32;
    let (rect, response) = ui.allocate_exact_size(Vec2::new(105.0, 8.0), egui::Sense::hover());
    let p = ui.painter();
    p.rect_filled(rect, 4.0, ELEVATED);
    if down > 0.0 {
        p.rect_filled(
            egui::Rect::from_min_max(
                rect.min,
                egui::pos2(rect.left() + rect.width() * down, rect.bottom()),
            ),
            2.0,
            MINT,
        );
    }
    if up > 0.0 {
        p.rect_filled(
            egui::Rect::from_min_max(
                egui::pos2(rect.left() + rect.width() * down, rect.top()),
                egui::pos2(rect.left() + rect.width() * (down + up), rect.bottom()),
            ),
            2.0,
            LILAC,
        );
    }
    response.on_hover_text(format!(
        "{:.1}% of selected interval traffic",
        100.0 * (down + up)
    ));
}

// Centered weighted display average, bounded to contiguous fully observed samples.
// Never modifies stored points, rates, byte totals, or the hover value.
fn display_rates(graph: &Graph, rx: bool, smooth: bool) -> Vec<Option<f64>> {
    let step = graph.step.max(1) as u64;
    let raw: Vec<_> = graph
        .points
        .iter()
        .map(|p| {
            (p.complete == step).then_some((if rx { p.rx } else { p.tx }) as f64 / step as f64)
        })
        .collect();
    if !smooth {
        return raw;
    }
    // The one-second live graph uses a six-second span between the
    // endpoints of a centered seven-sample triangular display filter.
    // Preserve the prior coarser-history filter, without adding live latency.
    let radius: isize = if step == 1 { 3 } else { 2 };
    let center = (radius + 1) as f64;
    raw.iter()
        .enumerate()
        .map(|(i, v)| {
            v.map(|v| {
                let mut sum = center * v;
                let mut weight = center;
                for direction in [-1isize, 1] {
                    for offset in 1..=radius {
                        let Some(j) = i.checked_add_signed(direction * offset) else {
                            break;
                        };
                        let Some(Some(neighbor)) = raw.get(j) else {
                            break;
                        };
                        let w = (radius + 1 - offset) as f64;
                        sum += w * neighbor;
                        weight += w;
                    }
                }
                sum / weight
            })
        })
        .collect()
}

// Shape-preserving interpolation, no invented extrema between graphical samples.
fn curve(points: &[egui::Pos2]) -> Vec<egui::Pos2> {
    if points.len() < 2 || points[1].x - points[0].x < 2.0 {
        return points.to_vec();
    }
    let slope = |i: usize| points[i + 1].y - points[i].y;
    let tangent = |i: usize| {
        if i == 0 {
            slope(0)
        } else if i == points.len() - 1 {
            slope(i - 1)
        } else {
            let (a, b) = (slope(i - 1), slope(i));
            if a * b <= 0.0 {
                0.0
            } else {
                2.0 * a * b / (a + b)
            }
        }
    };
    let mut out = Vec::with_capacity((points.len() - 1) * 4 + 1);
    out.push(points[0]);
    for i in 0..points.len() - 1 {
        let (a, b) = (points[i], points[i + 1]);
        let (ma, mb) = (tangent(i), tangent(i + 1));
        for k in 1..4 {
            let t = k as f32 / 4.0;
            let (t2, t3) = (t * t, t * t * t);
            let y = (2.0 * t3 - 3.0 * t2 + 1.0) * a.y
                + (t3 - 2.0 * t2 + t) * ma
                + (-2.0 * t3 + 3.0 * t2) * b.y
                + (t3 - t2) * mb;
            out.push(egui::pos2(
                egui::lerp(a.x..=b.x, t),
                y.clamp(a.y.min(b.y), a.y.max(b.y)),
            ));
        }
        out.push(b);
    }
    out
}
fn render_segment(
    p: &egui::Painter,
    points: &[egui::Pos2],
    bottom: f32,
    color: Color32,
    smooth: bool,
) {
    if points.is_empty() {
        return;
    }
    if points.len() == 1 {
        p.circle_filled(points[0], 2.5, color);
        return;
    }
    let pts = if smooth {
        curve(points)
    } else {
        points.to_vec()
    };
    let mut mesh = egui::Mesh::default();
    let top = color.gamma_multiply(0.27);
    let floor = color.gamma_multiply(0.025);
    for pair in pts.windows(2) {
        let i = mesh.vertices.len() as u32;
        mesh.colored_vertex(pair[0], top);
        mesh.colored_vertex(pair[1], top);
        mesh.colored_vertex(egui::pos2(pair[0].x, bottom), floor);
        mesh.colored_vertex(egui::pos2(pair[1].x, bottom), floor);
        mesh.add_triangle(i, i + 1, i + 2);
        mesh.add_triangle(i + 1, i + 3, i + 2);
    }
    p.add(egui::Shape::mesh(mesh));
    p.add(egui::Shape::line(pts, Stroke::new(2.0, color)));
}
// Choose a closely spaced decimal ceiling over the series actually drawn.
// In smoothed mode, raw spikes remain in the hover values and history, but
// need not hold the displayed curve far below the top of the plot.
fn nice_scale(v: f64) -> f64 {
    if !v.is_finite() || v <= 0.0 {
        return 1.0;
    }
    let power = 10.0f64.powf(v.log10().floor());
    [1.0, 1.25, 1.5, 2.0, 2.5, 3.0, 4.0, 5.0, 6.0, 8.0, 10.0]
        .into_iter()
        .map(|n| n * power)
        .find(|&n| n >= v)
        .unwrap_or(v)
}
fn graph_scale(series: &[Vec<Option<f64>>; 2]) -> f64 {
    nice_scale(
        series
            .iter()
            .flat_map(|s| s.iter().flatten())
            .copied()
            .fold(0.0, f64::max),
    )
}
fn axis_rate(v: f64) -> String {
    if v == 0.0 {
        return "0 B/s".into();
    }
    if v < 1.0 {
        let decimals = (-v.log10().floor() as usize + 1).min(8);
        return format!("{v:.decimals$} B/s");
    }
    if v < 10.0 {
        return format!("{v:.1} B/s");
    }
    rate(v.round() as u64)
}
fn draw_graph(
    ui: &mut egui::Ui,
    graph: &Graph,
    smooth: bool,
    shift: f32,
    range: Range,
    drag: &mut Option<time_range::DragSelection>,
) -> Option<time_range::FixedWindow> {
    let viewport = ui.ctx().content_rect().height();
    let height = if viewport < 720.0 {
        (viewport * 0.25 - 64.0).clamp(94.0, 140.0)
    } else {
        (viewport * 0.32 - 76.0).clamp(128.0, 300.0)
    };
    let (rect, _) = ui.allocate_exact_size(
        Vec2::new(ui.available_width(), height),
        egui::Sense::hover(),
    );
    let p = ui.painter_at(rect);
    let chart = egui::Rect::from_min_max(
        rect.min + Vec2::new(72.0, 12.0),
        rect.max - Vec2::new(12.0, 27.0),
    );
    let response = ui.interact(
        chart,
        ui.scope_id().with("traffic-chart-selection"),
        egui::Sense::click_and_drag(),
    );
    let response = response.on_hover_cursor(egui::CursorIcon::Crosshair);
    let primary = egui::PointerButton::Primary;
    let (down, released, origin, pointer, cancel) = ui.input(|i| {
        (
            i.pointer.button_down(primary),
            i.pointer.button_released(primary),
            i.pointer.press_origin(),
            i.pointer.interact_pos(),
            i.key_pressed(egui::Key::Escape),
        )
    });
    if cancel {
        *drag = None;
    }
    if drag.is_none()
        && !cancel
        && down
        && response.is_pointer_button_down_on()
        && let Some(origin) = origin
    {
        *drag = time_range::DragSelection::new(graph, shift, chart, origin);
    }
    let chosen = if released || response.drag_stopped_by(primary) {
        let choice = drag
            .as_ref()
            .and_then(|d| pointer.and_then(|pos| d.interval(chart, pos.x)));
        *drag = None;
        choice
    } else {
        if !down {
            *drag = None;
        }
        None
    };
    // Freeze the exact plotted data/window and animation during a drag.
    // Collector polling continues; it cannot move the chosen time under
    // the pointer before the user releases.
    let (graph, shift) = drag
        .as_ref()
        .map_or((graph, shift), |d| (&d.graph, d.shift));
    let plot = p.with_clip_rect(chart);
    let series = [
        display_rates(graph, false, smooth),
        display_rates(graph, true, smooth),
    ];
    let max = graph_scale(&series) as f32;
    let span = graph.points.len().saturating_sub(1).max(1) as f32;
    let to_pos = |i: usize, v: f64| {
        egui::pos2(
            chart.left() + chart.width() * (i as f32 + shift) / span,
            chart.bottom() - chart.height() * (v as f32 / max),
        )
    };
    for j in 0..5 {
        let y = egui::lerp(chart.y_range(), j as f32 / 4.0);
        p.text(
            egui::pos2(chart.left() - 9.0, y),
            egui::Align2::RIGHT_CENTER,
            axis_rate(max as f64 * (1.0 - j as f64 / 4.0)),
            FontId::proportional(11.0),
            MUTED,
        );
        p.line_segment(
            [egui::pos2(chart.left(), y), egui::pos2(chart.right(), y)],
            Stroke::new(1.0, BORDER.gamma_multiply(0.66)),
        );
    }
    let total = graph.step.saturating_mul(graph.points.len() as i64);
    for j in 0..=5 {
        let x = egui::lerp(chart.x_range(), j as f32 / 5.0);
        let age = total * (5 - j) / 5;
        let label = if matches!(range, Range::Fixed(_)) {
            let start = graph.points.first().map_or(0, |p| p.start);
            time_range::axis_label(start + total * j / 5, total)
        } else if j == 5 {
            "Latest".into()
        } else if total <= 3600 {
            format!("-{}m", age / 60)
        } else if total <= 86400 {
            format!("-{}h", age / 3600)
        } else {
            format!("-{}d", age / 86400)
        };
        p.line_segment(
            [egui::pos2(x, chart.top()), egui::pos2(x, chart.bottom())],
            Stroke::new(1.0, BORDER.gamma_multiply(0.30)),
        );
        p.text(
            egui::pos2(x, chart.bottom() + 8.0),
            if j == 0 {
                egui::Align2::LEFT_TOP
            } else if j == 5 {
                egui::Align2::RIGHT_TOP
            } else {
                egui::Align2::CENTER_TOP
            },
            label,
            FontId::proportional(11.0),
            MUTED,
        );
    }
    for (samples, color) in series.into_iter().zip([LILAC, MINT]) {
        let mut run = Vec::new();
        for (i, v) in samples.into_iter().enumerate() {
            if let Some(v) = v {
                run.push(to_pos(i, v));
            } else {
                render_segment(&plot, &run, chart.bottom(), color, smooth);
                run.clear();
            }
        }
        render_segment(&plot, &run, chart.bottom(), color, smooth);
    }
    if let Some(selection) = drag.as_ref()
        && let Some(pos) = pointer
    {
        let a = selection.anchor_x(chart);
        let b = pos.x.clamp(chart.left(), chart.right());
        let band = egui::Rect::from_min_max(
            egui::pos2(a.min(b), chart.top()),
            egui::pos2(a.max(b), chart.bottom()),
        );
        plot.rect_filled(band, 0.0, LILAC.gamma_multiply(0.16));
        for x in [band.left(), band.right()] {
            plot.line_segment(
                [egui::pos2(x, chart.top()), egui::pos2(x, chart.bottom())],
                Stroke::new(1.25, LILAC),
            );
        }
        if let Some(window) = selection.interval(chart, pos.x) {
            let label = time_range::range_caption(window);
            p.text(
                egui::pos2(chart.right() - 5., chart.top() + 7.),
                egui::Align2::RIGHT_TOP,
                label,
                FontId::proportional(12.0),
                TEXT,
            );
        }
    } else if let Some(pos) = response.hover_pos()
        && !graph.points.is_empty()
        && chart.contains(pos)
    {
        let i = (((pos.x - chart.left()) / chart.width() * span - shift)
            .round()
            .max(0.0) as usize)
            .min(graph.points.len() - 1);
        let x = graph.points[i];
        let px = to_pos(i, 0.0).x;
        plot.line_segment(
            [egui::pos2(px, chart.top()), egui::pos2(px, chart.bottom())],
            Stroke::new(1.0, MUTED),
        );
        let label = if x.complete == graph.step as u64 {
            format!(
                "Measured · ↓ {}   ↑ {}",
                rate(x.rx / graph.step as u64),
                rate(x.tx / graph.step as u64)
            )
        } else {
            "Incomplete coverage".into()
        };
        p.text(
            egui::pos2(chart.right() - 5.0, chart.top() + 7.0),
            egui::Align2::RIGHT_TOP,
            label,
            FontId::proportional(12.0),
            TEXT,
        );
    }
    chosen
}

#[cfg(test)]
#[test]
fn overview_autoscale_follows_visible_rates_even_at_idle() {
    let quiet = Graph {
        step: 1,
        resolution: 1,
        points: vec![
            Point {
                rx: 23,
                tx: 12,
                complete: 1,
                ..Default::default()
            },
            Point {
                rx: 19,
                tx: 10,
                complete: 1,
                ..Default::default()
            },
            Point {
                rx: 99_000_000,
                complete: 0,
                ..Default::default()
            },
        ],
    };
    let series = |g, smooth| {
        [
            display_rates(g, false, smooth),
            display_rates(g, true, smooth),
        ]
    };
    let scale = graph_scale(&series(&quiet, false));
    assert_eq!(scale, 25.0);
    assert!(23.0 / scale > 0.9);
    let burst = Graph {
        step: 1,
        resolution: 1,
        points: (0..9)
            .map(|i| Point {
                rx: if i == 4 { 100_000 } else { 100 },
                complete: 1,
                ..Default::default()
            })
            .collect(),
    };
    let raw = graph_scale(&series(&burst, false));
    let smooth_series = series(&burst, true);
    let smooth = graph_scale(&smooth_series);
    assert_eq!(raw, 100_000.);
    assert!(smooth < raw);
    let max = smooth_series
        .iter()
        .flat_map(|v| v.iter().flatten())
        .copied()
        .fold(0.0, f64::max);
    assert!(max <= smooth && max / smooth >= 0.75);
    let tiny = Graph {
        step: 10800,
        resolution: 3600,
        points: vec![Point {
            rx: 1,
            complete: 10800,
            ..Default::default()
        }],
    };
    let scale = graph_scale(&series(&tiny, false));
    assert!((1.0 / 10800.0..0.001).contains(&scale));
    assert_ne!(axis_rate(scale), "0 B/s");
    assert_eq!(graph_scale(&[vec![None], vec![Some(0.0)]]), 1.0);
    assert_eq!(burst.points[4].rx, 100_000);
}
#[cfg(test)]
#[test]
fn display_smoothing_never_bridges_gaps_or_mutates_samples() {
    let pts = vec![
        Point {
            rx: 100,
            complete: 1,
            ..Default::default()
        },
        Point {
            rx: 0,
            complete: 1,
            ..Default::default()
        },
        Point {
            rx: 200,
            complete: 0,
            ..Default::default()
        },
        Point {
            rx: 1000,
            complete: 1,
            ..Default::default()
        },
    ];
    let g = Graph {
        step: 1,
        resolution: 1,
        points: pts,
    };
    assert_eq!(
        display_rates(&g, true, false),
        vec![Some(100.0), Some(0.0), None, Some(1000.0)]
    );
    assert_eq!(
        display_rates(&g, true, true),
        vec![Some(400.0 / 7.0), Some(300.0 / 7.0), None, Some(1000.0)]
    );
    assert_eq!(g.points[0].rx, 100);
    let six_second_span = Graph {
        step: 1,
        resolution: 1,
        points: (0..9)
            .map(|i| Point {
                rx: if i == 4 { 160 } else { 0 },
                complete: 1,
                ..Default::default()
            })
            .collect(),
    };
    let smoothed = display_rates(&six_second_span, true, true);
    assert_eq!(smoothed[4], Some(40.0));
    assert!(smoothed[1].unwrap() > 0.0);
    assert!(smoothed[7].unwrap() > 0.0);
    assert_eq!(smoothed[0], Some(0.0));
    assert_eq!(smoothed[8], Some(0.0));
    assert_eq!(six_second_span.points[4].rx, 160);
    let pts = [
        egui::pos2(0.0, 10.0),
        egui::pos2(4.0, 0.0),
        egui::pos2(8.0, 12.0),
    ];
    let c = curve(&pts);
    assert_eq!(c[0], pts[0]);
    assert_eq!(c[4], pts[1]);
    assert_eq!(c[8], pts[2]);
    assert!(c[..=4].iter().all(|p| (0.0..=10.0).contains(&p.y)));
    assert!(c[4..].iter().all(|p| (0.0..=12.0).contains(&p.y)));
}
impl eframe::App for Fluorite {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.poll();
        if !self.demo
            && self.ask_setup.poll(
                ui.ctx(),
                self.page == Page::Firewall && !self.advanced_rules,
            )
        {
            if let Some(view) = &mut self.protect {
                view.refresh_policy();
            }
            if let Some(fw) = &mut self.firewall {
                fw.refresh();
            }
        }
        ui.ctx().request_repaint_after(Duration::from_millis(250));
        ui.painter().rect_filled(ui.max_rect(), 0., BG);
        egui::Frame::new()
            .fill(BG)
            .inner_margin(16.0)
            .show(ui, |ui| {
                self.topbar(ui);
                ui.add_space(if self.page == Page::Traffic {
                    6.0
                } else {
                    14.0
                });
                let body_height = ui.available_height();
                if self.page == Page::Traffic && self.detail.is_none() {
                    self.traffic(ui, body_height);
                } else if matches!(self.page, Page::Firewall | Page::Destinations) {
                    self.other_page(ui);
                } else {
                    egui::ScrollArea::vertical()
                        .id_salt("page-content")
                        .auto_shrink([false, false])
                        .show(ui, |ui| {
                            if self.page == Page::Traffic {
                                self.traffic(ui, body_height);
                            } else {
                                self.other_page(ui);
                            }
                        });
                }
            });
        if let Some(editor) = &mut self.range_editor {
            match editor.ui(ui.ctx(), self.snapshot.as_ref().map(|s| s.watermark)) {
                time_range::EditorOutcome::Open => {}
                time_range::EditorOutcome::Cancel => self.range_editor = None,
                time_range::EditorOutcome::Apply(window) => {
                    self.range_editor = None;
                    self.range = Range::Fixed(window);
                    self.change();
                }
            }
        }
        if let Some(editor) = &mut self.profile_editor {
            let (done, refresh) = editor.ui(ui.ctx());
            if done {
                self.profile_editor = None;
            }
            if refresh {
                if let Some(view) = &mut self.protect {
                    view.refresh_policy();
                }
                if let Some(fw) = &mut self.firewall {
                    fw.refresh();
                }
            }
        }
        if !self.demo {
            self.ask_setup.modal(ui.ctx());
        }
        window_chrome::resize_edges(ui.ctx());
    }
}
fn run_ui() -> eframe::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let demo = args.iter().any(|a| a == "--demo");
    let dx12 = args.iter().any(|a| a == "--dx12") || !gl_probe::available();
    let renderer = if dx12 {
        eframe::Renderer::Wgpu
    } else {
        eframe::Renderer::Glow
    };
    eprintln!("Renderer: {}", if dx12 { "Direct3D 12" } else { "OpenGL" });

    // Compatibility renderer: Prefer a low-power hardware
    // adapter; Windows' WARP CPU adapter is eligible if no hardware can
    // present. We use the OS shader compiler, without extra DXC DLLs.
    let mut setup = eframe::egui_wgpu::WgpuSetupCreateNew::without_display_handle();
    setup.instance_descriptor.backends = wgpu::Backends::DX12;
    setup
        .instance_descriptor
        .backend_options
        .dx12
        .shader_compiler = wgpu::Dx12Compiler::Fxc;
    setup.power_preference = wgpu::PowerPreference::LowPower;
    // This is a tiny dashboard, not a game. Keep egui's tested device
    // requirements but request the allocator's memory-oriented block sizes.
    let original = std::sync::Arc::clone(&setup.device_descriptor);
    setup.device_descriptor = std::sync::Arc::new(move |adapter| {
        let mut desc = original(adapter);
        desc.memory_hints = wgpu::MemoryHints::MemoryUsage;
        desc
    });
    setup.native_adapter_selector = Some(std::sync::Arc::new(|adapters, surface| {
        adapters
            .iter()
            .filter(|a| surface.is_none_or(|s| a.is_surface_supported(s)))
            .min_by_key(|a| match a.get_info().device_type {
                wgpu::DeviceType::IntegratedGpu => 0,
                wgpu::DeviceType::DiscreteGpu => 1,
                wgpu::DeviceType::VirtualGpu => 2,
                wgpu::DeviceType::Other => 3,
                wgpu::DeviceType::Cpu => 4,
            })
            .cloned()
            .ok_or_else(|| "No Direct3D 12 adapter can present the window.".into())
    }));
    let wgpu_options = eframe::WgpuConfiguration {
        wgpu_setup: eframe::egui_wgpu::WgpuSetup::CreateNew(setup),
        ..Default::default()
    };

    if args.iter().any(|a| a == "--ask-prompt") {
        return ask_prompt::run(eframe::NativeOptions {
            renderer,
            wgpu_options,
            ..Default::default()
        });
    }
    eframe::run_native(
        "fluorite",
        eframe::NativeOptions {
            viewport: egui::ViewportBuilder::default()
                .with_inner_size([1320.0, 900.0])
                .with_min_inner_size([850.0, 640.0])
                .with_decorations(false)
                .with_resizable(true),
            renderer,
            wgpu_options,
            ..Default::default()
        },
        Box::new(|cc| Ok(Box::new(Fluorite::new(cc, demo)))),
    )
}

fn main() {
    if std::env::args().any(|a| a == "--probe-renderer") {
        println!(
            "{}",
            if gl_probe::available() {
                "OpenGL"
            } else {
                "Direct3D 12"
            }
        );
        return;
    }
    if let Err(e) = run_ui() {
        use windows_sys::Win32::UI::WindowsAndMessaging::{MB_ICONERROR, MB_OK, MessageBoxW};
        let caption: Vec<u16> = "fluorite".encode_utf16().chain([0]).collect();
        let message: Vec<u16> = format!(
            "Unable to open the fluorite window. Monitoring continues independently. Try the compatibility mode from the tray.\n\n{e}"
        )
        .encode_utf16()
        .chain([0])
        .collect();
        eprintln!("{e}");
        unsafe {
            MessageBoxW(
                std::ptr::null_mut(),
                message.as_ptr(),
                caption.as_ptr(),
                MB_OK | MB_ICONERROR,
            );
        }
        std::process::exit(1);
    }
}
fn profile_names(mask: u32) -> String {
    if mask == 0 {
        return "All profiles".into();
    }
    if mask > 7 {
        return "Unknown profile".into();
    }
    [(1, "Domain"), (2, "Private"), (4, "Public")]
        .into_iter()
        .filter(|(n, _)| mask & n != 0)
        .map(|(_, s)| s)
        .collect::<Vec<_>>()
        .join(", ")
}
enum FirewallJob {
    List(model::PolicyStore),
    Review(model::RuleRow),
    Edit {
        id: String,
        token: String,
        enabled: bool,
    },
}
enum FirewallResult {
    Rows(Vec<model::RuleRow>),
    Reviewed(
        Option<Result<model::RuleReview, String>>,
        Result<model::RuleStatus, String>,
    ),
    Edited(model::RuleReview),
}
struct FirewallView {
    store: model::PolicyStore,
    rows: Vec<model::RuleRow>,
    filter: String,
    selected: Option<model::RuleRow>,
    profile_request: Option<model::RuleRow>,
    remove_request: Option<model::RuleRow>,
    review: Option<model::RuleReview>,
    status: Option<model::RuleStatus>,
    jobs: Option<SyncSender<FirewallJob>>,
    replies: Option<Receiver<Result<FirewallResult, String>>>,
    busy: bool,
    message: Option<String>,
    demo: bool,
}
impl FirewallView {
    fn new(demo: bool) -> Self {
        let (jobs, replies) = if demo {
            (None, None)
        } else {
            let (t, r) = mpsc::sync_channel::<FirewallJob>(1);
            let (o, rx) = mpsc::sync_channel(1);
            std::thread::spawn(move || {
                while let Ok(job) = r.recv() {
                    let result = match job {
                        FirewallJob::List(store) => {
                            model::firewall_rules(store).map(FirewallResult::Rows)
                        }
                        FirewallJob::Review(row) => {
                            let review = row
                                .editable
                                .then(|| model::review_rule(&row.id).map_err(|e| e.to_string()));
                            let status =
                                model::rule_status(&row.id, &row.source).map_err(|e| e.to_string());
                            Ok(FirewallResult::Reviewed(review, status))
                        }
                        FirewallJob::Edit { id, token, enabled } => {
                            model::set_rule(&id, &token, enabled).map(FirewallResult::Edited)
                        }
                    }
                    .map_err(|e| e.to_string());
                    if o.send(result).is_err() {
                        break;
                    }
                }
            });
            (Some(t), Some(rx))
        };
        let mut s = Self {
            store: model::PolicyStore::Local,
            rows: Vec::new(),
            filter: String::new(),
            selected: None,
            profile_request: None,
            remove_request: None,
            review: None,
            status: None,
            jobs,
            replies,
            busy: false,
            message: None,
            demo,
        };
        s.refresh();
        s
    }
    fn submit(&mut self, job: FirewallJob) {
        if self.busy || self.demo {
            return;
        }
        if let Some(tx) = &self.jobs
            && tx.try_send(job).is_ok()
        {
            self.busy = true;
            self.message = None;
        }
    }
    fn refresh(&mut self) {
        if self.demo {
            self.rows = (0..5)
                .map(|i| model::RuleRow {
                    id: format!("demo-{i}"),
                    name: [
                        "Browser: web access",
                        "Game client: inbound",
                        "Cloud sync: outgoing",
                        "Remote access: public network",
                        "Example legacy rule",
                    ][i]
                        .into(),
                    source: if self.store == model::PolicyStore::Local {
                        "PersistentStore"
                    } else {
                        "ActiveStore"
                    }
                    .into(),
                    group: "Example rules".into(),
                    app: format!("C:\\Demo\\application-{i}.exe"),
                    package: String::new(),
                    source_type: 1,
                    enabled: if i == 4 { 2 } else { 1 },
                    direction: if i == 1 || i == 3 { 1 } else { 2 },
                    action: if i == 1 || i == 3 { 4 } else { 2 },
                    profiles: if i == 3 { 4 } else { 0 },
                    editable: false,
                })
                .collect();
            return;
        }
        self.submit(FirewallJob::List(self.store));
    }
    fn poll(&mut self) {
        let result = self.replies.as_ref().and_then(|r| r.try_recv().ok());
        if let Some(reply) = result {
            self.busy = false;
            match reply {
                Ok(FirewallResult::Rows(rows)) => {
                    self.rows = rows;
                    self.selected = None;
                    self.review = None;
                    self.status = None;
                    self.message = None;
                }
                Ok(FirewallResult::Reviewed(review, status)) => {
                    self.review = review.and_then(|r| match r {
                        Ok(r) => Some(r),
                        Err(e) => {
                            self.message = Some(e);
                            None
                        }
                    });
                    self.status = Some(status.unwrap_or_else(|e| model::RuleStatus {
                        label: "Unknown / conditional".into(),
                        reason: format!("Effective comparison unavailable: {e}"),
                        conflicts: Vec::new(),
                    }));
                }
                Ok(FirewallResult::Edited(review)) => {
                    if let Some(s) = &mut self.selected {
                        s.enabled = review.enabled;
                        if let Some(row) = self.rows.iter_mut().find(|r| r.id == s.id) {
                            row.enabled = review.enabled;
                        }
                    }
                    self.message = Some("Windows Firewall rule updated and read back.".into());
                    self.review = Some(review);
                    self.status = None;
                    if let Some(row) = self.selected.clone() {
                        self.submit(FirewallJob::Review(row));
                    }
                }
                Err(e) => {
                    self.message = Some(e);
                    self.status = None;
                    self.review = None;
                }
            }
        }
    }
    fn choose(&mut self, row: model::RuleRow) {
        self.review = None;
        self.status = None;
        self.selected = Some(row.clone());
        if !self.demo {
            self.submit(FirewallJob::Review(row));
        }
    }
    fn ui(&mut self, ui: &mut egui::Ui) {
        self.poll();
        ui.label(RichText::new("Firewall").size(30.0).strong());
        ui.label(muted("Windows Defender Firewall is the source of truth."));
        ui.add_space(16.0);
        ui.horizontal(|ui| {
            let mut new_store = self.store;
            ui.add_enabled_ui(!self.busy, |ui| {
                ui.selectable_value(&mut new_store, model::PolicyStore::Local, "Local rules");
                ui.selectable_value(
                    &mut new_store,
                    model::PolicyStore::Effective,
                    "Effective policy",
                );
                if ui.button("Refresh").clicked() {
                    self.refresh();
                }
            });
            if new_store != self.store {
                self.store = new_store;
                self.rows.clear();
                self.selected = None;
                self.status = None;
                self.review = None;
                self.refresh();
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut self.filter)
                        .hint_text("Search rules or apps")
                        .desired_width(220.0),
                );
            });
        });
        if self.busy {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label(muted("Reading native policy…"));
            });
        }
        if let Some(m) = &self.message {
            ui.label(RichText::new(m).color(AMBER));
        }
        ui.add_space(10.0);
        let width = ui.available_width();
        let mut chosen = None;
        panel().show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    text(format!("{} rules", self.rows.len()))
                        .size(17.0)
                        .strong(),
                );
                ui.label(muted(if self.store == model::PolicyStore::Effective {
                    "Effective store · read-only"
                } else {
                    "Persistent store · eligible rules editable"
                }));
            });
            ui.add_space(8.0);
            let needle = self.filter.to_lowercase();
            egui::ScrollArea::vertical()
                .id_salt("advanced-rule-list")
                .max_height((ui.clip_rect().bottom() - ui.cursor().top() - 25.).max(85.))
                .show(ui, |ui| {
                    egui::Grid::new("rules")
                        .num_columns(4)
                        .striped(true)
                        .min_col_width((width - 90.0).max(140.0) / 4.0)
                        .spacing([12., 8.])
                        .show(ui, |ui| {
                            for label in ["RULE", "DIRECTION", "ACTION", "ENABLED"] {
                                ui.label(muted(label).size(11.));
                            }
                            ui.end_row();
                            for row in &self.rows {
                                if !needle.is_empty()
                                    && !format!("{} {} {} {}", row.name, row.app, row.group, row.id)
                                        .to_lowercase()
                                        .contains(&needle)
                                {
                                    continue;
                                }
                                let label = if row.name.is_empty() {
                                    &row.id
                                } else {
                                    &row.name
                                };
                                if ui
                                    .add_enabled(
                                        !self.busy,
                                        egui::Button::selectable(
                                            self.selected.as_ref().is_some_and(|r| r.id == row.id),
                                            label,
                                        )
                                        .wrap_mode(egui::TextWrapMode::Truncate),
                                    )
                                    .on_hover_text(format!("{label}\n{}", row.app))
                                    .clicked()
                                {
                                    chosen = Some(row.clone());
                                }
                                ui.label(if row.direction == 1 {
                                    "Inbound"
                                } else if row.direction == 2 {
                                    "Outbound"
                                } else {
                                    "Unknown"
                                });
                                ui.label(
                                    RichText::new(if row.action == 2 {
                                        "Allow"
                                    } else if row.action == 4 {
                                        "Block"
                                    } else {
                                        "Other"
                                    })
                                    .color(if row.action == 4 { AMBER } else { MINT }),
                                );
                                ui.label(
                                    RichText::new(if row.enabled == 1 {
                                        "Enabled"
                                    } else if row.enabled == 2 {
                                        "Disabled"
                                    } else {
                                        "Unknown"
                                    })
                                    .color(if row.enabled == 1 { MINT } else { MUTED }),
                                );
                                ui.end_row();
                            }
                        });
                });
        });
        if let Some(row) = chosen {
            self.choose(row);
        }
        if let Some(row) = self.selected.clone() {
            let mut open = true;
            egui::Window::new("Rule details").open(&mut open).collapsible(false).default_width(640.).vscroll(true).show(ui.ctx(),|ui|{
                ui.label(text(&row.name).size(18.0).strong());
                ui.label(muted(format!("Rule ID: {}",row.id)));ui.label(muted(format!("Origin: {}",row.source)));
                if !row.app.is_empty(){ui.label(text(&row.app));}
                ui.label(muted(format!("{} | {} | {}",profile_names(row.profiles),if row.direction==1{"Inbound"}else{"Outbound"},if row.action==4{"Block"}else{"Allow"})));
                ui.horizontal(|ui|{
                    ui.label(muted("Effective status:"));
                    let label=self.status.as_ref().map(|s|s.label.as_str()).unwrap_or(if row.enabled==2{"Disabled"}else if self.busy{"Checking..."}else{"Unknown / conditional"});
                    ui.label(RichText::new(label).color(match label{"Disabled"=>MUTED,"Active"=>MINT,_=>AMBER}).strong());
                });
                if let Some(status)=&self.status{
                    ui.label(muted(&status.reason));
                    if !status.conflicts.is_empty(){
                        ui.label(text("Overlapping Windows Firewall rules").strong());
                        for conflict in &status.conflicts{ui.label(muted(conflict));}
                    }
                }else if row.enabled==1{
                    ui.label(muted("Enabled is administrative state, not proof every connection is permitted."));
                }
                if self.demo{ui.label(muted("Demo only: does not change firewall rules."));}
                else if row.editable{
                    if ui.add_enabled(!self.busy,egui::Button::new("Remove this rule…")).clicked(){self.remove_request=Some(row.clone());}
                    if let Some(review)=self.review.clone(){
                        if review.path!=row.app && !review.path.eq_ignore_ascii_case(&row.app){ui.label(RichText::new("Application scope differs; refresh before editing.").color(AMBER));}
                        else {
                            let enable=review.enabled==2;
                            ui.label(muted("The reviewed local Windows Firewall rule will be modified directly."));
                            if ui.add_enabled(!self.busy,egui::Button::new(if enable{"Enable this rule"}else{"Disable this rule"})).clicked(){
                                self.submit(FirewallJob::Edit{id:row.id.clone(),token:review.version,enabled:enable});
                            }
                            if ui.add_enabled(!self.busy,egui::Button::new("Change network profiles…")).clicked(){
                                self.profile_request=Some(row.clone());
                            }
                        }
                    }else{ui.label(muted("Waiting for exact rule review."));}
                }else{ui.label(muted("Read-only: effective, protected or unsupported rule scope."));}
            });
            if !open || self.profile_request.is_some() || self.remove_request.is_some() {
                self.selected = None;
                self.review = None;
                self.status = None;
            }
        }
    }
}

enum SettingJob {
    Read,
    Apply { expected: i64, desired: i64 },
}
struct SettingReply {
    value: Option<i64>,
    error: Option<String>,
}
struct SettingsView {
    dns: dns_lookup::SettingsView,
    current: Option<i64>,
    desired: i64,
    confirm: bool,
    busy: bool,
    error: Option<String>,
    jobs: Option<SyncSender<SettingJob>>,
    replies: Option<Receiver<SettingReply>>,
    demo: bool,
}
fn retention_label(value: i64) -> String {
    if value == model::YEAR {
        "1 year".into()
    } else if value % 86400 == 0 {
        format!("{} days", value / 86400)
    } else if value % 3600 == 0 {
        format!("{} hours", value / 3600)
    } else {
        format!("{} seconds", value)
    }
}
impl SettingsView {
    fn new(demo: bool) -> Self {
        let (jobs, replies) = if demo {
            (None, None)
        } else {
            let (tx, rx) = mpsc::sync_channel(1);
            let (ot, or) = mpsc::sync_channel(1);
            std::thread::spawn(move || {
                while let Ok(job) = rx.recv() {
                    let response = match job {
                        SettingJob::Read => match model::retention() {
                            Ok(v) => SettingReply {
                                value: Some(v),
                                error: None,
                            },
                            Err(e) => SettingReply {
                                value: None,
                                error: Some(e.to_string()),
                            },
                        },
                        SettingJob::Apply { expected, desired } => {
                            match model::set_retention(expected, desired) {
                                Ok(v) => SettingReply {
                                    value: Some(v),
                                    error: None,
                                },
                                Err(e) => SettingReply {
                                    value: model::retention().ok(),
                                    error: Some(format!(
                                        "Change could not be confirmed: {e}. Review the current value before trying again."
                                    )),
                                },
                            }
                        }
                    };
                    if ot.send(response).is_err() {
                        break;
                    }
                }
            });
            (Some(tx), Some(or))
        };
        let mut v = Self {
            dns: dns_lookup::SettingsView::new(demo),
            current: demo.then_some(model::YEAR),
            desired: model::YEAR,
            confirm: false,
            busy: false,
            error: None,
            jobs,
            replies,
            demo,
        };
        v.send(SettingJob::Read);
        v
    }
    fn send(&mut self, job: SettingJob) {
        if self.busy || self.demo {
            return;
        }
        if let Some(tx) = &self.jobs
            && tx.try_send(job).is_ok()
        {
            self.busy = true;
            self.error = None;
            self.confirm = false;
        }
    }
    fn ui(&mut self, ui: &mut egui::Ui) {
        if let Some(reply) = self.replies.as_ref().and_then(|r| r.try_recv().ok()) {
            self.busy = false;
            self.current = reply.value;
            self.error = reply.error;
            if let Some(v) = reply.value {
                self.desired = v;
            }
        }
        ui.label(RichText::new("Settings").size(30.0).strong());
        ui.label(muted("Local-only, no telemetry or subscription."));
        ui.add_space(18.0);
        panel().show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.heading("History");
            if let Some(current) = self.current {
                ui.add_enabled_ui(!self.busy && !self.demo, |ui| {
                    let before = self.desired;
                    ui.horizontal_wrapped(|ui| {
                        ui.label(muted("Keep traffic for"));
                        egui::ComboBox::from_id_salt("retention-policy")
                            .selected_text(retention_label(self.desired))
                            .show_ui(ui, |ui| {
                                for n in [
                                    3600,
                                    86400,
                                    7 * 86400,
                                    30 * 86400,
                                    90 * 86400,
                                    180 * 86400,
                                    model::YEAR,
                                ] {
                                    ui.selectable_value(&mut self.desired, n, retention_label(n));
                                }
                            });
                        if before != self.desired {
                            self.confirm = false;
                        }
                        if ui
                            .add_enabled(
                                self.desired != current
                                    && (self.desired >= current || self.confirm),
                                egui::Button::new("Apply retention"),
                            )
                            .clicked()
                        {
                            self.send(SettingJob::Apply {
                                expected: current,
                                desired: self.desired,
                            });
                        }
                        if ui.button("Refresh").clicked() {
                            self.send(SettingJob::Read);
                        }
                    });
                    if self.desired < current {
                        ui.label(
                            RichText::new("Older history will be permanently removed.")
                                .color(AMBER),
                        );
                        ui.checkbox(
                            &mut self.confirm,
                            "I understand older history will be deleted",
                        );
                    }
                });
            } else {
                ui.label(muted("Retention unavailable."));
                if ui
                    .add_enabled(!self.busy && !self.demo, egui::Button::new("Refresh"))
                    .clicked()
                {
                    self.send(SettingJob::Read);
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
        ui.add_space(12.0);
        self.dns.ui(ui);
    }
}

#[cfg(test)]
#[test]
fn actual_graph_widget_pins_window_from_press_not_moving_live_data() {
    let ctx = egui::Context::default();
    let graph_at = |start: i64| Graph {
        step: 1,
        resolution: 1,
        points: (0..300)
            .map(|i| Point {
                start: start + i,
                complete: 1,
                observed: 1,
                ..Default::default()
            })
            .collect(),
    };
    let original = graph_at(1000);
    let shifted = graph_at(1030);
    let mut drag = None;
    let mut left = egui::Pos2::ZERO;
    let mut right = egui::Pos2::ZERO;
    let input = |events| egui::RawInput {
        screen_rect: Some(egui::Rect::from_min_size(
            egui::Pos2::ZERO,
            Vec2::new(850., 640.),
        )),
        events,
        ..Default::default()
    };
    ctx.run_ui(input(vec![]), |ui| {
        let chart_left = ui.cursor().left() + 72.;
        let chart_width = ui.available_width() - 84.;
        let y = ui.cursor().top() + 35.;
        left = egui::pos2(chart_left + chart_width * 0.2, y);
        right = egui::pos2(chart_left + chart_width * 0.7, y);
        assert!(draw_graph(ui, &original, true, 0., Range::Live, &mut drag).is_none());
    })
    .drop_without_applying_deltas();
    let button = |pos, pressed| egui::Event::PointerButton {
        pos,
        pressed,
        button: egui::PointerButton::Primary,
        modifiers: egui::Modifiers::default(),
    };
    ctx.run_ui(
        input(vec![egui::Event::PointerMoved(left), button(left, true)]),
        |ui| {
            assert!(draw_graph(ui, &original, true, 0., Range::Live, &mut drag).is_none());
        },
    )
    .drop_without_applying_deltas();
    assert_eq!(drag.as_ref().unwrap().graph.points[0].start, 1000);
    ctx.run_ui(input(vec![egui::Event::PointerMoved(right)]), |ui| {
        assert!(draw_graph(ui, &shifted, true, 0., Range::Live, &mut drag).is_none());
    })
    .drop_without_applying_deltas();
    let mut selected = None;
    ctx.run_ui(input(vec![button(right, false)]), |ui| {
        selected = draw_graph(ui, &shifted, true, 0., Range::Live, &mut drag);
    })
    .drop_without_applying_deltas();
    assert_eq!(selected, time_range::FixedWindow::new(1060, 1210, 1));
    assert!(drag.is_none());
}

#[cfg(test)]
#[test]
fn fixed_window_bounds_are_shared_and_pinned_across_refreshes() {
    let window = time_range::FixedWindow::new(1800, 2400, 5).unwrap();
    let range = Range::Fixed(window);
    assert_eq!(range.bounds(3000), (1800, 2400, 5));
    assert_eq!(range.bounds(3600), (1800, 2400, 5));
    assert_eq!(range.values(), (600, 5));
    assert_eq!(Range::Live.bounds(3600), (3300, 3600, 1));
    let demo = demo_snapshot(range, &AppSelector::All);
    assert_eq!(demo.end, 2400);
    assert_eq!(demo.graph.points[0].start, 1800);
    assert_eq!(demo.graph.points.len(), 120);
    assert_eq!(demo.apps.observed, 600);
    assert!(demo.provisional.is_none());
}
