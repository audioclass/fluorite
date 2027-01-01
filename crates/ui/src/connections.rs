//! Bounded, foreground-only view of retained packet peers. Offline country estimates;
//! passive DNS evidence and optional foreground-only PTR hints. Endpoint keys are measured peers, not socket inventory.
use super::*;
use fluorite_ipc::model::{PeerName, PeerRow, Peers, Transport};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Sort {
    Total,
    Download,
    Upload,
    Events,
}
impl Sort {
    pub(super) const ALL: [Self; 4] = [Self::Total, Self::Download, Self::Upload, Self::Events];
    pub(super) fn label(self) -> &'static str {
        match self {
            Self::Total => "Total",
            Self::Download => "Download",
            Self::Upload => "Upload",
            Self::Events => "Events",
        }
    }
    pub(super) fn amount(self, traffic: [u64; 3]) -> u128 {
        match self {
            Self::Total => traffic[0] as u128 + traffic[1] as u128,
            Self::Download => traffic[1] as u128,
            Self::Upload => traffic[0] as u128,
            Self::Events => traffic[2] as u128,
        }
    }
}
pub(super) fn total_size(traffic: [u64; 3]) -> String {
    let total = Sort::Total.amount(traffic);
    u64::try_from(total).map_or_else(|_| format!("{total} B"), size)
}
fn listed_protocols(peers: &Peers) -> [[u64; 3]; 2] {
    let mut stats = [[0; 3]; 2];
    for row in &peers.rows {
        let n = usize::from(row.transport == Transport::Udp);
        for (subtotal, val) in stats[n].iter_mut().zip(row.traffic) {
            // The authenticated decoder checked exact non-overflowing conservation.
            *subtotal += val;
        }
    }
    stats
}
/// Enrich once per received snapshot on its foreground worker, not every repaint.
pub(super) fn locations_for(peers: &Peers) -> Vec<geo::Location> {
    let mut cached = HashMap::<std::net::IpAddr, geo::Location>::new();
    peers
        .rows
        .iter()
        .map(|row| {
            let ip = row.address.ip();
            cached.entry(ip).or_insert_with(|| geo::lookup(ip)).clone()
        })
        .collect()
}
pub(super) fn location_cell(ui: &mut egui::Ui, location: Option<&geo::Location>) {
    let label = location.map_or("Unknown", geo::Location::label);
    let note = match location {
        Some(geo::Location::Country { code, .. }) => format!(
            "{code} • Estimated IP country; VPNs, CDNs and shared addresses can differ from the actual service location."
        ),
        Some(geo::Location::Local(_) | geo::Location::Reserved(_)) => {
            "Local or special-purpose address, not a public country estimate.".into()
        }
        _ => "No reliable country estimate is available.".into(),
    };
    ui.horizontal(|ui| {
        if let Some(code) = location.and_then(geo::Location::code) {
            let _ = geo_map::flag(ui, code);
        }
        ui.add(egui::Label::new(text(label)).wrap_mode(egui::TextWrapMode::Truncate))
    })
    .inner
    .on_hover_text(note);
}
pub(super) fn sources_button(ui: &mut egui::Ui) {
    ui.menu_button("Sources", |ui| {
        ui.label(muted(geo::data_source()));
        if let Some(version) = geo::data_version() {
            ui.label(muted(format!("Country data: {version} · modified format")));
        } else {
            ui.label(muted("Offline country data not included in this build."));
        }
        ui.hyperlink_to("DB-IP", "https://db-ip.com/");
        ui.hyperlink_to("GeoNames", "https://www.geonames.org/");
        ui.hyperlink_to("CC BY 4.0", "https://creativecommons.org/licenses/by/4.0/");
        ui.hyperlink_to(
            "Natural Earth (public domain)",
            "https://www.naturalearthdata.com/about/terms-of-use/",
        );
        ui.hyperlink_to("flag-icons (MIT)", "https://github.com/lipis/flag-icons");
        egui::ScrollArea::vertical()
            .max_height(180.)
            .show(ui, |ui| {
                ui.label(include_str!("../assets/geo-map/LICENSE.flag-icons"));
            });
    });
}
pub(super) fn hostname_cell(ui: &mut egui::Ui, name: &PeerName) {
    if !dns_lookup::display_enabled() {
        ui.label(muted("-"));
        return;
    }
    match name {
        PeerName::Observed(n) => {
            ui.add(egui::Label::new(text(n)).wrap_mode(egui::TextWrapMode::Truncate)).on_hover_text(format!("{n} — Recent DNS answer observed in the same process lifetime before traffic. TTL unavailable; not verified endpoint identity."));
        }
        PeerName::Ambiguous { names, more } => {
            let hint = if names.is_empty() {
                "Recent observed DNS names conflict; individual names unavailable.".into()
            } else {
                format!(
                    "Observed DNS names (not endpoint identity):\n{}{}",
                    names.join("\n"),
                    if *more {
                        "\nAdditional names omitted"
                    } else {
                        ""
                    }
                )
            };
            ui.menu_button(RichText::new("Multiple names").color(AMBER), |ui| {
                ui.label(muted("Observed DNS names"));
                if names.is_empty() {
                    ui.label(muted("Individual names unavailable."));
                }
                for n in names {
                    ui.label(text(n));
                }
                if *more {
                    ui.label(muted("Additional names omitted."));
                }
                if !names.is_empty() && ui.button("Copy names").clicked() {
                    ui.ctx().copy_text(names.join("\n"));
                    ui.close();
                }
            })
            .response
            .on_hover_text(hint);
        }
        PeerName::Possible { names, more } => {
            if names.len() == 1 {
                ui.add(
                    egui::Label::new(muted(format!("{} · Possible", names[0])))
                        .wrap_mode(egui::TextWrapMode::Truncate),
                )
                .on_hover_text(format!(
                    "{} - Observed or saved DNS mapping; not attributed to this application.",
                    names[0]
                ));
            } else {
                ui.menu_button(RichText::new("Possible names").color(AMBER), |ui| {
                    for n in names {
                        ui.label(text(n));
                    }
                    if *more {
                        ui.label(muted("Additional names may exist."));
                    }
                    if ui.button("Copy names").clicked() {
                        ui.ctx().copy_text(names.join("\n"));
                        ui.close();
                    }
                })
                .response
                .on_hover_text(
                    "Observed or saved DNS mappings; not attributed to this application.",
                );
            }
        }
        PeerName::Reverse(n) => {
            if dns_lookup::reverse_enabled() {
                ui.add(egui::Label::new(muted(format!("{n} · PTR"))).wrap_mode(egui::TextWrapMode::Truncate))
                    .on_hover_text("Reverse DNS from your configured resolver. This is not the domain the app necessarily contacted.");
            } else {
                ui.label(muted("-"));
            }
        }
        PeerName::Unknown => {
            ui.label(muted("—")).on_hover_text(
                "No recent attributable DNS answer; IP shown without a guessed name.",
            );
        }
    }
}
fn rank_rows(
    peers: &Peers,
    locations: &[geo::Location],
    filter: &str,
    protocol: Option<Transport>,
    sort: Sort,
) -> Vec<usize> {
    let filter = filter.trim().to_lowercase();
    let mut rows: Vec<_> = peers
        .rows
        .iter()
        .enumerate()
        .filter(|(i, row)| {
            protocol.is_none_or(|t| t == row.transport)
                && (filter.is_empty()
                    || row
                        .address
                        .to_string()
                        .to_ascii_lowercase()
                        .contains(&filter)
                    || (dns_lookup::display_enabled() && (matches!(&row.name, PeerName::Observed(name) if name.contains(&filter)) || matches!(&row.name,PeerName::Ambiguous{names,..}|PeerName::Possible{names,..} if names.iter().any(|n|n.contains(&filter))) || (dns_lookup::reverse_enabled() && matches!(&row.name,PeerName::Reverse(name) if name.contains(&filter)))))
                    || row.transport.label().to_ascii_lowercase().contains(&filter)
                    || locations.get(*i).is_some_and(|g| {
                        g.label().to_lowercase().contains(&filter)
                            || g.code().is_some_and(|c| c.to_ascii_lowercase() == filter)
                    }))
        })
        .map(|(i, _)| i)
        .collect();
    rows.sort_unstable_by_key(|i| {
        let row = &peers.rows[*i];
        (
            std::cmp::Reverse(sort.amount(row.traffic)),
            row.address,
            row.transport,
        )
    });
    rows
}
struct Request {
    generation: u64,
    app: AppSelector,
    scope: TrafficScope,
}
struct Snapshot {
    locations: Vec<geo::Location>,
    peers: Peers,
    apps: Option<Apps>,
    time: Instant,
}
struct Reply {
    generation: u64,
    result: Result<Snapshot, String>,
}
fn fetch(req: &Request) -> Result<Snapshot, String> {
    let mut peers = model::peers_scoped(&req.app, req.scope).map_err(|e| e.to_string())?;
    dns_lookup::enrich(&mut peers);
    // The application picker is the top retained apps in the *same* window.
    // An independent catalog failure must not invalidate the peer response.
    let apps = model::apps_scoped(peers.start, peers.end, 1, req.scope)
        .ok()
        .filter(|a| a.observed == peers.observed && a.complete == peers.complete);
    Ok(Snapshot {
        locations: locations_for(&peers),
        peers,
        apps,
        time: Instant::now(),
    })
}
fn start_worker(ctx: egui::Context) -> (SyncSender<Request>, Receiver<Reply>) {
    let (tx, rx) = mpsc::sync_channel::<Request>(1);
    let (replies, out) = mpsc::sync_channel(1);
    std::thread::spawn(move || {
        while let Ok(req) = rx.recv() {
            let reply = Reply {
                generation: req.generation,
                result: fetch(&req),
            };
            if replies.send(reply).is_err() {
                break;
            }
            ctx.request_repaint();
        }
    });
    (tx, out)
}
fn demo_snapshot(app: &AppSelector) -> Snapshot {
    let demo_apps = [
        ("app:C:\\Example\\Browser.exe", [22_000, 1_560_000, 116]),
        ("app:C:\\Example\\Sync.exe", [1_200_000, 2_200_000, 220]),
        ("@unknown", [30, 150, 3]),
    ];
    let mk = |proto: Transport, address: &str, traffic| PeerRow {
        name: PeerName::Unknown,
        transport: proto,
        address: address.parse().unwrap(),
        traffic,
    };
    let rows = match app {
        AppSelector::All => vec![
            mk(Transport::Tcp, "192.0.2.10:443", [22_000, 1_560_000, 116]),
            mk(
                Transport::Tcp,
                "[2001:db8::a]:443",
                [1_200_000, 2_200_000, 220],
            ),
            mk(Transport::Udp, "198.51.100.9:53", [30, 150, 3]),
        ],
        AppSelector::Path(path) if path.ends_with("Browser.exe") => vec![mk(
            Transport::Tcp,
            "192.0.2.10:443",
            [22_000, 1_560_000, 116],
        )],
        AppSelector::Path(path) if path.ends_with("Sync.exe") => vec![mk(
            Transport::Tcp,
            "[2001:db8::a]:443",
            [1_200_000, 2_200_000, 220],
        )],
        AppSelector::Unknown => vec![mk(Transport::Udp, "198.51.100.9:53", [30, 150, 3])],
        _ => vec![],
    };
    let total = rows.iter().fold([0; 3], |mut sum, row| {
        for (s, n) in sum.iter_mut().zip(row.traffic) {
            *s += n;
        }
        sum
    });
    let app_total = demo_apps.iter().fold([0; 3], |mut sum, (_, tr)| {
        for (s, n) in sum.iter_mut().zip(*tr) {
            *s += n;
        }
        sum
    });
    let end = unix_now();
    Snapshot {
        locations: rows
            .iter()
            .map(|row| geo::lookup(row.address.ip()))
            .collect(),
        peers: Peers {
            start: end - 274,
            end,
            observed: 274,
            complete: 270,
            total,
            other: [0; 3],
            rows,
        },
        apps: Some(Apps {
            resolution: 1,
            observed: 274,
            complete: 270,
            total: app_total,
            other: [0; 3],
            rows: demo_apps
                .into_iter()
                .map(|(key, traffic)| AppRow {
                    key: key.into(),
                    traffic,
                })
                .collect(),
        }),
        time: Instant::now(),
    }
}
fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

pub struct ConnectionsView {
    requests: Option<SyncSender<Request>>,
    replies: Option<Receiver<Reply>>,
    app: AppSelector,
    scope: TrafficScope,
    label: String,
    catalog: Option<Apps>,
    generation: u64,
    waiting: bool,
    next: Instant,
    snapshot: Option<Snapshot>,
    error: Option<String>,
    filter: String,
    country_filter: Option<String>,
    protocol: Option<Transport>,
    sort: Sort,
    indices: Vec<usize>,
    dirty: bool,
    demo: bool,
    country: country_view::CountryView,
    map_mode: bool,
    range: Range,
    window_end: Option<i64>,
    catalog_end: Option<i64>,
}
impl ConnectionsView {
    pub fn new(ctx: egui::Context, demo: bool) -> Self {
        let (requests, replies) = if demo {
            (None, None)
        } else {
            let (tx, rx) = start_worker(ctx.clone());
            (Some(tx), Some(rx))
        };
        let snapshot = demo.then(|| demo_snapshot(&AppSelector::All));
        let catalog = snapshot.as_ref().and_then(|s| s.apps.clone());
        Self {
            requests,
            replies,
            app: AppSelector::All,
            scope: TrafficScope::Network,
            label: "All applications".into(),
            catalog,
            generation: 0,
            waiting: false,
            next: Instant::now(),
            snapshot,
            error: None,
            filter: String::new(),
            country_filter: None,
            protocol: None,
            sort: Sort::Total,
            indices: Vec::new(),
            dirty: true,
            demo,
            country: country_view::CountryView::new(ctx, demo),
            map_mode: false,
            range: Range::Live,
            window_end: None,
            catalog_end: None,
        }
    }
    pub fn set_window(&mut self, range: Range, end: Option<i64>, catalog: Option<&Apps>) {
        if self.range != range || self.catalog_end != end {
            self.catalog = catalog.cloned();
            self.catalog_end = end;
        }
        self.range = range;
        self.window_end = end;
    }
    pub fn scope(&self) -> TrafficScope {
        self.scope
    }
    pub fn set_scope(&mut self, scope: TrafficScope) {
        if scope == self.scope {
            return;
        }
        self.scope = scope;
        self.catalog_end = None;
        self.generation = self.generation.wrapping_add(1);
        self.snapshot = self.demo.then(|| demo_snapshot(&self.app));
        self.catalog = self.snapshot.as_ref().and_then(|s| s.apps.clone());
        self.error = None;
        self.indices.clear();
        self.dirty = true;
        self.next = Instant::now();
    }
    pub fn select(&mut self, app: AppSelector, label: Option<String>) {
        if app == self.app {
            return;
        }
        self.app = app;
        self.label = label.unwrap_or_else(|| "All applications".into());
        self.generation = self.generation.wrapping_add(1);
        self.snapshot = self.demo.then(|| demo_snapshot(&self.app));
        self.error = None;
        self.indices.clear();
        self.dirty = true;
        self.next = Instant::now();
    }
    fn poll(&mut self) {
        if let Some(rx) = &self.replies {
            while let Ok(reply) = rx.try_recv() {
                self.waiting = false;
                if reply.generation == self.generation {
                    match reply.result {
                        Ok(s) => {
                            if self.window_end.is_none() {
                                self.catalog = s.apps.clone();
                            }
                            self.snapshot = Some(s);
                            self.error = None;
                            self.dirty = true;
                        }
                        Err(e) => self.error = Some(e),
                    }
                }
            }
        }
        if !self.waiting && Instant::now() >= self.next {
            if let Some(tx) = &self.requests {
                self.waiting = tx
                    .try_send(Request {
                        generation: self.generation,
                        app: self.app.clone(),
                        scope: self.scope,
                    })
                    .is_ok();
            }
            // Bounded one query at a time; polling only occurs while the view is open.
            self.next = Instant::now() + Duration::from_secs(2);
        }
    }
    pub fn ui(&mut self, ui: &mut egui::Ui) {
        if !self.map_mode {
            self.poll();
        }
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.label(text("Destinations").size(25.0).strong());
                ui.label(
                    muted(if self.map_mode {
                        "Country history for the shared time window"
                    } else {
                        "Individual endpoints from the most recent five minutes"
                    })
                    .size(12.0),
                );
            });
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let fresh = self.snapshot.as_ref().is_some_and(|s| {
                    s.time.elapsed() < Duration::from_secs(7)
                        && unix_now().saturating_sub(s.peers.end) < 10
                });
                let (badge, color) = if self.demo {
                    ("DEMO DATA", AMBER)
                } else if self.error.is_some() || !fresh && self.snapshot.is_some() {
                    ("LAST AVAILABLE", AMBER)
                } else if fresh {
                    ("COLLECTING", MINT)
                } else {
                    ("WAITING", MUTED)
                };
                if !self.map_mode {
                    sources_button(ui);
                }
                if !self.map_mode || self.demo {
                    ui.label(RichText::new(badge).color(color).size(12.0).strong());
                }
            });
        });
        ui.add_space(4.0);
        let mut chosen = None;

        ui.horizontal_wrapped(|ui| {
            if ui.selectable_label(!self.map_mode, "Endpoints").clicked() {
                self.map_mode = false;
                self.next = Instant::now();
            }
            if ui.selectable_label(self.map_mode, "Country map").clicked() {
                self.map_mode = true;
            }
            ui.separator();
            ui.label(muted("APPLICATION").size(11.0).strong());
            egui::ComboBox::from_id_salt("peer-app")
                .selected_text(&self.label)
                .width(200.0)
                .show_ui(ui, |ui| {
                    if ui
                        .selectable_label(self.app == AppSelector::All, "All applications")
                        .clicked()
                    {
                        chosen = Some((AppSelector::All, None));
                    }
                    if let Some(apps) = &self.catalog {
                        for row in &apps.rows {
                            let sel = row.selector();
                            let label = name(&row.key);
                            if ui
                                .selectable_label(self.app == sel, &label)
                                .on_hover_text(&row.key)
                                .clicked()
                            {
                                chosen = Some((sel, Some(label)));
                            }
                        }
                    }
                });
            if self.catalog.is_none() {
                ui.label(muted("Application list unavailable").size(11.0));
            } else {
                ui.label(muted("Apps in the selected window").size(11.0));
            }
            if ui.button("Refresh").clicked() {
                if self.map_mode {
                    self.country.refresh();
                } else {
                    self.next = Instant::now();
                }
            }
        });

        if let Some((app, label)) = chosen {
            self.select(app, label);
        }
        if let AppSelector::Path(path) = &self.app {
            ui.add(
                egui::Label::new(muted(path).size(11.0)).wrap_mode(egui::TextWrapMode::Truncate),
            )
            .on_hover_text(path);
        }
        ui.add_space(4.0);
        if self.map_mode {
            if let Some(code) =
                self.country
                    .ui(ui, self.range, self.scope, &self.app, self.window_end)
            {
                self.country_filter = Some(code);
                self.dirty = true;
                self.map_mode = false;
                self.next = Instant::now();
            }
            return;
        }
        let Some(s) = &self.snapshot else {
            panel().show(ui, |ui| {
                if self.waiting {
                    ui.spinner();
                }
                ui.heading("Waiting for retained endpoints");
                ui.label(muted(self.error.as_deref().unwrap_or("No recent destination reply yet.")));
                ui.label(muted("Endpoints become available after the collector publishes finalized traffic samples. They are not retained across capture restarts."));
            });
            return;
        };
        let peers = &s.peers;

        let groups = listed_protocols(peers);
        ui.horizontal_wrapped(|ui| {
            ui.label(muted("Recent endpoints").size(11.));
            ui.label(RichText::new(format!("↓ {}", size(peers.total[1]))).color(MINT));
            ui.label(RichText::new(format!("↑ {}", size(peers.total[0]))).color(LILAC));
            ui.label(text(format!("Total {}", total_size(peers.total))));
            ui.menu_button("Breakdown", |ui| {
                for (label, traffic) in [
                    ("TCP", groups[0]),
                    ("UDP", groups[1]),
                    ("Other / unlisted", peers.other),
                ] {
                    ui.label(text(label));
                    usage_bar(ui, traffic, peers.total);
                }
            });
        });
        ui.add_space(5.);
        panel().show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label(text("Destinations").strong().size(19.0));
                ui.add_space(14.0);
                let search = ui.add(
                    egui::TextEdit::singleline(&mut self.filter)
                        .hint_text("Filter DNS, IP, country or protocol")
                        .desired_width(200.0),
                );
                self.dirty |= search.changed();
                if let Some(code) = self.country_filter.clone()
                    && ui
                        .button(format!("Country: {code} ×"))
                        .on_hover_text("Clear exact map-country filter")
                        .clicked()
                {
                    self.country_filter = None;
                    self.dirty = true;
                }
                for (proto, label) in [
                    (None, "All"),
                    (Some(Transport::Tcp), "TCP"),
                    (Some(Transport::Udp), "UDP"),
                ] {
                    if ui.selectable_label(self.protocol == proto, label).clicked()
                        && self.protocol != proto
                    {
                        self.protocol = proto;
                        self.dirty = true;
                    }
                }
                egui::ComboBox::from_id_salt("peer-sort")
                    .selected_text(format!("Sort: {}", self.sort.label()))
                    .show_ui(ui, |ui| {
                        for order in Sort::ALL {
                            if ui
                                .selectable_value(&mut self.sort, order, order.label())
                                .changed()
                            {
                                self.dirty = true;
                            }
                        }
                    });
            });
            if self.dirty {
                self.indices =
                    rank_rows(peers, &s.locations, &self.filter, self.protocol, self.sort);
                if let Some(code) = self.country_filter.as_deref() {
                    self.indices.retain(|i| {
                        s.locations.get(*i).and_then(geo::Location::code) == Some(code)
                    });
                }
                self.dirty = false;
            }
            ui.label(
                muted(format!(
                    "{} of {} endpoints",
                    self.indices.len(),
                    peers.rows.len()
                ))
                .size(11.0),
            );
            ui.columns(8, |cols| {
                for (col, label) in cols.iter_mut().zip([
                    "IP / PORT",
                    "DNS NAME",
                    "LOCATION",
                    "TRANSPORT",
                    "DOWNLOAD",
                    "UPLOAD",
                    "TOTAL",
                    "EVENTS",
                ]) {
                    col.label(muted(label).size(11.0).strong()).on_hover_text(
                        if label == "EVENTS" {
                            "Measured ETW events, not numbers of connections."
                        } else {
                            label
                        },
                    );
                }
            });
            ui.separator();
            if self.indices.is_empty() {
                ui.label(muted(if peers.rows.is_empty() {
                    "No listed peers in the selected window."
                } else {
                    "No retained peers match this filter."
                }));
            } else {
                egui::ScrollArea::vertical()
                    .id_salt("peer-table")
                    .max_height(
                        (ui.clip_rect().bottom()
                            - ui.cursor().top()
                            - 42.
                            - if peers.other != [0; 3] { 26. } else { 0. }
                            - if self.error.is_some() { 20. } else { 0. })
                        .max(60.),
                    )
                    .show_rows(ui, 24.0, self.indices.len(), |ui, range| {
                        for index in range {
                            let row_index = self.indices[index];
                            let r = &peers.rows[row_index];
                            ui.columns(8, |cols| {
                                let address = r.address.to_string();
                                cols[0]
                                    .add(
                                        egui::Label::new(text(&address))
                                            .wrap_mode(egui::TextWrapMode::Truncate),
                                    )
                                    .on_hover_text(&address);
                                hostname_cell(&mut cols[1], &r.name);
                                location_cell(&mut cols[2], s.locations.get(row_index));
                                cols[3].label(muted(r.transport.label()));
                                cols[4].label(RichText::new(size(r.traffic[1])).color(MINT));
                                cols[5].label(RichText::new(size(r.traffic[0])).color(LILAC));
                                cols[6].label(text(total_size(r.traffic)));
                                cols[7].label(muted(r.traffic[2].to_string()));
                            });
                            ui.add_space(2.0);
                        }
                    });
            }
            ui.separator();
            if peers.other != [0; 3] {
                ui.columns(8, |cols| {
                    cols[0].label(RichText::new("Other / unlisted").color(AMBER).strong());
                    cols[1].label(muted("—"));
                    cols[2].label(muted("Unknown"));
                    cols[3].label(muted("Unknown"));
                    cols[4].label(text(size(peers.other[1])));
                    cols[5].label(text(size(peers.other[0])));
                    cols[6].label(text(total_size(peers.other)));
                    cols[7].label(muted(peers.other[2].to_string()));
                });
            }
        });
        ui.add_space(6.0);
        if let Some(error) = &self.error {
            ui.label(
                RichText::new(format!("Last available data · {error}"))
                    .color(AMBER)
                    .size(12.0),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn shared_country_map_fits_and_preserves_selected_window() {
        let ctx = egui::Context::default();
        let mut view = ConnectionsView::new(ctx.clone(), true);
        view.map_mode = true;
        for range in [Range::Live, Range::Month, Range::Year] {
            view.set_window(range, Some(1_800_000_000), None);
            for dimensions in [[850., 640.], [1320., 900.]] {
                let output = ctx.run_ui(
                    egui::RawInput {
                        screen_rect: Some(egui::Rect::from_min_size(
                            egui::Pos2::ZERO,
                            Vec2::new(dimensions[0], dimensions[1]),
                        )),
                        ..Default::default()
                    },
                    |ui| {
                        view.ui(ui);
                        assert!(
                            ui.min_rect().bottom() <= dimensions[1] + 1.,
                            "map view bottom {}",
                            ui.min_rect().bottom()
                        );
                    },
                );
                output.drop_without_applying_deltas();
            }
            assert_eq!(view.range, range);
        }
    }
    #[test]
    fn protocol_totals_and_filters_remain_measured() {
        let snap = demo_snapshot(&AppSelector::All);
        let p = &snap.peers;
        assert_eq!(
            listed_protocols(p),
            [[1_222_000, 3_760_000, 336], [30, 150, 3]]
        );
        assert_eq!(
            rank_rows(p, &snap.locations, "", None, Sort::Total),
            [1, 0, 2]
        );
        assert_eq!(
            rank_rows(
                p,
                &snap.locations,
                ":443",
                Some(Transport::Tcp),
                Sort::Events
            ),
            [1, 0]
        );
        assert_eq!(
            rank_rows(p, &snap.locations, "", Some(Transport::Udp), Sort::Download),
            [2]
        );
        assert_eq!(
            rank_rows(p, &snap.locations, "missing", None, Sort::Total),
            []
        );
        assert_eq!(
            rank_rows(p, &snap.locations, "documentation", None, Sort::Total),
            [1, 0, 2]
        );
        let sample_country = vec![
            geo::Location::Country {
                code: "CA".into(),
                name: "Canada".into(),
            },
            geo::Location::Unknown,
            geo::Location::Unknown,
        ];
        assert_eq!(
            rank_rows(p, &sample_country, "Canada", None, Sort::Total),
            [0]
        );
        assert_eq!(rank_rows(p, &sample_country, "CA", None, Sort::Total), [0]);
        assert_eq!(
            demo_snapshot(&AppSelector::Unknown).peers.total,
            [30, 150, 3]
        );
    }

    #[test]
    fn destinations_view_renders_with_filter_and_app_selection() {
        let mut sample = demo_snapshot(&AppSelector::All);
        sample.peers.rows[0].name = PeerName::Observed("sample.test".into());
        assert_eq!(
            rank_rows(
                &sample.peers,
                &sample.locations,
                "SAMPLE.TEST",
                None,
                Sort::Total
            ),
            [0]
        );
        let ctx = egui::Context::default();
        let mut view = ConnectionsView::new(ctx.clone(), true);
        for app in [AppSelector::All, AppSelector::Unknown] {
            let label = (app == AppSelector::Unknown).then(|| "Unknown attribution".to_owned());
            view.select(app, label);
            let output = ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        Vec2::new(850.0, 640.0),
                    )),
                    ..Default::default()
                },
                |ui| view.ui(ui),
            );
            assert!(!output.shapes.is_empty());
            assert!(!view.indices.is_empty());
            output.drop_without_applying_deltas();
        }
        view.filter = "not present".into();
        view.dirty = true;
        let output = ctx.run_ui(egui::RawInput::default(), |ui| view.ui(ui));
        assert!(view.indices.is_empty());
        output.drop_without_applying_deltas();
    }

    #[test]
    #[ignore = "requires installed fluorite collector with published traffic; read-only"]
    fn installed_collector_peer_and_graph_totals_agree() {
        let all = model::peers(&AppSelector::All).unwrap();
        let apps = model::apps(all.start, all.end, 1).unwrap();
        let selected = apps
            .rows
            .iter()
            .find(|r| matches!(r.selector(), AppSelector::Path(_)))
            .map(|r| r.selector());
        for app in std::iter::once(AppSelector::All)
            .chain(std::iter::once(AppSelector::Unknown))
            .chain(selected)
        {
            let p = model::peers(&app).unwrap();
            let g = model::graph(p.start, p.end, 1, &app).unwrap();
            let mut totals = [0u64; 3];
            let mut observed = 0u64;
            let mut complete = 0u64;
            for point in g.points {
                for (s, n) in totals.iter_mut().zip([point.tx, point.rx, point.events]) {
                    *s = s.checked_add(n).unwrap();
                }
                observed += point.observed;
                complete += point.complete;
            }
            assert_eq!(p.total, totals);
            assert_eq!((p.observed, p.complete), (observed, complete));
        }
        println!(
            "Read-only authenticated peer windows matched graph totals and coverage for all, unknown attribution, and available named application selection; no destinations printed."
        );
    }

    #[test]
    fn combined_byte_count_does_not_wrap() {
        assert_eq!(Sort::Total.amount([u64::MAX, 1, 0]), u64::MAX as u128 + 1);
        assert_eq!(total_size([u64::MAX, 1, 0]), "18446744073709551616 B");
    }
}
