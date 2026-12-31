//! Bounded foreground-only app chart/rate worker and compact overview table.
use super::*;
use protect::Navigation;

const WINDOW: i64 = 40;
const MAX_VISIBLE: usize = 32;
const GRAPH_BATCH: usize = 4;
const ROW: f32 = 24.0;
const GAP: f32 = 7.0;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Sort {
    Name,
    Total,
    Download,
    Upload,
    DownNow,
    UpNow,
}
impl Sort {
    const ALL: [Self; 6] = [
        Self::Name,
        Self::Total,
        Self::Download,
        Self::Upload,
        Self::DownNow,
        Self::UpNow,
    ];
    fn label(self) -> &'static str {
        match self {
            Self::Name => "Name",
            Self::Total => "Total",
            Self::Download => "Download",
            Self::Upload => "Upload",
            Self::DownNow => "Down now",
            Self::UpNow => "Up now",
        }
    }
}
struct DetailRequest {
    generation: u64,
    scope: TrafficScope,
    keys: Vec<String>,
}
struct DetailReply {
    scope: TrafficScope,
    end: Option<i64>,
    recent: Option<RecentRates>,
}
struct RecentRates {
    rows: HashMap<String, [u64; 2]>,
    fully_listed: bool,
}
impl RecentRates {
    fn from_apps(sample: Apps) -> Option<Self> {
        if sample.observed != 1 || sample.complete != 1 {
            return None;
        }
        let fully_listed = sample.other == [0; 3];
        Some(Self {
            rows: sample
                .rows
                .into_iter()
                .map(|r| (r.key, [r.traffic[1], r.traffic[0]]))
                .collect(),
            fully_listed,
        })
    }
}
// Rate reads are independent of the slower per-app history requests. Only
// four sparklines per batch; the visible rows rotate fairly without backlog.
struct GraphReply {
    generation: u64,
    scope: TrafficScope,
    end: Option<i64>,
    graphs: HashMap<String, Graph>,
}
fn rate_worker(ctx: egui::Context) -> (SyncSender<TrafficScope>, Receiver<DetailReply>) {
    let (tx, rx) = mpsc::sync_channel(1);
    let (out, results) = mpsc::sync_channel(1);
    std::thread::spawn(move || {
        while let Ok(scope) = rx.recv() {
            let mut reply = DetailReply {
                scope,
                end: None,
                recent: None,
            };
            if let Ok((LiveState::Available, Some(end))) = model::live_state()
                && end > 0
            {
                reply.end = Some(end);
                reply.recent = model::apps_scoped(end - 1, end, 1, scope)
                    .ok()
                    .and_then(RecentRates::from_apps);
            }
            if out.send(reply).is_err() {
                break;
            }
            ctx.request_repaint();
        }
    });
    (tx, results)
}
fn graph_worker(ctx: egui::Context) -> (SyncSender<DetailRequest>, Receiver<GraphReply>) {
    let (tx, rx) = mpsc::sync_channel::<DetailRequest>(1);
    let (out, results) = mpsc::sync_channel(1);
    std::thread::spawn(move || {
        while let Ok(req) = rx.recv() {
            let mut reply = GraphReply {
                generation: req.generation,
                scope: req.scope,
                end: None,
                graphs: HashMap::new(),
            };
            if let Ok((LiveState::Available, Some(end))) = model::live_state()
                && end >= WINDOW
            {
                reply.end = Some(end);
                for key in req.keys.into_iter().take(GRAPH_BATCH) {
                    let selector = AppRow {
                        key: key.clone(),
                        traffic: [0; 3],
                    }
                    .selector();
                    match model::graph_scoped(end - WINDOW, end, 1, &selector, req.scope) {
                        Ok(g) => {
                            reply.graphs.insert(key, g);
                        }
                        Err(_) => break,
                    }
                }
            }
            if out.send(reply).is_err() {
                break;
            }
            ctx.request_repaint();
        }
    });
    (tx, results)
}
// The retained app list is capped at 101 rows by IPC, including unattributed
// traffic. Each 40-point graph is ~2.5 KiB. The cache follows this measured
// list, not the viewport; hidden Windows-rule-only rows do not qualify.
const MAX_CACHED: usize = 101;
const VISIBLE_REFRESH: Duration = Duration::from_secs(6);
const HIDDEN_REFRESH: Duration = Duration::from_secs(30);
#[derive(Clone)]
struct CachedSpark {
    end: i64,
    fetched: Instant,
    graph: Graph,
}
pub(super) struct SparkCache {
    context: Option<(TrafficScope, Range)>,
    generation: u64,
    graphs: HashMap<String, CachedSpark>,
    attempted: HashMap<String, Instant>,
    next: Instant,
    waiting: bool,
    tx: Option<SyncSender<DetailRequest>>,
    rx: Option<Receiver<GraphReply>>,
    demo: bool,
}
impl SparkCache {
    pub(super) fn new(ctx: egui::Context, demo: bool) -> Self {
        let (tx, rx) = if demo {
            (None, None)
        } else {
            let (tx, rx) = graph_worker(ctx);
            (Some(tx), Some(rx))
        };
        Self {
            context: None,
            generation: 0,
            graphs: HashMap::new(),
            attempted: HashMap::new(),
            next: Instant::now(),
            waiting: false,
            tx,
            rx,
            demo,
        }
    }
    fn eligible(rows: impl Iterator<Item = String>) -> Vec<String> {
        let mut keys: Vec<_> = rows.collect();
        keys.sort_unstable();
        keys.dedup();
        keys.truncate(MAX_CACHED);
        keys
    }
    fn choose(&self, keys: &[String], visible: &[String], now: Instant) -> Vec<String> {
        let mut visible_due = Vec::new();
        let mut hidden_due = Vec::new();
        for key in keys {
            let shown = visible.contains(key);
            let interval = if shown {
                VISIBLE_REFRESH
            } else {
                HIDDEN_REFRESH
            };
            let attempt = self.attempted.get(key);
            let cached = self.graphs.get(key);
            let due = cached.is_none_or(|g| now.saturating_duration_since(g.fetched) >= interval)
                && attempt
                    .is_none_or(|at| now.saturating_duration_since(*at) >= Duration::from_secs(3));
            if !due {
                continue;
            }
            let dest = if shown {
                &mut visible_due
            } else {
                &mut hidden_due
            };
            dest.push(key.clone());
        }
        // Cold apps first, then least-recent attempts. The off-screen lane
        // gets a slot even under continuous visible refresh; unused slots
        // go to visible work.
        let rank = |key: &String| {
            (
                self.graphs.contains_key(key),
                self.attempted.get(key).copied(),
                key.clone(),
            )
        };
        visible_due.sort_by_key(rank);
        hidden_due.sort_by_key(rank);
        let take_visible = if hidden_due.is_empty() {
            GRAPH_BATCH
        } else {
            GRAPH_BATCH - 1
        };
        let mut batch: Vec<_> = visible_due
            .drain(..visible_due.len().min(take_visible))
            .collect();
        let remaining = GRAPH_BATCH - batch.len();
        batch.extend(hidden_due.into_iter().take(remaining));
        let remaining = GRAPH_BATCH - batch.len();
        batch.extend(visible_due.into_iter().take(remaining));
        batch
    }
    pub(super) fn poll(
        &mut self,
        scope: TrafficScope,
        range: Range,
        all: impl Iterator<Item = String>,
        visible: &[String],
    ) {
        let keys = Self::eligible(all);
        if self.context != Some((scope, range)) {
            // Range changes affect app eligibility, not the 40-second mini
            // chart window. Retain the intersection, but reject old replies.
            if self.context.is_none_or(|(old, _)| old != scope) {
                self.graphs.clear();
                self.attempted.clear();
            }
            self.context = Some((scope, range));
            self.generation = self.generation.wrapping_add(1);
        }
        if let Some(rx) = &self.rx
            && let Ok(reply) = rx.try_recv()
        {
            self.waiting = false;
            // Generation (not scope alone) prevents ABA replies after a user
            // rapidly changes and returns to the same range/scope.
            if reply.generation == self.generation
                && reply.scope == scope
                && let Some(end) = reply.end
            {
                for (key, graph) in reply.graphs {
                    if keys.contains(&key)
                        && graph.step == 1
                        && graph.points.len() == WINDOW as usize
                    {
                        self.graphs.insert(
                            key,
                            CachedSpark {
                                end,
                                fetched: Instant::now(),
                                graph,
                            },
                        );
                    }
                }
            }
        }
        self.graphs.retain(|key, _| keys.contains(key));
        self.attempted.retain(|key, _| keys.contains(key));
        let now = Instant::now();
        if self.demo {
            // Synthetic preview only; deliberately warm every eligible key.
            for key in keys {
                self.graphs.entry(key.clone()).or_insert_with(|| {
                    let selector = AppRow {
                        key,
                        traffic: [0; 3],
                    }
                    .selector();
                    let mut graph = demo_snapshot(Range::Live, &selector).graph;
                    if graph.points.len() > WINDOW as usize {
                        graph.points = graph.points.split_off(graph.points.len() - WINDOW as usize);
                    }
                    CachedSpark {
                        end: now_seconds(),
                        fetched: now,
                        graph,
                    }
                });
            }
            return;
        }
        if self.waiting || now < self.next {
            return;
        }
        let batch = self.choose(&keys, visible, now);
        if !batch.is_empty()
            && let Some(tx) = &self.tx
            && tx
                .try_send(DetailRequest {
                    generation: self.generation,
                    scope,
                    keys: batch.clone(),
                })
                .is_ok()
        {
            self.waiting = true;
            for key in batch {
                self.attempted.insert(key, now);
            }
            self.next = now + Duration::from_secs(1);
        } else {
            self.next = now + Duration::from_millis(250);
        }
    }
    #[cfg(test)]
    pub(super) fn contains(&self, key: &str) -> bool {
        self.graphs.contains_key(key)
    }
    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.graphs.len()
    }
    /// Firewall suppresses empty or not-yet-loaded charts entirely. The
    /// Overview table retains its existing presentation.
    pub(super) fn paint_active(&self, ui: &mut egui::Ui, rect: egui::Rect, key: &str) {
        if self
            .graphs
            .get(key)
            .is_some_and(|c| c.graph.points.iter().any(|p| p.rx > 0 || p.tx > 0))
        {
            self.paint(ui, rect, key);
        }
    }
    pub(super) fn paint(&self, ui: &mut egui::Ui, rect: egui::Rect, key: &str) {
        let cached = self.graphs.get(key);
        let response = protect::spark(ui, rect, cached.map(|c| &c.graph));
        if let Some(c) = cached {
            let age = now_seconds().saturating_sub(c.end).max(0);
            response.on_hover_text(format!("Last 40 seconds of measured traffic. Window ended {age}s ago; gaps are unverified data."));
        } else {
            response.on_hover_text("No recent verified chart loaded.");
        }
    }
}
#[cfg(test)]
fn latest(g: &Graph) -> Option<[u64; 2]> {
    g.points
        .last()
        .filter(|p| g.step == 1 && p.complete == 1)
        .map(|p| [p.rx, p.tx])
}
fn app_rate(d: &DetailReply, key: &str) -> Option<[u64; 2]> {
    let sample = d.recent.as_ref()?;
    if let Some(row) = sample.rows.get(key) {
        return Some(*row);
    }
    sample.fully_listed.then_some([0, 0])
}
fn now_seconds() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}
fn current(reply: &DetailReply, scope: TrafficScope, now: i64) -> bool {
    reply.scope == scope && reply.end.is_some_and(|end| (0..=10).contains(&(now - end)))
}
fn title(row: &AppRow, meta: &HashMap<String, Arc<protect::Meta>>) -> String {
    meta.get(&row.key)
        .map_or_else(|| name(&row.key), |m| m.title.clone())
}
fn traffic_amount(sort: Sort, row: &AppRow, details: Option<&DetailReply>) -> Option<u128> {
    match sort {
        Sort::Name => None,
        Sort::Download => Some(row.traffic[1] as u128),
        Sort::Upload => Some(row.traffic[0] as u128),
        Sort::Total => Some(row.traffic[0] as u128 + row.traffic[1] as u128),
        Sort::DownNow | Sort::UpNow => details
            .and_then(|d| app_rate(d, &row.key))
            .map(|r| r[usize::from(sort == Sort::UpNow)] as u128),
    }
}
fn sorted_rows<'a>(
    rows: &'a [AppRow],
    meta: &HashMap<String, Arc<protect::Meta>>,
    sort: Sort,
    descending: bool,
    needle: &str,
    details: Option<&DetailReply>,
) -> Vec<&'a AppRow> {
    let mut found: Vec<_> = rows
        .iter()
        .filter_map(|r| {
            let label = title(r, meta).to_lowercase();
            if !needle.is_empty()
                && !r.key.to_lowercase().contains(needle)
                && !label.contains(needle)
            {
                return None;
            }
            Some((r, label, traffic_amount(sort, r, details)))
        })
        .collect();
    found.sort_unstable_by(|a, b| {
        let by_name = || a.1.cmp(&b.1).then_with(|| a.0.key.cmp(&b.0.key));
        if sort == Sort::Name {
            let ord = by_name();
            if descending { ord.reverse() } else { ord }
        } else {
            match (a.2, b.2) {
                (Some(x), Some(y)) => {
                    (if descending { y.cmp(&x) } else { x.cmp(&y) }).then_with(by_name)
                }
                (Some(_), None) => std::cmp::Ordering::Less,
                (None, Some(_)) => std::cmp::Ordering::Greater,
                _ => by_name(),
            }
        }
    });
    found.into_iter().map(|r| r.0).collect()
}
fn cells(rect: egui::Rect) -> [egui::Rect; 8] {
    let w = (rect.width() - 7.0 * GAP).max(1.0);
    let min = [150., 62., 75., 75., 69., 69., 71., 98.];
    let weight = [0.40, 0.17, 0.08, 0.08, 0.07, 0.07, 0.06, 0.07];
    let sum = min.iter().sum::<f32>();
    let fit = (w / sum).min(1.0);
    let extra = (w - sum).max(0.0);
    let mut x = rect.left();
    std::array::from_fn(|i| {
        let width = min[i] * fit + weight[i] * extra;
        let cell =
            egui::Rect::from_min_size(egui::pos2(x, rect.top()), Vec2::new(width, rect.height()));
        x += width + GAP;
        cell
    })
}
fn cell(ui: &mut egui::Ui, i: usize, rect: egui::Rect) -> egui::Ui {
    let mut child = ui.new_child(
        egui::UiBuilder::new()
            .id_salt(i)
            .max_rect(rect)
            .layout(egui::Layout::left_to_right(egui::Align::Center)),
    );
    child.set_clip_rect(ui.clip_rect().intersect(rect));
    child
}
fn label(ui: &mut egui::Ui, s: RichText) -> egui::Response {
    ui.add(egui::Label::new(s).wrap_mode(egui::TextWrapMode::Truncate))
}
pub(super) struct AppTable {
    sort: Sort,
    descending: bool,
    search: String,
    visible: Vec<String>,
    detail: Option<DetailReply>,
    rate_next: Instant,
    rate_waiting: bool,
    rate_tx: Option<SyncSender<TrafficScope>>,
    rate_rx: Option<Receiver<DetailReply>>,
    graph_scope: Option<TrafficScope>,
    sparks: SparkCache,
    demo_rate_next: Instant,
    textures: HashMap<String, egui::TextureHandle>,
    demo: bool,
}
impl AppTable {
    pub(super) fn new(ctx: egui::Context, demo: bool) -> Self {
        let sparks = SparkCache::new(ctx.clone(), demo);
        let (rate_tx, rate_rx) = if demo {
            (None, None)
        } else {
            let (rt, rr) = rate_worker(ctx);
            (Some(rt), Some(rr))
        };
        Self {
            sort: Sort::Total,
            descending: true,
            search: String::new(),
            visible: vec![],
            detail: None,
            rate_next: Instant::now(),
            rate_waiting: false,
            rate_tx,
            rate_rx,
            graph_scope: None,
            sparks,
            demo_rate_next: Instant::now(),
            textures: HashMap::new(),
            demo,
        }
    }
    fn poll(
        &mut self,
        scope: TrafficScope,
        range: Range,
        keys: &[String],
        all: impl Iterator<Item = String>,
    ) {
        if self.graph_scope != Some(scope) {
            self.graph_scope = Some(scope);
            self.detail = None;
            self.rate_next = Instant::now();
        }
        self.sparks.poll(scope, range, all, keys);
        if let Some(rx) = &self.rate_rx
            && let Ok(reply) = rx.try_recv()
        {
            self.rate_waiting = false;
            if reply.scope == scope {
                self.detail = Some(reply);
            }
        }
        if self.demo {
            if Instant::now() >= self.demo_rate_next {
                let rates = self
                    .sparks
                    .graphs
                    .iter()
                    .filter_map(|(k, c)| {
                        c.graph
                            .points
                            .last()
                            .filter(|p| p.complete == 1)
                            .map(|p| (k.clone(), [p.rx, p.tx]))
                    })
                    .collect();
                self.detail = Some(DetailReply {
                    scope,
                    end: Some(now_seconds()),
                    recent: Some(RecentRates {
                        rows: rates,
                        fully_listed: false,
                    }),
                });
                self.demo_rate_next = Instant::now() + Duration::from_secs(1);
            }
            return;
        }
        if !self.rate_waiting
            && Instant::now() >= self.rate_next
            && let Some(tx) = &self.rate_tx
        {
            self.rate_waiting = tx.try_send(scope).is_ok();
            self.rate_next = Instant::now() + Duration::from_secs(1);
        }
    }
    fn change_sort(&mut self, sort: Sort) {
        if self.sort == sort {
            self.descending = !self.descending
        } else {
            self.sort = sort;
            self.descending = sort != Sort::Name;
        }
    }
    pub(super) fn ui(
        &mut self,
        ui: &mut egui::Ui,
        s: &Snapshot,
        scope: TrafficScope,
        range: Range,
        max_height: f32,
        protect: &mut protect::ProtectView,
    ) -> Navigation {
        let mut nav = Navigation::None;
        ui.spacing_mut().interact_size.y = 20.0;
        ui.spacing_mut().button_padding.y = 2.0;
        ui.spacing_mut().item_spacing.y = 2.0;
        ui.horizontal_wrapped(|ui| {
            ui.label(text("Top applications").size(19.0).strong());
            let old = self.sort;
            egui::ComboBox::from_id_salt("overview-app-sort")
                .selected_text(format!("Sort: {}", self.sort.label()))
                .width(112.)
                .show_ui(ui, |ui| {
                    for sort in Sort::ALL {
                        ui.selectable_value(&mut self.sort, sort, sort.label());
                    }
                });
            if old != self.sort {
                self.descending = self.sort != Sort::Name;
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut self.search)
                        .hint_text("Search apps")
                        .desired_width(175.),
                );
            });
        });
        let needle = self.search.trim().to_lowercase();
        let keys = if self.visible.is_empty() {
            sorted_rows(
                &s.apps.rows,
                &s.app_meta,
                self.sort,
                self.descending,
                &needle,
                None,
            )
            .iter()
            .take(12)
            .map(|r| r.key.clone())
            .collect()
        } else {
            self.visible.clone()
        };
        self.poll(
            scope,
            range,
            &keys,
            s.apps
                .rows
                .iter()
                .filter(|r| r.traffic != [0; 3])
                .map(|r| r.key.clone()),
        );
        let paths = keys
            .iter()
            .filter_map(|k| k.strip_prefix("app:").map(str::to_owned))
            .collect::<Vec<_>>();
        protect.quick_poll(ui, &paths);
        let w = (ui.available_width() - 12.).max(1.);
        let (head, _) = ui.allocate_exact_size(Vec2::new(w, 22.), egui::Sense::hover());
        let headings = [
            ("APP", Some(Sort::Name)),
            ("TRAFFIC", None),
            ("DOWN NOW", Some(Sort::DownNow)),
            ("UP NOW", Some(Sort::UpNow)),
            ("DOWNLOAD", Some(Sort::Download)),
            ("UPLOAD", Some(Sort::Upload)),
            ("TOTAL", Some(Sort::Total)),
            ("RULE", None),
        ];
        for (i, (r, (heading, sort))) in cells(head).into_iter().zip(headings).enumerate() {
            let mut c = cell(ui, i, r);
            let tint = if matches!(i, 2 | 4) {
                MINT
            } else if matches!(i, 3 | 5) {
                LILAC
            } else {
                MUTED
            };
            if let Some(sort) = sort {
                let caption = if self.sort == sort {
                    format!(
                        "{heading} {}",
                        if self.descending {
                            "\u{2193}"
                        } else {
                            "\u{2191}"
                        }
                    )
                } else {
                    heading.into()
                };
                if c.add(
                    egui::Label::new(RichText::new(caption).color(tint).size(10.).strong())
                        .sense(egui::Sense::click())
                        .wrap_mode(egui::TextWrapMode::Truncate),
                )
                .clicked()
                {
                    self.change_sort(sort);
                }
            } else {
                label(
                    &mut c,
                    RichText::new(heading).color(tint).size(10.).strong(),
                );
            }
        }
        ui.separator();
        let fresh = self
            .detail
            .as_ref()
            .filter(|d| self.demo || current(d, scope, now_seconds()));
        let rows = sorted_rows(
            &s.apps.rows,
            &s.app_meta,
            self.sort,
            self.descending,
            &needle,
            fresh,
        );
        if self.textures.len() > 192 {
            self.textures.retain(|key, _| s.app_meta.contains_key(key));
        }
        let mut visible = Vec::new();
        let other = s.apps.other != [0; 3] && needle.is_empty();
        let row_count = rows.len() + usize::from(other);
        let remaining = (ui.clip_rect().bottom() - ui.cursor().top() - 22.).max(60.);
        egui::ScrollArea::vertical().id_salt("overview-application-scroll").auto_shrink([false,true]).max_height(max_height.min(remaining).max(58.)).show_rows(ui,ROW,row_count,|ui,range|{
            for i in range{
                let (rect,_)=ui.allocate_exact_size(Vec2::new(w.min(ui.available_width()),ROW),egui::Sense::hover());
                if i%2==1{ui.painter().rect_filled(rect,4.,ELEVATED.gamma_multiply(0.4));}
                let columns=cells(rect);
                if i==rows.len(){
                    let mut c=cell(ui,0,columns[0]);label(&mut c,muted("Other applications").size(12.)).on_hover_text("Measured traffic outside the listed apps; included in totals.");
                    for (j,n) in [(4,size(s.apps.other[1])),(5,size(s.apps.other[0])),(6,connections::total_size(s.apps.other))]{let mut c=cell(ui,j,columns[j]);label(&mut c,text(n).size(11.));}
                    continue;
                }
                let row=rows[i]; if visible.len()<MAX_VISIBLE{visible.push(row.key.clone());}
                let meta=s.app_meta.get(&row.key);
                let name=title(row,&s.app_meta);
                let rates=fresh.and_then(|d|app_rate(d,&row.key));
                ui.push_id(&row.key,|ui|{
                    let mut c=cell(ui,0,columns[0]);
                    if let Some(img)=meta.and_then(|m|m.icon.as_ref()){
                        let t=self.textures.entry(row.key.clone()).or_insert_with(||ui.ctx().load_texture(&row.key,img.clone(),egui::TextureOptions::LINEAR));
                        c.image((t.id(),Vec2::splat(18.)));
                    }else{
                        let(r,_)=c.allocate_exact_size(Vec2::splat(18.),egui::Sense::hover());
                        let tint=app_color(&row.key);c.painter().rect_filled(r,5.,tint.gamma_multiply(0.19));c.painter().text(r.center(),egui::Align2::CENTER_CENTER,name.chars().next().unwrap_or('?').to_uppercase().to_string(),FontId::proportional(12.),tint);
                    }
                    if let AppSelector::Path(path)=row.selector(){
                        if c.add(egui::Button::new(text(&name).size(12.5)).frame(false).wrap_mode(egui::TextWrapMode::Truncate)).on_hover_text(format!("{name}\n{path}\nOpen application details")).clicked(){nav=Navigation::Details(path,name.clone());}
                    }else{label(&mut c,muted(&name).size(12.5));}
                    let spark_rect=egui::Rect::from_center_size(columns[1].center(),Vec2::new(columns[1].width().min(155.),19.));
                    self.sparks.paint(ui,spark_rect,&row.key);
                    for (j,color,value) in [(2,MINT,rates.map(|r|rate(r[0]))),(3,LILAC,rates.map(|r|rate(r[1]))),(4,MINT,Some(size(row.traffic[1]))),(5,LILAC,Some(size(row.traffic[0]))),(6,TEXT,Some(connections::total_size(row.traffic)))]{
                        let mut c=cell(ui,j,columns[j]);let known=value.is_some();
                        let value=value.unwrap_or_else(||"-".into());
                        label(&mut c,RichText::new(value).color(if known{color}else{MUTED}).size(11.)).on_hover_text(if j<=3{"Latest verified attributed one-second sample; typically a few seconds behind live."}else{"Measured bytes in the chosen time range."});
                    }
                    let mut c=cell(ui,7,columns[7]);
                    if let AppSelector::Path(path)=row.selector(){let n=protect.quick_control(&mut c,&path);if !matches!(n,Navigation::None){nav=n;}}else{label(&mut c,muted("-"));}
                });
            }
        });
        if visible != self.visible {
            self.visible = visible;
            ui.ctx().request_repaint();
        }
        if rows.is_empty() && !other {
            ui.label(muted("No matching applications."));
        }
        nav
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn sort_preserves_full_paths_ties_and_unknown_rates() {
        let r = |p: &str, tx, rx| AppRow {
            key: format!("app:{p}"),
            traffic: [tx, rx, 1],
        };
        let rows = vec![
            r(r"C:\A\same.exe", 1, 100),
            r(r"C:\B\same.exe", 9, 9),
            r(r"C:\A\z.exe", 100, 1),
        ];
        let meta = HashMap::new();
        let keys = |sort, descending| {
            sorted_rows(&rows, &meta, sort, descending, "", None)
                .iter()
                .map(|r| r.key.clone())
                .collect::<Vec<_>>()
        };
        assert!(keys(Sort::Name, false)[0].contains(r"C:\A\same.exe"));
        assert!(keys(Sort::Download, true)[0].contains(r"C:\A\same.exe"));
        assert!(keys(Sort::Upload, true)[0].contains("z.exe"));
        assert_eq!(keys(Sort::DownNow, true), keys(Sort::Name, false));
        let g = Graph {
            step: 1,
            resolution: 1,
            points: vec![Point {
                rx: 42,
                tx: 3,
                complete: 1,
                ..Default::default()
            }],
        };
        assert_eq!(latest(&g), Some([42, 3]));
        let d = DetailReply {
            scope: TrafficScope::Network,
            end: Some(100),
            recent: Some(RecentRates {
                rows: HashMap::from([(rows[1].key.clone(), latest(&g).unwrap())]),
                fully_listed: false,
            }),
        };
        assert_eq!(
            sorted_rows(&rows, &meta, Sort::DownNow, false, "", Some(&d))[0].key,
            rows[1].key
        );
        assert!(current(&d, TrafficScope::Network, 103));
        assert!(!current(&d, TrafficScope::All, 103));
        assert!(!current(&d, TrafficScope::Network, 111));
        let incomplete = Graph {
            step: 1,
            resolution: 1,
            points: vec![Point {
                rx: 42,
                complete: 0,
                ..Default::default()
            }],
        };
        assert_eq!(latest(&incomplete), None);
        let sample = |complete, other| Apps {
            resolution: 1,
            observed: 1,
            complete,
            total: other,
            other,
            rows: vec![],
        };
        let mut no_traffic = DetailReply {
            scope: TrafficScope::Network,
            end: Some(100),
            recent: RecentRates::from_apps(sample(1, [0; 3])),
        };
        assert_eq!(app_rate(&no_traffic, &rows[0].key), Some([0, 0]));
        no_traffic.recent = RecentRates::from_apps(sample(1, [1, 0, 1]));
        assert_eq!(app_rate(&no_traffic, &rows[0].key), None);
        no_traffic.recent = RecentRates::from_apps(sample(0, [0; 3]));
        assert_eq!(app_rate(&no_traffic, &rows[0].key), None);
    }
    #[test]
    #[ignore = "requires the installed collector; read-only, no app paths logged"]
    fn live_recent_per_app_reads_agree_and_are_bounded() {
        let mut runs = Vec::new();
        let mut matched = 0;
        for _ in 0..5 {
            let t = Instant::now();
            let (state, end) = model::live_state().expect("live state");
            assert_eq!(state, LiveState::Available);
            let end = end.expect("verified window");
            let apps =
                model::apps_scoped(end - WINDOW, end, 1, TrafficScope::Network).expect("range");
            let rate_started = Instant::now();
            let recent = model::apps_scoped(end - 1, end, 1, TrafficScope::Network)
                .expect("latest app totals");
            println!(
                "latest aggregate in {}ms",
                rate_started.elapsed().as_millis()
            );
            let reply = DetailReply {
                scope: TrafficScope::Network,
                end: Some(end),
                recent: RecentRates::from_apps(recent),
            };
            let mut rows = apps.rows.iter().collect::<Vec<_>>();
            rows.sort_unstable_by_key(|r| {
                std::cmp::Reverse(r.traffic[0] as u128 + r.traffic[1] as u128)
            });
            let count = rows.len().min(MAX_VISIBLE);
            for row in rows.into_iter().take(count) {
                let g = model::graph_scoped(
                    end - WINDOW,
                    end,
                    1,
                    &row.selector(),
                    TrafficScope::Network,
                )
                .expect("visible graph");
                if let (Some(actual), Some(expected)) = (latest(&g), app_rate(&reply, &row.key)) {
                    assert_eq!(actual, expected);
                    matched += 1;
                }
            }
            runs.push(t.elapsed().as_millis());
            println!(
                "bounded read: {count} app graphs in {}ms",
                runs.last().unwrap()
            );
        }
        assert!(matched > 0, "no complete comparable measurements");
        println!(
            "{matched} matching verified rates; worst {}ms",
            runs.iter().max().unwrap()
        );
    }
}

#[cfg(test)]
#[test]
fn spark_cache_is_bounded_fair_and_preserves_range_intersection() {
    let ctx = egui::Context::default();
    let mut cache = SparkCache::new(ctx, true);
    cache.demo = false; // no real workers; fake replies only
    let all = (0..150)
        .map(|i| format!(r"app:C:\Demo\{i:03}.exe"))
        .collect::<Vec<_>>();
    let eligible = SparkCache::eligible(all.iter().cloned());
    assert_eq!(eligible.len(), 101);
    let visible = eligible[..20].to_vec();
    let now = Instant::now();
    let batch = cache.choose(&eligible, &visible, now);
    assert_eq!(batch.len(), GRAPH_BATCH);
    assert!(batch.iter().any(|k| !visible.contains(k)));
    assert!(batch.iter().any(|k| visible.contains(k)));
    for key in &batch {
        cache.attempted.insert(key.clone(), now);
    }
    let next = cache.choose(&eligible, &visible, now);
    assert!(next.iter().all(|k| !batch.contains(k)));
    cache.context = Some((TrafficScope::All, Range::Live));
    let old = eligible[0].clone();
    let other = eligible[1].clone();
    let mut graph = demo_snapshot(
        Range::Live,
        &AppRow {
            key: old.clone(),
            traffic: [0; 3],
        }
        .selector(),
    )
    .graph;
    graph.points = graph.points.split_off(graph.points.len() - WINDOW as usize);
    graph.points[10].complete = 0; // a real gap must never be replaced with zero traffic
    let old_bytes = graph.points[11].tx;
    cache.graphs.insert(
        old.clone(),
        CachedSpark {
            end: now_seconds() - 60,
            fetched: now - Duration::from_secs(60),
            graph: graph.clone(),
        },
    );
    cache.graphs.insert(
        other.clone(),
        CachedSpark {
            end: now_seconds() - 60,
            fetched: now - Duration::from_secs(60),
            graph,
        },
    );
    cache.poll(
        TrafficScope::All,
        Range::Hour,
        [old.clone()].into_iter(),
        &[],
    );
    assert!(cache.contains(&old));
    assert!(!cache.contains(&other));
    assert_eq!(cache.graphs[&old].graph.points[10].complete, 0);
    assert_eq!(cache.graphs[&old].graph.points[11].tx, old_bytes);
    cache.poll(
        TrafficScope::Network,
        Range::Hour,
        [old.clone()].into_iter(),
        &[],
    );
    assert!(!cache.contains(&old));
}
#[cfg(test)]
#[test]
fn overview_entrypoint_keeps_warmed_offscreen_sparks_when_scrolled() {
    let ctx = egui::Context::default();
    let mut app = Fluorite::new(&eframe::CreationContext::_new_kittest(ctx.clone()), true);
    let snapshot = app.snapshot.as_mut().unwrap();
    let traffic = snapshot.apps.total.map(|n| n / 50);
    snapshot.apps.rows = (0..50)
        .map(|i| AppRow {
            key: format!(r"app:C:\Demo\app{i:03}.exe"),
            traffic,
        })
        .collect();
    snapshot.apps.other = std::array::from_fn(|i| snapshot.apps.total[i] - traffic[i] * 50);
    let mut frame = eframe::Frame::_new_kittest();
    let mut draw = |events| {
        ctx.run_ui(
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    Vec2::new(1320., 900.),
                )),
                events,
                ..Default::default()
            },
            |ui| eframe::App::ui(&mut app, ui, &mut frame),
        )
    };
    draw(vec![]).drop_without_applying_deltas();
    draw(vec![]).drop_without_applying_deltas();
    drop(draw);
    let table = app.app_table.as_ref().unwrap();
    let before = table.visible.clone();
    assert_eq!(table.sparks.len(), 50);
    assert!(!before.is_empty());
    let mut draw = |events| {
        ctx.run_ui(
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    Vec2::new(1320., 900.),
                )),
                events,
                ..Default::default()
            },
            |ui| eframe::App::ui(&mut app, ui, &mut frame),
        )
    };
    for _ in 0..8 {
        draw(vec![
            egui::Event::PointerMoved(egui::pos2(700., 750.)),
            egui::Event::MouseWheel {
                unit: egui::MouseWheelUnit::Point,
                delta: egui::vec2(0., -140.),
                phase: egui::TouchPhase::Move,
                source: egui::MouseWheelSource::Unknown,
                modifiers: egui::Modifiers::NONE,
            },
        ])
        .drop_without_applying_deltas();
    }
    drop(draw);
    let table = app.app_table.as_ref().unwrap();
    assert_ne!(table.visible, before);
    assert_eq!(table.sparks.len(), 50);
    assert!(before.iter().all(|k| table.sparks.contains(k)));
    assert!(table.visible.iter().all(|k| table.sparks.contains(k)));
}
