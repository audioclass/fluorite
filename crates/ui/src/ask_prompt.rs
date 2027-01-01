//! The tray launches this small, ordinary-user window as a separate process.
//! No collection, policy evaluation, executable launch or durable state here.
use super::{
    AMBER, BG, BORDER, ELEVATED, LILAC, MINT, MUTED, PANEL, TEXT, app_identity, geo, geo_map,
    protect,
};
use eframe::egui::{self, Color32, RichText, Stroke, Vec2};
use fluorite_ipc::ask::{self, Decision, PendingConnection};
use std::{
    collections::HashMap,
    io, ptr,
    sync::mpsc::{self, Receiver, SyncSender},
    time::{Duration, Instant},
};

const POLL_INTERVAL: Duration = Duration::from_millis(1400);
const EMPTY_DISMISS: Duration = Duration::from_secs(2);
const META_CACHE_LIMIT: usize = 24;
const BLOCK_ACCENT: Color32 = Color32::from_rgb(238, 136, 155);
type Token = [u8; 16];

/// Keep the selected request stable as attempts are coalesced and other
/// applications enter or leave the queue. Never decide a different row.
#[derive(Default)]
struct Queue {
    rows: Vec<PendingConnection>,
    selected: Option<Token>,
    verified: bool,
}

impl Queue {
    fn replace(&mut self, rows: Vec<PendingConnection>) {
        let pos = self.index().unwrap_or(0);
        let id = self.selected;
        self.rows = rows;
        self.verified = true;
        self.selected = id
            .filter(|id| self.rows.iter().any(|r| &r.id == id))
            .or_else(|| {
                self.rows
                    .get(pos.min(self.rows.len().saturating_sub(1)))
                    .map(|r| r.id)
            });
    }

    fn index(&self) -> Option<usize> {
        let id = self.selected?;
        self.rows.iter().position(|row| row.id == id)
    }

    fn selected(&self) -> Option<&PendingConnection> {
        self.index().and_then(|n| self.rows.get(n))
    }

    fn shift(&mut self, by: i32) {
        if let Some(n) = self.index() {
            let next = (n as i32 + by).clamp(0, self.rows.len().saturating_sub(1) as i32);
            self.selected = self.rows.get(next as usize).map(|r| r.id);
        }
    }

    fn invalidate(&mut self) {
        self.verified = false;
    }

    fn permits(&self, id: Token, decision: &Decision) -> bool {
        self.verified
            && self.selected().is_some_and(|row| {
                row.id == id
                    && match decision {
                        Decision::Allow => row.can_allow,
                        Decision::Block => row.can_block,
                    }
            })
    }
}

enum Job {
    Poll,
    Decide { id: Token, decision: Decision },
}

enum Reply {
    Pending(io::Result<Vec<PendingConnection>>),
    Decided { id: Token, result: io::Result<()> },
}

fn broker_worker(ctx: egui::Context) -> (SyncSender<Job>, Receiver<Reply>) {
    let (tx, rx) = mpsc::sync_channel(1);
    let (out, results) = mpsc::sync_channel(1);
    std::thread::spawn(move || {
        while let Ok(job) = rx.recv() {
            let reply = match job {
                Job::Poll => Reply::Pending(ask::pending()),
                Job::Decide { id, decision } => Reply::Decided {
                    id,
                    result: ask::decide(id, decision),
                },
            };
            if out.send(reply).is_err() {
                break;
            }
            ctx.request_repaint();
        }
    });
    (tx, results)
}

struct Identity {
    title: String,
    publisher: String,
    signature: String,
    icon: Option<egui::ColorImage>,
}

struct IdentityReply {
    path: String,
    value: Identity,
}

fn metadata_worker(ctx: egui::Context) -> (SyncSender<String>, Receiver<IdentityReply>) {
    let (tx, rx) = mpsc::sync_channel::<String>(1);
    let (out, results) = mpsc::sync_channel(1);
    std::thread::spawn(move || {
        while let Ok(path) = rx.recv() {
            let meta = protect::metadata(&path);
            let details = app_identity::inspect(&path);
            // Local signature verification deliberately does not perform
            // network revocation checks. A file description is decorative.
            // The current parent cannot prove which process made this event.
            let value = Identity {
                title: clean_display(&meta.title, 200),
                publisher: clean_display(&details.publisher, 200),
                signature: clean_display(&details.signature, 200),
                icon: meta.icon,
            };
            if out.send(IdentityReply { path, value }).is_err() {
                break;
            }
            ctx.request_repaint();
        }
    });
    (tx, results)
}

/// Suppress control and bidi embedding/override characters in untrusted
/// resource text. Retain the actual executable path for the reviewed token,
/// but never let a display name inject multiline controls or spoof direction.
fn suspicious(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{200e}' | '\u{200f}' | '\u{061c}')
}

fn display_identity(value: &str) -> String {
    let mut out = String::new();
    for c in value.chars() {
        if suspicious(c) {
            out.push_str(&format!("\\u{{{:x}}}", u32::from(c)));
        } else {
            out.push(c);
        }
    }
    out
}

fn clean_display(value: &str, limit: usize) -> String {
    value
        .chars()
        .filter(|&c| !suspicious(c))
        .take(limit)
        .collect()
}

fn fallback_title(row: &PendingConnection) -> String {
    if let Some(path) = &row.path {
        let leaf = path.rsplit(['\\', '/']).next().unwrap_or(path);
        let safe = clean_display(leaf, 200);
        if !safe.trim().is_empty() {
            return safe;
        }
    }
    "Unknown application".to_owned()
}

fn protocol_label(protocol: Option<u8>) -> String {
    match protocol {
        Some(6) => "TCP".into(),
        Some(17) => "UDP".into(),
        Some(1) => "ICMP".into(),
        Some(58) => "ICMPv6".into(),
        Some(n) => format!("Protocol {n}"),
        None => "Protocol unavailable".into(),
    }
}

fn endpoint_label(row: &PendingConnection) -> String {
    match (row.remote, row.port) {
        (Some(ip), Some(port)) => std::net::SocketAddr::new(ip, port).to_string(),
        (Some(ip), None) => ip.to_string(),
        (None, Some(port)) => format!("Address unavailable · port {port}"),
        (None, None) => "Destination unavailable".to_owned(),
    }
}

fn observed_name(row: &PendingConnection) -> Option<String> {
    row.hostname
        .as_ref()
        .filter(|s| !s.trim().is_empty() && !s.chars().any(suspicious))
        .cloned()
}

fn decision_note(row: &PendingConnection) -> &'static str {
    if !row.can_allow && !row.can_block {
        "The exact executable could not be reviewed. This request remains blocked."
    } else if !row.can_allow {
        "Allow is unavailable for this identity. Only the verified actions below can be applied."
    } else if !row.can_block {
        "An explicit block cannot be recorded for this identity. Dismiss to leave the attempt denied."
    } else {
        "Allow trusts future connections from this app, not just this destination. Existing Windows Firewall blocks still apply."
    }
}

struct Prompt {
    queue: Queue,
    tx: SyncSender<Job>,
    replies: Receiver<Reply>,
    meta_tx: SyncSender<String>,
    meta_rx: Receiver<IdentityReply>,
    metadata: HashMap<String, Identity>,
    icon: Option<(String, egui::TextureHandle)>,
    metadata_waiting: Option<String>,
    next: Instant,
    empty_since: Option<Instant>,
    busy: bool,
    deciding: Option<Token>,
    awaiting_review: Option<(Token, bool)>,
    error: Option<String>,
    decision_notice: Option<String>,
}

impl Prompt {
    fn new(cc: &eframe::CreationContext<'_>) -> Self {
        let ctx = cc.egui_ctx.clone();
        let mut visuals = egui::Visuals::dark();
        visuals.panel_fill = BG;
        visuals.window_fill = BG;
        visuals.override_text_color = Some(TEXT);
        visuals.widgets.inactive.bg_fill = ELEVATED;
        visuals.widgets.inactive.weak_bg_fill = ELEVATED;
        visuals.widgets.hovered.bg_fill = BORDER;
        visuals.widgets.active.bg_fill = BORDER;
        ctx.set_theme(egui::ThemePreference::Dark);
        ctx.set_visuals(visuals);
        ctx.style_mut_of(egui::Theme::Dark, |s| {
            s.spacing.item_spacing = Vec2::new(8.0, 8.0);
            s.spacing.button_padding = Vec2::new(12.0, 7.0);
            s.text_styles
                .insert(egui::TextStyle::Body, egui::FontId::proportional(15.0));
        });
        let (tx, replies) = broker_worker(ctx.clone());
        let (meta_tx, meta_rx) = metadata_worker(ctx);
        Self {
            queue: Queue::default(),
            tx,
            replies,
            meta_tx,
            meta_rx,
            metadata: HashMap::new(),
            icon: None,
            metadata_waiting: None,
            next: Instant::now(),
            empty_since: None,
            busy: false,
            deciding: None,
            awaiting_review: None,
            error: None,
            decision_notice: None,
        }
    }

    fn poll(&mut self, ctx: &egui::Context) {
        if let Ok(reply) = self.replies.try_recv() {
            self.busy = false;
            match reply {
                Reply::Pending(Ok(rows)) => {
                    self.queue.replace(rows);
                    self.error = None;
                    if let Some((id, confirmed)) = self.awaiting_review.take() {
                        let present = self.queue.rows.iter().any(|row| row.id == id);
                        self.decision_notice = match (confirmed, present) {
                            (true, false) => None,
                            (true, true) => Some("Request still appears in the refreshed queue. Review before trying again.".into()),
                            (false, true) => Some("Decision could not be confirmed. Review the refreshed request before trying again.".into()),
                            (false, false) => Some("The previous request is no longer pending. Its decision could not be confirmed.".into()),
                        };
                    }
                    if self.queue.rows.is_empty() {
                        self.empty_since.get_or_insert_with(Instant::now);
                    } else {
                        self.empty_since = None;
                    }
                    self.next = Instant::now() + POLL_INTERVAL;
                }
                Reply::Pending(Err(_)) => {
                    self.queue.invalidate();
                    self.error = Some(
                        "Connection requests could not be refreshed. Review when the broker is available.".into(),
                    );
                    self.empty_since = None;
                    self.next = Instant::now() + POLL_INTERVAL;
                }
                Reply::Decided { id, result } => {
                    self.deciding = None;
                    self.awaiting_review = Some((id, result.is_ok()));
                    self.queue.invalidate();
                    self.decision_notice = match result {
                        Ok(()) => Some("Decision recorded. Refreshing requests…".into()),
                        Err(_) => Some(
                            "Decision could not be confirmed. The queue will refresh before you can try again.".into(),
                        ),
                    };
                    // Never retry a write after an ambiguous result.
                    self.next = Instant::now();
                }
            }
        }
        if !self.busy && Instant::now() >= self.next {
            if self.tx.try_send(Job::Poll).is_ok() {
                self.busy = true;
            } else {
                self.queue.invalidate();
                self.error = Some("Connection request service unavailable.".into());
                self.next = Instant::now() + POLL_INTERVAL;
            }
        }

        if let Ok(reply) = self.meta_rx.try_recv() {
            self.metadata_waiting = None;
            if self.metadata.len() >= META_CACHE_LIMIT {
                self.metadata.clear();
            }
            self.metadata.insert(reply.path, reply.value);
            self.icon = None;
        }

        if let Some(path) = self.queue.selected().and_then(|r| r.path.as_ref()) {
            if !self.metadata.contains_key(path)
                && self.metadata_waiting.is_none()
                && self.meta_tx.try_send(path.clone()).is_ok()
            {
                self.metadata_waiting = Some(path.clone());
            }
            if self.icon.as_ref().is_none_or(|(old, _)| old != path) {
                self.icon = self
                    .metadata
                    .get(path)
                    .and_then(|m| m.icon.clone())
                    .map(|image| {
                        (
                            path.clone(),
                            ctx.load_texture(
                                "connection-request-icon",
                                image,
                                egui::TextureOptions::LINEAR,
                            ),
                        )
                    });
            }
        } else {
            self.icon = None;
        }

        if self.queue.verified
            && self.queue.rows.is_empty()
            && self.decision_notice.is_none()
            && self
                .empty_since
                .is_some_and(|since| since.elapsed() >= EMPTY_DISMISS)
        {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }
        ctx.request_repaint_after(Duration::from_millis(220));
    }

    fn decide(&mut self, id: Token, decision: Decision) {
        // A poll can temporarily occupy the worker; no decision gets queued
        // unless explicitly clicked for the currently displayed exact token.
        if self.busy || self.deciding.is_some() || !self.queue.permits(id, &decision) {
            return;
        }
        if self.tx.try_send(Job::Decide { id, decision }).is_ok() {
            self.busy = true;
            self.deciding = Some(id);
            self.queue.invalidate();
            self.error = None;
            self.decision_notice = None;
        }
    }

    fn card(&mut self, ui: &mut egui::Ui, row: &PendingConnection) {
        let identity = row.path.as_ref().and_then(|p| self.metadata.get(p));
        let title = identity
            .map(|d| d.title.as_str())
            .filter(|s| !s.trim().is_empty())
            .map(str::to_owned)
            .unwrap_or_else(|| fallback_title(row));
        egui::Frame::new().fill(PANEL).inner_margin(16.0).corner_radius(10.0)
            .stroke(Stroke::new(1.0, BORDER)).show(ui, |ui| {
                ui.horizontal(|ui| {
                    if let Some((key, texture)) = &self.icon
                        && row.path.as_ref() == Some(key)
                    {
                        ui.add(egui::Image::new((texture.id(), Vec2::splat(46.0))));
                    } else {
                        let (r, _) = ui.allocate_exact_size(Vec2::splat(46.0), egui::Sense::hover());
                        ui.painter().rect_filled(r, 9.0, ELEVATED);
                        ui.painter().text(r.center(), egui::Align2::CENTER_CENTER,
                            title.chars().next().unwrap_or('?'), egui::FontId::proportional(26.0), LILAC);
                    }
                    ui.vertical(|ui| {
                        ui.add(egui::Label::new(RichText::new(&title).strong().size(22.0)).wrap_mode(egui::TextWrapMode::Wrap));
                        ui.label(RichText::new("Wants to connect").color(MINT).size(14.0));
                    });
                });
                ui.add_space(4.0);
                ui.separator();
                field_label(ui, "DESTINATION");
                if let Some(host) = observed_name(row) {
                    field_value(ui, &host);
                    ui.label(RichText::new(endpoint_label(row)).color(MUTED).size(13.0));
                } else {
                    field_value(ui, &endpoint_label(row));
                }
                let location = row.remote.map(geo::lookup);
                let protocol = protocol_label(row.protocol);
                match location {
                    Some(loc) => {
                        let s = format!("{protocol} · {}", loc.label());
                        ui.horizontal(|ui| {
                            if let Some(code) = loc.code() {
                                let _ = geo_map::flag(ui, code);
                            }
                            ui.label(RichText::new(s).color(MUTED).size(13.0))
                                .on_hover_text("Local, offline approximate IP geolocation; not a verified physical location.");
                        });
                    }
                    None => { ui.label(RichText::new(protocol).color(MUTED).size(13.0)); }
                }
                ui.add_space(4.0);
                field_label(ui, "PUBLISHER");
                if let Some(data) = identity {
                    field_value(ui, if data.publisher.trim().is_empty() { "Unknown" } else { &data.publisher });
                    ui.label(RichText::new(&data.signature).color(MUTED).size(12.0))
                        .on_hover_text("Publisher information refers to the currently accessible local executable, not the historical process.");
                } else if row.path.is_some() {
                    ui.label(RichText::new("Checking local signature…").color(MUTED));
                } else {
                    field_value(ui, "Unknown");
                }
                ui.add_space(4.0);
                field_label(ui, "EXECUTABLE");
                if let Some(path) = &row.path {
                    let visible = display_identity(path);
                    ui.add(egui::Label::new(RichText::new(&visible).size(13.0)).wrap_mode(egui::TextWrapMode::Wrap))
                        .on_hover_text(&visible);
                } else {
                    ui.label(RichText::new("Local executable path unavailable").color(MUTED));
                    let raw = display_identity(&row.app_identity);
                    if !raw.is_empty() {
                        ui.add(egui::Label::new(RichText::new(raw).size(12.0).color(MUTED))
                            .wrap_mode(egui::TextWrapMode::Wrap));
                    }
                }
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    ui.label(RichText::new(format!("{} blocked attempt{}", row.attempts, if row.attempts == 1 { "" } else { "s" })).color(AMBER).strong());
                    ui.label(RichText::new("· not queued").color(MUTED).size(12.0));
                });
            });
    }
}

fn field_label(ui: &mut egui::Ui, label: &str) {
    ui.label(RichText::new(label).color(MUTED).size(11.0).strong());
}

fn field_value(ui: &mut egui::Ui, value: &str) {
    ui.add(egui::Label::new(RichText::new(value).size(15.0)).wrap_mode(egui::TextWrapMode::Wrap));
}

impl Prompt {
    fn show(&mut self, ui: &mut egui::Ui) {
        let ctx = ui.ctx().clone();
        if ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }
        ui.painter().rect_filled(ui.max_rect(), 0., BG);
        egui::Frame::new().fill(BG).inner_margin(16.0).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("fluorite").color(LILAC).strong().size(23.0));
                ui.label(RichText::new("ASK TO CONNECT").color(MUTED).size(10.0));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if let Some(index) = self.queue.index() {
                        let nav = self.deciding.is_none();
                        if ui.add_enabled(nav && index + 1 < self.queue.rows.len(), egui::Button::new("›"))
                            .on_hover_text("Next connection request").clicked() {
                            self.queue.shift(1);
                        }
                        ui.label(RichText::new(format!("{} of {}", index + 1, self.queue.rows.len())).color(TEXT).size(13.0));
                        if ui.add_enabled(nav && index > 0, egui::Button::new("‹"))
                            .on_hover_text("Previous connection request").clicked() {
                            self.queue.shift(-1);
                        }
                    }
                });
            });
            ui.add_space(6.0);
            let selected = self.queue.selected().cloned();
            if let Some(row) = selected {
                // Keep decision controls outside the scroll region so long
                // application paths never push a decision button offscreen.
                let footer = 155.0;
                egui::ScrollArea::vertical()
                    .id_salt("connection-request-details")
                    .max_height((ui.available_height() - footer).max(100.0))
                    .auto_shrink([false, true])
                    .show(ui, |ui| self.card(ui, &row));

                ui.add_space(6.0);
                ui.add(egui::Label::new(RichText::new(decision_note(&row)).color(MUTED).size(13.0))
                    .wrap_mode(egui::TextWrapMode::Wrap));
                if let Some(message) = self.error.as_ref().or(self.decision_notice.as_ref()) {
                    ui.add(egui::Label::new(RichText::new(message).color(AMBER).size(12.0)).wrap_mode(egui::TextWrapMode::Wrap));
                } else if self.deciding.is_some() {
                    ui.horizontal(|ui| { ui.spinner(); ui.label(RichText::new("Recording decision…").color(MUTED)); });
                }
                ui.add_space(6.0);
                let usable = self.queue.verified && !self.busy && self.deciding.is_none();
                ui.columns(2, |cols| {
                    let width = cols[0].available_width();
                    let block = egui::Button::new(RichText::new("Block").strong().color(BLOCK_ACCENT).size(16.0))
                        .fill(ELEVATED).stroke(Stroke::new(1.0, BLOCK_ACCENT))
                        .min_size(Vec2::new(width, 38.0));
                    if cols[0].add_enabled(usable && row.can_block, block).on_hover_text("Persistently block this app's outgoing connections.").clicked() {
                        self.decide(row.id, Decision::Block);
                    }
                    let width = cols[1].available_width();
                    let allow = egui::Button::new(RichText::new("Allow").strong().color(BG).size(16.0))
                        .fill(MINT).min_size(Vec2::new(width, 38.0));
                    if cols[1].add_enabled(usable && row.can_allow, allow).on_hover_text("Persistently approve this app for Ask to Connect. Windows Firewall rules still apply.").clicked() {
                        self.decide(row.id, Decision::Allow);
                    }
                });
                ui.horizontal(|ui| {
                    if ui.link("Dismiss").clicked() {
                        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                    }
                    ui.label(RichText::new("Requests remain denied until approved.").color(MUTED).size(11.0));
                });
            } else {
                ui.add_space(40.0);
                ui.vertical_centered(|ui| {
                    if let Some(error) = &self.error {
                        ui.label(RichText::new("Connection requests unavailable").strong().size(20.0));
                        ui.label(RichText::new(error).color(AMBER));
                    } else if self.queue.verified {
                        ui.label(RichText::new("No pending requests").strong().size(20.0));
                        if let Some(notice) = &self.decision_notice {
                            ui.label(RichText::new(notice).color(AMBER));
                        }
                    } else {
                        ui.spinner();
                        ui.label(RichText::new("Loading connection requests…").color(MUTED));
                    }
                    ui.add_space(12.0);
                    if ui.button("Close").clicked() {
                        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                    }
                });
            }
        });
    }
}

impl eframe::App for Prompt {
    fn ui(&mut self, ui: &mut egui::Ui, _: &mut eframe::Frame) {
        self.poll(ui.ctx());
        self.show(ui);
    }
}

struct InstanceGuard(windows_sys::Win32::Foundation::HANDLE);
impl Drop for InstanceGuard {
    fn drop(&mut self) {
        unsafe {
            windows_sys::Win32::Foundation::CloseHandle(self.0);
        }
    }
}

fn single_instance() -> io::Result<Option<InstanceGuard>> {
    use windows_sys::Win32::{
        Foundation::{ERROR_ALREADY_EXISTS, GetLastError},
        System::Threading::CreateMutexW,
    };
    let name: Vec<u16> = "Local\\fluorite-ask-prompt-v1"
        .encode_utf16()
        .chain([0])
        .collect();
    let handle = unsafe { CreateMutexW(ptr::null(), 0, name.as_ptr()) };
    if handle.is_null() {
        return Err(io::Error::last_os_error());
    }
    let already = unsafe { GetLastError() } == ERROR_ALREADY_EXISTS;
    let guard = InstanceGuard(handle);
    Ok((!already).then_some(guard))
}

/// Main dispatches the --ask-prompt argument here using the same tested
/// renderer configuration as the dashboard. Do not instantiate Fluorite.
pub(super) fn run(mut options: eframe::NativeOptions) -> eframe::Result<()> {
    let _guard = match single_instance() {
        Ok(Some(guard)) => guard,
        // Do not create a duplicate prompt or make any policy decision.
        Ok(None) | Err(_) => return Ok(()),
    };
    options.viewport = egui::ViewportBuilder::default()
        .with_inner_size([500.0, 555.0])
        .with_min_inner_size([425.0, 490.0])
        .with_maximize_button(false)
        .with_minimize_button(false)
        .with_resizable(true);
    eframe::run_native(
        "fluorite · Connection request",
        options,
        Box::new(|cc| Ok(Box::new(Prompt::new(cc)))),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(id: u8) -> PendingConnection {
        PendingConnection {
            id: [id; 16],
            path: Some(format!(r"C:\Apps\example-{id}.exe")),
            app_identity: "verified-test".into(),
            remote: Some("2001:db8::1".parse().unwrap()),
            port: Some(443),
            protocol: Some(6),
            attempts: 2,
            last_seen: 1,
            hostname: None,
            can_allow: true,
            can_block: true,
        }
    }

    #[test]
    fn stable_selection_and_exact_token_after_queue_refresh() {
        let mut queue = Queue::default();
        queue.replace(vec![request(1), request(2), request(3)]);
        queue.shift(1);
        assert_eq!(queue.selected().unwrap().id, [2; 16]);
        queue.replace(vec![request(4), request(2), request(3)]);
        assert_eq!(queue.selected().unwrap().id, [2; 16]);
        assert!(!queue.permits([4; 16], &Decision::Allow));
        assert!(queue.permits([2; 16], &Decision::Block));
        queue.replace(vec![request(4), request(3)]);
        assert_eq!(queue.selected().unwrap().id, [3; 16]);
        assert!(!queue.permits([2; 16], &Decision::Allow));
    }

    #[test]
    fn no_action_on_stale_or_unreviewable_rows() {
        let mut row = request(1);
        row.can_allow = false;
        let mut queue = Queue::default();
        queue.replace(vec![row]);
        assert!(!queue.permits([1; 16], &Decision::Allow));
        assert!(queue.permits([1; 16], &Decision::Block));
        queue.invalidate();
        assert!(!queue.permits([1; 16], &Decision::Block));
    }

    #[test]
    fn missing_endpoint_and_hostname_are_not_invented() {
        let mut row = request(2);
        assert!(observed_name(&row).is_none());
        assert_eq!(endpoint_label(&row), "[2001:db8::1]:443");
        row.remote = None;
        row.port = None;
        row.protocol = None;
        assert_eq!(endpoint_label(&row), "Destination unavailable");
        assert_eq!(protocol_label(row.protocol), "Protocol unavailable");
        row.path = None;
        assert_eq!(fallback_title(&row), "Unknown application");
    }

    fn mock(rows: Vec<PendingConnection>) -> (Prompt, Receiver<Job>) {
        let (tx, jobs) = mpsc::sync_channel(1);
        let (_, replies) = mpsc::sync_channel(1);
        let (meta_tx, _) = mpsc::sync_channel(1);
        let (_, meta_rx) = mpsc::sync_channel(1);
        let mut queue = Queue::default();
        queue.replace(rows);
        (
            Prompt {
                queue,
                tx,
                replies,
                meta_tx,
                meta_rx,
                metadata: HashMap::new(),
                icon: None,
                metadata_waiting: None,
                next: Instant::now(),
                empty_since: None,
                busy: false,
                deciding: None,
                awaiting_review: None,
                error: None,
                decision_notice: None,
            },
            jobs,
        )
    }

    fn text_center(shapes: &[egui::epaint::ClippedShape], label: &str) -> Option<egui::Pos2> {
        fn find(shape: &egui::Shape, label: &str) -> Option<egui::Pos2> {
            match shape {
                egui::Shape::Text(t) if t.galley.text() == label => {
                    Some(t.pos + t.galley.rect.center().to_vec2())
                }
                egui::Shape::Vec(items) => items.iter().find_map(|s| find(s, label)),
                _ => None,
            }
        }
        shapes.iter().find_map(|s| find(&s.shape, label))
    }

    #[test]
    fn compact_popup_keeps_buttons_visible_and_sends_selected_token_once() {
        let ctx = egui::Context::default();
        let screen = egui::Rect::from_min_size(egui::Pos2::ZERO, Vec2::new(425.0, 490.0));
        let input = |events| egui::RawInput {
            screen_rect: Some(screen),
            events,
            ..Default::default()
        };
        let button = |pos, pressed| egui::Event::PointerButton {
            pos,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::default(),
        };
        let mut long = request(2);
        long.path = Some(format!(
            r"C:\Apps\{}\application.exe",
            "folder\\".repeat(60)
        ));
        let (mut prompt, jobs) = mock(vec![request(1), long]);
        prompt.queue.shift(1);
        let output = ctx.run_ui(input(vec![]), |ui| prompt.show(ui));
        let allow = text_center(&output.shapes, "Allow").unwrap();
        let block = text_center(&output.shapes, "Block").unwrap();
        let dismiss = text_center(&output.shapes, "Dismiss").unwrap();
        assert!(screen.contains(allow) && screen.contains(block) && screen.contains(dismiss));
        output.drop_without_applying_deltas();

        ctx.run_ui(
            input(vec![egui::Event::PointerMoved(allow), button(allow, true)]),
            |ui| prompt.show(ui),
        )
        .drop_without_applying_deltas();
        ctx.run_ui(input(vec![button(allow, false)]), |ui| prompt.show(ui))
            .drop_without_applying_deltas();
        assert!(
            matches!(jobs.try_recv(), Ok(Job::Decide { id, decision: Decision::Allow }) if id == [2; 16])
        );
        // Stale/dispatched state disables repeat writes until a fresh broker reply.
        assert!(!prompt.queue.verified);
        assert!(prompt.busy);
        ctx.run_ui(
            input(vec![egui::Event::PointerMoved(allow), button(allow, true)]),
            |ui| prompt.show(ui),
        )
        .drop_without_applying_deltas();
        ctx.run_ui(input(vec![button(allow, false)]), |ui| prompt.show(ui))
            .drop_without_applying_deltas();
        assert!(jobs.try_recv().is_err());
    }

    #[test]
    fn display_escapes_bidi_and_control_characters() {
        assert_eq!(clean_display("foo\u{202e}exe\n", 30), "fooexe");
        assert_eq!(display_identity("foo\u{202e}exe"), "foo\\u{202e}exe");
    }
}
