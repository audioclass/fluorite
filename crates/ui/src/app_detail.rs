//! Selected app's ordinary-user metadata and recent measured endpoints.
use super::*;
use protect::Navigation;

struct Identity {
    meta: protect::Meta,
    details: app_identity::Details,
}
struct PeerReply {
    scope: TrafficScope,
    peers: Result<model::Peers, String>,
    locations: Vec<geo::Location>,
}
fn peer_worker(
    path: String,
    ctx: egui::Context,
) -> (SyncSender<TrafficScope>, Receiver<PeerReply>) {
    let (tx, rx) = mpsc::sync_channel(1);
    let (out, results) = mpsc::sync_channel(1);
    std::thread::spawn(move || {
        while let Ok(scope) = rx.recv() {
            let mut peers = model::peers_scoped(&AppSelector::Path(path.clone()), scope)
                .map_err(|e| e.to_string());
            if let Ok(p) = &mut peers {
                dns_lookup::enrich(p);
            }
            let locations = peers
                .as_ref()
                .map(connections::locations_for)
                .unwrap_or_default();
            if out
                .send(PeerReply {
                    scope,
                    peers,
                    locations,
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
pub(super) struct AppDetail {
    pub(super) path: String,
    pub(super) title: String,
    pub(super) origin: Page,
    identity: Option<Identity>,
    identity_rx: Option<Receiver<Identity>>,
    peer_tx: Option<SyncSender<TrafficScope>>,
    peer_rx: Option<Receiver<PeerReply>>,
    peers: Option<PeerReply>,
    waiting: bool,
    next: Instant,
    demo: bool,
}
impl AppDetail {
    pub(super) fn new(
        path: String,
        title: String,
        origin: Page,
        ctx: egui::Context,
        demo: bool,
    ) -> Self {
        let (identity_rx, peer_tx, peer_rx) = if demo {
            (None, None, None)
        } else {
            let (out, rx) = mpsc::sync_channel(1);
            let p = path.clone();
            let repaint = ctx.clone();
            std::thread::spawn(move || {
                let meta = protect::metadata(&p);
                let details = app_identity::inspect(&p);
                let _ = out.send(Identity { meta, details });
                repaint.request_repaint();
            });
            let (t, r) = peer_worker(path.clone(), ctx);
            (Some(rx), Some(t), Some(r))
        };
        Self {
            path,
            title,
            origin,
            identity: None,
            identity_rx,
            peer_tx,
            peer_rx,
            peers: None,
            waiting: false,
            next: Instant::now(),
            demo,
        }
    }
    pub(super) fn header(
        &mut self,
        ui: &mut egui::Ui,
        protect: &mut protect::ProtectView,
    ) -> Navigation {
        if let Some(rx) = &self.identity_rx
            && let Ok(id) = rx.try_recv()
        {
            self.identity = Some(id);
            self.identity_rx = None;
        }
        let mut nav = Navigation::None;
        panel().inner_margin(10.).show(ui,|ui|{
            ui.horizontal_wrapped(|ui|{
                ui.label(text(&self.title).size(23.).strong());
                protect.quick_poll(ui,std::slice::from_ref(&self.path));
                nav=protect.direction_controls(ui,&self.path);
            });
            ui.add(egui::Label::new(muted(&self.path).size(12.)).wrap_mode(egui::TextWrapMode::Truncate)).on_hover_text(&self.path);
            ui.add_space(4.);
            if self.demo{
                ui.label(muted("Demo application; identity inspection is disabled."));
            }else if let Some(id)=&self.identity{
                let val=|s:&str|if s.is_empty(){"Unavailable".to_owned()}else{s.to_owned()};
                ui.columns(2,|cols|{
                    egui::Grid::new("app-identity-left").num_columns(2).spacing([9.,4.]).show(&mut cols[0],|ui|{
                        ui.label(muted("Publisher").size(11.));ui.label(text(&id.details.publisher).size(12.));ui.end_row();
                        ui.label(muted("Signature").size(11.));ui.label(text(&id.details.signature).size(12.));ui.end_row();
                        ui.label(muted("Company (file info)").size(11.));ui.label(text(val(&id.meta.company)).size(12.));ui.end_row();
                    });
                    egui::Grid::new("app-identity-right").num_columns(2).spacing([9.,4.]).show(&mut cols[1],|ui|{
                        ui.label(muted("Version").size(11.));ui.label(text(val(&id.meta.version)).size(12.));ui.end_row();
                        ui.label(muted("Started by").size(11.));ui.label(text(&id.details.started_by).size(12.)).on_hover_text("Current verified process parent at page opening, not historical creator or attribution.");ui.end_row();
                    });
                });
            }else{ui.horizontal(|ui|{ui.spinner();ui.label(muted("Reading local application identity..."));});}
        });
        nav
    }
    pub(super) fn destinations(&mut self, ui: &mut egui::Ui, scope: TrafficScope) -> bool {
        if let Some(rx) = &self.peer_rx
            && let Ok(r) = rx.try_recv()
        {
            self.waiting = false;
            if r.scope == scope {
                self.peers = Some(r);
            }
        }
        if self.peers.as_ref().is_some_and(|r| r.scope != scope) {
            self.peers = None;
            self.next = Instant::now();
        }
        if !self.waiting
            && Instant::now() >= self.next
            && let Some(tx) = &self.peer_tx
        {
            self.waiting = tx.try_send(scope).is_ok();
            self.next = Instant::now() + Duration::from_secs(3);
        }
        let mut open = false;
        panel().inner_margin(10.).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(text("Recent destinations · 5m").size(19.).strong());
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button("View all destinations").clicked() {
                        open = true;
                    }
                });
            });
            match self.peers.as_ref().map(|p| (&p.peers, &p.locations)) {
                Some((Ok(p), locations)) => {
                    if p.complete < p.observed {
                        ui.label(
                            RichText::new("Partial endpoint coverage")
                                .color(AMBER)
                                .size(11.),
                        );
                    }
                    let mut rows: Vec<_> = p.rows.iter().enumerate().collect();
                    rows.sort_unstable_by(|(_, a), (_, b)| {
                        (b.traffic[0] as u128 + b.traffic[1] as u128)
                            .cmp(&(a.traffic[0] as u128 + a.traffic[1] as u128))
                            .then_with(|| a.address.cmp(&b.address))
                    });
                    egui::Grid::new("selected-app-peer-preview")
                        .num_columns(6)
                        .striped(true)
                        .min_col_width((ui.available_width() - 50.).max(200.) / 6.)
                        .show(ui, |ui| {
                            for title in [
                                "IP / PORT",
                                "DNS NAME",
                                "LOCATION",
                                "TRANSPORT",
                                "DOWNLOAD",
                                "UPLOAD",
                            ] {
                                ui.label(muted(title).size(11.));
                            }
                            ui.end_row();
                            for (i, r) in rows.iter().take(5) {
                                ui.label(text(r.address.to_string()));
                                connections::hostname_cell(ui, &r.name);
                                connections::location_cell(ui, locations.get(*i));
                                ui.label(muted(r.transport.label()));
                                ui.label(RichText::new(size(r.traffic[1])).color(MINT));
                                ui.label(RichText::new(size(r.traffic[0])).color(LILAC));
                                ui.end_row();
                            }
                        });
                    if rows.is_empty() {
                        ui.label(muted("No retained endpoints for this application."));
                    }
                    if rows.len() > 5 || p.other != [0; 3] {
                        ui.label(
                            muted(format!(
                                "{} listed endpoints; {} unlisted traffic",
                                rows.len(),
                                connections::total_size(p.other)
                            ))
                            .size(11.),
                        );
                    }
                }
                Some((Err(_), _)) => {
                    ui.label(muted("Recent endpoints unavailable."));
                }
                None => {
                    ui.label(muted(if self.demo {
                        "Demo: no live endpoint inspection."
                    } else {
                        "Waiting for recent endpoints."
                    }));
                }
            }
        });
        open
    }
}
