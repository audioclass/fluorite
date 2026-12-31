//! Shared-window country aggregates; no historic peer IPs are persisted.
use super::*;
use fluorite_ipc::model::{CountryId, CountryRow, CountryTotals};
struct Request {
    generation: u64,
    range: Range,
    start: i64,
    end: i64,
    step: i64,
    app: AppSelector,
    scope: TrafficScope,
}
struct Reply {
    generation: u64,
    result: Result<CountryTotals, String>,
}
pub(super) struct CountryView {
    requests: Option<SyncSender<Request>>,
    replies: Option<Receiver<Reply>>,
    range: Range,
    scope: TrafficScope,
    app: AppSelector,
    generation: u64,
    waiting: bool,
    next: Instant,
    data: Option<CountryTotals>,
    error: Option<String>,
    map: geo_map::GeoMapView,
    selected: Option<String>,
    demo: bool,
}
impl CountryView {
    pub(super) fn new(ctx: egui::Context, demo: bool) -> Self {
        let (requests, replies) = if demo {
            (None, None)
        } else {
            let (tx, rx) = mpsc::sync_channel::<Request>(1);
            let (out, results) = mpsc::sync_channel(1);
            std::thread::spawn(move || {
                while let Ok(r) = rx.recv() {
                    let _range = r.range;
                    let result = model::countries_scoped(r.start, r.end, r.step, &r.app, r.scope)
                        .map_err(|e| e.to_string());
                    if out
                        .send(Reply {
                            generation: r.generation,
                            result,
                        })
                        .is_err()
                    {
                        break;
                    }
                    ctx.request_repaint();
                }
            });
            (Some(tx), Some(results))
        };
        Self {
            requests,
            replies,
            range: Range::Live,
            scope: TrafficScope::Network,
            app: AppSelector::All,
            generation: 0,
            waiting: false,
            next: Instant::now(),
            data: None,
            error: None,
            map: Default::default(),
            selected: None,
            demo,
        }
    }
    pub(super) fn refresh(&mut self) {
        self.next = Instant::now();
    }
    fn poll(&mut self, range: Range, scope: TrafficScope, app: &AppSelector, end: Option<i64>) {
        if self.range != range || self.scope != scope || &self.app != app {
            self.range = range;
            self.scope = scope;
            self.app = app.clone();
            self.generation = self.generation.wrapping_add(1);
            self.data = None;
            self.error = None;
            self.next = Instant::now();
        }
        if let Some(rx) = &self.replies {
            while let Ok(reply) = rx.try_recv() {
                self.waiting = false;
                if reply.generation == self.generation {
                    match reply.result {
                        Ok(d) => {
                            self.data = Some(d);
                            self.error = None
                        }
                        Err(e) => self.error = Some(e),
                    }
                }
            }
        }
        let (length, step) = range.values();
        if self.demo {
            let end = end.unwrap_or(1_800_000_000);
            let end = end - end.rem_euclid(step);
            let entries = [
                (*b"US", [1300, 3400, 40]),
                (*b"CA", [230, 1200, 14]),
                (*b"JP", [200, 380, 8]),
                (*b"GB", [80, 120, 5]),
                (*b"DE", [110, 80, 4]),
            ];
            let rows = entries
                .into_iter()
                .map(|(c, traffic)| CountryRow {
                    country: CountryId::Country(c),
                    traffic,
                })
                .collect::<Vec<_>>();
            let total = rows.iter().fold([0; 3], |mut s, row| {
                for (x, n) in s.iter_mut().zip(row.traffic) {
                    *x += n;
                }
                s
            });
            self.data = Some(CountryTotals {
                start: end - length,
                end,
                source_resolution: step.min(3600),
                observed: length as u64,
                complete: length as u64,
                total,
                unclassified: [0; 3],
                rows,
            });
            return;
        }
        if !self.waiting
            && Instant::now() >= self.next
            && let Some(end) = end
            && let Some(tx) = &self.requests
        {
            let end = end - end.rem_euclid(step);
            self.waiting = tx
                .try_send(Request {
                    generation: self.generation,
                    range,
                    start: end - length,
                    end,
                    step,
                    app: app.clone(),
                    scope,
                })
                .is_ok();
            self.next = Instant::now()
                + if range == Range::Live {
                    Duration::from_secs(2)
                } else {
                    Duration::from_secs(5)
                };
        }
    }
    pub(super) fn ui(
        &mut self,
        ui: &mut egui::Ui,
        range: Range,
        scope: TrafficScope,
        app: &AppSelector,
        end: Option<i64>,
    ) -> Option<String> {
        self.poll(range, scope, app, end);
        let Some(data) = &self.data else {
            panel().show(ui, |ui| {
                ui.horizontal(|ui| {
                    if self.waiting {
                        ui.spinner();
                    }
                    ui.label(text("Country traffic").size(20.).strong());
                });
                ui.label(muted(
                    self.error
                        .as_deref()
                        .unwrap_or("Waiting for measured country history."),
                ));
            });
            return None;
        };
        let mut chosen = None;
        let mut rows = data
            .rows
            .iter()
            .map(|r| {
                let (code, label) = match r.country {
                    CountryId::Country(c) => (
                        Some(String::from_utf8_lossy(&c).into_owned()),
                        geo::country_name(c),
                    ),
                    CountryId::Unknown => (None, "Unknown country".into()),
                    CountryId::Local => (None, "Local network".into()),
                    CountryId::Loopback => (None, "Loopback".into()),
                };
                (code, label, r.traffic)
            })
            .collect::<Vec<_>>();
        rows.sort_unstable_by_key(|r| {
            (
                std::cmp::Reverse(u128::from(r.2[0]) + u128::from(r.2[1])),
                r.1.clone(),
            )
        });
        if self
            .selected
            .as_ref()
            .is_some_and(|code| !rows.iter().any(|(c, _, _)| c.as_ref() == Some(code)))
        {
            self.selected = None;
        }
        let geo_rows = rows
            .iter()
            .filter_map(|(c, n, t)| {
                Some(geo_map::CountryTraffic {
                    code: c.as_deref()?,
                    name: n,
                    rx: t[1],
                    tx: t[0],
                    events: t[2],
                })
            })
            .collect::<Vec<_>>();
        let mut view_endpoints = None;
        panel().inner_margin(10.).show(ui,|ui|{
            ui.horizontal_wrapped(|ui|{
                ui.label(text("Traffic by country").size(20.).strong());
                ui.label(muted(range.label()).size(13.));
                if self.error.is_some(){ui.label(RichText::new("Last available").color(AMBER));}
                if self.demo{ui.label(RichText::new("Demo data").color(AMBER));}
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center),|ui|{
                    ui.menu_button("Sources",|ui|{
                        ui.label(muted(geo::data_source()));
                        ui.hyperlink_to("DB-IP","https://db-ip.com/");
                        ui.hyperlink_to("Natural Earth (public domain)","https://www.naturalearthdata.com/about/terms-of-use/");
                        ui.hyperlink_to("flag-icons (MIT)","https://github.com/lipis/flag-icons");
                        egui::ScrollArea::vertical().max_height(180.).show(ui,|ui|{ui.label(include_str!("../assets/geo-map/LICENSE.flag-icons"));});
                    });
                });
            });
            if data.unclassified!=[0;3]{
                ui.label(RichText::new(format!("{} of measured traffic predates country history or lacks retained country detail.",connections::total_size(data.unclassified))).color(AMBER).size(11.));
            }else if data.observed==0{
                ui.label(muted("No retained country measurements in this window.").size(11.));
            }
            if let Some(code)=&self.selected
                && let Some((_,label,t))=rows.iter().find(|(c,_,_)|c.as_ref()==Some(code)){
                    ui.separator();
                    ui.horizontal_wrapped(|ui|{
                        let _=geo_map::flag(ui,code);ui.label(text(label).strong());
                        ui.label(RichText::new(format!("Down {}",size(t[1]))).color(MINT));
                        ui.label(RichText::new(format!("Up {}",size(t[0]))).color(LILAC));
                        ui.label(text(format!("Total {}",connections::total_size(*t))));
                        if ui.button("Recent endpoints").on_hover_text("Individual endpoint detail is retained only for the current five-minute window.").clicked(){view_endpoints=Some(code.clone());}
                    });
            }
            let available=ui.available_height().max(145.);
            let width=ui.available_width();
            let map_width=(width*0.60).max(100.);
            ui.horizontal_top(|ui|{
                ui.allocate_ui_with_layout(Vec2::new(map_width,(available-75.).max(100.)),egui::Layout::top_down(egui::Align::Center),|ui|{
                    chosen=self.map.ui(ui,&geo_rows,self.selected.as_deref(),(available-115.).max(100.));
                });
                ui.separator();
                ui.vertical(|ui|{
                    ui.label(text("Countries").size(16.).strong());
                    egui::ScrollArea::vertical().id_salt("country-ranking").max_height((available-85.).max(70.)).show_rows(ui,26.,rows.len(),|ui,range|{
                        for i in range{
                            let (code,label,traffic)=&rows[i];
                            ui.horizontal(|ui|{
                                if let Some(code)=code {let _=geo_map::flag(ui,code);}else{ui.add_space(18.);}
                                let picked=code.as_ref().is_some_and(|c|self.selected.as_ref()==Some(c));
                                if ui.selectable_label(picked,label).clicked()&&code.is_some(){chosen=code.clone();}
                                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center),|ui|{ui.label(text(connections::total_size(*traffic)));});
                            });
                        }
                    });
                });
            });

        });
        if let Some(c) = chosen {
            self.selected = if self.selected.as_ref() == Some(&c) {
                None
            } else {
                Some(c)
            };
        }
        view_endpoints
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn selected_country_map_and_recent_button_fit_compact_window() {
        let ctx = egui::Context::default();
        let mut view = CountryView::new(ctx.clone(), true);
        view.selected = Some("US".into());
        let output = ctx.run_ui(
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    Vec2::new(850., 480.),
                )),
                ..Default::default()
            },
            |ui| {
                view.ui(
                    ui,
                    Range::Month,
                    TrafficScope::Network,
                    &AppSelector::All,
                    Some(1800000000),
                );
                assert!(
                    ui.min_rect().bottom() <= 481.,
                    "Selected map overflows compact body: {}",
                    ui.min_rect().bottom()
                );
            },
        );
        output.drop_without_applying_deltas();
    }
}
