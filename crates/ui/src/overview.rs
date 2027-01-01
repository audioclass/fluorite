use super::*;

/// Counts are always taken from the finalized graph, even when the displayed
/// current speed is an explicitly provisional live observation.
#[derive(Clone, Copy, Debug)]
pub struct Summary {
    pub tx: u64,
    pub rx: u64,
    pub observed: u64,
    pub complete: u64,
    pub elapsed: u64,
}

impl Summary {
    pub fn from_graph(graph: &Graph) -> Self {
        let mut totals = Self {
            tx: 0,
            rx: 0,
            observed: 0,
            complete: 0,
            elapsed: graph.step.saturating_mul(graph.points.len() as i64).max(1) as u64,
        };
        for p in &graph.points {
            totals.tx = totals.tx.saturating_add(p.tx);
            totals.rx = totals.rx.saturating_add(p.rx);
            totals.observed = totals.observed.saturating_add(p.observed);
            totals.complete = totals.complete.saturating_add(p.complete);
        }
        totals
    }

    pub fn from_apps(apps: &Apps, range: Range) -> Self {
        Self {
            tx: apps.total[0],
            rx: apps.total[1],
            observed: apps.observed,
            complete: apps.complete,
            elapsed: range.values().0 as u64,
        }
    }
    fn total(self) -> u64 {
        self.tx.saturating_add(self.rx)
    }

    fn download_fraction(self) -> Option<f32> {
        let total = u128::from(self.rx) + u128::from(self.tx);
        (self.observed > 0 && total > 0).then(|| (self.rx as f64 / total as f64) as f32)
    }

    fn coverage_note(self) -> Option<String> {
        if self.observed == 0 {
            return Some("No history for this range".into());
        }
        // The chart draws missing/unverified bins as gaps. Repeating
        // partial coverage percentages above the graph adds noise.
        (self.complete == 0).then(|| "No verified history for this range".to_owned())
    }
}

fn label_in(ui: &mut egui::Ui, rect: egui::Rect, value: RichText) -> egui::Response {
    ui.place(
        rect,
        egui::Label::new(value).wrap_mode(egui::TextWrapMode::Truncate),
    )
}

fn metric(
    ui: &mut egui::Ui,
    rect: egui::Rect,
    label: &str,
    value: &str,
    note: Option<&str>,
    color: Color32,
) {
    let line = |top, bottom| {
        egui::Rect::from_min_max(
            egui::pos2(rect.left(), rect.top() + top),
            egui::pos2(rect.right(), rect.top() + bottom),
        )
    };
    label_in(
        ui,
        line(2.0, 16.0),
        RichText::new(label).size(10.0).strong().color(color),
    );
    label_in(ui, line(17.0, 38.0), text(value).size(19.0).strong());
    if let Some(note) = note {
        label_in(ui, line(40.0, 54.0), muted(note).size(10.5)).on_hover_text(
            if note.ends_with("observed") {
                "Provisional rate from delivered events in the latest 250 ms observation. Not added to verified history."
            } else {
                "Rate from the last verified history bin."
            },
        );
    }
}

const SUMMARY_HEIGHT: f32 = 64.0;

/// A single summary widget, with exact period totals and a split bar. In live
/// mode the small rate captions distinguish observed and verified values.
/// Position labels within this compact block instead of letting nested
/// auto-sizing columns inflate the height of the whole heading.
fn summary_card(
    ui: &mut egui::Ui,
    rect: egui::Rect,
    summary: Option<Summary>,
    range: Range,
    rates: Option<(&str, &str, &str)>,
) {
    let painter = ui.painter_at(rect);
    painter.rect(
        rect,
        8.0,
        PANEL,
        Stroke::new(1.0, BORDER),
        egui::StrokeKind::Inside,
    );
    let summary = summary.filter(|s| s.observed > 0);
    let (down, up, total) = summary.map_or_else(
        || ("—".into(), "—".into(), "—".into()),
        |s| (size(s.rx), size(s.tx), size(s.total())),
    );
    let (rx_note, tx_note) = rates.map_or((None, None), |(rx, tx, label)| {
        (
            (rx != "Unavailable").then(|| format!("{rx} {label}")),
            (tx != "Unavailable").then(|| format!("{tx} {label}")),
        )
    });
    let metrics = rect.shrink2(Vec2::new(7.0, 2.0));
    let cell = |index: usize| {
        let width = metrics.width() / 3.0;
        egui::Rect::from_min_size(
            egui::pos2(metrics.left() + index as f32 * width, metrics.top()),
            Vec2::new(width, metrics.height()),
        )
    };
    metric(ui, cell(0), "↓ DOWNLOAD", &down, rx_note.as_deref(), MINT);
    metric(ui, cell(1), "↑ UPLOAD", &up, tx_note.as_deref(), LILAC);
    metric(
        ui,
        cell(2),
        &format!("TOTAL · {}", range.label()),
        &total,
        None,
        MUTED,
    );
    let track = egui::Rect::from_min_max(
        egui::pos2(rect.left() + 12.0, rect.bottom() - 7.0),
        egui::pos2(rect.right() - 12.0, rect.bottom() - 3.0),
    );
    painter.rect_filled(track, 2.0, ELEVATED);
    if let Some(s) = summary
        && let Some(ratio) = s.download_fraction()
    {
        painter.rect_filled(track, 2.0, LILAC);
        if ratio > 0.0 {
            painter.rect_filled(
                egui::Rect::from_min_max(
                    track.min,
                    egui::pos2(track.left() + ratio * track.width(), track.bottom()),
                ),
                2.0,
                MINT,
            );
        }
        ui.interact(
            track,
            ui.scope_id().with("summary-split"),
            egui::Sense::hover(),
        )
        .on_hover_text(format!(
            "Download {:.1}% · Upload {:.1}% of measured period traffic",
            ratio * 100.0,
            (1.0 - ratio) * 100.0
        ));
    }
}

/// Global measured all-application totals; same range/scope as the remaining
/// traffic views. Separate smaller app totals remain on selected-app details.
pub(super) fn compact_totals(ui: &mut egui::Ui, summary: Option<Summary>, range: Range) {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(304., 34.), egui::Sense::hover());
    let p = ui.painter_at(rect);
    p.rect_filled(rect, 6., ELEVATED);
    let s = summary.filter(|s| s.observed > 0);
    let (rx, tx, total) = s.map_or_else(
        || ("—".into(), "—".into(), "—".into()),
        |s| (size(s.rx), size(s.tx), size(s.total())),
    );
    for (i, (label, value, color)) in [
        ("DOWNLOAD", rx, MINT),
        ("UPLOAD", tx, LILAC),
        ("TOTAL", total, TEXT),
    ]
    .into_iter()
    .enumerate()
    {
        let x = rect.left() + 7. + i as f32 * (rect.width() - 14.) / 3.;
        let w = (rect.width() - 14.) / 3.;
        label_in(
            ui,
            egui::Rect::from_min_size(egui::pos2(x, rect.top() + 1.), Vec2::new(w, 12.)),
            RichText::new(label).size(9.).color(color).strong(),
        );
        let response = label_in(
            ui,
            egui::Rect::from_min_size(egui::pos2(x, rect.top() + 12.), Vec2::new(w, 16.)),
            text(value).size(13.).strong(),
        );
        response.on_hover_text(format!(
            "All applications · {} · measured period totals",
            range.label()
        ));
    }
    let bar = egui::Rect::from_min_max(
        egui::pos2(rect.left() + 7., rect.bottom() - 5.),
        egui::pos2(rect.right() - 7., rect.bottom() - 2.),
    );
    p.rect_filled(bar, 1.5, PANEL);
    if let Some(ratio) = s.and_then(Summary::download_fraction) {
        p.rect_filled(bar, 1.5, LILAC);
        p.rect_filled(bar.with_max_x(bar.left() + ratio * bar.width()), 1.5, MINT);
    }
}
fn status(ui: &mut egui::Ui, rect: egui::Rect, label: &str, color: Color32) {
    ui.painter()
        .circle_filled(egui::pos2(rect.left() + 8.0, rect.center().y), 3.0, color);
    label_in(
        ui,
        rect.with_min_x(rect.left() + 14.0),
        RichText::new(label).color(color).size(11.0).strong(),
    );
}

/// Keep the main heading, compact traffic card, and collection state on a
/// single row when space permits. At a narrow window wrap the card rather
/// than allowing any of the metrics to push the status off the screen.
#[cfg(test)]
pub fn header(
    ui: &mut egui::Ui,
    summary: Option<Summary>,
    range: Range,
    rates: Option<(&str, &str, &str)>,
    badge: (&str, Color32),
) {
    header_for(ui, "Traffic overview", summary, range, rates, badge);
}
pub fn header_for(
    ui: &mut egui::Ui,
    title: &str,
    summary: Option<Summary>,
    range: Range,
    rates: Option<(&str, &str, &str)>,
    badge: (&str, Color32),
) {
    let width = ui.available_width();
    if width >= 720.0 {
        let (row, _) =
            ui.allocate_exact_size(Vec2::new(width, SUMMARY_HEIGHT), egui::Sense::hover());
        let title_rect = row.with_max_x(row.left() + 198.0);
        let status_rect = row.with_min_x(row.right() - 112.0);
        label_in(ui, title_rect, RichText::new(title).size(27.0).strong());
        status(ui, status_rect, badge.0, badge.1);
        let open_width = status_rect.left() - title_rect.right();
        let card_width = (open_width - 24.0).min(510.0);
        let card = egui::Rect::from_center_size(
            egui::pos2(title_rect.right() + open_width / 2.0, row.center().y),
            Vec2::new(card_width, SUMMARY_HEIGHT),
        );
        summary_card(ui, card, summary, range, rates);
    } else {
        let (title_row, _) = ui.allocate_exact_size(Vec2::new(width, 29.0), egui::Sense::hover());
        label_in(
            ui,
            title_row.with_max_x(title_row.left() + 198.0),
            RichText::new(title).size(24.0).strong(),
        );
        status(
            ui,
            title_row.with_min_x(title_row.right() - 112.0),
            badge.0,
            badge.1,
        );
        let (card, _) =
            ui.allocate_exact_size(Vec2::new(width, SUMMARY_HEIGHT), egui::Sense::hover());
        summary_card(ui, card, summary, range, rates);
    }
}

pub fn coverage_warning(ui: &mut egui::Ui, summary: Summary) {
    if let Some(note) = summary.coverage_note() {
        ui.label(RichText::new(note).color(AMBER).size(11.0))
            .on_hover_text(format!(
                "{} of {} seconds verified; {} seconds observed. Missing data is not zero traffic.",
                summary.complete, summary.elapsed, summary.observed
            ));
    }
}

/// Use all remaining body height, with a readable minimum for very short
/// windows. Used space is relative to the body's start so scrolling the
/// outer pane can't cause the inner list to grow or shrink unexpectedly.
pub fn apps_height(body_height: f32, used_height: f32) -> f32 {
    (body_height - used_height - 24.0).clamp(172.0, body_height.max(172.0))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn totals_and_ratio_remain_exact_with_partial_coverage() {
        let graph = Graph {
            step: 1,
            resolution: 1,
            points: vec![
                Point {
                    tx: 10,
                    rx: 90,
                    observed: 1,
                    complete: 1,
                    ..Default::default()
                },
                Point {
                    tx: 5,
                    rx: 45,
                    observed: 1,
                    ..Default::default()
                },
                Point::default(),
            ],
        };
        let s = Summary::from_graph(&graph);
        assert_eq!((s.tx, s.rx, s.total()), (15, 135, 150));
        assert_eq!((s.complete, s.observed, s.elapsed), (1, 2, 3));
        assert_eq!(s.download_fraction(), Some(0.9));
        assert!(s.coverage_note().is_none());
        assert_eq!(
            Summary { complete: 0, ..s }.coverage_note().as_deref(),
            Some("No verified history for this range")
        );
        assert_eq!(Summary { tx: 0, rx: 0, ..s }.download_fraction(), None);
        assert!(Summary { complete: 3, ..s }.coverage_note().is_none());
        assert_eq!(
            Summary {
                observed: 0,
                complete: 0,
                ..s
            }
            .coverage_note()
            .as_deref(),
            Some("No history for this range")
        );
        assert_eq!(Summary { observed: 0, ..s }.download_fraction(), None);
    }

    #[test]
    fn app_list_uses_remaining_height_without_fixed_cap() {
        assert_eq!(apps_height(780.0, 330.0), 426.0);
        assert_eq!(apps_height(1200.0, 330.0), 846.0);
        assert_eq!(apps_height(480.0, 390.0), 172.0);
    }

    #[test]
    fn summary_widget_renders_at_desktop_and_compact_widths() {
        for width in [1320.0, 800.0, 680.0] {
            let ctx = egui::Context::default();
            let input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    Vec2::new(width, 640.0),
                )),
                ..Default::default()
            };
            let output = ctx.run_ui(input, |ui| {
                header(
                    ui,
                    Some(Summary {
                        tx: 3_000_000_000,
                        rx: 90_000_000_000,
                        observed: 300,
                        complete: 299,
                        elapsed: 300,
                    }),
                    Range::Live,
                    Some(("90.0 MB/s", "1.2 MB/s", "observed")),
                    ("COLLECTING", MINT),
                );
                assert!(ui.min_rect().right() <= width + 1.0);
            });
            assert!(!output.shapes.is_empty());
            output.drop_without_applying_deltas();
        }
    }

    #[test]
    fn selected_app_has_one_reusable_detail_page_and_returns_to_origin() {
        fn collect(shape: &egui::Shape, strings: &mut Vec<String>) {
            match shape {
                egui::Shape::Text(t) => strings.push(t.galley.text().to_owned()),
                egui::Shape::Vec(v) => {
                    for child in v {
                        collect(child, strings);
                    }
                }
                _ => {}
            }
        }
        let ctx = egui::Context::default();
        let mut app = Fluorite::new(&eframe::CreationContext::_new_kittest(ctx.clone()), true);
        let mut frame = eframe::Frame::_new_kittest();
        let path = r"C:\Demo\chosen.exe";
        for origin in [Page::Traffic, Page::Firewall] {
            app.page = origin;
            app.app_navigation(
                &ctx,
                protect::Navigation::Details(path.into(), "Chosen application".into()),
            );
            assert!(app.page == Page::Traffic);
            assert_eq!(app.selection, AppSelector::Path(path.into()));
            let output = ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        Vec2::new(1320., 900.),
                    )),
                    ..Default::default()
                },
                |ui| eframe::App::ui(&mut app, ui, &mut frame),
            );
            let mut strings = Vec::new();
            for shape in &output.shapes {
                collect(&shape.shape, &mut strings);
            }
            for expected in [
                "Chosen application",
                "Inbound",
                "Outbound",
                "Application activity",
                "Recent destinations",
            ] {
                assert!(
                    strings.iter().any(|s| s.contains(expected)),
                    "missing {expected}: {strings:?}"
                );
            }
            assert!(!strings.iter().any(|s| s == "Top applications"));
            output.drop_without_applying_deltas();
            app.leave_detail(origin);
            assert!(app.page == origin);
            assert_eq!(app.selection, AppSelector::All);
            assert!(app.detail.is_none());
        }
    }

    #[test]
    fn list_pages_fit_the_compact_window_without_page_scrolling() {
        for page in [Page::Traffic, Page::Firewall, Page::Destinations] {
            let ctx = egui::Context::default();
            let mut app = Fluorite::new(&eframe::CreationContext::_new_kittest(ctx.clone()), true);
            app.page = page;
            let mut frame = eframe::Frame::_new_kittest();
            let input = || egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    Vec2::new(850., 640.),
                )),
                ..Default::default()
            };
            ctx.run_ui(input(), |ui| eframe::App::ui(&mut app, ui, &mut frame))
                .drop_without_applying_deltas();
            let output = ctx.run_ui(input(), |ui| {
                eframe::App::ui(&mut app, ui, &mut frame);
                println!(
                    "page: {}, bottom={}",
                    if page == Page::Traffic {
                        "Overview"
                    } else if page == Page::Firewall {
                        "Firewall"
                    } else {
                        "Destinations"
                    },
                    ui.min_rect().bottom()
                );
                assert!(
                    ui.min_rect().bottom() <= 641.0,
                    "list page must fit without an outer scrollbar"
                );
            });
            output.drop_without_applying_deltas();
        }
    }

    /// Exercise the actual eframe entry point with synthetic, bounded rows.
    /// No native window, IPC connection or installed service is involved.
    #[test]
    fn overview_entry_point_gives_more_space_to_apps_and_hides_diagnostics() {
        fn visible_text(shape: &egui::Shape, clip: egui::Rect, visible: &mut Vec<String>) {
            match shape {
                egui::Shape::Text(t) if clip.contains_rect(t.visual_bounding_rect()) => {
                    visible.push(t.galley.text().to_owned());
                }
                egui::Shape::Vec(shapes) => {
                    for child in shapes {
                        visible_text(child, clip, visible);
                    }
                }
                _ => {}
            }
        }
        for (width, height, min_rows) in [(1320.0, 900.0, 10), (850.0, 640.0, 6)] {
            let ctx = egui::Context::default();
            let mut app = Fluorite::new(&eframe::CreationContext::_new_kittest(ctx.clone()), true);
            let snapshot = app.snapshot.as_mut().unwrap();
            let traffic = snapshot.apps.total.map(|bytes| bytes / 24);
            snapshot.apps.rows = (0..24)
                .map(|i| AppRow {
                    key: format!(r"app:C:\Demo\Example app {i:02}.exe"),
                    traffic,
                })
                .collect();
            snapshot.apps.other = std::array::from_fn(|i| snapshot.apps.total[i] - traffic[i] * 24);
            let mut frame = eframe::Frame::_new_kittest();
            let input = || egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    Vec2::new(width, height),
                )),
                ..Default::default()
            };
            // The first pass initializes the grid's column widths.
            ctx.run_ui(input(), |ui| eframe::App::ui(&mut app, ui, &mut frame))
                .drop_without_applying_deltas();
            let output = ctx.run_ui(input(), |ui| eframe::App::ui(&mut app, ui, &mut frame));
            let screen = egui::Rect::from_min_size(egui::Pos2::ZERO, Vec2::new(width, height));
            let mut visible = Vec::new();
            for shape in &output.shapes {
                visible_text(
                    &shape.shape,
                    shape.clip_rect.intersect(screen),
                    &mut visible,
                );
            }
            assert!(
                visible.iter().any(|t| t == "Traffic overview"),
                "{visible:?}"
            );
            assert!(
                visible.iter().any(|t| t == "Top applications"),
                "{visible:?}"
            );
            assert!(visible.iter().any(|t| t == "Live details"), "{visible:?}");
            assert!(visible.iter().any(|t| t == "DOWNLOAD"), "{visible:?}");
            assert!(visible.iter().any(|t| t == "UPLOAD"), "{visible:?}");
            assert!(
                visible.iter().any(|t| t == "TOTAL") && visible.iter().any(|t| t == "5m"),
                "{visible:?}"
            );
            assert!(!visible.iter().any(|t| t == "Live observations"
                || t.starts_with("Application breakdown:")
                || t.starts_with("Latest finalized bin:")));
            let row_count = visible
                .iter()
                .filter(|t| t.starts_with("Example app "))
                .count();
            assert!(
                row_count >= min_rows,
                "{width}x{height}: only {row_count} rows visible: {visible:?}"
            );
            output.drop_without_applying_deltas();
        }
    }
    #[test]
    fn shared_totals_and_overview_rule_edges_remain_aligned_when_resized() {
        fn collect(
            shape: &egui::Shape,
            texts: &mut Vec<(String, egui::Rect)>,
            rects: &mut Vec<(Color32, egui::Rect)>,
        ) {
            match shape {
                egui::Shape::Text(t) => {
                    texts.push((t.galley.text().to_owned(), t.visual_bounding_rect()))
                }
                egui::Shape::Rect(r) => rects.push((r.fill, r.rect)),
                egui::Shape::Vec(children) => {
                    for c in children {
                        collect(c, texts, rects);
                    }
                }
                _ => {}
            }
        }
        for width in [850., 984., 1320., 1920.] {
            let ctx = egui::Context::default();
            let mut app = Fluorite::new(&eframe::CreationContext::_new_kittest(ctx.clone()), true);
            let end = time_range::now_seconds();
            app.range = Range::Fixed(time_range::FixedWindow::new(end - 300, end, 1).unwrap());
            app.change();
            let mut frame = eframe::Frame::_new_kittest();
            let input = || egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    Vec2::new(width, 900.),
                )),
                ..Default::default()
            };
            ctx.run_ui(input(), |ui| eframe::App::ui(&mut app, ui, &mut frame))
                .drop_without_applying_deltas();
            let output = ctx.run_ui(input(), |ui| eframe::App::ui(&mut app, ui, &mut frame));
            let (mut texts, mut rects) = (vec![], vec![]);
            for s in &output.shapes {
                collect(&s.shape, &mut texts, &mut rects);
            }
            let scope = texts.iter().find(|(t, _)| t == "Network only").unwrap().1;
            let total = texts
                .iter()
                .filter(|(t, _)| t == "DOWNLOAD")
                .min_by(|a, b| a.1.top().total_cmp(&b.1.top()))
                .unwrap()
                .1;
            let card_left = total.left() - 8.;
            assert!(
                card_left > width - 350. && scope.right() + 21. <= card_left,
                "{width}: scope {scope:?}, card {total:?}"
            );
            assert!(texts.iter().any(|(t, _)| t == "AVG DOWN"));
            assert!(texts.iter().any(|(t, _)| t == "RANGE TRAFFIC"));
            let stripes: Vec<_> = rects
                .iter()
                .filter(|(color, r)| {
                    *color == ELEVATED.gamma_multiply(0.4)
                        && r.width() > width * 0.7
                        && r.height() <= 26.
                })
                .collect();
            assert!(!stripes.is_empty(), "{width}: no zebra stripe");
            let rule_header = texts.iter().find(|(t, _)| t == "RULE").unwrap().1;
            for (_, stripe) in stripes {
                if texts
                    .iter()
                    .any(|(t, r)| t == "Other applications" && stripe.contains(r.center()))
                {
                    continue;
                }
                let aligned = rects.iter().any(|(color, r)| {
                    *color == ELEVATED
                        && r.width() <= 115.
                        && r.height() > 14.
                        && r.height() <= 28.
                        && (r.center().y - stripe.center().y).abs() < 5.
                        && (r.right() - stripe.right()).abs() < 2.
                        && (r.left() - rule_header.left()).abs() < 3.
                });
                assert!(
                    aligned,
                    "{width}: no dropdown aligned to stripe {stripe:?}; candidates={:?}",
                    rects
                        .iter()
                        .filter(|(_, r)| r.width() <= 130.
                            && r.height() > 12.
                            && (r.center().y - stripe.center().y).abs() < 8.
                            && r.right() > stripe.right() - 150.)
                        .collect::<Vec<_>>()
                );
            }
            output.drop_without_applying_deltas();
        }
    }
}
