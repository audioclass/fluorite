//! Explicit review of exact local Windows rule profile changes. No inferred
//! allow, no edits to managed policy, and no automatic retry after a write.
use super::*;
use model::{PolicyStore, RuleProfileReview, RuleRow};
use std::collections::HashSet;
const MAX_SELECTED: usize = 16;
fn mask(raw: u32) -> Option<u32> {
    match raw {
        0 => Some(7),
        1..=7 => Some(raw),
        _ => None,
    }
}
fn profiles(raw: u32) -> String {
    match mask(raw) {
        Some(7) => "All profiles".into(),
        Some(m) => [(1, "Domain"), (2, "Private"), (4, "Public")]
            .into_iter()
            .filter(|(b, _)| m & b != 0)
            .map(|(_, n)| n)
            .collect::<Vec<_>>()
            .join(", "),
        None => "Unsupported profile".into(),
    }
}
fn eligible(row: &RuleRow, path: &str, direction: u32, exact: Option<&str>) -> bool {
    row.editable
        && row.source_type == 1
        && row.package.is_empty()
        && row.app.eq_ignore_ascii_case(path)
        && row.direction == direction
        && mask(row.profiles).is_some()
        && !row
            .name
            .to_ascii_lowercase()
            .starts_with("fluorite-managed-")
        && !row.id.to_ascii_lowercase().starts_with("fluorite-managed-")
        && !row
            .group
            .to_ascii_lowercase()
            .starts_with("fluorite-managed-")
        && if let Some(id) = exact {
            row.id == id
        } else {
            row.enabled == 1 && row.action == 2
        }
}
fn eligible_removal(row: &RuleRow, path: &str, exact: Option<&str>) -> bool {
    exact.is_none_or(|id| row.id == id)
        && matches!(row.enabled, 1 | 2)
        && matches!(row.action, 2 | 4)
        && matches!(row.direction, 1 | 2)
        && eligible(row, path, row.direction, Some(&row.id))
}
fn matches_review(row: &RuleRow, r: &RuleProfileReview) -> bool {
    r.path.eq_ignore_ascii_case(&row.app)
        && r.direction == row.direction
        && r.action == row.action
        && r.enabled == row.enabled
        && r.profiles == row.profiles
        && mask(r.profiles).is_some()
}
#[derive(Clone)]
struct Reviewed {
    row: RuleRow,
    review: RuleProfileReview,
}
enum Job {
    List {
        path: String,
        direction: u32,
        exact: Option<String>,
        remove: bool,
    },
    Review(Vec<RuleRow>),
    Apply {
        reviewed: Vec<Reviewed>,
        desired: u32,
    },
    Remove(Vec<Reviewed>),
}
enum Reply {
    List(Result<Vec<RuleRow>, String>),
    Reviewed(Result<Vec<Reviewed>, String>),
    Applied {
        applied: usize,
        requested: usize,
        error: Option<String>,
    },
}
fn worker(ctx: egui::Context) -> (SyncSender<Job>, Receiver<Reply>) {
    let (t, r) = mpsc::sync_channel::<Job>(1);
    let (o, rx) = mpsc::sync_channel(1);
    std::thread::spawn(move || {
        while let Ok(job) = r.recv() {
            let reply = match job {
                Job::List {
                    path,
                    direction,
                    exact,
                    remove,
                } => Reply::List(
                    model::firewall_rules(PolicyStore::Local)
                        .map(|rows| {
                            let mut candidates = rows
                                .into_iter()
                                .filter(|row| {
                                    if remove {
                                        eligible_removal(row, &path, exact.as_deref())
                                    } else {
                                        eligible(row, &path, direction, exact.as_deref())
                                    }
                                })
                                .collect::<Vec<_>>();
                            candidates.sort_by(|a, b| {
                                a.name
                                    .to_lowercase()
                                    .cmp(&b.name.to_lowercase())
                                    .then_with(|| a.id.cmp(&b.id))
                            });
                            candidates
                        })
                        .map_err(|e| e.to_string()),
                ),
                Job::Review(rows) => Reply::Reviewed(
                    rows.into_iter()
                        .map(|row| {
                            let review =
                                model::review_profile_rule(&row.id).map_err(|e| e.to_string())?;
                            if !matches_review(&row, &review) {
                                return Err(
                                    "A selected rule changed before review. Refresh the rule list."
                                        .into(),
                                );
                            }
                            Ok(Reviewed { row, review })
                        })
                        .collect(),
                ),
                Job::Remove(reviewed) => {
                    let requested = reviewed.len();
                    let mut applied = 0;
                    let mut error = None;
                    for r in reviewed {
                        match model::delete_rule(&r.row.id, &r.review.version, r.review.profiles) {
                            Ok(()) => applied += 1,
                            Err(e) => {
                                error = Some(format!(
                                    "Rule {} could not be confirmed: {e}. Refresh actual rules before retry.",
                                    r.row.name
                                ));
                                break;
                            }
                        }
                    }
                    Reply::Applied {
                        applied,
                        requested,
                        error,
                    }
                }
                Job::Apply { reviewed, desired } => {
                    let requested = reviewed.len();
                    let mut applied = 0;
                    let mut error = None;
                    for r in reviewed {
                        if mask(r.review.profiles) == Some(desired) {
                            continue;
                        }
                        match model::set_rule_profiles(
                            &r.row.id,
                            &r.review.version,
                            r.review.profiles,
                            desired,
                        ) {
                            Ok(next)
                                if next.path.eq_ignore_ascii_case(&r.row.app)
                                    && next.direction == r.row.direction
                                    && next.action == r.row.action
                                    && next.enabled == r.row.enabled
                                    && mask(next.profiles) == Some(desired) =>
                            {
                                applied += 1
                            }
                            Ok(_) => {
                                error = Some(format!(
                                    "Rule {} returned unexpected state; further edits stopped.",
                                    r.row.name
                                ));
                                break;
                            }
                            Err(e) => {
                                error = Some(format!(
                                    "Rule {} could not be confirmed: {e}. Refresh actual rules before retry.",
                                    r.row.name
                                ));
                                break;
                            }
                        }
                    }
                    Reply::Applied {
                        applied,
                        requested,
                        error,
                    }
                }
            };
            if o.send(reply).is_err() {
                break;
            }
            ctx.request_repaint();
        }
    });
    (t, rx)
}
pub(super) struct ProfileEditor {
    path: String,
    direction: u32,
    exact: Option<String>,
    desired: u32,
    custom: bool,
    remove: bool,
    auto_review: bool,
    rows: Vec<RuleRow>,
    selected: HashSet<String>,
    reviewed: Option<Vec<Reviewed>>,
    tx: SyncSender<Job>,
    rx: Receiver<Reply>,
    busy: bool,
    message: Option<String>,
    result: Option<(usize, usize)>,
    refresh_policy: bool,
}
impl ProfileEditor {
    pub(super) fn new(
        ctx: egui::Context,
        path: String,
        direction: u32,
        desired: Option<u32>,
        exact: Option<String>,
    ) -> Self {
        Self::new_mode(ctx, path, direction, desired, exact, false)
    }
    pub(super) fn new_remove(ctx: egui::Context, path: String, exact: Option<String>) -> Self {
        Self::new_mode(ctx, path, 0, None, exact, true)
    }
    fn new_mode(
        ctx: egui::Context,
        path: String,
        direction: u32,
        desired: Option<u32>,
        exact: Option<String>,
        remove: bool,
    ) -> Self {
        let (tx, rx) = worker(ctx);
        let mut s = Self {
            path,
            direction,
            exact,
            desired: desired.unwrap_or(7),
            custom: desired.is_none(),
            remove,
            auto_review: false,
            rows: vec![],
            selected: HashSet::new(),
            reviewed: None,
            tx,
            rx,
            busy: false,
            message: None,
            result: None,
            refresh_policy: false,
        };
        s.refresh();
        s
    }
    fn submit(&mut self, job: Job) {
        if !self.busy && self.tx.try_send(job).is_ok() {
            self.busy = true;
            self.message = None;
        }
    }
    fn refresh(&mut self) {
        self.rows.clear();
        self.auto_review = false;
        self.selected.clear();
        self.reviewed = None;
        self.result = None;
        self.submit(Job::List {
            path: self.path.clone(),
            direction: self.direction,
            exact: self.exact.clone(),
            remove: self.remove,
        });
    }
    fn begin_review(&mut self) {
        let rows = self
            .rows
            .iter()
            .filter(|r| self.selected.contains(&r.id))
            .cloned()
            .collect::<Vec<_>>();
        if !rows.is_empty() && rows.len() <= MAX_SELECTED {
            self.submit(Job::Review(rows));
        }
    }
    fn poll(&mut self) {
        while let Ok(reply) = self.rx.try_recv() {
            self.busy = false;
            match reply {
                Reply::List(Ok(rows)) => {
                    self.rows = rows;
                    if !self.rows.is_empty() && self.rows.len() <= MAX_SELECTED {
                        self.selected = self.rows.iter().map(|row| row.id.clone()).collect();
                        if self.custom {
                            let first = mask(self.rows[0].profiles).unwrap_or(7);
                            if self
                                .rows
                                .iter()
                                .all(|row| mask(row.profiles) == Some(first))
                            {
                                self.desired = first;
                            }
                        }
                        self.auto_review = true;
                        self.begin_review();
                    }
                }
                Reply::List(Err(e)) | Reply::Reviewed(Err(e)) => {
                    self.message = Some(e);
                    self.reviewed = None;
                }
                Reply::Reviewed(Ok(rows)) => {
                    if self.remove && self.auto_review && self.exact.is_none() {
                        self.selected.clear();
                    }
                    self.auto_review = false;
                    self.reviewed = Some(rows);
                }
                Reply::Applied {
                    applied,
                    requested,
                    error,
                } => {
                    self.refresh_policy = true;
                    self.reviewed = None;
                    self.result = Some((applied, requested));
                    self.message = error;
                }
            }
        }
    }
    /// (done, refresh policy) -- after any attempted write, refresh actual
    /// policy even if the provider could not confirm the result.
    pub(super) fn ui(&mut self, ctx: &egui::Context) -> (bool, bool) {
        self.poll();
        let mut done = false;
        let modal=egui::Modal::new(egui::Id::unique("edit-network-profiles")).frame(panel()).show(ctx,|ui|{
            ui.set_width(ui.available_width().clamp(480.,630.));
            ui.label(text(if self.remove {"Remove firewall rules"} else {"Change network profiles"}).size(23.).strong());
            ui.label(text(name(&self.path)).size(16.).strong());ui.label(muted(&self.path).size(11.));
            if self.remove {ui.label(muted("Local Windows Firewall rules"));} else {ui.label(muted(format!("{} · {}", if self.direction==1{"Inbound permissions"}else{"Outbound permissions"}, profiles(self.desired))));}
            ui.separator();
            if let Some((applied,requested))=self.result{
                if self.message.is_none(){ui.label(RichText::new(if self.remove {format!("Removed {applied} of {requested} selected rules.")}else{format!("Verified {applied} of {requested} selected rule changes.")}).color(MINT));}
                else{ui.label(RichText::new(format!("{applied} changes verified; stopped before further edits.")).color(AMBER));}
            } else if let Some(reviews)=&self.reviewed{
                if self.remove {
                    ui.label(text("Select rules to permanently remove").strong());
                    ui.label(muted("This deletes only the selected local rules, not the app or its traffic history. Removing a rule can change whether connections are allowed."));
                    if ui.add_enabled(!self.busy, egui::Button::new("Select all listed rules")).clicked(){self.selected=reviews.iter().map(|r|r.row.id.clone()).collect();}
                    egui::ScrollArea::vertical().max_height(220.).show(ui,|ui|{for r in reviews{
                        let mut chosen=self.selected.contains(&r.row.id);
                        if ui.add_enabled(!self.busy,egui::Checkbox::new(&mut chosen,text(&r.review.label).strong())).on_hover_text(&r.row.id).changed(){
                           if chosen{self.selected.insert(r.row.id.clone());}else{self.selected.remove(&r.row.id);}
                        }
                        ui.label(muted(format!("{} · {} · {} · {}",if r.review.direction==1{"Inbound"}else{"Outbound"}, if r.review.action==2{"Allow"}else{"Block"},profiles(r.review.profiles),if r.review.enabled==1{"Enabled"}else{"Disabled"})).size(12.));
                    }});
                    let selected=reviews.iter().filter(|r|self.selected.contains(&r.row.id)).cloned().collect::<Vec<_>>();
                    if selected.iter().any(|r|r.review.action==4&&r.review.enabled==1){ui.label(RichText::new("Removing an enabled block may permit traffic previously denied.").color(AMBER));}
                    let enabled=!self.busy&&!selected.is_empty();
                    if ui.add_enabled(enabled,egui::Button::new(RichText::new(format!("Remove {} rule{}",selected.len(),if selected.len()==1{""}else{"s"})).strong().color(if enabled{Color32::WHITE}else{MUTED})).fill(if enabled{Color32::from_rgb(160,55,65)}else{ELEVATED}).min_size(Vec2::new(156.,30.))).clicked(){self.submit(Job::Remove(selected));}
                } else {
                ui.label(text(format!("Apply to {}", profiles(self.desired))).strong());
                let mut desired=self.desired;
                ui.horizontal_wrapped(|ui|{for (bit,label) in [(1,"Domain"),(2,"Private"),(4,"Public")]{
                    let mut on=desired&bit!=0;if ui.add_enabled(!self.busy,egui::Checkbox::new(&mut on,label)).changed(){if on{desired|=bit}else{desired&=!bit}}
                }});
                self.desired=desired;
                egui::ScrollArea::vertical().max_height(180.).show(ui,|ui|{for r in reviews{
                    let mut chosen=self.selected.contains(&r.row.id);
                    if ui.add_enabled(!self.busy, egui::Checkbox::new(&mut chosen, text(&r.review.label).strong())).on_hover_text(&r.row.id).changed(){
                        if chosen{self.selected.insert(r.row.id.clone());}else{self.selected.remove(&r.row.id);}
                    }
                    ui.label(muted(format!("{} → {}  ·  {}  ·  {}",profiles(r.review.profiles),profiles(self.desired),if r.review.action==2{"Allow"}else{"Block"},if r.review.enabled==1{"Enabled"}else{"Disabled"})).size(12.));
                }});
                ui.label(muted("Existing ports, protocols, services, addresses, and actions stay unchanged. Other Windows rules may still deny traffic."));
                if self.desired&4!=0 && reviews.iter().any(|r|self.selected.contains(&r.row.id)&&mask(r.review.profiles).is_some_and(|m|m&4==0)){
                    ui.label(RichText::new("This broadens the selected rule(s) to public networks.").color(AMBER).size(12.));
                }
                if reviews.len()>1{ui.label(muted("Rules are edited individually. If one cannot be verified, remaining changes stop.").size(11.));}
                let changed=reviews.iter().filter(|r|self.selected.contains(&r.row.id)&&mask(r.review.profiles)!=Some(self.desired)).cloned().collect::<Vec<_>>();
                let can_apply=!self.busy&&self.desired!=0&&!changed.is_empty();
                let apply=ui.add_enabled(can_apply,egui::Button::new(RichText::new(format!("Apply {} rule change{}",changed.len(),if changed.len()==1{""}else{"s"})).strong().color(if can_apply{BG}else{MUTED})).fill(if can_apply{MINT}else{ELEVATED}).min_size(Vec2::new(156.,30.))).clicked();
                if apply{self.submit(Job::Apply{reviewed:changed,desired:self.desired});}
                }
                if ui.add_enabled(!self.busy,egui::Button::new("Back to rules")).clicked(){self.reviewed=None;}
            } else if !self.rows.is_empty(){
                ui.label(text(if self.remove {"Select rules to load".into()}else{format!("Change to {}", profiles(self.desired))}).strong());
                ui.label(muted(if self.remove {"Choose exact editable local rules to review. Other rules are not modified."}else{"Choose the exact editable local allow rules to change. Other rules are not modified."}).size(12.));
                if self.rows.len()<=MAX_SELECTED&&!self.busy&&ui.small_button("Select all listed rules").clicked(){self.selected=self.rows.iter().map(|r|r.id.clone()).collect();}
                egui::ScrollArea::vertical().max_height(245.).show(ui,|ui|{for row in &self.rows{
                    let mut selected=self.selected.contains(&row.id);
                    let label=format!("{}  ·  {}",if row.name.is_empty(){&row.id}else{&row.name},profiles(row.profiles));
                    if ui.add_enabled(!self.busy&&(selected||self.selected.len()<MAX_SELECTED),egui::Checkbox::new(&mut selected,label)).on_hover_text(&row.id).changed(){
                        if selected{self.selected.insert(row.id.clone());}else{self.selected.remove(&row.id);}
                    }
                }});
                if ui.add_enabled(!self.busy&&!self.selected.is_empty(),egui::Button::new("Load selected rules")).clicked(){self.begin_review();}
            }else if self.busy{ui.horizontal(|ui|{ui.spinner();ui.label(muted("Reading exact local rules…"));});}
            else{ui.label(muted("No matching editable local rule. Managed, package, or unsupported rules are read-only; use Advanced Windows rules to inspect them."));}
            if self.busy{ui.horizontal(|ui|{ui.spinner();ui.label(muted(if self.reviewed.is_some() {if self.remove {"Removing and verifying rules…"}else{"Applying and verifying changes…"}} else {"Checking existing Windows rules…"}));});}
            if let Some(e)=&self.message{ui.label(RichText::new(e).color(AMBER));}
            ui.separator();ui.horizontal(|ui|{
                if ui.add_enabled(!self.busy,egui::Button::new(if self.result.is_some(){"Done"}else{"Cancel"})).clicked(){done=true;}
                if ui.add_enabled(!self.busy,egui::Button::new("Refresh rules")).clicked(){self.refresh();}
            });
        });
        if !self.busy && modal.should_close() {
            done = true;
        }
        (done, std::mem::take(&mut self.refresh_policy))
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn rule() -> RuleRow {
        RuleRow {
            id: "fixture".into(),
            name: "fixture".into(),
            source: "PersistentStore".into(),
            group: String::new(),
            app: "C:\\Example\\app.exe".into(),
            package: String::new(),
            source_type: 1,
            enabled: 1,
            direction: 1,
            action: 2,
            profiles: 2,
            editable: true,
        }
    }
    #[test]
    fn exact_local_enabled_allow_selection_and_scope() {
        let mut r = rule();
        assert!(eligible(&r, "c:\\example\\app.exe", 1, None));
        assert!(!eligible(&r, "c:\\example\\other.exe", 1, None));
        r.action = 4;
        assert!(!eligible(&r, &r.app, 1, None));
        assert!(eligible(&r, &r.app, 1, Some("fixture")));
        r.source_type = 2;
        assert!(!eligible(&r, &r.app, 1, Some("fixture")));
        r.source_type = 1;
        r.id = "fluorite-managed-owned".into();
        assert!(!eligible(&r, &r.app, 1, Some(&r.id)));
        assert_eq!(mask(0), Some(7));
        assert_eq!(profiles(2), "Private");
        assert_eq!(profiles(7), "All profiles");
    }
    #[test]
    fn reviewed_preset_applies_exact_rule_without_broadening_other_conditions() {
        let ctx = egui::Context::default();
        let (tx, job_rx) = mpsc::sync_channel(1);
        let (_reply_tx, rx) = mpsc::sync_channel(1);
        let r = rule();
        let review = RuleProfileReview {
            enabled: 1,
            direction: 1,
            action: 2,
            label: "fixture".into(),
            path: r.app.clone(),
            profiles: 2,
            version: "12".repeat(32),
        };
        let mut view = ProfileEditor {
            path: r.app.clone(),
            direction: 1,
            exact: None,
            desired: 7,
            custom: false,
            remove: false,
            auto_review: false,
            rows: vec![r.clone()],
            selected: [r.id.clone()].into_iter().collect(),
            reviewed: Some(vec![Reviewed { row: r, review }]),
            tx,
            rx,
            busy: false,
            message: None,
            result: None,
            refresh_policy: false,
        };
        let frame = |view: &mut ProfileEditor, events| {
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
                    view.ui(ui.ctx());
                },
            )
        };
        fn locate(shape: &egui::Shape, label: &str) -> Option<egui::Pos2> {
            match shape {
                egui::Shape::Text(t) if t.galley.text() == label => {
                    Some(t.visual_bounding_rect().center())
                }
                egui::Shape::Vec(v) => v.iter().find_map(|s| locate(s, label)),
                _ => None,
            }
        }
        frame(&mut view, vec![]).drop_without_applying_deltas();
        let out = frame(&mut view, vec![]);
        let click = out
            .shapes
            .iter()
            .find_map(|s| locate(&s.shape, "Apply 1 rule change"))
            .expect("apply action visible");
        assert!(out.shapes.iter().any(|s| {
            locate(
                &s.shape,
                "This broadens the selected rule(s) to public networks.",
            )
            .is_some()
        }));
        out.drop_without_applying_deltas();
        let events = vec![
            egui::Event::PointerMoved(click),
            egui::Event::PointerButton {
                pos: click,
                button: egui::PointerButton::Primary,
                pressed: true,
                modifiers: egui::Modifiers::NONE,
            },
            egui::Event::PointerButton {
                pos: click,
                button: egui::PointerButton::Primary,
                pressed: false,
                modifiers: egui::Modifiers::NONE,
            },
        ];
        frame(&mut view, events).drop_without_applying_deltas();
        let job = job_rx.try_recv().expect("explicit reviewed profile change");
        assert!(
            matches!(job,Job::Apply{reviewed,desired:7} if reviewed.len()==1&&reviewed[0].row.id=="fixture"&&reviewed[0].review.profiles==2)
        );
    }
    #[test]
    fn multiple_rules_are_preselected_and_loaded_without_manual_review_click() {
        let (tx, job_rx) = mpsc::sync_channel(1);
        let (reply_tx, rx) = mpsc::sync_channel(1);
        let mut first = rule();
        first.profiles = 4;
        let mut second = first.clone();
        second.id = "fixture-other".into();
        let mut editor = ProfileEditor {
            path: first.app.clone(),
            direction: 1,
            exact: None,
            desired: 2,
            custom: false,
            remove: false,
            auto_review: false,
            rows: vec![],
            selected: HashSet::new(),
            reviewed: None,
            tx,
            rx,
            busy: true,
            message: None,
            result: None,
            refresh_policy: false,
        };
        assert!(reply_tx.send(Reply::List(Ok(vec![first, second]))).is_ok());
        editor.poll();
        assert!(editor.busy);
        assert_eq!(editor.desired, 2);
        assert_eq!(editor.selected.len(), 2);
        assert!(matches!(job_rx.try_recv(), Ok(Job::Review(rows)) if rows.len()==2));
    }
    #[test]
    fn removal_candidates_include_disabled_allow_and_block_but_never_managed() {
        let mut r = rule();
        r.enabled = 2;
        r.action = 4;
        assert!(eligible_removal(&r, &r.app, None));
        assert!(!eligible_removal(&r, &r.app, Some("other")));
        r.group = "fluorite-managed-fixture".into();
        assert!(!eligible_removal(&r, &r.app, None));
        r.group.clear();
        r.source_type = 2;
        assert!(!eligible_removal(&r, &r.app, None));
    }
    #[test]
    fn removal_starts_with_no_automatic_selection_and_requires_click() {
        let (tx, job_rx) = mpsc::sync_channel(1);
        let (reply_tx, rx) = mpsc::sync_channel(1);
        let r = rule();
        let review = RuleProfileReview {
            enabled: 1,
            direction: 1,
            action: 2,
            label: "fixture".into(),
            path: r.app.clone(),
            profiles: 2,
            version: "12".repeat(32),
        };
        let mut editor = ProfileEditor {
            path: r.app.clone(),
            direction: 0,
            exact: None,
            desired: 7,
            custom: false,
            remove: true,
            auto_review: true,
            rows: vec![r.clone()],
            selected: [r.id.clone()].into_iter().collect(),
            reviewed: None,
            tx,
            rx,
            busy: true,
            message: None,
            result: None,
            refresh_policy: false,
        };
        assert!(
            reply_tx
                .send(Reply::Reviewed(Ok(vec![Reviewed { row: r, review }])))
                .is_ok()
        );
        editor.poll();
        assert!(editor.selected.is_empty());
        assert!(!editor.busy);
        assert!(job_rx.try_recv().is_err());
    }
}
