//! Explicit, ordinary-user Ask to Connect setup. No WFP writes from the UI.
use super::{AMBER, MINT, MUTED, app_identity};
use eframe::egui::{self, RichText};
use fluorite_gate::{AppId, MAX_ALLOWED_APPS};
use fluorite_ipc::ask::{self, Mode, Review, Status};
use std::{
    collections::BTreeSet,
    io,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver},
    },
    time::{Duration, Instant},
};

type Token = [u8; 16];

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
fn canceled() -> io::Error {
    io::Error::new(io::ErrorKind::Interrupted, "Setup canceled")
}
fn check_cancel(cancel: &AtomicBool) -> io::Result<()> {
    if cancel.load(Ordering::Relaxed) {
        Err(canceled())
    } else {
        Ok(())
    }
}

fn collect_known(
    mut page: impl FnMut(&str) -> io::Result<Vec<String>>,
    cancel: &AtomicBool,
) -> io::Result<Vec<String>> {
    let mut after = String::new();
    let mut paths = Vec::new();
    loop {
        check_cancel(cancel)?;
        let rows = page(&after)?;
        if rows.is_empty() {
            return Ok(paths);
        }
        if rows.len() > 64 || rows[0] <= after || rows.windows(2).any(|w| w[0] >= w[1]) {
            return Err(invalid(
                "Application catalog changed or is invalid; retry setup.",
            ));
        }
        if paths.len() + rows.len() > MAX_ALLOWED_APPS {
            return Err(invalid(
                "More than 2,048 retained application identities. Setup cannot safely preserve all of them.",
            ));
        }
        after = rows.last().expect("nonempty page").clone();
        for row in rows {
            paths.push(
                row.strip_prefix("app:")
                    .ok_or_else(|| invalid("Invalid application catalog identity"))?
                    .to_owned(),
            );
        }
    }
}

fn resolve_paths(
    paths: impl IntoIterator<Item = String>,
    mut resolve: impl FnMut(&Path) -> io::Result<AppId>,
    cancel: &AtomicBool,
) -> io::Result<(BTreeSet<String>, u16)> {
    let mut identities = BTreeSet::new();
    let mut omitted = 0u16;
    let mut seen = BTreeSet::new();
    for path in paths {
        check_cancel(cancel)?;
        if !seen.insert(path.clone()) {
            continue;
        }
        match resolve(Path::new(&path)) {
            Ok(id) => {
                let identity = id.device_path();
                if !ask::identity_text(&identity) {
                    return Err(invalid(
                        "A verified application identity exceeds the supported setup encoding. Setup canceled without changing the firewall.",
                    ));
                }
                identities.insert(identity);
                if identities.len() > MAX_ALLOWED_APPS {
                    return Err(invalid(
                        "More than 2,048 known application identities. Setup canceled without changing the firewall.",
                    ));
                }
            }
            Err(_) => {
                omitted = omitted
                    .checked_add(1)
                    .ok_or_else(|| invalid("Too many unresolved application paths"))?
            }
        }
    }
    Ok((identities, omitted))
}

fn prepare(cancel: &AtomicBool) -> io::Result<(Token, Review)> {
    let mut paths = collect_known(ask::known_apps, cancel)?;
    paths.extend(app_identity::verified_running_paths()?);
    let (ids, omitted) = resolve_paths(paths, AppId::from_path, cancel)?;
    check_cancel(cancel)?;
    let staged = ids.len();
    let token = ask::prepare_start()?;
    let result = (|| {
        for id in ids {
            check_cancel(cancel)?;
            ask::prepare_add(token, &id)?;
        }
        let deadline = Instant::now() + Duration::from_secs(90);
        loop {
            check_cancel(cancel)?;
            if let Some(review) = ask::prepare_review(token, omitted)? {
                if usize::from(review.known_count) < staged || review.omitted != omitted {
                    return Err(invalid(
                        "The broker did not review the complete staged application inventory.",
                    ));
                }
                return Ok((token, review));
            }
            if Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "Preparing Windows firewall baseline timed out",
                ));
            }
            std::thread::sleep(Duration::from_millis(350));
        }
    })();
    if result.is_err() {
        let _ = ask::prepare_cancel(token);
    }
    result
}

fn operation(start: impl FnOnce() -> io::Result<Token>) -> io::Result<()> {
    // Never retry a write when its outcome is ambiguous.
    let token = start()?;
    let deadline = Instant::now() + Duration::from_secs(90);
    loop {
        if ask::poll_operation(token)?.is_some() {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "Operation not confirmed; checking actual mode",
            ));
        }
        std::thread::sleep(Duration::from_millis(350));
    }
}

#[derive(Debug)]
enum Stage {
    Idle,
    Preparing,
    Ready(Token, Review),
    ConfirmOff,
    Changing,
    Canceling,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Approved {
    Enable(Token),
    Disable,
}
enum Reply {
    Status(io::Result<Status>),
    Prepared(io::Result<(Token, Review)>),
    Changed(io::Result<()>),
    Canceled(io::Result<()>),
}
pub(super) struct Setup {
    stage: Stage,
    status: Option<Status>,
    next: Instant,
    pending: Option<Receiver<Reply>>,
    cancel: Arc<AtomicBool>,
    message: Option<String>,
}
impl Default for Setup {
    fn default() -> Self {
        Self {
            stage: Stage::Idle,
            status: None,
            next: Instant::now(),
            pending: None,
            cancel: Arc::new(AtomicBool::new(false)),
            message: None,
        }
    }
}
impl Drop for Setup {
    fn drop(&mut self) {
        self.cancel.store(true, Ordering::Relaxed);
        if let Stage::Ready(token, _) = self.stage {
            // Staging expires at the broker if this process exits first.
            std::thread::spawn(move || {
                let _ = ask::prepare_cancel(token);
            });
        }
    }
}
impl Setup {
    fn spawn(&mut self, ctx: &egui::Context, job: impl FnOnce() -> Reply + Send + 'static) {
        debug_assert!(self.pending.is_none());
        let (tx, rx) = mpsc::sync_channel(1);
        let ctx = ctx.clone();
        self.pending = Some(rx);
        std::thread::spawn(move || {
            let reply = job();
            if let Err(e) = tx.send(reply)
                && let Reply::Prepared(Ok((token, _))) = e.0
            {
                let _ = ask::prepare_cancel(token);
            }
            ctx.request_repaint();
        });
    }
    pub(super) fn poll(&mut self, ctx: &egui::Context, visible: bool) -> bool {
        let mut refresh = false;
        if let Some(rx) = &self.pending {
            match rx.try_recv() {
                Ok(reply) => {
                    self.pending = None;
                    match reply {
                        Reply::Status(Ok(status)) => {
                            self.status = Some(status);
                            self.next = Instant::now() + Duration::from_secs(2);
                        }
                        Reply::Status(Err(_)) => {
                            self.status = None;
                            self.next = Instant::now() + Duration::from_secs(3);
                        }
                        Reply::Prepared(Ok((token, review))) => {
                            if self.cancel.load(Ordering::Relaxed) {
                                self.stage = Stage::Canceling;
                                self.spawn(ctx, move || {
                                    Reply::Canceled(ask::prepare_cancel(token))
                                });
                            } else {
                                self.stage = Stage::Ready(token, review);
                            }
                        }
                        Reply::Prepared(Err(e)) => {
                            self.stage = Stage::Idle;
                            if e.kind() != io::ErrorKind::Interrupted {
                                self.message = Some(e.to_string());
                            }
                            self.next = Instant::now();
                        }
                        Reply::Changed(result) => {
                            self.stage = Stage::Idle;
                            self.message =
                                result.err().map(|e| format!("Change not confirmed: {e}"));
                            self.status = None;
                            self.next = Instant::now();
                            refresh = true;
                        }
                        Reply::Canceled(result) => {
                            self.stage = Stage::Idle;
                            self.message = result.err().map(|e| {
                                format!("Setup canceled; no firewall change requested. {e}")
                            });
                            self.next = Instant::now();
                        }
                    }
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.pending = None;
                    self.stage = Stage::Idle;
                    self.status = None;
                    self.next = Instant::now();
                    self.message =
                        Some("Connection request worker stopped; checking current mode.".into());
                }
                Err(mpsc::TryRecvError::Empty) => {}
            }
        }
        if visible
            && self.pending.is_none()
            && matches!(self.stage, Stage::Idle)
            && Instant::now() >= self.next
        {
            self.spawn(ctx, || Reply::Status(ask::status()));
        }
        refresh
    }

    fn begin(&mut self, ctx: &egui::Context) {
        if !self.idle_mode(Mode::Off) {
            return;
        }
        self.cancel = Arc::new(AtomicBool::new(false));
        let cancel = Arc::clone(&self.cancel);
        self.stage = Stage::Preparing;
        self.message = None;
        self.spawn(ctx, move || Reply::Prepared(prepare(&cancel)));
    }
    fn idle_mode(&self, mode: Mode) -> bool {
        matches!(self.stage, Stage::Idle)
            && self.pending.is_none()
            && self.status.as_ref().is_some_and(|s| s.mode == mode)
    }
    fn can_request_off(&self) -> bool {
        self.idle_mode(Mode::Active) || self.idle_mode(Mode::Unavailable)
    }
    fn request_off(&mut self) {
        // A broker reply of Unavailable can mean incomplete inspection of a
        // live gate. A disconnected IPC endpoint is not verified status.
        if self.can_request_off() {
            self.stage = Stage::ConfirmOff;
        }
    }
    /// Only explicit modal confirmation consumes the staged review token.
    fn take_approval(&mut self) -> Option<Approved> {
        if self.pending.is_some() {
            return None;
        }
        let action = match self.stage {
            Stage::Ready(token, _) => Approved::Enable(token),
            Stage::ConfirmOff => Approved::Disable,
            _ => return None,
        };
        self.stage = Stage::Changing;
        self.message = None;
        Some(action)
    }
    fn approve(&mut self, ctx: &egui::Context) {
        match self.take_approval() {
            Some(Approved::Enable(token)) => self.spawn(ctx, move || {
                Reply::Changed(operation(|| ask::enable(token)))
            }),
            Some(Approved::Disable) => self.spawn(ctx, || Reply::Changed(operation(ask::disable))),
            None => {}
        }
    }
    fn cancel_setup(&mut self, ctx: &egui::Context) {
        match self.stage {
            Stage::Ready(token, _) => {
                self.stage = Stage::Canceling;
                self.spawn(ctx, move || Reply::Canceled(ask::prepare_cancel(token)));
            }
            Stage::Preparing => self.cancel.store(true, Ordering::Relaxed),
            Stage::ConfirmOff => self.stage = Stage::Idle,
            _ => {}
        }
    }

    pub(super) fn bar(&mut self, ui: &mut egui::Ui) {
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new("Firewall mode").color(MUTED).size(13.0));
            let (label, color) = match self.status.as_ref().map(|s| s.mode) {
                Some(Mode::Off) => ("Standard Windows rules", MUTED),
                Some(Mode::Active) => ("Ask to Connect · Desktop apps", MINT),
                Some(Mode::Unavailable) => ("Status unavailable", AMBER),
                None => ("Checking mode…", MUTED),
            };
            let badge = ui.label(RichText::new(label).color(color).strong());
            if self.status.as_ref().is_some_and(|s| s.mode == Mode::Active) {
                badge.on_hover_text("Application rule badges show Windows Firewall rules. Ask to Connect approval is separate. Desktop apps only; AppContainer apps are unchanged. Keep fluorite in the tray to receive requests.");
            }
            if self.status.as_ref().is_some_and(|s| s.mode == Mode::Off)
                && ui
                    .add_enabled(
                        self.idle_mode(Mode::Off),
                        egui::Button::new("Set up Ask to Connect"),
                    )
                    .clicked()
            {
                self.begin(ui.ctx());
            }
            if let Some(mode) = self.status.as_ref().map(|s| s.mode)
                && matches!(mode, Mode::Active | Mode::Unavailable)
                && ui.add_enabled(self.can_request_off(), egui::Button::new(
                    if mode == Mode::Unavailable { "Try turning Ask to Connect off" } else { "Turn off Ask to Connect" }
                )).clicked()
            {
                self.request_off();
            }
            if let Some(status) = self.status.as_ref()
                && status.mode == Mode::Active
                && ui
                    .add_enabled(
                        status.pending_count > 0,
                        egui::Button::new(format!(
                            "Connection requests ({})",
                            status.pending_count
                        )),
                    )
                    .clicked()
                && let Err(e) = open_prompt()
            {
                self.message = Some(format!("Could not open requests: {e}"));
            }
            if self.status.as_ref().is_some_and(|s| s.overflowed) {
                ui.label(RichText::new("Some requests may need retry").color(AMBER))
                    .on_hover_text("The request queue missed some notifications. Unknown apps remain blocked; retry the connection after reviewing requests.");
            }
            if let Some(message) = &self.message {
                ui.label(RichText::new("Mode change needs attention").color(AMBER))
                    .on_hover_text(message);
            }
        });
        ui.add_space(5.0);
    }
    pub(super) fn modal(&mut self, ctx: &egui::Context) {
        if matches!(self.stage, Stage::Idle) {
            return;
        }
        let mut approve = false;
        let mut cancel = false;
        let modal = egui::Modal::new(egui::Id::unique("ask-setup")).show(ctx, |ui| {
            ui.set_width(440.0);
            ui.heading("Ask to Connect");
            ui.add_space(8.0);
            match &self.stage {
                Stage::Preparing => {
                    ui.spinner();
                    ui.label("Preparing your existing applications and Windows rules…");
                    ui.label(RichText::new("No firewall changes have been made.").color(MUTED));
                    if ui.button("Cancel").clicked() { cancel = true; }
                }
                Stage::Ready(_, review) => {
                    ui.label("New desktop apps are denied until approved. AppContainer apps are unchanged.");
                    ui.label("Independent Windows Firewall and VPN restrictions still apply. Higher-priority native permissions may take precedence.");
                    ui.separator();
                    ui.label(format!("Preserved application identities: {}", review.known_count));
                    ui.label(format!("From Windows (included above): {}", review.windows_count));
                    if review.omitted > 0 {
                        ui.label(RichText::new(format!("{} unavailable application paths omitted. They may need permission if used later.", review.omitted)).color(AMBER));
                    }
                    ui.add_space(8.0);
                    ui.label(RichText::new("Keep fluorite in the tray to receive prompts. You can turn this mode off here; explicit Windows blocks remain.").color(MUTED));
                    ui.horizontal(|ui| {
                        if ui.button("Cancel").clicked() { cancel = true; }
                        if ui.button(RichText::new("Enable Ask to Connect").color(MINT).strong()).clicked() { approve = true; }
                    });
                }
                Stage::ConfirmOff => {
                    if self.status.as_ref().is_some_and(|s| s.mode == Mode::Unavailable) {
                        ui.label("Ask to Connect status is unavailable. Try turning it off and verify the result?");
                    } else {
                        ui.label("Return to standard Windows Firewall rules?");
                    }
                    ui.label("If successful, new apps will no longer require permission from fluorite. Explicit Windows blocks and existing restrictions remain.");
                    ui.horizontal(|ui| {
                        if ui.button("Cancel").clicked() { cancel = true; }
                        if ui.button("Turn off Ask to Connect").clicked() { approve = true; }
                    });
                }
                Stage::Changing => {
                    ui.spinner();
                    ui.label("Applying and verifying firewall mode…");
                }
                Stage::Canceling => {
                    ui.spinner();
                    ui.label("Discarding prepared setup…");
                }
                Stage::Idle => {}
            }
        });
        if approve {
            self.approve(ctx);
        } else if cancel || modal.should_close() {
            self.cancel_setup(ctx);
        }
    }
}

fn open_prompt() -> io::Result<()> {
    // Focus an existing popup even if it was launched by the independent tray.
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        FindWindowW, SW_RESTORE, SetForegroundWindow, ShowWindow,
    };
    let title: Vec<u16> = "fluorite · Connection request"
        .encode_utf16()
        .chain([0])
        .collect();
    let hwnd = unsafe { FindWindowW(std::ptr::null(), title.as_ptr()) };
    if !hwnd.is_null() {
        unsafe {
            ShowWindow(hwnd, SW_RESTORE);
            SetForegroundWindow(hwnd);
        }
        return Ok(());
    }
    std::process::Command::new(std::env::current_exe()?)
        .arg("--ask-prompt")
        .spawn()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn collects_all_pages_including_short_nonfinal_page() {
        let mut calls = 0;
        let result = collect_known(
            |after| {
                calls += 1;
                Ok(match after {
                    "" => vec!["app:a".into()],
                    "app:a" => vec!["app:b".into()],
                    "app:b" => vec![],
                    _ => panic!("bad cursor"),
                })
            },
            &AtomicBool::new(false),
        )
        .unwrap();
        assert_eq!(result, ["a", "b"]);
        assert_eq!(calls, 3);
    }
    #[test]
    fn refuses_catalog_overflow_and_repeated_cursor() {
        let mut n = 0;
        assert!(
            collect_known(
                |_| {
                    n += 1;
                    Ok((0..64).map(|i| format!("app:{:05}", n * 64 + i)).collect())
                },
                &AtomicBool::new(false)
            )
            .is_err()
        );
        assert!(collect_known(|_| Ok(vec!["app:a".into()]), &AtomicBool::new(false)).is_err());
    }
    #[test]
    fn resolves_unique_ids_and_counts_omissions() {
        let bytes: Vec<_> = r"\Device\HarddiskVolume3\a.exe"
            .encode_utf16()
            .chain([0])
            .flat_map(u16::to_le_bytes)
            .collect();
        let id = AppId::from_event_blob(&bytes).unwrap();
        let (ids, omitted) = resolve_paths(
            ["a", "b", "b", "missing"].map(str::to_owned),
            |p| {
                if p == Path::new("missing") {
                    Err(invalid("missing"))
                } else {
                    Ok(id.clone())
                }
            },
            &AtomicBool::new(false),
        )
        .unwrap();
        assert_eq!(ids.len(), 1);
        assert_eq!(omitted, 1);
    }
    #[test]
    fn review_approval_consumes_exact_token_once() {
        let mut setup = Setup::default();
        setup.stage = Stage::Ready(
            [2; 16],
            Review {
                known_count: 8,
                windows_count: 5,
                omitted: 1,
            },
        );
        assert_eq!(setup.take_approval(), Some(Approved::Enable([2; 16])));
        assert_eq!(setup.take_approval(), None);
        setup.stage = Stage::ConfirmOff;
        assert_eq!(setup.take_approval(), Some(Approved::Disable));
        assert_eq!(setup.take_approval(), None);
    }
    #[test]
    fn recovery_requires_verified_unavailable_and_explicit_confirmation() {
        let mut setup = Setup::default();
        setup.request_off();
        assert!(!setup.can_request_off());
        assert!(matches!(setup.stage, Stage::Idle));
        setup.status = Some(Status {
            mode: Mode::Unavailable,
            pending_count: 0,
            notification: [0; 16],
            overflowed: false,
        });
        assert!(setup.can_request_off());
        setup.request_off();
        assert!(matches!(setup.stage, Stage::ConfirmOff));
        assert!(setup.pending.is_none());
        assert_eq!(setup.take_approval(), Some(Approved::Disable));
        assert_eq!(setup.take_approval(), None);
    }
    #[test]
    fn no_enable_when_idle_or_status_unknown() {
        let mut setup = Setup::default();
        setup.approve(&egui::Context::default());
        assert!(setup.pending.is_none());
        assert!(!setup.idle_mode(Mode::Off));
        setup.begin(&egui::Context::default());
        assert!(setup.pending.is_none());
        assert!(matches!(setup.stage, Stage::Idle));
    }
}
