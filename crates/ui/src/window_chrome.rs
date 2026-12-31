//! Integrated custom chrome. All window commands go to the existing native
//! eframe viewport; no HWND subclass, background worker, or service changes.
use eframe::egui::{
    self, Color32, CursorIcon, PointerButton, Pos2, Rect, Response, Role, Sense, Stroke,
    StrokeKind, Vec2, ViewportCommand, WidgetInfo, viewport::ResizeDirection,
};

const BUTTON_SIZE: Vec2 = Vec2::new(32.0, 32.0);
const EDGE: f32 = 6.0;
const CORNER: f32 = 12.0;
// Match the existing application palette.
const HOVER: Color32 = Color32::from_rgb(39, 48, 66);
const ACTIVE: Color32 = Color32::from_rgb(49, 59, 79);
const SILVER: Color32 = Color32::from_rgb(164, 179, 201);
const FOCUS: Color32 = Color32::from_rgb(174, 139, 243);
const WHITE: Color32 = Color32::from_rgb(237, 241, 249);
const CLOSE_HOVER: Color32 = Color32::from_rgb(142, 48, 62);
const CLOSE_ACTIVE: Color32 = Color32::from_rgb(112, 34, 47);

#[derive(Clone, Copy)]
enum Action {
    Minimize,
    Maximize,
    Restore,
    Close,
}
impl Action {
    fn label(self) -> &'static str {
        match self {
            Self::Minimize => "Minimize window",
            Self::Maximize => "Maximize window",
            Self::Restore => "Restore window",
            Self::Close => "Close window",
        }
    }
    fn tooltip(self) -> &'static str {
        match self {
            Self::Close => "Close window · monitoring continues in the tray",
            _ => self.label(),
        }
    }
    fn command(self) -> ViewportCommand {
        match self {
            Self::Minimize => ViewportCommand::Minimized(true),
            Self::Maximize => ViewportCommand::Maximized(true),
            Self::Restore => ViewportCommand::Maximized(false),
            Self::Close => ViewportCommand::Close,
        }
    }
}

fn maximized(ctx: &egui::Context) -> bool {
    ctx.input(|i| i.viewport().maximized.unwrap_or(false))
}
fn fullscreen(ctx: &egui::Context) -> bool {
    ctx.input(|i| i.viewport().fullscreen.unwrap_or(false))
}

fn control(ui: &mut egui::Ui, action: Action) {
    let (rect, response) = ui.allocate_exact_size(BUTTON_SIZE, Sense::click());
    response.widget_info(|| WidgetInfo::labeled(Role::Button, ui.is_enabled(), action.label()));

    let active = response.is_pointer_button_down_on();
    let hover = response.hovered();
    let focused = response.has_focus();
    let close = matches!(action, Action::Close);
    let backdrop = match (active, hover, close) {
        (true, _, true) => CLOSE_ACTIVE,
        (false, true, true) => CLOSE_HOVER,
        (true, _, false) => ACTIVE,
        (false, true, false) => HOVER,
        _ => Color32::TRANSPARENT,
    };
    if backdrop != Color32::TRANSPARENT {
        ui.painter().rect_filled(rect, 6.0, backdrop);
    }
    if focused {
        ui.painter().rect_stroke(
            rect.shrink(1.0),
            6.0,
            Stroke::new(1.0, FOCUS),
            StrokeKind::Inside,
        );
    }
    let stroke = Stroke::new(
        1.4,
        if active || hover || focused {
            WHITE
        } else {
            SILVER
        },
    );
    let c = rect.center();
    let line = |a: Vec2, b: Vec2| {
        ui.painter().line_segment([c + a, c + b], stroke);
    };
    match action {
        Action::Minimize => line(Vec2::new(-5.5, 3.0), Vec2::new(5.5, 3.0)),
        Action::Maximize => {
            ui.painter().rect_stroke(
                Rect::from_center_size(c, Vec2::splat(11.0)),
                1.0,
                stroke,
                StrokeKind::Inside,
            );
        }
        Action::Restore => {
            // Two outlined windows. The rear outline omits the obscured
            // segments so no fill is needed over the surrounding chrome.
            line(Vec2::new(-2.0, -7.0), Vec2::new(7.0, -7.0));
            line(Vec2::new(7.0, -7.0), Vec2::new(7.0, 2.0));
            line(Vec2::new(7.0, 2.0), Vec2::new(4.0, 2.0));
            ui.painter().rect_stroke(
                Rect::from_center_size(c + Vec2::new(-2.0, 2.0), Vec2::splat(10.0)),
                1.0,
                stroke,
                StrokeKind::Inside,
            );
        }
        Action::Close => {
            line(Vec2::new(-5.0, -5.0), Vec2::new(5.0, 5.0));
            line(Vec2::new(-5.0, 5.0), Vec2::new(5.0, -5.0));
        }
    }
    if response.clicked() {
        ui.ctx().send_viewport_cmd(action.command());
    }
    response.on_hover_text(action.tooltip());
}

/// Call first in the top bar's right-to-left layout. Close goes on the far
/// right; the maximize button automatically becomes Restore when maximized.
pub(super) fn controls(ui: &mut egui::Ui) {
    let max = maximized(ui.ctx());
    control(ui, Action::Close);
    control(
        ui,
        if max {
            Action::Restore
        } else {
            Action::Maximize
        },
    );
    control(ui, Action::Minimize);
}

fn handle_drag(response: &Response) {
    let ctx = &response.ctx;
    if fullscreen(ctx) {
        return;
    }
    // A native Win32 drag is initiated only when the primary button is down
    // and movement has crossed egui's drag threshold. A double click without
    // movement therefore remains a straightforward maximize/restore gesture.
    if response.double_clicked_by(PointerButton::Primary) {
        ctx.send_viewport_cmd(ViewportCommand::Maximized(!maximized(ctx)));
    } else if response.drag_started_by(PointerButton::Primary) {
        ctx.send_viewport_cmd(ViewportCommand::StartDrag);
    }
}

/// Reserve any remaining horizontal space as a draggable/non-widget area.
/// Call after the status indicator; don't overlap navigation or controls.
pub(super) fn drag_space(ui: &mut egui::Ui, height: f32) {
    let width = ui.available_width();
    if width > 0.0 && height > 0.0 {
        let (_, response) =
            ui.allocate_exact_size(Vec2::new(width, height), Sense::click_and_drag());
        handle_drag(&response);
    }
}

/// Any dedicated noninteractive brand/logo area can also move the window.
/// Call with the exact already-allocated brand rectangle, never a button.
pub(super) fn drag_region(ui: &mut egui::Ui, rect: Rect, id: &'static str) {
    if rect.is_positive() {
        let response = ui.interact(rect, ui.make_persistent_id(id), Sense::click_and_drag());
        handle_drag(&response);
    }
}

fn resize_direction(rect: Rect, pos: Pos2) -> Option<ResizeDirection> {
    use ResizeDirection::*;
    if !rect.contains(pos) || rect.width() <= 2.0 * CORNER || rect.height() <= 2.0 * CORNER {
        return None;
    }
    let left = pos.x - rect.left();
    let right = rect.right() - pos.x;
    let top = pos.y - rect.top();
    let bottom = rect.bottom() - pos.y;
    // Corners extend slightly farther than edges, while staying entirely
    // within the app's 16-point outer margin. No resizing from page content.
    match (
        left <= CORNER,
        right <= CORNER,
        top <= CORNER,
        bottom <= CORNER,
    ) {
        (true, _, true, _) => Some(NorthWest),
        (_, true, true, _) => Some(NorthEast),
        (true, _, _, true) => Some(SouthWest),
        (_, true, _, true) => Some(SouthEast),
        _ if left <= EDGE => Some(West),
        _ if right <= EDGE => Some(East),
        _ if top <= EDGE => Some(North),
        _ if bottom <= EDGE => Some(South),
        _ => None,
    }
}
fn resize_cursor(direction: ResizeDirection) -> CursorIcon {
    use ResizeDirection::*;
    match direction {
        North | South => CursorIcon::ResizeVertical,
        East | West => CursorIcon::ResizeHorizontal,
        NorthWest | SouthEast => CursorIcon::ResizeNwSe,
        NorthEast | SouthWest => CursorIcon::ResizeNeSw,
    }
}

/// Call once after painting the foreground root UI. The edge hit areas
/// deliberately fit inside the existing outer margin and are inactive while
/// maximized or fullscreen. The OS performs resize and enforces configured
/// minimum/maximum sizes, instead of a hand-rolled event loop.
pub(super) fn resize_edges(ctx: &egui::Context) {
    if maximized(ctx) || fullscreen(ctx) {
        return;
    }
    let (hover, press, focused, down) = ctx.input(|i| {
        let press = i.events.iter().rev().find_map(|event| match event {
            egui::Event::PointerButton {
                pos,
                button: PointerButton::Primary,
                pressed: true,
                ..
            } => Some(*pos),
            _ => None,
        });
        (
            i.pointer.hover_pos(),
            press,
            i.focused,
            i.pointer.button_down(PointerButton::Primary),
        )
    });
    let bounds = ctx.viewport_rect();
    if let Some(direction) = hover.and_then(|p| resize_direction(bounds, p)) {
        ctx.set_cursor_icon(resize_cursor(direction));
    }
    // Fast input can deliver the press and subsequent interior movement
    // in one frame. Hit-test the actual press, not the latest hover.
    if focused
        && down
        && let Some(direction) = press.and_then(|p| resize_direction(bounds, p))
    {
        ctx.send_viewport_cmd(ViewportCommand::BeginResize(direction));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use egui::pos2;
    #[test]
    fn edges_and_corners_are_exact_and_do_not_cover_content() {
        use ResizeDirection::*;
        let r = Rect::from_min_max(pos2(0.0, 0.0), pos2(850.0, 640.0));
        for (x, y, value) in [
            (0.0, 0.0, Some(NorthWest)),
            (849.0, 1.0, Some(NorthEast)),
            (1.0, 639.0, Some(SouthWest)),
            (849.0, 639.0, Some(SouthEast)),
            (10.0, 10.0, Some(NorthWest)),
            (838.0, 12.0, Some(NorthEast)),
            (4.0, 300.0, Some(West)),
            (847.0, 300.0, Some(East)),
            (400.0, 4.0, Some(North)),
            (400.0, 638.0, Some(South)),
            (16.0, 16.0, None),
            (16.0, 4.0, Some(North)),
            (7.0, 300.0, None),
            (400.0, 7.0, None),
            (400.0, 300.0, None),
            (-1.0, 2.0, None),
            (851.0, 300.0, None),
        ] {
            assert_eq!(resize_direction(r, pos2(x, y)), value, "{x}, {y}");
        }
        let shifted = r.translate(Vec2::new(22.0, 40.0));
        assert_eq!(resize_direction(shifted, pos2(22.0, 40.0)), Some(NorthWest));
        assert_eq!(
            resize_direction(
                Rect::from_min_size(Pos2::ZERO, Vec2::splat(20.0)),
                pos2(1.0, 1.0)
            ),
            None
        );
    }

    #[test]
    fn edge_press_issues_resize_only_on_normal_focused_window() {
        use ResizeDirection::NorthWest;
        for (maximized, fullscreen, focused, expect_resize) in [
            (false, false, true, true),
            (true, false, true, false),
            (false, true, true, false),
            (false, false, false, false),
        ] {
            let ctx = egui::Context::default();
            let mut input = egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(850.0, 640.0))),
                focused,
                events: vec![
                    egui::Event::PointerMoved(pos2(3.0, 3.0)),
                    egui::Event::PointerButton {
                        pos: pos2(3.0, 3.0),
                        button: PointerButton::Primary,
                        pressed: true,
                        modifiers: egui::Modifiers::NONE,
                    },
                    egui::Event::PointerMoved(pos2(40.0, 40.0)),
                ],
                ..Default::default()
            };
            let viewport = input.viewports.entry(egui::ViewportId::ROOT).or_default();
            viewport.maximized = Some(maximized);
            viewport.fullscreen = Some(fullscreen);
            viewport.focused = Some(focused);
            let output = ctx.run_ui(input, |ui| resize_edges(ui.ctx()));
            let found = output
                .viewport_output
                .get(&egui::ViewportId::ROOT)
                .unwrap()
                .commands
                .iter()
                .any(|c| matches!(c, ViewportCommand::BeginResize(NorthWest)));
            output.drop_without_applying_deltas();
            assert_eq!(
                found, expect_resize,
                "maximized={maximized},fullscreen={fullscreen},focused={focused}"
            );
        }
    }
    #[test]
    fn caption_commands_are_native() {
        assert!(matches!(
            Action::Minimize.command(),
            ViewportCommand::Minimized(true)
        ));
        assert!(matches!(
            Action::Maximize.command(),
            ViewportCommand::Maximized(true)
        ));
        assert!(matches!(
            Action::Restore.command(),
            ViewportCommand::Maximized(false)
        ));
        assert!(matches!(Action::Close.command(), ViewportCommand::Close));
        assert_ne!(Action::Restore.label(), Action::Maximize.label());
    }
}
