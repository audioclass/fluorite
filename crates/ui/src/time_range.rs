//! Fixed graph windows and a native local-time editor. Query bounds are
//! always UTC Unix seconds and cover whole retained buckets, never guessed
//! partial counts or clock-relative historical windows.
use super::*;
use windows_sys::Win32::{
    Foundation::{FILETIME, SYSTEMTIME},
    System::Time::{
        DYNAMIC_TIME_ZONE_INFORMATION, FileTimeToSystemTime, GetDynamicTimeZoneInformation,
        GetTimeZoneInformationForYear, SystemTimeToFileTime, SystemTimeToTzSpecificLocalTimeEx,
        TIME_ZONE_ID_INVALID, TIME_ZONE_INFORMATION,
    },
};

const MAX_POINTS: i64 = 4096;
const YEAR: i64 = 366 * 86400;
const FILETIME_EPOCH: u64 = 116_444_736_000_000_000;
const TICKS_PER_SECOND: u64 = 10_000_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct FixedWindow {
    pub start: i64,
    pub end: i64,
    pub step: i64,
}

impl FixedWindow {
    pub fn new(start: i64, end: i64, step: i64) -> Option<Self> {
        (start >= 0
            && end > start
            && step > 0
            && start % step == 0
            && end % step == 0
            && end - start <= YEAR
            && (end - start) / step <= MAX_POINTS)
            .then_some(Self { start, end, step })
    }
}

pub(super) fn now_seconds() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
        .min(i64::MAX as u64) as i64
}

/// A selection from the displayed graph must preserve its exact bins and
/// endpoints. Where a finer retained tier supports the bounds and bounded
/// request, use that tier for the zoom; otherwise preserve the original step.
fn from_graph_bins(graph: &Graph, a: usize, b: usize) -> Option<FixedWindow> {
    let lo = a.min(b);
    let hi = a.max(b);
    let start = graph.points.get(lo)?.start;
    let end = graph.points.get(hi)?.start.checked_add(graph.step)?;
    let fine = graph.resolution;
    if fine > 0
        && let Some(window) = FixedWindow::new(start, end, fine)
    {
        return Some(window);
    }
    FixedWindow::new(start, end, graph.step)
}

#[derive(Clone)]
pub(super) struct DragSelection {
    pub graph: Graph,
    pub shift: f32,
    anchor: f32,
}

impl DragSelection {
    pub fn new(graph: &Graph, shift: f32, chart: egui::Rect, origin: egui::Pos2) -> Option<Self> {
        if graph.points.is_empty() || chart.width() <= 0.0 || !chart.contains(origin) {
            return None;
        }
        Some(Self {
            graph: graph.clone(),
            shift,
            anchor: ((origin.x - chart.left()) / chart.width()).clamp(0.0, 1.0),
        })
    }

    pub fn anchor_x(&self, chart: egui::Rect) -> f32 {
        chart.left() + self.anchor * chart.width()
    }

    pub fn interval(&self, chart: egui::Rect, x: f32) -> Option<FixedWindow> {
        if chart.width() <= 0.0 || (x - self.anchor_x(chart)).abs() < 6.0 {
            return None;
        }
        let span = self.graph.points.len().saturating_sub(1).max(1) as f32;
        let bin = |x: f32| {
            (((x - chart.left()) / chart.width()).clamp(0.0, 1.0) * span - self.shift)
                .round()
                .max(0.0) as usize
        };
        let last = self.graph.points.len().saturating_sub(1);
        from_graph_bins(
            &self.graph,
            bin(self.anchor_x(chart)).min(last),
            bin(x).min(last),
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct LocalStamp {
    year: u16,
    month: u16,
    day: u16,
    hour: u16,
    minute: u16,
    second: u16,
}

impl LocalStamp {
    fn from_system(s: &SYSTEMTIME) -> Self {
        Self {
            year: s.wYear,
            month: s.wMonth,
            day: s.wDay,
            hour: s.wHour,
            minute: s.wMinute,
            second: s.wSecond,
        }
    }

    fn system(self) -> SYSTEMTIME {
        SYSTEMTIME {
            wYear: self.year,
            wMonth: self.month,
            wDay: self.day,
            wHour: self.hour,
            wMinute: self.minute,
            wSecond: self.second,
            ..Default::default()
        }
    }

    #[cfg(test)]
    fn parse(text: &str) -> Result<Self, String> {
        let bytes = text.trim().as_bytes();
        let format_error = || "Use YYYY-MM-DD HH:MM[:SS] (local time).".to_owned();
        if !matches!(bytes.len(), 16 | 19)
            || bytes[4] != b'-'
            || bytes[7] != b'-'
            || !matches!(bytes[10], b' ' | b'T')
            || bytes[13] != b':'
            || (bytes.len() == 19 && bytes[16] != b':')
        {
            return Err(format_error());
        }
        let number = |from: usize, to: usize| -> Result<u16, String> {
            let part = &bytes[from..to];
            if !part.iter().all(u8::is_ascii_digit) {
                return Err(format_error());
            }
            std::str::from_utf8(part)
                .map_err(|_| format_error())?
                .parse()
                .map_err(|_| format_error())
        };
        let result = Self {
            year: number(0, 4)?,
            month: number(5, 7)?,
            day: number(8, 10)?,
            hour: number(11, 13)?,
            minute: number(14, 16)?,
            second: if bytes.len() == 19 {
                number(17, 19)?
            } else {
                0
            },
        };
        // SystemTimeToFileTime is a strict calendar validation, with a
        // round-trip check to reject invalid dates or normalized components.
        if result.year < 1970
            || result.year > 9999
            || !(1..=12).contains(&result.month)
            || !(1..=31).contains(&result.day)
            || result.hour > 23
            || result.minute > 59
            || result.second > 59
            || naive_seconds(&result.system())
                .and_then(universal_system)
                .is_none_or(|s| Self::from_system(&s) != result)
        {
            return Err("Invalid calendar date or time.".into());
        }
        Ok(result)
    }

    fn full(self) -> String {
        format!(
            "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
            self.year, self.month, self.day, self.hour, self.minute, self.second
        )
    }

    fn short(self, span: i64) -> String {
        if span <= 3600 {
            format!("{:02}:{:02}:{:02}", self.hour, self.minute, self.second)
        } else if span <= 86400 {
            format!("{:02}:{:02}", self.hour, self.minute)
        } else if span <= 31 * 86400 {
            format!(
                "{:02}-{:02} {:02}:{:02}",
                self.month, self.day, self.hour, self.minute
            )
        } else {
            format!("{:04}-{:02}-{:02}", self.year, self.month, self.day)
        }
    }
}

fn naive_seconds(s: &SYSTEMTIME) -> Option<i64> {
    let mut f = FILETIME::default();
    if unsafe { SystemTimeToFileTime(s, &mut f) } == 0 {
        return None;
    }
    let ticks = (u64::from(f.dwHighDateTime) << 32) | u64::from(f.dwLowDateTime);
    i64::try_from(ticks.checked_sub(FILETIME_EPOCH)? / TICKS_PER_SECOND).ok()
}

fn universal_system(unix: i64) -> Option<SYSTEMTIME> {
    let ticks = u64::try_from(unix)
        .ok()?
        .checked_mul(TICKS_PER_SECOND)?
        .checked_add(FILETIME_EPOCH)?;
    let f = FILETIME {
        dwHighDateTime: (ticks >> 32) as u32,
        dwLowDateTime: ticks as u32,
    };
    let mut s = SYSTEMTIME::default();
    (unsafe { FileTimeToSystemTime(&f, &mut s) } != 0).then_some(s)
}

fn local_timezone() -> Result<DYNAMIC_TIME_ZONE_INFORMATION, String> {
    let mut tz = DYNAMIC_TIME_ZONE_INFORMATION::default();
    if unsafe { GetDynamicTimeZoneInformation(&mut tz) } == TIME_ZONE_ID_INVALID {
        return Err("Windows local time zone is unavailable.".into());
    }
    Ok(tz)
}

fn to_local(unix: i64, tz: &DYNAMIC_TIME_ZONE_INFORMATION) -> Option<LocalStamp> {
    let utc = universal_system(unix)?;
    let mut local = SYSTEMTIME::default();
    (unsafe { SystemTimeToTzSpecificLocalTimeEx(tz, &utc, &mut local) } != 0)
        .then(|| LocalStamp::from_system(&local))
}

/// Windows's local-to-UTC function may choose one of two fall-back times.
/// Instead round-trip every possible bias for this year (plus adjacent
/// years), and reject both ambiguous repeats and nonexistent spring gaps.
fn local_candidates(
    stamp: LocalStamp,
    tz: &DYNAMIC_TIME_ZONE_INFORMATION,
) -> Result<Vec<i64>, String> {
    let naive = naive_seconds(&stamp.system()).ok_or("Invalid calendar date or time.")?;
    let mut candidates = Vec::new();
    for year in stamp.year.saturating_sub(1)..=stamp.year.saturating_add(1) {
        let mut info = TIME_ZONE_INFORMATION::default();
        if unsafe { GetTimeZoneInformationForYear(year, tz, &mut info) } == 0 {
            continue;
        }
        for bias in [info.StandardBias, info.DaylightBias] {
            let offset = (i64::from(info.Bias) + i64::from(bias)) * 60;
            if let Some(utc) = naive.checked_add(offset)
                && to_local(utc, tz) == Some(stamp)
                && !candidates.contains(&utc)
            {
                candidates.push(utc);
            }
        }
    }
    candidates.sort_unstable();
    Ok(candidates)
}

fn resolve_local(stamp: LocalStamp, tz: &DYNAMIC_TIME_ZONE_INFORMATION) -> Result<i64, String> {
    match &local_candidates(stamp, tz)?[..] {
        [only] => Ok(*only),
        [] => Err(
            "This local time does not exist (clock change), or is outside supported history."
                .into(),
        ),
        _ => Err(
            "This local time occurs twice during a clock change. Choose an unambiguous time."
                .into(),
        ),
    }
}

#[cfg(test)]
fn parse_local(text: &str, tz: &DYNAMIC_TIME_ZONE_INFORMATION) -> Result<i64, String> {
    resolve_local(LocalStamp::parse(text)?, tz)
}

pub(super) fn range_caption(window: FixedWindow) -> String {
    if let Ok(tz) = local_timezone()
        && let Some(start) = to_local(window.start, &tz)
        && let Some(end) = to_local(window.end, &tz)
    {
        if (start.year, start.month, start.day) == (end.year, end.month, end.day) {
            return format!(
                "{} – {:02}:{:02}:{:02}",
                start.full(),
                end.hour,
                end.minute,
                end.second
            );
        }
        return format!("{} – {}", start.full(), end.full());
    }
    format!("Unix {} – {}", window.start, window.end)
}

pub(super) fn axis_label(unix: i64, span: i64) -> String {
    local_timezone()
        .ok()
        .and_then(|tz| to_local(unix, &tz))
        .map_or_else(|| format!("{unix}"), |s| s.short(span))
}

/// Pick a supported display step. Retention is tiered by age, not just the
/// chosen duration. Allow ten seconds of finalization/clock-edge slack so a
/// request near a tier boundary uses an available coarser tier. The caller
/// explicitly previews any inward alignment to full bins.
fn manual_window(start: i64, end: i64, watermark: i64) -> Result<FixedWindow, String> {
    if end <= start {
        return Err("End must be later than start.".into());
    }
    if start < 0 || end > watermark || end > now_seconds() {
        return Err("Choose an interval ending at or before the latest finalized time.".into());
    }
    let age = watermark.saturating_sub(start);
    if age > YEAR || end - start > YEAR {
        return Err("The maximum retained window is one year.".into());
    }
    let minimum = if age + 10 < 3600 {
        1
    } else if age + 10 < 86400 {
        5
    } else if age + 10 < 30 * 86400 {
        60
    } else {
        3600
    };
    for step in [1, 5, 60, 3600, 10800] {
        if step < minimum || (end - start + step - 1) / step > MAX_POINTS {
            continue;
        }
        // Preserve exact requests whenever the data resolution allows it.
        let aligned_start = start + (step - start.rem_euclid(step)).rem_euclid(step);
        let aligned_end = end - end.rem_euclid(step);
        if let Some(window) = FixedWindow::new(aligned_start, aligned_end, step) {
            return Ok(window);
        }
        return Err(format!(
            "Choose a range with at least one complete {}-second retained bin.",
            step
        ));
    }
    Err("Selected interval is outside retained resolution.".into())
}

const MONTHS: [&str; 12] = [
    "January",
    "February",
    "March",
    "April",
    "May",
    "June",
    "July",
    "August",
    "September",
    "October",
    "November",
    "December",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CalendarMonth {
    year: u16,
    month: u16,
}
impl CalendarMonth {
    fn of(stamp: LocalStamp) -> Self {
        Self {
            year: stamp.year,
            month: stamp.month,
        }
    }
    fn shift(self, by: i32) -> Option<Self> {
        let index = i32::from(self.year) * 12 + i32::from(self.month) - 1 + by;
        let year = index.div_euclid(12);
        (1970..=9999).contains(&year).then_some(Self {
            year: year as u16,
            month: (index.rem_euclid(12) + 1) as u16,
        })
    }
    fn days(self) -> u16 {
        match self.month {
            4 | 6 | 9 | 11 => 30,
            2 if self.year.is_multiple_of(4)
                && (!self.year.is_multiple_of(100) || self.year.is_multiple_of(400)) =>
            {
                29
            }
            2 => 28,
            _ => 31,
        }
    }
    fn first_weekday(self) -> usize {
        let stamp = LocalStamp {
            year: self.year,
            month: self.month,
            day: 1,
            hour: 0,
            minute: 0,
            second: 0,
        };
        // Sunday = 0; 1970-01-01 was Thursday.
        ((naive_seconds(&stamp.system()).expect("valid calendar month") / 86400 + 4) % 7) as usize
    }
    fn select(self, stamp: &mut LocalStamp, day: u16) -> bool {
        if !(1..=self.days()).contains(&day) {
            return false;
        }
        stamp.year = self.year;
        stamp.month = self.month;
        stamp.day = day;
        true
    }
}

struct StampEditor {
    stamp: LocalStamp,
    month: CalendarMonth,
}
impl StampEditor {
    fn new(stamp: LocalStamp) -> Self {
        Self {
            stamp,
            month: CalendarMonth::of(stamp),
        }
    }
    fn adjust_time(&mut self, seconds: i64) {
        if let Some(next) = naive_seconds(&self.stamp.system())
            .and_then(|v| v.checked_add(seconds))
            .and_then(universal_system)
            .map(|s| LocalStamp::from_system(&s))
            && (1970..=9999).contains(&next.year)
        {
            self.stamp = next;
            self.month = CalendarMonth::of(next);
        }
    }
    fn calendar(&mut self, ui: &mut egui::Ui, label: &str) {
        let stamp = self.stamp;
        let date = format!("{:04}-{:02}-{:02}", stamp.year, stamp.month, stamp.day);
        ui.spacing_mut().interact_size.y = 34.0;
        egui::ComboBox::from_id_salt((label, "date"))
            .selected_text(date)
            .width(168.0)
            .height(300.0)
            .popup_style(egui::style::StyleModifier::new(|style| {
                style.visuals.window_fill = PANEL;
                style.visuals.window_stroke = Stroke::new(1.0, BORDER);
                style.spacing.interact_size.y = 24.0;
            }))
            .close_behavior(egui::PopupCloseBehavior::CloseOnClickOutside)
            .show_ui(ui, |ui| {
                ui.set_min_width(236.0);
                ui.horizontal(|ui| {
                    if ui
                        .add_enabled(self.month.shift(-1).is_some(), egui::Button::new("<"))
                        .on_hover_text("Previous month")
                        .clicked()
                    {
                        self.month = self.month.shift(-1).unwrap();
                    }
                    ui.add_sized(
                        [158.0, 26.0],
                        egui::Label::new(
                            RichText::new(format!(
                                "{} {}",
                                MONTHS[self.month.month as usize - 1],
                                self.month.year
                            ))
                            .strong()
                            .color(TEXT),
                        )
                        .halign(egui::Align::Center),
                    );
                    if ui
                        .add_enabled(self.month.shift(1).is_some(), egui::Button::new(">"))
                        .on_hover_text("Next month")
                        .clicked()
                    {
                        self.month = self.month.shift(1).unwrap();
                    }
                });
                ui.separator();
                let first = self.month.first_weekday();
                egui::Grid::new((label, "month-grid"))
                    .spacing([2.0, 2.0])
                    .show(ui, |ui| {
                        for day in ["Su", "Mo", "Tu", "We", "Th", "Fr", "Sa"] {
                            ui.add_sized(
                                [31.0, 20.0],
                                egui::Label::new(muted(day).size(12.0)).halign(egui::Align::Center),
                            );
                        }
                        ui.end_row();
                        for row in 0..6 {
                            for col in 0..7 {
                                let slot = row * 7 + col;
                                if slot < first || slot - first >= usize::from(self.month.days()) {
                                    ui.allocate_space(Vec2::new(31.0, 27.0));
                                } else {
                                    let day = (slot - first + 1) as u16;
                                    let selected = self.month == CalendarMonth::of(self.stamp)
                                        && self.stamp.day == day;
                                    if ui
                                        .add_sized(
                                            [31.0, 27.0],
                                            egui::Button::new(
                                                RichText::new(day.to_string()).color(if selected {
                                                    BG
                                                } else {
                                                    TEXT
                                                }),
                                            )
                                            .fill(if selected {
                                                LILAC
                                            } else {
                                                Color32::TRANSPARENT
                                            })
                                            .stroke(
                                                if selected {
                                                    Stroke::NONE
                                                } else {
                                                    Stroke::new(1.0, Color32::TRANSPARENT)
                                                },
                                            ),
                                        )
                                        .on_hover_text(format!(
                                            "{} {}, {}",
                                            MONTHS[self.month.month as usize - 1],
                                            day,
                                            self.month.year
                                        ))
                                        .clicked()
                                    {
                                        self.month.select(&mut self.stamp, day);
                                        ui.close();
                                    }
                                }
                            }
                            ui.end_row();
                        }
                    });
            })
            .response
            .on_hover_text(format!("Choose {label} date"));
    }
    fn row(&mut self, ui: &mut egui::Ui, label: &str) {
        let (row, _) =
            ui.allocate_exact_size(Vec2::new(RANGE_WIDTH, FIELD_HEIGHT), egui::Sense::hover());
        let mut label_ui = range_cell(ui, row, 0, (label, "label"));
        label_ui.add(egui::Label::new(text(label).strong()));
        let mut date_ui = range_cell(ui, row, 1, (label, "date"));
        self.calendar(&mut date_ui, label);
        let h = time_stepper(
            ui,
            range_column(row, 2),
            &mut self.stamp.hour,
            23,
            label,
            "Hour",
        );
        let m = time_stepper(
            ui,
            range_column(row, 3),
            &mut self.stamp.minute,
            59,
            label,
            "Minute",
        );
        let s = time_stepper(
            ui,
            range_column(row, 4),
            &mut self.stamp.second,
            59,
            label,
            "Second",
        );
        if h != 0 || m != 0 || s != 0 {
            self.adjust_time(h * 3600 + m * 60 + s);
        }
    }
}

const RANGE_WIDTH: f32 = 480.0;
const FIELD_HEIGHT: f32 = 34.0;
const RANGE_COLUMNS: [f32; 5] = [44.0, 168.0, 76.0, 76.0, 76.0];
const COLUMN_GAP: f32 = 10.0;
fn range_column(row: egui::Rect, index: usize) -> egui::Rect {
    let x = row.left() + RANGE_COLUMNS[..index].iter().sum::<f32>() + COLUMN_GAP * index as f32;
    egui::Rect::from_min_size(
        egui::pos2(x, row.top()),
        Vec2::new(RANGE_COLUMNS[index], row.height()),
    )
}
fn range_cell(
    ui: &mut egui::Ui,
    row: egui::Rect,
    index: usize,
    id: impl std::hash::Hash + std::fmt::Debug,
) -> egui::Ui {
    ui.new_child(
        egui::UiBuilder::new()
            .id_salt(id)
            .max_rect(range_column(row, index))
            .layout(egui::Layout::left_to_right(egui::Align::Center)),
    )
}

/// All three widgets share the same 34px row rectangle, so the date,
/// time values, labels and two step arrows align independently of grid baselines.
fn time_stepper(
    ui: &mut egui::Ui,
    rect: egui::Rect,
    value: &mut u16,
    max: u16,
    endpoint: &str,
    label: &str,
) -> i64 {
    let mut cell = ui.new_child(
        egui::UiBuilder::new()
            .id_salt((endpoint, label))
            .max_rect(rect),
    );
    let arrow_width = 22.0;
    let number = egui::Rect::from_min_max(
        rect.min,
        egui::pos2(rect.right() - arrow_width - 4.0, rect.bottom()),
    );
    cell.put(
        number,
        egui::DragValue::new(value)
            .range(0..=max)
            .speed(1)
            .custom_formatter(|v, _| format!("{:02}", v as u16)),
    )
    .on_hover_text(format!("Enter {label} (24-hour local time)"));
    let upper = egui::Rect::from_min_max(
        egui::pos2(rect.right() - arrow_width, rect.top()),
        egui::pos2(rect.right(), rect.center().y - 1.0),
    );
    let lower = egui::Rect::from_min_max(
        egui::pos2(rect.right() - arrow_width, rect.center().y + 1.0),
        rect.max,
    );
    let mut step = 0;
    if step_button(
        &mut cell,
        upper,
        true,
        &format!("Increase {endpoint} {label}"),
    ) {
        step += 1;
    }
    if step_button(
        &mut cell,
        lower,
        false,
        &format!("Decrease {endpoint} {label}"),
    ) {
        step -= 1;
    }
    step
}

fn step_button(ui: &mut egui::Ui, rect: egui::Rect, up: bool, name: &str) -> bool {
    let response = ui.interact(rect, ui.scope_id().with(up), egui::Sense::click());
    response.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Button, ui.is_enabled(), name));
    let center = rect.center();
    let fill = if response.is_pointer_button_down_on() {
        BORDER
    } else if response.hovered() || response.has_focus() {
        Color32::from_rgb(51, 61, 82)
    } else {
        ELEVATED
    };
    ui.painter().rect_filled(rect, 4.0, fill);
    let y = if up { -3.0 } else { 3.0 };
    ui.painter().line_segment(
        [center + Vec2::new(-4.0, -y), center + Vec2::new(0.0, y)],
        Stroke::new(1.35, if response.hovered() { LILAC } else { MUTED }),
    );
    ui.painter().line_segment(
        [center + Vec2::new(0.0, y), center + Vec2::new(4.0, -y)],
        Stroke::new(1.35, if response.hovered() { LILAC } else { MUTED }),
    );
    let clicked = response.clicked();
    response.on_hover_text(name);
    clicked
}

pub(super) struct RangeEditor {
    start: Option<StampEditor>,
    end: Option<StampEditor>,
}

pub(super) enum EditorOutcome {
    Open,
    Cancel,
    Apply(FixedWindow),
}

impl RangeEditor {
    pub fn new(range: Range, watermark: i64) -> Self {
        let (start, end, _) = range.bounds(watermark);
        let tz = local_timezone().ok();
        let local = |value| {
            tz.as_ref()
                .and_then(|tz| to_local(value, tz))
                .map(StampEditor::new)
        };
        Self {
            start: local(start),
            end: local(end),
        }
    }

    pub fn ui(&mut self, ctx: &egui::Context, watermark: Option<i64>) -> EditorOutcome {
        let mut result = EditorOutcome::Open;
        let modal = egui::Modal::new(egui::Id::unique("custom-time-range"))
            .frame(panel())
            .show(ctx, |ui| {
                ui.set_width(RANGE_WIDTH);
                ui.horizontal(|ui| {
                    ui.label(text("Custom time range").size(22.0).strong());
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.label(muted("LOCAL TIME / 24H").size(11.0).strong());
                    });
                });
                ui.add_space(10.0);
                ui.separator();
                ui.add_space(5.0);
                let (header, _) =
                    ui.allocate_exact_size(Vec2::new(RANGE_WIDTH, 18.0), egui::Sense::hover());
                for (index, label) in [(1, "DATE"), (2, "HOUR"), (3, "MINUTE"), (4, "SECOND")] {
                    let mut cell = range_cell(ui, header, index, ("header", index));
                    if index == 1 {
                        cell.label(muted(label).size(11.0).strong());
                    } else {
                        cell.put(
                            range_column(header, index),
                            egui::Label::new(muted(label).size(11.0).strong())
                                .halign(egui::Align::Center),
                        );
                    }
                }
                ui.add_space(4.0);
                if let Some(start) = &mut self.start {
                    start.row(ui, "Start");
                } else {
                    ui.label(muted("Start unavailable"));
                }
                ui.add_space(6.0);
                if let Some(end) = &mut self.end {
                    end.row(ui, "End");
                } else {
                    ui.label(muted("End unavailable"));
                }
                let choice = (|| {
                    let raw = watermark.ok_or("Waiting for finalized history.")?;
                    let tz = local_timezone()?;
                    let start = resolve_local(
                        self.start.as_ref().ok_or("Start date unavailable")?.stamp,
                        &tz,
                    )?;
                    let end =
                        resolve_local(self.end.as_ref().ok_or("End date unavailable")?.stamp, &tz)?;
                    let window = manual_window(start, end, raw)?;
                    Ok::<_, String>((window, start != window.start || end != window.end))
                })();
                match &choice {
                    Ok((window, true)) => {
                        ui.add_space(7.0);
                        ui.label(
                            RichText::new(format!("Range adjusted to {}.", range_caption(*window)))
                                .size(12.0)
                                .color(AMBER),
                        );
                    }
                    Err(error) => {
                        ui.add_space(7.0);
                        ui.label(RichText::new(error).color(AMBER).size(12.0));
                    }
                    _ => {}
                }
                ui.add_space(10.0);
                ui.separator();
                ui.add_space(6.0);
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let enabled = choice.is_ok();
                    let label = if matches!(choice, Ok((_, true))) {
                        "Apply aligned range"
                    } else {
                        "Apply range"
                    };
                    let apply = ui
                        .add_enabled(
                            enabled,
                            egui::Button::new(RichText::new(label).strong().color(if enabled {
                                BG
                            } else {
                                MUTED
                            }))
                            .fill(if enabled { MINT } else { ELEVATED })
                            .min_size(Vec2::new(132.0, 34.0)),
                        )
                        .clicked();
                    if apply && let Ok((window, _)) = choice {
                        result = EditorOutcome::Apply(window);
                    }
                    if ui
                        .add(egui::Button::new("Cancel").min_size(Vec2::new(82.0, 34.0)))
                        .clicked()
                    {
                        result = EditorOutcome::Cancel;
                    }
                });
            });
        // Modal dismiss must not turn a calendar's outside-click into an
        // abandoned edit. Escape first closes the nested calendar popup.
        if !modal.any_popup_open && modal.should_close() && matches!(result, EditorOutcome::Open) {
            EditorOutcome::Cancel
        } else {
            result
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn graph(start: i64, count: usize, step: i64, resolution: i64) -> Graph {
        Graph {
            step,
            resolution,
            points: (0..count)
                .map(|n| Point {
                    start: start + n as i64 * step,
                    ..Default::default()
                })
                .collect(),
        }
    }

    #[test]
    fn drag_is_direction_independent_frozen_and_clamped() {
        let graph = graph(600, 11, 5, 1);
        let chart = egui::Rect::from_min_max(egui::pos2(50., 10.), egui::pos2(150., 110.));
        let d = DragSelection::new(&graph, 0., chart, egui::pos2(70., 50.)).unwrap();
        assert_eq!(d.interval(chart, 120.), FixedWindow::new(610, 640, 1));
        let reverse = DragSelection::new(&graph, 0., chart, egui::pos2(120., 50.)).unwrap();
        assert_eq!(reverse.interval(chart, 70.), d.interval(chart, 120.));
        assert_eq!(d.interval(chart, 999.), FixedWindow::new(610, 655, 1));
        assert!(d.interval(chart, 72.).is_none());
        assert!(DragSelection::new(&graph, 0., chart, egui::pos2(2., 50.)).is_none());
        let shifted = DragSelection::new(&graph, 1., chart, egui::pos2(70., 50.)).unwrap();
        assert_eq!(shifted.interval(chart, 120.), FixedWindow::new(605, 635, 1));
    }

    #[test]
    fn graph_zoom_respects_source_resolution_and_point_cap() {
        let yearly = graph(0, 1920, 10800, 3600);
        assert_eq!(
            from_graph_bins(&yearly, 10, 11),
            FixedWindow::new(108000, 129600, 3600)
        );
        assert_eq!(
            from_graph_bins(&yearly, 0, 1919),
            FixedWindow::new(0, 20736000, 10800)
        );
    }

    #[test]
    fn local_calendar_validation() {
        assert!(LocalStamp::parse("2028-02-29 12:34:56").is_ok());
        assert!(LocalStamp::parse("2027-02-29 12:34:56").is_err());
        assert!(LocalStamp::parse("2027-12-01 24:00").is_err());
        assert!(LocalStamp::parse("2027-12-01 12:60").is_err());
        assert!(LocalStamp::parse("2027-12-01 12:00").is_ok());
        assert!(LocalStamp::parse("2027-12-01 x2:00").is_err());
    }

    #[test]
    fn calendar_month_navigation_leap_days_and_weekdays() {
        let mut stamp = LocalStamp::parse("2027-01-31 14:23:52").unwrap();
        let jan = CalendarMonth::of(stamp);
        let dec = jan.shift(-1).unwrap();
        assert_eq!(
            dec,
            CalendarMonth {
                year: 2026,
                month: 12
            }
        );
        assert_eq!(dec.shift(1), Some(jan));
        assert_eq!(jan.first_weekday(), 5);
        let feb = jan.shift(1).unwrap();
        assert_eq!(feb.days(), 28);
        assert!(!feb.select(&mut stamp, 29));
        assert!(feb.select(&mut stamp, 28));
        assert_eq!(stamp.full(), "2027-02-28 14:23:52");
        assert_eq!(
            CalendarMonth {
                year: 2028,
                month: 2
            }
            .days(),
            29
        );
        assert_eq!(
            CalendarMonth {
                year: 2100,
                month: 2
            }
            .days(),
            28
        );
        assert_eq!(
            CalendarMonth {
                year: 2000,
                month: 2
            }
            .days(),
            29
        );
        assert!(
            CalendarMonth {
                year: 1970,
                month: 1
            }
            .shift(-1)
            .is_none()
        );
        assert!(
            CalendarMonth {
                year: 9999,
                month: 12
            }
            .shift(1)
            .is_none()
        );
    }

    #[test]
    fn time_steps_carry_seconds_minutes_hours_and_calendar_day() {
        let mut editor = StampEditor::new(LocalStamp::parse("2028-02-29 23:59:59").unwrap());
        editor.adjust_time(1);
        assert_eq!(editor.stamp.full(), "2028-03-01 00:00:00");
        assert_eq!(
            editor.month,
            CalendarMonth {
                year: 2028,
                month: 3
            }
        );
        editor.adjust_time(-1);
        assert_eq!(editor.stamp.full(), "2028-02-29 23:59:59");
        editor.adjust_time(-60);
        assert_eq!(editor.stamp.full(), "2028-02-29 23:58:59");
        editor.adjust_time(3600);
        assert_eq!(editor.stamp.full(), "2028-03-01 00:58:59");
        let mut boundary = StampEditor::new(LocalStamp::parse("1970-01-01 00:00:00").unwrap());
        boundary.adjust_time(-1);
        assert_eq!(boundary.stamp.full(), "1970-01-01 00:00:00");
    }

    #[test]
    fn eastern_clock_changes_reject_skipped_and_repeated_times() {
        use windows_sys::Win32::System::Time::EnumDynamicTimeZoneInformation;
        let mut east = None;
        for index in 0..512 {
            let mut tz = DYNAMIC_TIME_ZONE_INFORMATION::default();
            if unsafe { EnumDynamicTimeZoneInformation(index, &mut tz) } != 0 {
                break;
            }
            let len = tz
                .TimeZoneKeyName
                .iter()
                .position(|n| *n == 0)
                .unwrap_or(tz.TimeZoneKeyName.len());
            if String::from_utf16_lossy(&tz.TimeZoneKeyName[..len]) == "Eastern Standard Time" {
                east = Some(tz);
                break;
            }
        }
        let east = east.expect("Windows Eastern time zone missing");
        assert!(parse_local("2026-03-08 02:30:00", &east).is_err());
        assert!(parse_local("2026-11-01 01:30:00", &east).is_err());
        let t = parse_local("2026-11-01 03:30:00", &east).unwrap();
        assert_eq!(
            to_local(t, &east),
            LocalStamp::parse("2026-11-01 03:30:00").ok()
        );
    }

    #[test]
    fn manual_ranges_align_only_when_required_and_refuse_invalid() {
        let now = now_seconds() / 3600 * 3600;
        assert_eq!(
            manual_window(now - 100, now - 10, now).unwrap(),
            FixedWindow::new(now - 100, now - 10, 1).unwrap()
        );
        assert_eq!(
            manual_window(now - 7201, now - 7101, now).unwrap(),
            FixedWindow::new(now - 7200, now - 7105, 5).unwrap()
        );
        assert_eq!(
            manual_window(now - 172801, now - 172559, now).unwrap(),
            FixedWindow::new(now - 172800, now - 172560, 60).unwrap()
        );
        assert!(manual_window(now, now + 1, now).is_err());
        assert!(manual_window(now - 3, now - 5, now).is_err());
        assert!(manual_window(now - YEAR - 1, now - 1, now).is_err());
        assert!(manual_window(now - 172801, now - 172800, now).is_err());
    }
}
