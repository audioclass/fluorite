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

fn parse_local(text: &str, tz: &DYNAMIC_TIME_ZONE_INFORMATION) -> Result<i64, String> {
    let stamp = LocalStamp::parse(text)?;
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

pub(super) fn local_stamp(unix: i64) -> String {
    local_timezone()
        .ok()
        .and_then(|tz| to_local(unix, &tz))
        .map_or_else(|| format!("Unix {unix}"), LocalStamp::full)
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

pub(super) struct RangeEditor {
    start: String,
    end: String,
}

pub(super) enum EditorOutcome {
    Open,
    Cancel,
    Apply(FixedWindow),
}

impl RangeEditor {
    pub fn new(range: Range, watermark: i64) -> Self {
        let (start, end, _) = range.bounds(watermark);
        Self {
            start: local_stamp(start),
            end: local_stamp(end),
        }
    }

    pub fn ui(&mut self, ctx: &egui::Context, watermark: Option<i64>) -> EditorOutcome {
        let mut open = true;
        let mut result = EditorOutcome::Open;
        egui::Window::new("Custom time range")
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .default_width(430.0)
            .show(ctx, |ui| {
                ui.label(muted("Enter local dates and times (YYYY-MM-DD HH:MM:SS)."));
                egui::Grid::new("custom-range-fields")
                    .num_columns(2).spacing([10.0, 8.0])
                    .show(ui, |ui| {
                        ui.label(text("Start"));
                        ui.add(egui::TextEdit::singleline(&mut self.start)
                            .desired_width(245.0).hint_text("2026-12-31 14:00:00"));
                        ui.end_row();
                        ui.label(text("End"));
                        ui.add(egui::TextEdit::singleline(&mut self.end)
                            .desired_width(245.0).hint_text("2026-12-31 14:30:00"));
                        ui.end_row();
                    });
                let choice = (|| {
                    let raw = watermark.ok_or("Waiting for finalized history.")?;
                    let tz = local_timezone()?;
                    let start = parse_local(&self.start, &tz)?;
                    let end = parse_local(&self.end, &tz)?;
                    let window = manual_window(start, end, raw)?;
                    Ok::<_, String>((window, start != window.start || end != window.end))
                })();
                if let Some(raw) = watermark {
                    ui.label(muted(format!("Latest finalized: {}", local_stamp(raw))).size(11.0));
                }
                match &choice {
                    Ok((window, true)) => {
                        ui.label(RichText::new(format!("Only complete {}s bins can be queried; selected interval will be {}.", window.step, range_caption(*window))).size(12.0).color(AMBER));
                    }
                    Ok((window, false)) => {
                        ui.label(muted(format!("{}s history resolution. Gaps remain visible where traffic was not collected.", window.step)).size(12.0));
                    }
                    Err(error) => {
                        ui.label(RichText::new(error).color(AMBER).size(12.0));
                    }
                }
                ui.horizontal(|ui| {
                    if let Ok((window, aligned)) = choice {
                        if ui.button(if aligned {"Apply aligned range"} else {"Apply range"}).clicked() {
                            result = EditorOutcome::Apply(window);
                        }
                    } else {
                        ui.add_enabled(false, egui::Button::new("Apply range"));
                    }
                    if ui.button("Cancel").clicked() {
                        result = EditorOutcome::Cancel;
                    }
                });
            });
        if !open { EditorOutcome::Cancel } else { result }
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
