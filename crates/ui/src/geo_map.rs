//! Offline country flags and equal-earth world choropleth.
//! Artwork: Natural Earth public-domain map units + MIT flag-icons; see
//! assets/geo-map/README.md. Country locations are approximate IP attribution.
use super::egui;
use egui::{Color32, ColorImage, Pos2, Rect, Sense, Stroke, TextureHandle, TextureOptions, Vec2};
use std::{collections::HashMap, sync::OnceLock};

const MAP_BYTES: &[u8] = include_bytes!("../assets/geo-map/countries.bin");
const FLAG_BYTES: &[u8] = include_bytes!("../assets/geo-map/flags.bin");
const FLAG_SIZE: Vec2 = Vec2::new(18.0, 13.5);
const OCEAN: Color32 = Color32::from_rgb(16, 23, 32);
const LAND: Color32 = Color32::from_rgb(45, 56, 68);
const LOW: Color32 = Color32::from_rgb(43, 108, 104);
const HIGH: Color32 = Color32::from_rgb(79, 221, 181);
const SELECTED: Color32 = Color32::from_rgb(251, 199, 112);
const SMALL_PIXELS: u32 = 20;

fn take<'a>(bytes: &'a [u8], at: &mut usize, n: usize) -> Option<&'a [u8]> {
    let end = at.checked_add(n)?;
    let value = bytes.get(*at..end)?;
    *at = end;
    Some(value)
}
fn u16_at(bytes: &[u8], at: &mut usize) -> Option<u16> {
    Some(u16::from_le_bytes(take(bytes, at, 2)?.try_into().ok()?))
}
fn u32_at(bytes: &[u8], at: &mut usize) -> Option<u32> {
    Some(u32::from_le_bytes(take(bytes, at, 4)?.try_into().ok()?))
}
fn country_code(value: &str) -> Option<[u8; 2]> {
    let mut code: [u8; 2] = value.as_bytes().try_into().ok()?;
    if !code.iter().all(u8::is_ascii_alphabetic) {
        return None;
    }
    code.make_ascii_uppercase();
    Some(code)
}
fn code_text(code: [u8; 2]) -> String {
    String::from_utf8_lossy(&code).into_owned()
}

struct Country {
    code: [u8; 2],
    name: &'static str,
    x: u16,
    y: u16,
    pixels: u32,
}
struct MapData {
    width: usize,
    height: usize,
    countries: Vec<Country>,
    // 0 ocean, 1 unassigned land, >=2 country index+2.
    ids: Vec<u8>,
    borders: Vec<bool>,
}
fn parse_map(bytes: &'static [u8]) -> Option<MapData> {
    let mut at = 0;
    if take(bytes, &mut at, 4)? != b"FGM1" {
        return None;
    }
    let width = u16_at(bytes, &mut at)? as usize;
    let height = u16_at(bytes, &mut at)? as usize;
    let count = u16_at(bytes, &mut at)? as usize;
    if width == 0 || height == 0 || width > 2048 || height > 1024 || count > 253 {
        return None;
    }
    let mut countries = Vec::<Country>::with_capacity(count);
    for _ in 0..count {
        let code: [u8; 2] = take(bytes, &mut at, 2)?.try_into().ok()?;
        if !code.iter().all(u8::is_ascii_uppercase)
            || countries.last().is_some_and(|c| c.code >= code)
        {
            return None;
        }
        let n = u16_at(bytes, &mut at)? as usize;
        let name = std::str::from_utf8(take(bytes, &mut at, n)?).ok()?;
        let x = u16_at(bytes, &mut at)?;
        let y = u16_at(bytes, &mut at)?;
        let pixels = u32_at(bytes, &mut at)?;
        if x as usize >= width || y as usize >= height {
            return None;
        }
        countries.push(Country {
            code,
            name,
            x,
            y,
            pixels,
        });
    }
    let size = width.checked_mul(height)?;
    let mut ids = Vec::with_capacity(size);
    let mut counts = [0u32; 256];
    while at < bytes.len() {
        let n = u16_at(bytes, &mut at)? as usize;
        let id = *take(bytes, &mut at, 1)?.first()?;
        if n == 0 || id as usize > count + 1 || ids.len().checked_add(n)? > size {
            return None;
        }
        counts[id as usize] = counts[id as usize].checked_add(n as u32)?;
        ids.resize(ids.len() + n, id);
    }
    if ids.len() != size
        || countries
            .iter()
            .enumerate()
            .any(|(i, c)| c.pixels != counts[i + 2])
    {
        return None;
    }
    let mut borders = vec![false; size];
    for y in 0..height {
        for x in 0..width {
            let i = y * width + x;
            if ids[i] != 0 {
                // A one-pixel inside edge on coastlines and country borders.
                borders[i] = (x > 0 && ids[i - 1] != ids[i]) || (y > 0 && ids[i - width] != ids[i]);
            }
        }
    }
    Some(MapData {
        width,
        height,
        countries,
        ids,
        borders,
    })
}
fn map_data() -> Option<&'static MapData> {
    static DATA: OnceLock<Option<MapData>> = OnceLock::new();
    DATA.get_or_init(|| parse_map(MAP_BYTES)).as_ref()
}
impl MapData {
    fn country_at(&self, rect: Rect, point: Pos2) -> Option<&Country> {
        if !rect.contains(point) || rect.width() <= 0.0 || rect.height() <= 0.0 {
            return None;
        }
        let x = (((point.x - rect.left()) / rect.width()) * self.width as f32) as usize;
        let y = (((point.y - rect.top()) / rect.height()) * self.height as f32) as usize;
        let i = y.min(self.height - 1) * self.width + x.min(self.width - 1);
        let id = self.ids[i].checked_sub(2)? as usize;
        self.countries.get(id)
    }
    fn anchor(&self, rect: Rect, country: &Country) -> Pos2 {
        egui::pos2(
            rect.left() + (f32::from(country.x) + 0.5) / self.width as f32 * rect.width(),
            rect.top() + (f32::from(country.y) + 0.5) / self.height as f32 * rect.height(),
        )
    }
    fn country(&self, code: [u8; 2]) -> Option<&Country> {
        self.countries
            .binary_search_by_key(&code, |c| c.code)
            .ok()
            .map(|i| &self.countries[i])
    }
}

#[derive(Clone, Copy)]
struct FlagHeader {
    flag_w: usize,
    flag_h: usize,
    cols: usize,
    rows: usize,
    count: usize,
    codes: usize,
    pixels: usize,
}
impl FlagHeader {
    fn read(bytes: &[u8]) -> Option<Self> {
        let mut at = 0;
        if take(bytes, &mut at, 4)? != b"FGF1" {
            return None;
        }
        let flag_w = u16_at(bytes, &mut at)? as usize;
        let flag_h = u16_at(bytes, &mut at)? as usize;
        let cols = u16_at(bytes, &mut at)? as usize;
        let rows = u16_at(bytes, &mut at)? as usize;
        let count = u16_at(bytes, &mut at)? as usize;
        if flag_w == 0
            || flag_h == 0
            || cols == 0
            || rows == 0
            || count == 0
            || flag_w.checked_mul(cols)? > 1024
            || flag_h.checked_mul(rows)? > 1024
            || count > 512
            || count > cols.checked_mul(rows)?
        {
            return None;
        }
        let codes = at;
        let list = take(bytes, &mut at, count * 2)?;
        let (keys, remainder) = list.as_chunks::<2>();
        if !remainder.is_empty()
            || keys.iter().any(|k| !k.iter().all(u8::is_ascii_uppercase))
            || keys.windows(2).any(|w| w[0] >= w[1])
        {
            return None;
        }
        Some(Self {
            flag_w,
            flag_h,
            cols,
            rows,
            count,
            codes,
            pixels: at,
        })
    }
    fn find(&self, bytes: &[u8], code: [u8; 2]) -> Option<usize> {
        let list = bytes.get(self.codes..self.codes + self.count * 2)?;
        let (keys, _) = list.as_chunks::<2>();
        keys.binary_search(&code).ok()
    }
    fn image(&self, bytes: &[u8]) -> Option<ColorImage> {
        let w = self.flag_w * self.cols;
        let h = self.flag_h * self.rows;
        let total = w.checked_mul(h)?;
        let mut at = self.pixels;
        let mut rgba = Vec::with_capacity(total * 4);
        while at < bytes.len() {
            let n = u16_at(bytes, &mut at)? as usize;
            let pixel = take(bytes, &mut at, 4)?;
            if n == 0 || rgba.len().checked_add(n * 4)? > total * 4 {
                return None;
            }
            for _ in 0..n {
                rgba.extend_from_slice(pixel);
            }
        }
        (rgba.len() == total * 4).then(|| ColorImage::from_rgba_unmultiplied([w, h], &rgba))
    }
    fn uv(&self, index: usize) -> Rect {
        let w = (self.flag_w * self.cols) as f32;
        let h = (self.flag_h * self.rows) as f32;
        let x = (index % self.cols * self.flag_w) as f32;
        let y = (index / self.cols * self.flag_h) as f32;
        // Half-texel inset prevents atlas-neighbor bleed when filtered.
        Rect::from_min_max(
            egui::pos2((x + 0.5) / w, (y + 0.5) / h),
            egui::pos2(
                (x + self.flag_w as f32 - 0.5) / w,
                (y + self.flag_h as f32 - 0.5) / h,
            ),
        )
    }
}

/// Draw a tiny native flag (not a Windows-dependent regional indicator).
/// The entire 257-flag atlas shares one lazy texture per egui context.
/// Unknown, local, and non-country values intentionally produce no icon.
pub(super) fn flag(ui: &mut egui::Ui, code: &str) -> Option<egui::Response> {
    static HEADER: OnceLock<Option<FlagHeader>> = OnceLock::new();
    let header = HEADER
        .get_or_init(|| FlagHeader::read(FLAG_BYTES))
        .as_ref()?;
    let index = header.find(FLAG_BYTES, country_code(code)?)?;
    let key = egui::Id::unique("fluorite-offline-flag-atlas-v1");
    let cached = ui.ctx().data(|d| d.get_temp::<TextureHandle>(key));
    let texture = if let Some(texture) = cached {
        texture
    } else {
        let texture = ui.ctx().load_texture(
            "country-flags",
            header.image(FLAG_BYTES)?,
            TextureOptions::LINEAR,
        );
        ui.ctx().data_mut(|d| d.insert_temp(key, texture.clone()));
        texture
    };
    Some(ui.add(egui::Image::new((texture.id(), FLAG_SIZE)).uv(header.uv(index))))
}

/// Values are aggregates for the caller's selected interval, not lifetime
/// attribution. No network lookup and no assumption that omitted countries
/// received zero traffic.
#[derive(Clone, Copy)]
pub(super) struct CountryTraffic<'a> {
    pub code: &'a str,
    pub name: &'a str,
    pub rx: u64,
    pub tx: u64,
    pub events: u64,
}
#[derive(Clone, Copy)]
struct Aggregate<'a> {
    name: &'a str,
    rx: u128,
    tx: u128,
    events: u128,
}
impl Aggregate<'_> {
    fn total(self) -> u128 {
        self.rx.saturating_add(self.tx)
    }
    fn strength(self) -> u128 {
        self.total().max(u128::from(self.events > 0))
    }
}
fn aggregate<'a>(rows: &[CountryTraffic<'a>]) -> HashMap<[u8; 2], Aggregate<'a>> {
    let mut result = HashMap::new();
    for row in rows {
        if row.rx == 0 && row.tx == 0 && row.events == 0 {
            continue;
        }
        let Some(code) = country_code(row.code) else {
            continue;
        };
        let item = result.entry(code).or_insert(Aggregate {
            name: row.name,
            rx: 0,
            tx: 0,
            events: 0,
        });
        item.rx = item.rx.saturating_add(u128::from(row.rx));
        item.tx = item.tx.saturating_add(u128::from(row.tx));
        item.events = item.events.saturating_add(u128::from(row.events));
    }
    result
}
fn blend(a: Color32, b: Color32, t: f32) -> Color32 {
    let t = t.clamp(0.0, 1.0);
    let channel = |a: u8, b: u8| (f32::from(a) + (f32::from(b) - f32::from(a)) * t).round() as u8;
    Color32::from_rgb(
        channel(a.r(), b.r()),
        channel(a.g(), b.g()),
        channel(a.b(), b.b()),
    )
}
fn bytes_label(value: u128) -> String {
    const UNIT: [&str; 7] = ["B", "KB", "MB", "GB", "TB", "PB", "EB"];
    let mut amount = value as f64;
    let mut unit = 0;
    while amount >= 1000.0 && unit < UNIT.len() - 1 {
        unit += 1;
        amount /= 1000.0;
    }
    if unit == 0 {
        format!("{value} B")
    } else {
        format!("{amount:.1} {}", UNIT[unit])
    }
}
fn tooltip(country: &Country, traffic: Option<&Aggregate<'_>>) -> String {
    if let Some(t) = traffic {
        format!(
            "{} ({})\nDownload: {}\nUpload: {}\nListed traffic: {}\nMeasured traffic events: {}",
            t.name,
            code_text(country.code),
            bytes_label(t.rx),
            bytes_label(t.tx),
            bytes_label(t.total()),
            t.events
        )
    } else {
        format!(
            "{} ({})\nNo listed traffic in this interval",
            country.name,
            code_text(country.code)
        )
    }
}

#[derive(Default)]
pub(super) struct GeoMapView {
    texture: Option<TextureHandle>,
    palette: Vec<Color32>,
}
impl GeoMapView {
    fn refresh(&mut self, ui: &egui::Ui, data: &MapData, colors: Vec<Color32>) {
        if self.texture.is_some() && colors == self.palette {
            return;
        }
        let pixels = data
            .ids
            .iter()
            .zip(&data.borders)
            .map(|(&id, &border)| {
                let c = colors[id as usize];
                if border && id != 0 {
                    blend(c, OCEAN, 0.38)
                } else {
                    c
                }
            })
            .collect();
        let image = ColorImage::new([data.width, data.height], pixels);
        if let Some(texture) = &mut self.texture {
            texture.set(image, TextureOptions::LINEAR);
        } else {
            self.texture = Some(ui.ctx().load_texture(
                "traffic-country-map",
                image,
                TextureOptions::LINEAR,
            ));
        }
        self.palette = colors;
    }
    /// Draw an offline map and return the ISO code clicked by the user.
    /// Clicking the already-selected code returns it again, letting the
    /// caller implement toggle/clear behavior.
    pub(super) fn ui(
        &mut self,
        ui: &mut egui::Ui,
        rows: &[CountryTraffic<'_>],
        selected: Option<&str>,
        max_height: f32,
    ) -> Option<String> {
        let Some(data) = map_data() else {
            ui.label("Country map unavailable");
            return None;
        };
        let stats = aggregate(rows);
        let selected = selected.and_then(country_code);
        let max = stats
            .values()
            .map(|t| t.strength())
            .max()
            .unwrap_or(1)
            .max(1);
        let mut colors = vec![OCEAN, LAND];
        for country in &data.countries {
            let c = if selected == Some(country.code) {
                SELECTED
            } else if let Some(t) = stats.get(&country.code) {
                let f = ((t.strength() as f64).ln_1p() / (max as f64).ln_1p()).clamp(0., 1.) as f32;
                blend(LOW, HIGH, f)
            } else {
                LAND
            };
            colors.push(c);
        }
        self.refresh(ui, data, colors);
        let max_height = max_height.max(100.);
        let aspect = data.width as f32 / data.height as f32;
        let width = ui.available_width().min(max_height * aspect).max(1.0);
        let (rect, response) =
            ui.allocate_exact_size(Vec2::new(width, width / aspect), Sense::click());
        let painter = ui.painter_at(rect);
        if let Some(texture) = &self.texture {
            painter.image(
                texture.id(),
                rect,
                Rect::from_min_max(Pos2::ZERO, egui::pos2(1., 1.)),
                Color32::WHITE,
            );
        }
        // Islands and microstates remain selectable even when their land
        // geometry covers no raster pixel at the map's scale.
        let markers: Vec<_> = data
            .countries
            .iter()
            .filter(|c| c.pixels < SMALL_PIXELS && stats.contains_key(&c.code))
            .map(|c| (c, data.anchor(rect, c)))
            .collect();
        for &(c, point) in &markers {
            let color = if selected == Some(c.code) {
                SELECTED
            } else {
                HIGH
            };
            painter.circle_filled(point, 3.5, color);
            painter.circle_stroke(point, 4.0, Stroke::new(1.0, OCEAN));
        }
        let hovered = response.hover_pos().and_then(|point| {
            markers
                .iter()
                .filter(|(_, p)| p.distance(point) <= 6.0)
                .min_by(|(_, a), (_, b)| a.distance(point).total_cmp(&b.distance(point)))
                .map(|(c, _)| *c)
                .or_else(|| data.country_at(rect, point))
        });
        let mut clicked = None;
        if let Some(country) = hovered {
            let entry = stats.get(&country.code);
            if entry.is_some() {
                ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                if response.clicked() {
                    clicked = Some(code_text(country.code));
                }
            }
            response.on_hover_text(tooltip(country, entry));
        }
        ui.horizontal_wrapped(|ui|{
            ui.label(egui::RichText::new("Total traffic:").size(11.0));
            for (label,color) in [("No listed traffic",LAND),("Less",LOW),("More",HIGH)]{
                let (r,_)=ui.allocate_exact_size(Vec2::splat(9.),Sense::hover());
                ui.painter().rect_filled(r,1.,color);
                ui.label(egui::RichText::new(label).size(10.5));
            }
            ui.label(egui::RichText::new("Approximate IP country").size(10.5))
                .on_hover_text("Country outlines: Natural Earth. IP geolocation is approximate, not a physical location or service identity.");
        });
        let mut small: Vec<_> = stats
            .iter()
            .filter(|(code, _)| data.country(**code).is_none_or(|c| c.pixels < SMALL_PIXELS))
            .collect();
        small.sort_unstable_by_key(|(code, t)| (std::cmp::Reverse(t.total()), **code));
        if !small.is_empty() {
            ui.collapsing(
                format!("Small / unmapped countries ({})", small.len()),
                |ui| {
                    ui.horizontal_wrapped(|ui| {
                        for (code, t) in small {
                            let code = code_text(*code);
                            if ui
                                .selectable_label(
                                    selected == country_code(&code),
                                    format!("{} · {}", t.name, bytes_label(t.total())),
                                )
                                .clicked()
                            {
                                clicked = Some(code);
                            }
                        }
                    });
                },
            );
        }
        clicked
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn pinned_assets_decode_and_have_major_and_subpixel_countries() {
        let data = parse_map(MAP_BYTES).unwrap();
        assert_eq!(data.countries.len(), 247);
        for code in [
            "US", "JP", "GB", "FR", "DE", "AU", "BR", "IN", "ZA", "NZ", "TW", "HK", "MC",
        ] {
            assert!(
                data.country(country_code(code).unwrap()).is_some(),
                "{code}"
            );
        }
        assert!(data.country(country_code("MC").unwrap()).unwrap().pixels < SMALL_PIXELS);
        let h = FlagHeader::read(FLAG_BYTES).unwrap();
        assert_eq!(h.count, 257);
        for code in [
            "us", "jp", "gb", "fr", "de", "au", "br", "in", "za", "nz", "tw", "hk", "mc",
        ] {
            assert!(
                h.find(FLAG_BYTES, country_code(code).unwrap()).is_some(),
                "{code}"
            );
        }
        assert_eq!(h.image(FLAG_BYTES).unwrap().resolution(), [512, 408]);
        assert!(parse_map(b"FGM1").is_none());
        assert!(FlagHeader::read(b"FGF1").is_none());
        assert!(country_code("Local").is_none());
    }
    #[test]
    fn native_flags_share_one_texture_and_unknown_has_no_flag() {
        let ctx = egui::Context::default();
        let output = ctx.run_ui(egui::RawInput::default(), |ui| {
            assert!(flag(ui, "US").is_some());
            let id = egui::Id::unique("fluorite-offline-flag-atlas-v1");
            let first = ui
                .ctx()
                .data(|d| d.get_temp::<TextureHandle>(id))
                .unwrap()
                .id();
            assert!(flag(ui, "jp").is_some());
            let second = ui
                .ctx()
                .data(|d| d.get_temp::<TextureHandle>(id))
                .unwrap()
                .id();
            assert_eq!(first, second);
            assert!(flag(ui, "Local").is_none());
            assert!(flag(ui, "??").is_none());
        });
        output.drop_without_applying_deltas();
    }
    #[test]
    fn world_hit_testing_and_actual_click_return_exact_country() {
        let data = map_data().unwrap();
        let country = data.country(*b"US").unwrap();
        let ctx = egui::Context::default();
        let mut view = GeoMapView::default();
        let rows = [CountryTraffic {
            code: "US",
            name: "United States",
            rx: 20,
            tx: 10,
            events: 1,
        }];
        let mut run = |events| {
            let mut selected = None;
            let out = ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(1000., 600.))),
                    events,
                    ..Default::default()
                },
                |ui| {
                    selected = view.ui(ui, &rows, None, 320.);
                },
            );
            (out, selected)
        };
        let (out, _) = run(vec![]);
        let image_rect = out
            .shapes
            .iter()
            .find_map(|s| match &s.shape {
                egui::Shape::Mesh(m)
                    if m.indices.len() == 6
                        && m.vertices.len() == 4
                        && m.texture_id != egui::TextureId::default() =>
                {
                    Some(m.calc_bounds())
                }
                _ => None,
            })
            .expect("map texture painted");
        // Choose actual raster interior rather than a potentially offshore label.
        let i = data
            .ids
            .iter()
            .enumerate()
            .filter(|(_, id)| **id >= 2)
            .find(|(_, id)| data.countries[(**id - 2) as usize].code == country.code)
            .unwrap()
            .0;
        let p = egui::pos2(
            image_rect.left()
                + (i % data.width) as f32 / data.width as f32 * image_rect.width()
                + 0.3,
            image_rect.top()
                + (i / data.width) as f32 / data.height as f32 * image_rect.height()
                + 0.3,
        );
        assert_eq!(data.country_at(image_rect, p).unwrap().code, *b"US");
        out.drop_without_applying_deltas();
        let click = vec![
            egui::Event::PointerMoved(p),
            egui::Event::PointerButton {
                pos: p,
                button: egui::PointerButton::Primary,
                pressed: true,
                modifiers: egui::Modifiers::NONE,
            },
            egui::Event::PointerButton {
                pos: p,
                button: egui::PointerButton::Primary,
                pressed: false,
                modifiers: egui::Modifiers::NONE,
            },
        ];
        let (out, selected) = run(click);
        assert_eq!(selected.as_deref(), Some("US"));
        out.drop_without_applying_deltas();
    }
}
