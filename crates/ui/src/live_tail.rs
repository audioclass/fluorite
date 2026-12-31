//! Fast provisional observations separate from verified history. This view
//! consumes only retained sparse, aggregate ETW observations from the collector.
use super::*;
use fluorite_ipc::preview::{BIN_MS, MAX_BINS, ObservedBin, ObservedTraffic};

fn window(p: &ObservedTraffic, graph_end: i64) -> (i64, i64) {
    let latest = p.as_of_ms - p.as_of_ms.rem_euclid(BIN_MS);
    let oldest = latest.saturating_sub((MAX_BINS as i64 - 1) * BIN_MS).max(0);
    let start = oldest
        .max(graph_end.saturating_mul(1000))
        .max(p.verified_through_ms.unwrap_or(0));
    (start, latest.saturating_add(BIN_MS))
}
fn bins(p: &ObservedTraffic, start: i64, end: i64) -> impl Iterator<Item = &ObservedBin> {
    p.bins
        .iter()
        .filter(move |b| b.start_ms >= start && b.start_ms < end)
}
fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}
fn observed_rate(bytes: u64) -> String {
    // Even current partial bins are normalized over the full bin, therefore
    // the display never interprets a partial observation as a complete rate.
    let per_sec = (u128::from(bytes) * 1000) / BIN_MS as u128;
    let value = u64::try_from(per_sec).map_or_else(|_| format!("{per_sec} B"), size);
    format!("{value}/s")
}
/// Returns the latest observation after the verified watermark, only while
/// the aggregate observation snapshot is fresh. These are provisional rates,
/// never added to graph totals and never inferred from absent observations.
pub fn compact_rates(
    p: Option<&ObservedTraffic>,
    graph_end: i64,
    demo: bool,
) -> Option<(String, String)> {
    let p = p?;
    if !demo && now_ms().saturating_sub(p.as_of_ms).max(0) > 2000 {
        return None;
    }
    let (start, end) = window(p, graph_end);
    let last = bins(p, start, end).last()?;
    Some((observed_rate(last.rx), observed_rate(last.tx)))
}
pub fn ui(ui: &mut egui::Ui, p: Option<&ObservedTraffic>, graph_end: i64, demo: bool) {
    panel().show(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.label(text("Live observations").size(17.0).strong());
            ui.label(RichText::new("PROVISIONAL · 250 ms bins").color(AMBER).size(11.0).strong());
        });
        ui.label(muted("Delivered event bytes only, not complete samples or measured link utilization. Not added to verified history.").size(11.0));
        let Some(p) = p else {
            ui.label(muted("Fast observations unavailable on this collector. Verified history is unaffected."));
            return;
        };
        let since_copy = now_ms().saturating_sub(p.as_of_ms).max(0);
        if !demo && since_copy > 2000 {
            ui.label(RichText::new(format!("Observation snapshot stale ({:.1}s ago); waiting for fresh events.",since_copy as f64 / 1000.0)).color(AMBER).size(12.0));
            return;
        }
        let (start,end)=window(p,graph_end);
        let Some(last) = bins(p,start,end).last() else {
            ui.label(muted("No delivered events yet beyond the verified watermark. Missing observations are not zero."));
            return;
        };
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new(format!("↓ {} observed",observed_rate(last.rx))).color(MINT).strong());
            ui.label(RichText::new(format!("↑ {} observed",observed_rate(last.tx))).color(LILAC).strong());
            ui.label(muted(if demo {"Illustrative sample".into()} else {
                format!("Latest observed bin {:.2}s ago · snapshot {:.2}s ago",
                    now_ms().saturating_sub(last.start_ms).max(0) as f64 / 1000.0,
                    since_copy as f64 / 1000.0)
            }).size(11.0));
        });
        ui.label(muted("Observed bytes normalized to a full 250 ms bin (may increase as ETW buffers arrive); blank = no observation.").size(11.0));
        let width=ui.available_width();
        if width<=0.0 || end<=start {return;}
        let (rect,response)=ui.allocate_exact_size(Vec2::new(width,58.0),egui::Sense::hover());
        let painter=ui.painter_at(rect);
        painter.rect_filled(rect,5.0,ELEVATED);
        let slots=(end-start)/BIN_MS;
        let step=rect.width()/slots.max(1) as f32;
        let max=bins(p,start,end).map(|b| b.tx.max(b.rx)).max().unwrap_or(1).max(1) as f64;
        for b in bins(p,start,end) {
            let x=rect.left()+((b.start_ms-start)/BIN_MS) as f32*step;
            let slot=egui::Rect::from_min_max(egui::pos2(x,rect.top()),egui::pos2(x+step,rect.bottom()));
            // An observed zero-byte event bin is marked rather than conflated
            // with an absent bin. Adjacent bars are independent, not interpolated.
            painter.line_segment([egui::pos2(slot.left()+1.0,rect.bottom()-2.0),egui::pos2(slot.right()-1.0,rect.bottom()-2.0)],Stroke::new(1.0,MUTED));
            for (direction,val,color) in [(0,b.rx,MINT),(1,b.tx,LILAC)] {
                if val==0 {continue;}
                let left=slot.left()+direction as f32*(step/2.0)+1.0;
                let right=(slot.left()+(direction+1) as f32*(step/2.0)-1.0).max(left);
                let height=(val as f64/max*(rect.height()-5.0) as f64).max(1.0) as f32;
                painter.rect_filled(egui::Rect::from_min_max(egui::pos2(left,rect.bottom()-3.0-height),egui::pos2(right,rect.bottom()-3.0)),1.0,color.gamma_multiply(0.8));
            }
        }
        if let Some(pos)=response.hover_pos() {
            let i=((pos.x-rect.left())/step).floor() as i64;
            let t=start+i*BIN_MS;
            let label=bins(p,start,end).find(|b|b.start_ms==t).map_or_else(||"No delivered observation for this bin".into(),|b| {
                format!("Provisional: {} received · {} sent · {} ETW events",size(b.rx),size(b.tx),b.events)
            });
            response.on_hover_text(label);
        }
    });
}
pub fn demo(graph_end: i64) -> ObservedTraffic {
    let start = graph_end.saturating_mul(1000);
    let bins = (0..11)
        .filter(|i| i % 4 != 1)
        .map(|i| ObservedBin {
            start_ms: start + i * BIN_MS,
            tx: (10000 + i * 800) as u64,
            rx: (100000 + (i % 5) * 87000) as u64,
            events: (10 + i) as u64,
        })
        .collect();
    ObservedTraffic {
        as_of_ms: start + 2600,
        verified_through_ms: Some(start),
        bins,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn provisional_tail_excludes_verified_bins_and_preserves_sparse_gap() {
        let p = ObservedTraffic {
            as_of_ms: 12000,
            verified_through_ms: Some(10000),
            bins: vec![
                ObservedBin {
                    start_ms: 10000,
                    rx: 7,
                    tx: 0,
                    events: 1,
                },
                ObservedBin {
                    start_ms: 11000,
                    rx: 9,
                    tx: 5,
                    events: 1,
                },
                ObservedBin {
                    start_ms: 12000,
                    rx: 3,
                    tx: 0,
                    events: 1,
                },
            ],
        };
        let (start, end) = window(&p, 11);
        assert_eq!((start, end), (11000, 12250));
        let got: Vec<_> = bins(&p, start, end).map(|b| b.start_ms).collect();
        assert_eq!(got, [11000, 12000]);
        let (start, end) = window(&p, 9);
        assert_eq!(start, 10000);
        assert_eq!(bins(&p, start, end).count(), 3);
        assert_eq!(
            compact_rates(Some(&p), 11, true),
            Some(("12 B/s".into(), "0 B/s".into()))
        );
        assert_eq!(compact_rates(Some(&p), 12_001, true), None);
        assert_eq!(compact_rates(None, 11, true), None);
        let ctx = egui::Context::default();
        let output = ctx.run_ui(egui::RawInput::default(), |ui| {
            super::ui(ui, Some(&p), 11, true)
        });
        assert!(!output.shapes.is_empty());
        output.drop_without_applying_deltas();
    }
}
