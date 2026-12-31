//! Read-only qualification utility. Poll the installed, authenticated collector;
//! no traffic generation, firewall action, or user network identifiers.
use fluorite_ipc::preview::{BIN_MS, MAX_BINS, ObservedTraffic, observed_traffic};
use std::{
    io,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

fn options(args: &[String]) -> Option<(u64, u64)> {
    let [seconds, period] = args else {
        return None;
    };
    let duration = seconds.parse::<u64>().ok()?;
    let period = period.parse::<u64>().ok()?;
    ((20..=45).contains(&duration) && [250, 500].contains(&period)).then_some((duration, period))
}
fn percentile(sorted: &[f64], rank: usize) -> Option<f64> {
    if sorted.is_empty() {
        return None;
    }
    let index = (rank * sorted.len()).div_ceil(100).saturating_sub(1);
    sorted.get(index).copied()
}
fn summary(name: &str, values: &mut [f64]) {
    values.sort_unstable_by(f64::total_cmp);
    let display = |p| {
        percentile(values, p)
            .map(|n| format!("{n:.2}"))
            .unwrap_or_else(|| "n/a".into())
    };
    println!(
        "{name}: count={} p50={} ms p95={} ms",
        values.len(),
        display(50),
        display(95)
    );
}
fn valid(observed: &ObservedTraffic) -> bool {
    let latest = observed.as_of_ms - observed.as_of_ms.rem_euclid(BIN_MS);
    let oldest = latest.saturating_sub((MAX_BINS as i64 - 1) * BIN_MS).max(0);
    observed.as_of_ms >= 0
        && observed
            .verified_through_ms
            .is_none_or(|v| v >= 0 && v % 1000 == 0 && v <= observed.as_of_ms)
        && observed.bins.len() <= MAX_BINS
        && observed
            .bins
            .windows(2)
            .all(|w| w[0].start_ms < w[1].start_ms)
        && observed.bins.iter().all(|b| {
            b.events > 0
                && b.start_ms % BIN_MS == 0
                && b.start_ms >= oldest
                && b.start_ms <= latest
                && observed.verified_through_ms.is_none_or(|v| b.start_ms >= v)
        })
}
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    let (seconds, period_ms) =
        options(&args).ok_or("Usage: preview_probe <20..45 seconds> <250|500 milliseconds>")?;
    let period = Duration::from_millis(period_ms);
    let began = Instant::now();
    let deadline = began + Duration::from_secs(seconds);
    let mut next = began;
    let mut query_ms = Vec::new();
    let mut success_ms = Vec::new();
    let mut asof_intervals = Vec::new();
    let mut observed_change_intervals = Vec::new();
    let mut newest_bin_age = Vec::new();
    let mut snapshot_age = Vec::new();
    let mut previous: Option<ObservedTraffic> = None;
    let mut last_data_change: Option<Instant> = None;
    let mut accepted = 0;
    let mut empty = 0;
    let mut unavailable = 0;
    let mut malformed = 0;
    let mut skipped = 0;
    let mut publish_changes = 0;
    let mut data_changes = 0;
    let mut equal_publications = 0;
    let mut non_monotone_publications = 0;
    let mut with_verified_cutoff = 0;
    let mut checked_bins = 0;
    let mut overlap_violations = 0;
    let mut guard_failures = 0;
    let mut clock_skews = 0;
    while Instant::now() < deadline {
        std::thread::sleep(next.saturating_duration_since(Instant::now()));
        if Instant::now() >= deadline {
            break;
        }
        let t = Instant::now();
        let result = observed_traffic();
        let done = Instant::now();
        let elapsed = done.duration_since(t).as_secs_f64() * 1000.0;
        query_ms.push(elapsed);
        match result {
            Ok(observed) => {
                accepted += 1;
                success_ms.push(elapsed);
                empty += usize::from(observed.bins.is_empty());
                with_verified_cutoff += usize::from(observed.verified_through_ms.is_some());
                checked_bins += observed.bins.len();
                overlap_violations += observed
                    .bins
                    .iter()
                    .filter(|b| observed.verified_through_ms.is_some_and(|v| b.start_ms < v))
                    .count();
                if !valid(&observed) {
                    guard_failures += 1;
                }
                if let Ok(wall) = SystemTime::now().duration_since(UNIX_EPOCH)
                    && let Ok(wall_ms) = i64::try_from(wall.as_millis())
                {
                    if wall_ms >= observed.as_of_ms {
                        snapshot_age.push((wall_ms - observed.as_of_ms) as f64);
                    } else {
                        clock_skews += 1;
                    }
                    if let Some(bin) = observed.bins.last() {
                        if wall_ms >= bin.start_ms {
                            newest_bin_age.push((wall_ms - bin.start_ms) as f64);
                        } else {
                            clock_skews += 1;
                        }
                    }
                }
                if let Some(prev) = &previous {
                    match observed.as_of_ms.cmp(&prev.as_of_ms) {
                        std::cmp::Ordering::Greater => {
                            publish_changes += 1;
                            asof_intervals.push((observed.as_of_ms - prev.as_of_ms) as f64);
                        }
                        std::cmp::Ordering::Equal => equal_publications += 1,
                        std::cmp::Ordering::Less => non_monotone_publications += 1,
                    }
                    if observed.bins != prev.bins {
                        data_changes += 1;
                        if let Some(at) = last_data_change {
                            observed_change_intervals
                                .push(done.duration_since(at).as_secs_f64() * 1000.0);
                        }
                        last_data_change = Some(done);
                    }
                } else {
                    last_data_change = Some(done);
                }
                previous = Some(observed);
            }
            Err(e) => {
                unavailable += 1;
                if e.kind() == io::ErrorKind::InvalidData {
                    malformed += 1;
                }
                // Don't infer any rate or time-series delta across a gap.
                previous = None;
                last_data_change = None;
            }
        }
        next += period;
        while next <= done && next < deadline {
            next += period;
            skipped += 1;
        }
    }
    println!(
        "duration_target_s={seconds} interval_ms={period_ms} actual_elapsed_s={:.3} queries={} accepted={accepted} nonempty={} empty={empty} unavailable={unavailable} malformed={malformed} missed_poll_slots={skipped}",
        began.elapsed().as_secs_f64(),
        query_ms.len(),
        accepted - empty
    );
    println!(
        "confirmed_cutoff_replies={with_verified_cutoff} sparse_bins_checked={checked_bins} overlap_violations={overlap_violations} guard_failures={guard_failures} clock_skews={clock_skews}"
    );
    println!(
        "publication_changes={publish_changes} repeated_publications={equal_publications} nonmonotonic_publications={non_monotone_publications} bin_set_changes={data_changes}"
    );
    summary("All query latency", &mut query_ms);
    summary("Accepted query latency", &mut success_ms);
    summary(
        "Publication timestamp advance between changed replies",
        &mut asof_intervals,
    );
    summary(
        "Elapsed time between changed bin sets (includes expiry/clipping)",
        &mut observed_change_intervals,
    );
    summary("Snapshot copy age at query completion", &mut snapshot_age);
    summary(
        "Newest delivered bin start age at query completion (nonempty only)",
        &mut newest_bin_age,
    );
    // There is no coverage or exact throughput claim for these sparse observations.
    if accepted == 0 || malformed != 0 || overlap_violations != 0 || guard_failures != 0 {
        return Err("No valid observations or reply validation failed".into());
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bounded_parameters_and_nearest_rank() {
        assert_eq!(options(&["20".into(), "250".into()]), Some((20, 250)));
        assert_eq!(options(&["45".into(), "500".into()]), Some((45, 500)));
        assert!(options(&["19".into(), "500".into()]).is_none());
        assert!(options(&["46".into(), "500".into()]).is_none());
        assert!(options(&["20".into(), "1".into()]).is_none());
        assert_eq!(percentile(&[], 50), None);
        assert_eq!(percentile(&[1., 2., 3., 4.], 50), Some(2.));
        assert_eq!(percentile(&[1., 2., 3., 4.], 95), Some(4.));
    }
}
