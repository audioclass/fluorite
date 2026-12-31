//! Read-only aggregate country qualification, no individual endpoint details.
use fluorite_ipc::model::{self, AppSelector, CountryId, TrafficScope};
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    let (_, end) = model::live_state()?;
    let end = end.ok_or("No finalized data")?;
    let (start, end) = match args.as_slice() {
        [] => (end.saturating_sub(300), end),
        [a, b] => (a.parse()?, b.parse()?),
        _ => return Err("usage: country_history_probe [start end]".into()),
    };
    for scope in [TrafficScope::All, TrafficScope::Network] {
        let country = model::countries_scoped(start, end, 1, &AppSelector::All, scope)?;
        let graph = model::graph_scoped(start, end, 1, &AppSelector::All, scope)?;
        let total = graph.points.iter().fold([0u64; 3], |mut s, p| {
            for (total, n) in s.iter_mut().zip([p.tx, p.rx, p.events]) {
                *total += n;
            }
            s
        });
        let summed = std::array::from_fn(|i| country.total[i] + country.unclassified[i]);
        let loopback = country
            .rows
            .iter()
            .find(|r| r.country == CountryId::Loopback)
            .map(|r| r.traffic)
            .unwrap_or([0; 3]);
        println!(
            "Range {start} {end}, scope={scope:?}, classified_seconds={}, confirmed={}, country_rows={}, total={:?}, unclassified={:?}, loopback={loopback:?}, exact={}",
            country.observed,
            country.complete,
            country.rows.len(),
            country.total,
            country.unclassified,
            total == summed
        );
        if total != summed {
            return Err("Country totals do not conserve graph".into());
        }
    }
    Ok(())
}
