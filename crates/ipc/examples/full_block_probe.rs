use fluorite_ipc::model::{
    FullBlockProof, PolicyStore, bulk_full_block_results, firewall_rules, full_block_proofs,
    full_block_results,
};
use std::time::Instant;
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1).collect::<Vec<_>>();
    let bulk = args.first().is_some_and(|s| s == "--bulk");
    let tri_state = bulk || args.first().is_some_and(|s| s == "--tri-state");
    if tri_state {
        args.remove(0);
    }
    if args.len() != 2 {
        return Err(
            "usage: full_block_probe [--tri-state|--bulk] <exact exe path> <expected mask: 0..3>"
                .into(),
        );
    }
    let expected = args[1].parse::<u8>()?;
    if expected > 3 {
        return Err("invalid mask".into());
    }
    let start = Instant::now();
    let candidates = firewall_rules(PolicyStore::Effective)?
        .into_iter()
        .filter(|r| {
            r.app.eq_ignore_ascii_case(&args[0])
                && r.enabled == 1
                && r.action == 4
                && matches!(r.direction, 1 | 2)
        })
        .collect::<Vec<_>>();
    let inventory_ms = start.elapsed().as_millis();
    let start = Instant::now();
    if bulk {
        let snapshot = bulk_full_block_results()?;
        let mut counts = [0u32; 3];
        let mut matched = 0usize;
        let mut mask = 0u8;
        for row in &candidates {
            let result = snapshot.iter().find(|s| {
                s.id == row.id
                    && s.source == row.source
                    && s.source_type == row.source_type
                    && s.app.eq_ignore_ascii_case(&row.app)
                    && s.direction == row.direction
                    && s.profiles == row.profiles
            });
            let proof = result
                .map(|r| r.proof)
                .unwrap_or(FullBlockProof::Indeterminate);
            match proof {
                FullBlockProof::NotFull => counts[0] += 1,
                FullBlockProof::Proven => {
                    counts[1] += 1;
                    mask |= 1 << (row.direction - 1);
                }
                FullBlockProof::Indeterminate => counts[2] += 1,
            }
            matched += usize::from(result.is_some());
        }
        println!(
            "Read-only bulk: snapshot {} candidates, target {} matched {matched}, not-full {} proven {} indeterminate {}, mask {mask} expected {expected}; inventory {inventory_ms}ms, bulk {}ms.",
            snapshot.len(),
            candidates.len(),
            counts[0],
            counts[1],
            counts[2],
            start.elapsed().as_millis()
        );
        if counts[2] != 0 || mask != expected {
            return Err("Bulk proof differs or indeterminate".into());
        }
        return Ok(());
    }
    let mut mask = 0u8;
    let mut matched = 0;
    let mut not_full = 0;
    let mut indeterminate = 0;
    for batch in candidates.chunks(2) {
        let proof = if tri_state {
            full_block_results(batch)?
        } else {
            full_block_proofs(batch)?
                .into_iter()
                .map(|b| {
                    if b {
                        FullBlockProof::Proven
                    } else {
                        FullBlockProof::Indeterminate
                    }
                })
                .collect()
        };
        for (r, proof) in batch.iter().zip(proof) {
            if proof == FullBlockProof::NotFull {
                not_full += 1;
            }
            if proof == FullBlockProof::Indeterminate {
                indeterminate += 1;
            }
            if proof == FullBlockProof::Proven {
                mask |= 1 << (r.direction - 1);
                matched += 1;
            }
        }
    }
    println!(
        "Read-only: {} enabled app block candidates, {matched} verified full, {not_full} not full, {indeterminate} indeterminate; mask {mask}, expected {expected}; inventory {inventory_ms}ms, proofs {}ms.",
        candidates.len(),
        start.elapsed().as_millis()
    );
    if tri_state && indeterminate != 0 {
        return Err(
            "indeterminate proof; repeat qualification rather than infer a negative result".into(),
        );
    }
    if mask != expected {
        return Err("block proof differs from expectation".into());
    }
    Ok(())
}
