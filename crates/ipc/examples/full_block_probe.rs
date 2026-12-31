use fluorite_ipc::model::{PolicyStore, firewall_rules, full_block_proofs};
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    if args.len() != 2 {
        return Err("usage: full_block_probe <exact exe path> <expected mask: 0..3>".into());
    }
    let expected = args[1].parse::<u8>()?;
    if expected > 3 {
        return Err("invalid mask".into());
    }
    let candidates = firewall_rules(PolicyStore::Effective)?
        .into_iter()
        .filter(|r| {
            r.app.eq_ignore_ascii_case(&args[0])
                && r.enabled == 1
                && r.action == 4
                && matches!(r.direction, 1 | 2)
        })
        .collect::<Vec<_>>();
    let mut mask = 0u8;
    let mut matched = 0;
    for batch in candidates.chunks(4) {
        let proof = full_block_proofs(batch)?;
        for (r, verified) in batch.iter().zip(proof) {
            if verified {
                mask |= 1 << (r.direction - 1);
                matched += 1;
            }
        }
    }
    println!(
        "Read-only: {} enabled app block candidates, {matched} verified full; mask {mask}, expected {expected}.",
        candidates.len()
    );
    if mask != expected {
        return Err("block proof differs from expectation".into());
    }
    Ok(())
}
