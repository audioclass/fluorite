//! Disposable-lab profile mutation qualification. The exact rule ID must have
//! the fixture prefix, so this cannot be used to modify unrelated host rules.
use fluorite_ipc::model;
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    // This distinct operation only reads an exact rule, including non-fixture
    // rules. Every mutation remains guarded by the disposable fixture prefix.
    if args.len() == 2 && args[0] == "--read-only" {
        let rows = model::firewall_rules(model::PolicyStore::Local)?;
        let row = rows
            .iter()
            .find(|r| r.id == args[1])
            .ok_or("Exact local rule missing from inventory")?;
        if !row.editable {
            return Err("Exact local rule not marked editable".into());
        }
        let start = std::time::Instant::now();
        let r = model::review_profile_rule(&args[1])?;
        if row.profiles != r.profiles
            || row.direction != r.direction
            || !row.app.eq_ignore_ascii_case(&r.path)
        {
            return Err("Inventory and exact review disagree".into());
        }
        println!(
            "Read-only review: direction={} action={} enabled={} profiles={} elapsed_ms={}",
            r.direction,
            r.action,
            r.enabled,
            r.profiles,
            start.elapsed().as_millis()
        );
        return Ok(());
    }
    let consent_fixture = args.get(1).is_some_and(|id| [
        r"TCP Query User{11111111-2211-4311-8111-111111111111}C:\Users\LabAdmin\fluorite-consent fixture\app.exe",
        r"UDP Query User{22222222-2211-4311-8111-222222222222}C:\Users\LabAdmin\fluorite-consent fixture\app.exe",
    ].contains(&id.as_str()));
    if args.len() < 2
        || (!args[1].starts_with("fluorite-profile-lab-20261231-") && !consent_fixture)
    {
        return Err("explicit disposable fixture rule ID required".into());
    }
    let id = &args[1];
    match args[0].as_str() {
        "--review" if args.len() == 2 => {
            let r = model::review_profile_rule(id)?;
            println!(
                "state={} direction={} action={} raw={} version={}",
                r.enabled, r.direction, r.action, r.profiles, r.version
            );
        }
        "--apply" if args.len() == 5 => {
            let raw = args[3].parse::<u32>()?;
            let desired = args[4].parse::<u32>()?;
            let t = std::time::Instant::now();
            let r = model::set_rule_profiles(id, &args[2], raw, desired)?;
            println!(
                "state={} direction={} action={} raw={} version={} elapsed_ms={}",
                r.enabled,
                r.direction,
                r.action,
                r.profiles,
                r.version,
                t.elapsed().as_millis()
            );
            if (if r.profiles == 0 { 7 } else { r.profiles }) != desired {
                return Err("profile readback mismatch".into());
            }
        }
        "--delete" if args.len() == 4 => {
            model::delete_rule(id, &args[2], args[3].parse::<u32>()?)?;
            println!("Verified exact removal");
        }
        "--remove" if args.len() == 2 => {
            let r = model::review_profile_rule(id)?;
            model::delete_rule(id, &r.version, r.profiles)?;
            println!("Verified exact removal");
        }
        "--change" if args.len() == 3 => {
            let desired = args[2].parse::<u32>()?;
            let r = model::review_profile_rule(id)?;
            let t = std::time::Instant::now();
            let after = model::set_rule_profiles(id, &r.version, r.profiles, desired)?;
            if (if after.profiles == 0 {
                7
            } else {
                after.profiles
            }) != desired
                || after.enabled != r.enabled
                || after.direction != r.direction
                || after.action != r.action
                || after.path != r.path
            {
                return Err("Profile-only readback mismatch".into());
            }
            println!(
                "prior={} current={} verified_ms={}",
                r.profiles,
                after.profiles,
                t.elapsed().as_millis()
            );
        }
        _ => {
            return Err(
                "usage: --review id | --apply id token raw desired | --change id desired".into(),
            );
        }
    }
    Ok(())
}
