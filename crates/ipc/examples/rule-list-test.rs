use fluorite_ipc::model::{self, PolicyStore};
fn main() -> std::io::Result<()> {
    if std::env::args().any(|a| a == "--fixture-toggle") {
        return fixture_toggle();
    }
    for store in [PolicyStore::Local, PolicyStore::Effective] {
        let rows = model::firewall_rules(store)?;
        let count = rows.len();
        let eligible = rows.iter().filter(|r| r.editable).count();
        let app_scoped = rows
            .iter()
            .filter(|r| !r.app.is_empty() && r.app != "Any")
            .count();
        if store == PolicyStore::Effective && eligible != 0 {
            return Err(std::io::Error::other("Effective rules should be read-only"));
        }
        println!(
            "{store:?}: {count} stable IDs, {eligible} editable local rows, {app_scoped} application scopes"
        );
    }
    Ok(())
}

fn fixture_toggle() -> std::io::Result<()> {
    if !std::env::var("COMPUTERNAME")
        .unwrap_or_default()
        .eq_ignore_ascii_case("Windows11-Lab")
    {
        return Err(std::io::Error::other("Lab-only fixture"));
    }
    let a = "fluorite-lab-editor-A";
    let b = "fluorite-lab-editor-B";
    let rows = model::firewall_rules(PolicyStore::Local)?;
    let find = |id: &str| {
        rows.iter()
            .find(|r| r.id == id)
            .ok_or_else(|| std::io::Error::other("Missing fixture"))
    };
    let (ra, rb) = (find(a)?, find(b)?);
    if ra.name != rb.name
        || ra.app == rb.app
        || !ra.editable
        || !rb.editable
        || ra.enabled != 1
        || rb.enabled != 1
        || ra.name != "fluorite lab identical label"
    {
        return Err(std::io::Error::other("Unexpected fixture identity"));
    }
    let ar = model::review_rule(a)?;
    let br = model::review_rule(b)?;
    let after = model::set_rule(a, &ar.version, false)?;
    let verified = (|| {
        if after.enabled != 2
            || model::review_rule(b)?.version != br.version
            || model::set_rule(a, &ar.version, true).is_ok()
        {
            return Err(std::io::Error::other("Scope/sibling/stale failure"));
        }
        Ok(())
    })();
    let restored = model::set_rule(a, &after.version, true)?;
    if restored.enabled != 1 || restored.version != ar.version {
        return Err(std::io::Error::other("Restore mismatch"));
    }
    verified?;
    println!(
        "Typed UI rule list/review/disable/stale/re-enable passed; duplicate sibling unchanged."
    );
    Ok(())
}
