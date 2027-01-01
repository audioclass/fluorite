//! Same-schema development upgrade. Preserve installation identity, trace grant,
//! configured operator, existing firewall rules and history; stage exact binaries
//! in the administrator-only installation metadata folder before stopping services.
use super::*;
use std::{io::Write, os::windows::fs::OpenOptionsExt};
use windows_sys::Win32::Storage::FileSystem::{
    MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW,
};
const STAGE: &str = "upgrade";
const ALLOWED: [&str; 13] = [
    "lock",
    "old.txt",
    "new.txt",
    "old-collector.exe",
    "old-ui.exe",
    "old-tray.exe",
    "old-firewall.exe",
    "new-collector.exe",
    "new-ui.exe",
    "new-tray.exe",
    "metadata.next",
    "ready",
    "committed",
];
const NAMES: [&str; 3] = ["collector.exe", "ui.exe", "tray.exe"];
const KEYS: [&str; 5] = [
    "operator",
    "trace",
    "installation",
    "collector_sid",
    "broker_sid",
];
fn serialize(record: &BTreeMap<String, String>) -> String {
    record.iter().map(|(k, v)| format!("{k}={v}\n")).collect()
}
fn write_new(p: &Path, contents: &str) -> Result<()> {
    no_reparse(p)?;
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(p)?;
    f.write_all(contents.as_bytes())?;
    f.sync_all()
}
fn verify_record(r: &BTreeMap<String, String>) -> Result<()> {
    if r.len() != 8 {
        return Err(err("Unexpected installation record"));
    }
    for k in KEYS {
        val(r, k)?;
    }
    for n in FILES {
        val(r, n)?;
    }
    user_sid(val(r, "operator")?)?;
    guid_parse(val(r, "trace")?)?;
    guid_parse(val(r, "installation")?)?;
    Ok(())
}
fn read_record(p: &Path) -> Result<BTreeMap<String, String>> {
    let r = fields(&bounded_text(p)?)?;
    verify_record(&r)?;
    Ok(r)
}
fn same_identity(a: &BTreeMap<String, String>, b: &BTreeMap<String, String>) -> Result<()> {
    for k in KEYS {
        if val(a, k)? != val(b, k)? {
            return Err(err("Installation identity changed"));
        }
    }
    Ok(())
}
fn validate_installed(p: &Paths, r: &BTreeMap<String, String>) -> Result<(Sc, Sc)> {
    for d in p.dirs() {
        no_reparse(d)?;
        if !d.is_dir() {
            return Err(err("Incomplete installation"));
        }
    }
    if service_sid(COLLECTOR)? != val(r, "collector_sid")?
        || service_sid(BROKER)? != val(r, "broker_sid")?
    {
        return Err(err("Service SID changed"));
    }
    let op = user_sid(val(r, "operator")?)?;
    let trace = guid_parse(val(r, "trace")?)?;
    let id = guid_parse(val(r, "installation")?)?;
    let m = manager()?;
    let c = open_service(&m, COLLECTOR, SERVICE_ALL_ACCESS)?;
    let f = open_service(&m, BROKER, SERVICE_ALL_ACCESS)?;
    verify_service(
        &c,
        &command(&p.exe(), "service-manifest", &op, &trace),
        "NT AUTHORITY\\LocalService",
    )?;
    verify_service(
        &f,
        &command(&p.fw(), "firewall-service", &op, &id),
        "LocalSystem",
    )?;
    verify_trace(&trace, val(r, "collector_sid")?)?;
    exact_contents(&p.collector, &FILES)?;
    exact_contents(&p.broker, &["fluorite-firewall.exe"])?;
    exact_history_contents(&p.data)?;
    Ok((c, f))
}
fn verify_binaries(p: &Paths, r: &BTreeMap<String, String>) -> Result<()> {
    for name in FILES {
        exact_hash(&p.collector.join(name), val(r, name)?)?;
    }
    exact_hash(&p.fw(), val(r, FILES[0])?)
}
fn auto_ready(s: &Sc, allow_stopped: bool) -> Result<()> {
    let mut n = 0;
    unsafe {
        QueryServiceConfigW(s.0, ptr::null_mut(), 0, &mut n);
    }
    if !(64..=65536).contains(&n) {
        return Err(err("Invalid service configuration"));
    }
    let mut buf = vec![0usize; (n as usize).div_ceil(size_of::<usize>())];
    let q = buf.as_mut_ptr().cast::<QUERY_SERVICE_CONFIGW>();
    ok(unsafe { QueryServiceConfigW(s.0, q, n, &mut n) })?;
    let current = state(s)?;
    if !upgrade_service_ready(unsafe { (*q).dwStartType }, current, allow_stopped) {
        return Err(err(
            "Upgrade requires validated automatic services; only the collector may be stopped",
        ));
    }
    Ok(())
}
fn lock(stage: &Path) -> Result<fs::File> {
    let l = stage.join("lock");
    no_reparse(&l)?;
    fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .share_mode(0)
        .open(&l)
}
fn staged_copy(src: &Path, dst: &Path, h: &str) -> Result<()> {
    copy(src, dst, h, META_SDDL)?;
    fs::OpenOptions::new().write(true).open(dst)?.sync_all()
}
fn replace_file(src: &Path, dst: &Path, h: &str, sddl: &str) -> Result<()> {
    exact_hash(src, h)?;
    no_reparse(dst)?;
    fs::copy(src, dst)?;
    acl(dst, sddl)?;
    fs::OpenOptions::new().write(true).open(dst)?.sync_all()?;
    exact_hash(dst, h)
}
fn save_record(p: &Paths, stage: &Path, r: &BTreeMap<String, String>) -> Result<()> {
    let tmp = stage.join("metadata.next");
    no_reparse(&tmp)?;
    if tmp.exists() {
        fs::remove_file(&tmp)?;
    }
    write_new(&tmp, &serialize(r))?;
    let final_path = p.meta.join("install.txt");
    no_reparse(&final_path)?;
    ok(unsafe {
        MoveFileExW(
            wide(&tmp).as_ptr(),
            wide(&final_path).as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    })
}
fn stop_after_pending(s: &Sc) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        match state(s)? {
            SERVICE_STOPPED => return Ok(()),
            SERVICE_STOP_PENDING => return wait_state(s, SERVICE_STOPPED),
            SERVICE_START_PENDING => {
                if Instant::now() > deadline {
                    return Err(err("Service startup did not settle"));
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            _ => return stop(s),
        }
    }
}
fn stop_for_replacement(p: &Paths, c: &Sc, f: &Sc) -> Result<()> {
    ensure_no_frontend()?;
    // Demand start prevents an interrupted update from starting mixed binaries
    // on reboot; persistent firewall decisions continue to be enforced by Windows.
    demand(c)?;
    demand(f)?;
    stop_after_pending(f)?;
    stop_after_pending(c)?;
    if p.data.join("trace-owner.bin").exists() {
        return Err(err("Collector trace lease not retired"));
    }
    ensure_empty_scratch(&p.data)?;
    ensure_no_frontend()
}
fn start_after_replacement(c: &Sc, f: &Sc) -> Result<()> {
    start(c)?;
    start(f)?;
    std::thread::sleep(Duration::from_secs(2));
    if state(c)? != SERVICE_RUNNING || state(f)? != SERVICE_RUNNING {
        return Err(err("Replacement service stopped during startup"));
    }
    auto(c)?;
    auto(f)?;
    Ok(())
}
fn old_paths(stage: &Path, r: &BTreeMap<String, String>) -> Result<()> {
    for (name, short) in FILES.into_iter().zip(NAMES) {
        exact_hash(&stage.join(format!("old-{short}")), val(r, name)?)?;
    }
    exact_hash(&stage.join("old-firewall.exe"), val(r, FILES[0])?)
}
fn replace(p: &Paths, stage: &Path, r: &BTreeMap<String, String>, old: bool) -> Result<()> {
    let prefix = if old { "old" } else { "new" };
    let cs = val(r, "collector_sid")?;
    let bs = val(r, "broker_sid")?;
    let op = val(r, "operator")?;
    for (name, short) in FILES.into_iter().zip(NAMES) {
        replace_file(
            &stage.join(format!("{prefix}-{short}")),
            &p.collector.join(name),
            val(r, name)?,
            &code_sddl(cs, op, false),
        )?;
    }
    let file = if old {
        "old-firewall.exe"
    } else {
        "new-collector.exe"
    };
    replace_file(
        &stage.join(file),
        &p.fw(),
        val(r, FILES[0])?,
        &code_sddl(bs, op, false),
    )?;
    save_record(p, stage, r)?;
    verify_binaries(p, r)
}
fn rollback(p: &Paths, stage: &Path, old: &BTreeMap<String, String>, c: &Sc, f: &Sc) -> Result<()> {
    old_paths(stage, old)?;
    stop_for_replacement(p, c, f)?;
    replace(p, stage, old, true)?;
    start_after_replacement(c, f)
}
fn cleanup(stage: &Path, held: fs::File) -> Result<()> {
    exact_contents(stage, &ALLOWED)?;
    // Hold the exclusive lock until all recovery files are gone. Ready and
    // committed are last, so interrupted cleanup stays distinguishable.
    for n in ALLOWED.into_iter().filter(|n| *n != "lock") {
        let p = stage.join(n);
        if p.exists() {
            no_reparse(&p)?;
            fs::remove_file(p)?;
        }
    }
    drop(held);
    fs::remove_file(stage.join("lock"))?;
    fs::remove_dir(stage)
}
pub(super) fn run(dir: &Path, p: &Paths, validate: bool) -> Result<()> {
    ensure_no_frontend()?;
    let stage = p.meta.join(STAGE);
    no_reparse(&stage)?;
    if stage.exists() {
        return Err(err("An upgrade is pending. Run recover-upgrade first."));
    }
    let hashes = package(dir)?;
    let old = read_record(&p.meta.join("install.txt"))?;
    let (c, f) = validate_installed(p, &old)?;
    let gate_install = fluorite_gate::Installation::parse(val(&old, "installation")?)?;
    let gate_before = fluorite_gate::snapshot(&gate_install)?;
    if gate_before.active() {
        // Older development packages do not know how to manage this gate.
        // Never upgrade an active mode with a package that does not declare
        // the exact supported desktop policy format.
        let capability = dir.join("ask-capability.txt");
        no_reparse(&capability)?;
        if bounded_text(&capability)?.trim() != "desktop-v1" {
            return Err(err(
                "Active Ask to Connect requires a desktop-v1 capable upgrade package; disable Ask safely first",
            ));
        }
    }
    exact_contents(&p.meta, &["install.txt"])?;
    verify_binaries(p, &old)?;
    auto_ready(&c, true)?;
    auto_ready(&f, false)?;
    if state(&c)? == SERVICE_STOPPED && p.data.join("trace-owner.bin").exists() {
        return Err(err(
            "Stopped collector has a trace lease; recover it before upgrading",
        ));
    }
    if validate {
        println!("Package and installed identities verified. History and rules will be retained.");
        return Ok(());
    }
    let mut new = old.clone();
    for name in FILES {
        new.insert(name.into(), val(&hashes, name)?.to_owned());
    }
    mkdir(&stage, META_SDDL)?;
    let held = lock(&stage)?;
    let prepared = (|| {
        write_new(&stage.join("old.txt"), &serialize(&old))?;
        write_new(&stage.join("new.txt"), &serialize(&new))?;
        for (name, short) in FILES.into_iter().zip(NAMES) {
            staged_copy(
                &p.collector.join(name),
                &stage.join(format!("old-{short}")),
                val(&old, name)?,
            )?;
            staged_copy(
                &dir.join(name),
                &stage.join(format!("new-{short}")),
                val(&new, name)?,
            )?;
        }
        staged_copy(
            &p.fw(),
            &stage.join("old-firewall.exe"),
            val(&old, FILES[0])?,
        )?;
        old_paths(&stage, &old)?;
        write_new(&stage.join("ready"), "ready\n")
    })();
    if let Err(e) = prepared {
        cleanup(&stage, held)?;
        return Err(e);
    }
    let result = (|| {
        stop_for_replacement(p, &c, &f)?;
        prepare_sqlite_scratch(&p.data, val(&old, "collector_sid")?)?;
        replace(p, &stage, &new, false)?;
        start_after_replacement(&c, &f)?;
        let gate_after = fluorite_gate::snapshot(&gate_install)?;
        if gate_before.active() != gate_after.active()
            || gate_before.allowed() != gate_after.allowed()
        {
            return Err(err("Ask to Connect policy changed during upgrade"));
        }
        write_new(&stage.join("committed"), "committed\n")
    })();
    match result {
        Ok(()) => {
            cleanup(&stage, held)?;
            println!(
                "Upgraded. Existing history, rules, installation identity, operator and ETW grant preserved."
            );
            Ok(())
        }
        Err(e) => {
            match rollback(p, &stage, &old, &c, &f) {
                Ok(()) => {
                    write_new(&stage.join("committed"), "rolled back\n")?;
                    cleanup(&stage, held)?;
                    eprintln!("Upgrade failed; previous binaries restored and services restarted.")
                }
                Err(recovery) => eprintln!(
                    "Upgrade failed; protected recovery files retained: {recovery}. Close frontend and run recover-upgrade."
                ),
            }
            Err(e)
        }
    }
}
pub(super) fn recover(p: &Paths) -> Result<()> {
    ensure_no_frontend()?;
    let stage = p.meta.join(STAGE);
    no_reparse(&stage)?;
    if !stage.is_dir() {
        return Err(err("No pending upgrade"));
    }
    exact_contents(&stage, &ALLOWED)?;
    let held = lock(&stage)?;
    let current = read_record(&p.meta.join("install.txt"))?;
    let (c, f) = validate_installed(p, &current)?;
    if stage.join("committed").exists() || !stage.join("ready").exists() {
        // Either the new installation committed or staging never reached any
        // service mutation. Only clean protected scratch after exact readback.
        verify_binaries(p, &current)?;
        auto_ready(&c, !stage.join("committed").exists())?;
        auto_ready(&f, false)?;
        cleanup(&stage, held)?;
        println!("Verified current installation; cleaned exact upgrade scratch.");
        return Ok(());
    }
    let old = read_record(&stage.join("old.txt"))?;
    let next = read_record(&stage.join("new.txt"))?;
    same_identity(&current, &old)?;
    same_identity(&old, &next)?;
    if current != old && current != next {
        return Err(err(
            "Installation record does not match either staged version",
        ));
    }
    rollback(p, &stage, &old, &c, &f)?;
    write_new(&stage.join("committed"), "rolled back\n")?;
    cleanup(&stage, held)?;
    println!("Recovered previous installed version; history and rules preserved.");
    Ok(())
}
/// Local administrator recovery path if the broker or notification UI is
/// unavailable. Verify the installation and native scope before removing
/// its gate alone; do not touch Windows Firewall rules, service state, or
/// history. The broker will re-read actual native state on its next poll.
pub(super) fn recover_ask(p: &Paths) -> Result<()> {
    let record = read_record(&p.meta.join("install.txt"))?;
    let (_c, _f) = validate_installed(p, &record)?;
    verify_binaries(p, &record)?;
    let installation = fluorite_gate::Installation::parse(val(&record, "installation")?)?;
    let before = fluorite_gate::snapshot(&installation)?;
    if before.active() && fluorite_gate::disable(&installation, &before)?.active() {
        return Err(err("Ask to Connect recovery not verified"));
    }
    println!(
        "Ask to Connect desktop gate is off. Existing Windows Firewall rules remain unchanged."
    );
    Ok(())
}

#[cfg(test)]
#[test]
fn upgrade_record_rejects_different_installation_identity() {
    let mut a = BTreeMap::new();
    for k in KEYS {
        a.insert(k.to_string(), k.to_string());
    }
    let mut b = a.clone();
    assert!(same_identity(&a, &b).is_ok());
    b.insert("installation".into(), "different".into());
    assert!(same_identity(&a, &b).is_err());
}

fn upgrade_service_ready(start: u32, state: u32, allow_stopped: bool) -> bool {
    start == SERVICE_AUTO_START
        && (state == SERVICE_RUNNING || (allow_stopped && state == SERVICE_STOPPED))
}

#[cfg(test)]
#[test]
fn upgrade_only_allows_stopped_automatic_collector() {
    assert!(upgrade_service_ready(
        SERVICE_AUTO_START,
        SERVICE_STOPPED,
        true
    ));
    assert!(!upgrade_service_ready(
        SERVICE_AUTO_START,
        SERVICE_STOPPED,
        false
    ));
    assert!(!upgrade_service_ready(
        SERVICE_DEMAND_START,
        SERVICE_STOPPED,
        true
    ));
    assert!(!upgrade_service_ready(
        SERVICE_DISABLED,
        SERVICE_STOPPED,
        true
    ));
    assert!(!upgrade_service_ready(
        SERVICE_AUTO_START,
        SERVICE_STOP_PENDING,
        true
    ));
    assert!(upgrade_service_ready(
        SERVICE_AUTO_START,
        SERVICE_RUNNING,
        false
    ));
}
