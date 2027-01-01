//! Isolated synthetic lab fixture; requires a new, unused database path.
//! Never point this at an installed history database.
use fluorite_history::{
    AppId, Result,
    timeline::{AppSecond, Policy, Second, Timeline, TimelineBatch},
};
fn main() -> Result<()> {
    let path = std::path::PathBuf::from(std::env::args_os().nth(1).ok_or("missing fixture path")?);
    if path.exists() {
        return Err("fixture already exists".into());
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs() as i64;
    let end = (now - 3 * 3600) / 5 * 5;
    let start = end - 3600;
    let mut db = Timeline::open(&path, Policy::default())?;
    let epoch = [37; 16];
    db.begin_epoch(epoch, false)?;
    let apps = (0..64)
        .map(|n| AppId::verified(&format!(r"c:\fluorite-synthetic\app-{n}.exe")))
        .collect::<Result<Vec<_>>>()?;
    let mut seq = 0u64;
    for at in (start..end).step_by(30) {
        let rows = apps
            .iter()
            .map(|app| AppSecond {
                app: app.clone(),
                sent: 12345,
                received: 67890,
                events: 1,
            })
            .collect::<Vec<_>>();
        let seconds = (at..at + 30)
            .map(|i| Second {
                at: i,
                complete: true,
                apps: rows.clone(),
                network_apps: Some(rows.clone()),
            })
            .collect::<Vec<_>>();
        let mut id = [0; 16];
        seq += 1;
        id[..8].copy_from_slice(&seq.to_le_bytes());
        db.write(&TimelineBatch::new(epoch, seq, id, at + 30, seconds)?)?;
    }
    db.finish_epoch(epoch)?;
    assert!(db.checkpoint()?);
    drop(db);
    println!("{start} {end}");
    Ok(())
}
