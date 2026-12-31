//! Exclusive process-local history ownership and fresh capture epochs.
//! Only a trusted, installer-owned directory is suitable for production.
//! Diagnostics use a freshly created scratch directory.
use fluorite_history::{
    Result,
    timeline::{
        Policy,
        worker::{Shutdown, Worker},
    },
};
use std::{
    fs::{File, OpenOptions},
    io,
    ops::Deref,
    os::windows::fs::OpenOptionsExt,
    path::{Path, PathBuf},
};
use windows_sys::{Win32::System::Com::CoCreateGuid, core::GUID};

pub struct Owner {
    _lock: File,
    db: PathBuf,
}
fn epoch_id() -> io::Result<[u8; 16]> {
    let mut g = GUID::from_u128(0);
    let hr = unsafe { CoCreateGuid(&mut g) };
    if hr < 0 {
        return Err(io::Error::other("Could not generate capture epoch"));
    }
    let mut id = [0; 16];
    id[..4].copy_from_slice(&g.data1.to_le_bytes());
    id[4..6].copy_from_slice(&g.data2.to_le_bytes());
    id[6..8].copy_from_slice(&g.data3.to_le_bytes());
    id[8..].copy_from_slice(&g.data4);
    if id == [0; 16] {
        return Err(io::Error::other("Invalid capture epoch"));
    }
    Ok(id)
}
impl Owner {
    pub fn acquire(dir: &Path) -> io::Result<Self> {
        if !dir.is_dir() {
            return Err(io::Error::other("History directory unavailable"));
        }
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .share_mode(0)
            .open(dir.join("owner.lock"))?;
        Ok(Self {
            _lock: lock,
            db: dir.join("timeline.sqlite"),
        })
    }
    // Mutable borrow prevents a second epoch from recovering a still-active
    // writer even within this process. OS sharing denies competing Owners.
    pub fn begin(&mut self, policy: Policy) -> Result<Epoch<'_>> {
        let id = epoch_id()?;
        let (worker, start) = Worker::start(self.db.clone(), policy, id, true)?;
        if start.last_sequence != 0 {
            return Err(io::Error::other("Unexpected reused epoch").into());
        }
        let previous_last = worker.last_second()?;
        Ok(Epoch {
            worker,
            id,
            previous_last,
            _lease: self,
        })
    }
}
pub struct Epoch<'a> {
    worker: Worker,
    pub id: [u8; 16],
    pub previous_last: i64,
    _lease: &'a mut Owner,
}
impl Deref for Epoch<'_> {
    type Target = Worker;
    fn deref(&self) -> &Worker {
        &self.worker
    }
}
impl Epoch<'_> {
    pub fn check_start(&self, first: i64) -> io::Result<()> {
        if first < 0 || first <= self.previous_last {
            return Err(io::Error::other(
                "Wall clock overlaps committed history; wait for a fresh capture boundary",
            ));
        }
        Ok(())
    }
    pub fn shutdown(self) -> Result<Shutdown> {
        self.worker.shutdown()
    }
}
