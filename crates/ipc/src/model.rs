//! Strict typed read-only replies shared by native UI and diagnostics.
use crate::{Endpoint, REQUEST_MAX, request};
use std::io;
fn fail() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "Invalid fluorite reply")
}
fn u64at(b: &[u8], at: usize) -> io::Result<u64> {
    Ok(u64::from_le_bytes(
        b.get(at..at + 8).ok_or_else(fail)?.try_into().unwrap(),
    ))
}
fn i64at(b: &[u8], at: usize) -> io::Result<i64> {
    Ok(i64::from_le_bytes(
        b.get(at..at + 8).ok_or_else(fail)?.try_into().unwrap(),
    ))
}
fn u32at(b: &[u8], at: usize) -> io::Result<u32> {
    Ok(u32::from_le_bytes(
        b.get(at..at + 4).ok_or_else(fail)?.try_into().unwrap(),
    ))
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LiveState {
    Warming,
    Available,
    Unavailable,
}
pub fn live_state() -> io::Result<(LiveState, Option<i64>)> {
    let b = request(Endpoint::Collector, 5, &[])?;
    if b.len() != 9 {
        return Err(fail());
    }
    let state = match b[0] {
        0 => LiveState::Warming,
        1 => LiveState::Available,
        2 => LiveState::Unavailable,
        _ => return Err(fail()),
    };
    let end = i64at(&b, 1)?;
    if end < -1 {
        return Err(fail());
    }
    Ok((state, (end >= 0).then_some(end)))
}
#[derive(Debug, Clone, Copy, Default)]
pub struct Point {
    pub start: i64,
    pub tx: u64,
    pub rx: u64,
    pub events: u64,
    pub peak_tx: u64,
    pub peak_rx: u64,
    pub observed: u64,
    pub complete: u64,
}
#[derive(Debug, Clone)]
pub struct Graph {
    pub step: i64,
    pub resolution: i64,
    pub points: Vec<Point>,
}
#[derive(Debug, Clone)]
pub enum AppSelector {
    All,
    Unknown,
    Path(String),
}
fn request_range(start: i64, end: i64, step: i64) -> io::Result<Vec<u8>> {
    if start < 0
        || end <= start
        || step <= 0
        || start % step != 0
        || (end - start) % step != 0
        || (end - start) / step > 4096
        || end - start > 366 * 86400
    {
        return Err(fail());
    }
    let mut b = Vec::with_capacity(24);
    for x in [start, end, step] {
        b.extend(x.to_le_bytes());
    }
    Ok(b)
}
fn selector(b: &mut Vec<u8>, app: &AppSelector) -> io::Result<()> {
    match app {
        AppSelector::All => b.push(0),
        AppSelector::Unknown => b.push(1),
        AppSelector::Path(p) => {
            if p.is_empty() || p.len() > 1020 || p.contains('\0') {
                return Err(fail());
            }
            b.push(2);
            b.extend_from_slice(p.as_bytes());
        }
    }
    if b.len() > REQUEST_MAX {
        return Err(fail());
    }
    Ok(())
}
pub fn decode_graph(b: &[u8], start: i64, end: i64, step: i64) -> io::Result<Graph> {
    request_range(start, end, step)?;
    if b.len() < 20 || i64at(b, 0)? != step {
        return Err(fail());
    }
    let resolution = i64at(b, 8)?;
    let count = u32at(b, 16)? as usize;
    if ![1, 5, 60, 3600].contains(&resolution)
        || step % resolution != 0
        || count != (end - start) as usize / step as usize
        || count > 4096
        || b.len() != 20 + count * 64
    {
        return Err(fail());
    }
    let mut points = Vec::with_capacity(count);
    for n in 0..count {
        let a = 20 + n * 64;
        let p = Point {
            start: i64at(b, a)?,
            tx: u64at(b, a + 8)?,
            rx: u64at(b, a + 16)?,
            events: u64at(b, a + 24)?,
            peak_tx: u64at(b, a + 32)?,
            peak_rx: u64at(b, a + 40)?,
            observed: u64at(b, a + 48)?,
            complete: u64at(b, a + 56)?,
        };
        if p.start != start + n as i64 * step || p.complete > p.observed || p.observed > step as u64
        {
            return Err(fail());
        }
        points.push(p);
    }
    Ok(Graph {
        step,
        resolution,
        points,
    })
}
pub fn graph(start: i64, end: i64, step: i64, app: &AppSelector) -> io::Result<Graph> {
    let mut req = request_range(start, end, step)?;
    selector(&mut req, app)?;
    decode_graph(&request(Endpoint::Collector, 2, &req)?, start, end, step)
}
#[derive(Debug, Clone)]
pub struct AppRow {
    pub key: String,
    pub traffic: [u64; 3],
}
impl AppRow {
    pub fn selector(&self) -> AppSelector {
        if self.key == "@unknown" {
            AppSelector::Unknown
        } else {
            AppSelector::Path(
                self.key
                    .strip_prefix("app:")
                    .unwrap_or(&self.key)
                    .to_owned(),
            )
        }
    }
}
#[derive(Debug, Clone)]
pub struct Apps {
    pub resolution: i64,
    pub observed: u64,
    pub complete: u64,
    pub total: [u64; 3],
    pub other: [u64; 3],
    pub rows: Vec<AppRow>,
}
pub fn decode_apps(b: &[u8], start: i64, end: i64, step: i64) -> io::Result<Apps> {
    request_range(start, end, step)?;
    if b.len() < 76 {
        return Err(fail());
    }
    let resolution = i64at(b, 0)?;
    let observed = u64at(b, 8)?;
    let complete = u64at(b, 16)?;
    if ![1, 5, 60, 3600].contains(&resolution)
        || step % resolution != 0
        || complete > observed
        || observed > (end - start) as u64
    {
        return Err(fail());
    }
    let total = [u64at(b, 24)?, u64at(b, 32)?, u64at(b, 40)?];
    let other = [u64at(b, 48)?, u64at(b, 56)?, u64at(b, 64)?];
    let count = u32at(b, 72)? as usize;
    if count > 101 {
        return Err(fail());
    }
    let mut rows = Vec::with_capacity(count);
    let mut seen = std::collections::HashSet::new();
    let mut at = 76;
    let mut sum = other;
    for _ in 0..count {
        let n =
            u16::from_le_bytes(b.get(at..at + 2).ok_or_else(fail)?.try_into().unwrap()) as usize;
        at += 2;
        if n == 0 || n > 1024 {
            return Err(fail());
        }
        let key = std::str::from_utf8(b.get(at..at + n).ok_or_else(fail)?)
            .map_err(|_| fail())?
            .to_owned();
        at += n;
        if (key != "@unknown" && !key.starts_with("app:"))
            || key.contains('\0')
            || !seen.insert(key.clone())
        {
            return Err(fail());
        }
        let traffic = [u64at(b, at)?, u64at(b, at + 8)?, u64at(b, at + 16)?];
        at += 24;
        for (s, n) in sum.iter_mut().zip(traffic) {
            *s = s.checked_add(n).ok_or_else(fail)?;
        }
        rows.push(AppRow { key, traffic });
    }
    if at != b.len() || sum != total {
        return Err(fail());
    }
    Ok(Apps {
        resolution,
        observed,
        complete,
        total,
        other,
        rows,
    })
}
pub fn apps(start: i64, end: i64, step: i64) -> io::Result<Apps> {
    let req = request_range(start, end, step)?;
    decode_apps(&request(Endpoint::Collector, 6, &req)?, start, end, step)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn graph_rejects_bad_counts_and_coverage() {
        let mut b = Vec::new();
        b.extend(1i64.to_le_bytes());
        b.extend(1i64.to_le_bytes());
        b.extend(1u32.to_le_bytes());
        for x in [10u64, 12, 18, 3, 12, 18, 1, 1] {
            b.extend(x.to_le_bytes());
        }
        assert_eq!(decode_graph(&b, 10, 11, 1).unwrap().points[0].rx, 18);
        b[76..84].copy_from_slice(&2u64.to_le_bytes());
        assert!(decode_graph(&b, 10, 11, 1).is_err());
    }
    #[test]
    fn app_decode_checks_conservation_and_shape() {
        let mut b = Vec::new();
        for n in [1u64, 1, 1, 10, 20, 3, 2, 4, 1] {
            b.extend(n.to_le_bytes());
        }
        b.extend(1u32.to_le_bytes());
        b.extend(9u16.to_le_bytes());
        b.extend(b"app:hello");
        for n in [8u64, 16, 2] {
            b.extend(n.to_le_bytes());
        }
        assert_eq!(
            decode_apps(&b, 10, 11, 1).unwrap().rows[0].traffic,
            [8, 16, 2]
        );
        b[24] = 11;
        assert!(decode_apps(&b, 10, 11, 1).is_err());
    }
}
