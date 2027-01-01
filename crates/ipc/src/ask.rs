//! Typed, bounded local Ask to Connect requests. A decision names only an
//! opaque broker-issued token, not an arbitrary privileged filesystem path.
use crate::{Endpoint, request};
use std::{
    collections::HashSet,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

pub const STATUS_OP: u8 = 35;
pub const PENDING_OP: u8 = 36;
pub const DECIDE_OP: u8 = 37;
pub const MAX_PENDING: usize = 64;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Off,
    Active,
    Unavailable,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Status {
    pub mode: Mode,
    pub pending_count: u16,
    pub notification: [u8; 16],
    pub overflowed: bool,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingConnection {
    pub id: [u8; 16],
    pub path: Option<String>,
    pub app_identity: String,
    pub remote: Option<IpAddr>,
    pub port: Option<u16>,
    pub protocol: Option<u8>,
    pub attempts: u32,
    pub last_seen: i64,
    pub hostname: Option<String>,
    pub can_allow: bool,
    pub can_block: bool,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    Allow,
    Block,
}
fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "Invalid Ask to Connect message")
}
fn valid_text(s: &str, max: usize) -> bool {
    !s.is_empty() && s.len() <= max && !s.chars().any(char::is_control)
}
impl Status {
    pub fn encode(&self) -> io::Result<Vec<u8>> {
        if usize::from(self.pending_count) > MAX_PENDING
            || (self.mode != Mode::Active
                && (self.pending_count != 0 || self.notification != [0; 16] || self.overflowed))
            || (self.pending_count > 0 && self.notification == [0; 16])
        {
            return Err(invalid());
        }
        let mut b = vec![match self.mode {
            Mode::Off => 0,
            Mode::Active => 1,
            Mode::Unavailable => 2,
        }];
        b.extend(self.pending_count.to_le_bytes());
        b.extend(self.notification);
        b.push(u8::from(self.overflowed));
        Ok(b)
    }
    pub fn decode(b: &[u8]) -> io::Result<Self> {
        if b.len() != 20 || b[19] > 1 {
            return Err(invalid());
        }
        let mode = match b[0] {
            0 => Mode::Off,
            1 => Mode::Active,
            2 => Mode::Unavailable,
            _ => return Err(invalid()),
        };
        let value = Self {
            mode,
            pending_count: u16::from_le_bytes(b[1..3].try_into().unwrap()),
            notification: b[3..19].try_into().unwrap(),
            overflowed: b[19] == 1,
        };
        value.encode()?;
        Ok(value)
    }
}
fn put_text(b: &mut Vec<u8>, s: Option<&str>, max: usize) -> io::Result<()> {
    if let Some(s) = s {
        if !valid_text(s, max) {
            return Err(invalid());
        }
        b.extend((s.len() as u16).to_le_bytes());
        b.extend(s.as_bytes());
    } else {
        b.extend(0u16.to_le_bytes());
    }
    Ok(())
}
struct Cursor<'a> {
    b: &'a [u8],
    at: usize,
}
impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> io::Result<&'a [u8]> {
        let end = self.at.checked_add(n).ok_or_else(invalid)?;
        let a = self.b.get(self.at..end).ok_or_else(invalid)?;
        self.at = end;
        Ok(a)
    }
    fn byte(&mut self) -> io::Result<u8> {
        Ok(self.take(1)?[0])
    }
    fn text(&mut self, max: usize) -> io::Result<Option<String>> {
        let n = u16::from_le_bytes(self.take(2)?.try_into().unwrap()) as usize;
        if n == 0 {
            return Ok(None);
        }
        let s = std::str::from_utf8(self.take(n)?).map_err(|_| invalid())?;
        if !valid_text(s, max) {
            return Err(invalid());
        }
        Ok(Some(s.to_owned()))
    }
    fn opt<T>(&mut self, f: impl FnOnce(&mut Self) -> io::Result<T>) -> io::Result<Option<T>> {
        match self.byte()? {
            0 => Ok(None),
            1 => Ok(Some(f(self)?)),
            _ => Err(invalid()),
        }
    }
}
pub fn encode_pending(rows: &[PendingConnection]) -> io::Result<Vec<u8>> {
    if rows.len() > MAX_PENDING {
        return Err(invalid());
    }
    let mut b = (rows.len() as u16).to_le_bytes().to_vec();
    let mut seen = HashSet::new();
    for r in rows {
        if r.id == [0; 16]
            || !seen.insert(r.id)
            || r.attempts == 0
            || r.last_seen < 0
            || r.can_block && r.path.is_none()
        {
            return Err(invalid());
        }
        b.extend(r.id);
        b.push(u8::from(r.can_allow) | u8::from(r.can_block) << 1);
        b.extend(r.attempts.to_le_bytes());
        b.extend(r.last_seen.to_le_bytes());
        put_text(&mut b, r.path.as_deref(), 1024)?;
        put_text(&mut b, Some(&r.app_identity), 1024)?;
        match r.remote {
            None => b.push(0),
            Some(IpAddr::V4(a)) => {
                b.push(4);
                b.extend(a.octets());
            }
            Some(IpAddr::V6(a)) => {
                b.push(6);
                b.extend(a.octets());
            }
        }
        match r.port {
            None => b.push(0),
            Some(p) => {
                b.push(1);
                b.extend(p.to_le_bytes());
            }
        }
        match r.protocol {
            None => b.push(0),
            Some(p) => {
                b.push(1);
                b.push(p);
            }
        }
        put_text(&mut b, r.hostname.as_deref(), 253)?;
    }
    Ok(b)
}
pub fn decode_pending(b: &[u8]) -> io::Result<Vec<PendingConnection>> {
    let mut c = Cursor { b, at: 0 };
    let n = u16::from_le_bytes(c.take(2)?.try_into().unwrap()) as usize;
    if n > MAX_PENDING {
        return Err(invalid());
    }
    let mut rows = Vec::with_capacity(n);
    for _ in 0..n {
        let id = c.take(16)?.try_into().unwrap();
        let flags = c.byte()?;
        if flags & !3 != 0 {
            return Err(invalid());
        }
        let attempts = u32::from_le_bytes(c.take(4)?.try_into().unwrap());
        let last_seen = i64::from_le_bytes(c.take(8)?.try_into().unwrap());
        let path = c.text(1024)?;
        let app_identity = c.text(1024)?.ok_or_else(invalid)?;
        let remote = match c.byte()? {
            0 => None,
            4 => Some(Ipv4Addr::from(<[u8; 4]>::try_from(c.take(4)?).unwrap()).into()),
            6 => Some(Ipv6Addr::from(<[u8; 16]>::try_from(c.take(16)?).unwrap()).into()),
            _ => return Err(invalid()),
        };
        let port = c.opt(|c| Ok(u16::from_le_bytes(c.take(2)?.try_into().unwrap())))?;
        let protocol = c.opt(|c| c.byte())?;
        let hostname = c.text(253)?;
        rows.push(PendingConnection {
            id,
            path,
            app_identity,
            remote,
            port,
            protocol,
            attempts,
            last_seen,
            hostname,
            can_allow: flags & 1 != 0,
            can_block: flags & 2 != 0,
        });
    }
    if c.at != b.len() {
        return Err(invalid());
    }
    encode_pending(&rows)?;
    Ok(rows)
}
pub fn decode_decision(b: &[u8]) -> io::Result<([u8; 16], Decision)> {
    if b.len() != 17 {
        return Err(invalid());
    }
    let id = b[..16].try_into().unwrap();
    let decision = match b[16] {
        0 => Decision::Block,
        1 => Decision::Allow,
        _ => return Err(invalid()),
    };
    if id == [0; 16] {
        return Err(invalid());
    }
    Ok((id, decision))
}
pub fn status() -> io::Result<Status> {
    Status::decode(&request(Endpoint::Firewall, STATUS_OP, &[])?)
}
pub fn pending() -> io::Result<Vec<PendingConnection>> {
    decode_pending(&request(Endpoint::Firewall, PENDING_OP, &[])?)
}
pub fn decide(id: [u8; 16], decision: Decision) -> io::Result<()> {
    if id == [0; 16] {
        return Err(invalid());
    }
    let mut b = id.to_vec();
    b.push(match decision {
        Decision::Block => 0,
        Decision::Allow => 1,
    });
    if request(Endpoint::Firewall, DECIDE_OP, &b)? != [0] {
        return Err(invalid());
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    fn row() -> PendingConnection {
        PendingConnection {
            id: [5; 16],
            path: Some(r"c:\fixture\test.exe".into()),
            app_identity: r"\device\volume\fixture\test.exe".into(),
            remote: Some("2001:db8::1".parse().unwrap()),
            port: Some(443),
            protocol: Some(6),
            attempts: 2,
            last_seen: 42,
            hostname: None,
            can_allow: true,
            can_block: true,
        }
    }
    #[test]
    fn exact_roundtrip_and_truncated_replies() {
        let r = row();
        let b = encode_pending(std::slice::from_ref(&r)).unwrap();
        assert_eq!(decode_pending(&b).unwrap(), vec![r]);
        for n in 0..b.len() {
            assert!(decode_pending(&b[..n]).is_err());
        }
    }
    #[test]
    fn duplicate_tokens_and_unproved_paths_rejected() {
        assert!(encode_pending(&[row(), row()]).is_err());
        let mut r = row();
        r.path = None;
        assert!(encode_pending(&[r]).is_err());
    }
    #[test]
    fn missing_endpoint_fields_not_fabricated() {
        let mut r = row();
        r.remote = None;
        r.port = None;
        r.protocol = None;
        assert_eq!(
            decode_pending(&encode_pending(&[r.clone()]).unwrap()).unwrap(),
            vec![r]
        );
    }
    #[test]
    fn status_and_decisions_fail_closed() {
        let s = Status {
            mode: Mode::Off,
            pending_count: 0,
            notification: [0; 16],
            overflowed: false,
        };
        assert_eq!(Status::decode(&s.encode().unwrap()).unwrap(), s);
        assert!(
            Status {
                pending_count: 1,
                ..s
            }
            .encode()
            .is_err()
        );
        assert!(decode_decision(&[0; 17]).is_err());
        let mut b = vec![1; 16];
        b.push(1);
        assert_eq!(decode_decision(&b).unwrap(), ([1; 16], Decision::Allow));
        b.push(0);
        assert!(decode_decision(&b).is_err());
    }
}

/// Collector endpoint: internal lexical pages of all retained app identities.
/// A full page requires continuing; callers must refuse activation rather
/// than silently truncating a baseline at their total capacity.
pub const KNOWN_APPS_OP: u8 = 20;
pub const KNOWN_APPS_PAGE: usize = 64;
fn catalog_key(s: &str) -> bool {
    valid_text(s, 1024) && s.starts_with("app:") && s.len() > 4
}
pub fn encode_known_apps(rows: &[String]) -> io::Result<Vec<u8>> {
    if rows.len() > KNOWN_APPS_PAGE || rows.windows(2).any(|w| w[0] >= w[1]) {
        return Err(invalid());
    }
    let mut b = (rows.len() as u16).to_le_bytes().to_vec();
    for r in rows {
        if !catalog_key(r) {
            return Err(invalid());
        }
        put_text(&mut b, Some(r), 1024)?;
    }
    Ok(b)
}
pub fn decode_known_apps(b: &[u8], after: &str) -> io::Result<Vec<String>> {
    if !after.is_empty() && !catalog_key(after) {
        return Err(invalid());
    }
    let mut c = Cursor { b, at: 0 };
    let n = u16::from_le_bytes(c.take(2)?.try_into().unwrap()) as usize;
    if n > KNOWN_APPS_PAGE {
        return Err(invalid());
    }
    let mut rows = Vec::with_capacity(n);
    for _ in 0..n {
        rows.push(c.text(1024)?.ok_or_else(invalid)?);
    }
    if c.at != b.len() || rows.first().is_some_and(|r| r.as_str() <= after) {
        return Err(invalid());
    }
    encode_known_apps(&rows)?;
    Ok(rows)
}
pub fn known_apps(after: &str) -> io::Result<Vec<String>> {
    if !after.is_empty() && !catalog_key(after) {
        return Err(invalid());
    }
    decode_known_apps(
        &request(Endpoint::Collector, KNOWN_APPS_OP, after.as_bytes())?,
        after,
    )
}
#[cfg(test)]
#[test]
fn known_catalog_pages_are_strictly_monotonic() {
    let rows = vec!["app:x".into(), "app:y".into()];
    let b = encode_known_apps(&rows).unwrap();
    assert_eq!(decode_known_apps(&b, "app:w").unwrap(), rows);
    assert!(decode_known_apps(&b, "app:x").is_err());
    assert!(encode_known_apps(&["app:y".into(), "app:x".into()]).is_err());
    assert!(encode_known_apps(&["@unknown".into()]).is_err());
}

/// Two-step activation: draft known desktop identities, review the complete
/// baseline, then explicitly commit that token. Native operations are polled
/// by token so a slow WFP transaction cannot block UI or be resubmitted.
pub const PREPARE_START_OP: u8 = 38;
pub const PREPARE_ADD_OP: u8 = 39;
pub const PREPARE_REVIEW_OP: u8 = 40;
pub const PREPARE_CANCEL_OP: u8 = 41;
pub const ENABLE_OP: u8 = 42;
pub const DISABLE_OP: u8 = 43;
pub const POLL_OPERATION_OP: u8 = 44;
pub const MAX_BASELINE: usize = 2048;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Review {
    pub known_count: u16,
    pub windows_count: u16,
    pub omitted: u16,
}
impl Review {
    pub fn encode(self) -> io::Result<Vec<u8>> {
        if self.known_count == 0
            || self.windows_count > self.known_count
            || usize::from(self.known_count) > MAX_BASELINE
        {
            return Err(invalid());
        }
        Ok([
            self.known_count.to_le_bytes(),
            self.windows_count.to_le_bytes(),
            self.omitted.to_le_bytes(),
        ]
        .concat())
    }
    pub fn decode(b: &[u8]) -> io::Result<Self> {
        if b.len() != 6 {
            return Err(invalid());
        }
        let v = Self {
            known_count: u16::from_le_bytes(b[0..2].try_into().unwrap()),
            windows_count: u16::from_le_bytes(b[2..4].try_into().unwrap()),
            omitted: u16::from_le_bytes(b[4..6].try_into().unwrap()),
        };
        v.encode()?;
        Ok(v)
    }
}
pub fn token_from(b: &[u8]) -> io::Result<[u8; 16]> {
    let t: [u8; 16] = b.try_into().map_err(|_| invalid())?;
    if t == [0; 16] {
        return Err(invalid());
    }
    Ok(t)
}
pub fn identity_text(s: &str) -> bool {
    valid_text(s, crate::REQUEST_MAX - 16)
        && (s.eq_ignore_ascii_case("system")
            || s.get(..8)
                .is_some_and(|p| p.eq_ignore_ascii_case(r"\device\"))
                && s.len() > 8)
}
pub fn prepare_start() -> io::Result<[u8; 16]> {
    token_from(&request(Endpoint::Firewall, PREPARE_START_OP, &[])?)
}
pub fn prepare_add(token: [u8; 16], identity: &str) -> io::Result<()> {
    token_from(&token)?;
    if !identity_text(identity) {
        return Err(invalid());
    }
    let mut body = token.to_vec();
    body.extend(identity.as_bytes());
    if request(Endpoint::Firewall, PREPARE_ADD_OP, &body)? != [0] {
        return Err(invalid());
    }
    Ok(())
}
pub fn prepare_review(token: [u8; 16], omitted: u16) -> io::Result<Option<Review>> {
    token_from(&token)?;
    let mut b = token.to_vec();
    b.extend(omitted.to_le_bytes());
    let reply = request(Endpoint::Firewall, PREPARE_REVIEW_OP, &b)?;
    match reply.as_slice() {
        [0] => Ok(None),
        [1, rest @ ..] => Ok(Some(Review::decode(rest)?)),
        _ => Err(invalid()),
    }
}
pub fn prepare_cancel(token: [u8; 16]) -> io::Result<()> {
    token_from(&token)?;
    if request(Endpoint::Firewall, PREPARE_CANCEL_OP, &token)? != [0] {
        return Err(invalid());
    }
    Ok(())
}
pub fn enable(token: [u8; 16]) -> io::Result<[u8; 16]> {
    token_from(&token)?;
    token_from(&request(Endpoint::Firewall, ENABLE_OP, &token)?)
}
pub fn disable() -> io::Result<[u8; 16]> {
    token_from(&request(Endpoint::Firewall, DISABLE_OP, &[])?)
}
pub fn poll_operation(token: [u8; 16]) -> io::Result<Option<()>> {
    token_from(&token)?;
    match request(Endpoint::Firewall, POLL_OPERATION_OP, &token)?.as_slice() {
        [0] => Ok(None),
        [1] => Ok(Some(())),
        [2] => Err(io::Error::other(
            "Ask to Connect change was not verified; refresh actual policy",
        )),
        _ => Err(invalid()),
    }
}
#[cfg(test)]
#[test]
fn reviewed_baseline_bounds_and_identity_validation() {
    let r = Review {
        known_count: 100,
        windows_count: 80,
        omitted: 5,
    };
    assert_eq!(Review::decode(&r.encode().unwrap()).unwrap(), r);
    assert!(
        Review {
            known_count: 0,
            ..r
        }
        .encode()
        .is_err()
    );
    assert!(
        Review {
            windows_count: 101,
            ..r
        }
        .encode()
        .is_err()
    );
    assert!(identity_text(r"\Device\HarddiskVolume2\App.exe"));
    assert!(!identity_text(r"C:\App.exe"));
    assert!(!identity_text(r"\device\"));
    assert!(token_from(&[0; 16]).is_err());
}
