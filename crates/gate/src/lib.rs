//! Native WFP Ask-to-Connect gate primitives. This library alone provides no
//! policy activation UI, authorization, baseline discovery or prompts.
//! Callers must independently authenticate the operator and validate the
//! complete known-app baseline before enabling; never auto-enable this mode.
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, io};

pub const MAX_APP_ID_BYTES: usize = 4096;
pub const MAX_ALLOWED_APPS: usize = 2048;

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
fn refusal(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, message)
}

/// Installation identity is the installer-generated UUID-v4, not a display
/// name or user-supplied filter GUID. Scope is fixed by construction.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Installation {
    id: [u8; 16],
    scope: Scope,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Scope {
    DesktopOutbound,
    LoopbackTest(u16),
}
impl Installation {
    pub fn parse(install: &str) -> io::Result<Self> {
        let a = install.as_bytes();
        if a.len() != 36
            || a.iter().enumerate().any(|(i, b)| {
                if matches!(i, 8 | 13 | 18 | 23) {
                    *b != b'-'
                } else {
                    !b.is_ascii_hexdigit()
                }
            })
        {
            return Err(invalid("Invalid installation UUID"));
        }
        let mut id = [0; 16];
        let mut digits = a.iter().copied().filter(|b| *b != b'-');
        for byte in &mut id {
            let high = (digits.next().unwrap() as char).to_digit(16).unwrap() as u8;
            let low = (digits.next().unwrap() as char).to_digit(16).unwrap() as u8;
            *byte = (high << 4) | low;
        }
        if id[6] >> 4 != 4 || id[8] >> 6 != 2 {
            return Err(invalid("Installation UUID must be RFC version 4"));
        }
        Ok(Self {
            id,
            scope: Scope::DesktopOutbound,
        })
    }
    /// Separate exact ownership namespace for native lab qualification only.
    /// Both ALE families are constrained to remote loopback and one high port.
    pub fn for_loopback_test(install: &str, port: u16) -> io::Result<Self> {
        if port < 49152 {
            return Err(invalid("Lab gate requires a high test port"));
        }
        let mut value = Self::parse(install)?;
        value.scope = Scope::LoopbackTest(port);
        Ok(value)
    }

    fn marker(&self) -> Vec<u8> {
        let mut result = b"fluorite.wfp.ask-to-connect.desktop.v1\0".to_vec();
        result.extend_from_slice(&self.id);
        match self.scope {
            Scope::DesktopOutbound => result.extend_from_slice(&[0, 0, 0]),
            Scope::LoopbackTest(port) => {
                result.push(1);
                result.extend_from_slice(&port.to_be_bytes());
            }
        }
        result
    }
    fn key(&self, tag: &[u8], family: Option<Family>, app: Option<&AppId>) -> Key {
        let mut h = Sha256::new();
        h.update(self.marker());
        h.update((tag.len() as u32).to_be_bytes());
        h.update(tag);
        h.update([family.map_or(0, |x| x.tag())]);
        if let Some(app) = app {
            h.update((app.0.len() as u32).to_be_bytes());
            h.update(&app.0);
        } else {
            h.update(0u32.to_be_bytes());
        }
        let digest = h.finalize();
        let mut id: [u8; 16] = digest[..16].try_into().unwrap();
        // Deterministic UUID-v8, RFC variant.
        id[6] = (id[6] & 0x0f) | 0x80;
        id[8] = (id[8] & 0x3f) | 0x80;
        Key(id)
    }
    fn provider(&self) -> Key {
        self.key(b"provider", None, None)
    }
    fn sublayer(&self) -> Key {
        self.key(b"sublayer", None, None)
    }
    fn filter(&self, family: Family, app: Option<&AppId>) -> Key {
        self.key(
            if app.is_some() { b"allow" } else { b"drop" },
            Some(family),
            app,
        )
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct Key([u8; 16]);
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum Family {
    V4,
    V6,
}
impl Family {
    fn tag(self) -> u8 {
        match self {
            Self::V4 => 4,
            Self::V6 => 6,
        }
    }
    fn index(self) -> usize {
        match self {
            Self::V4 => 0,
            Self::V6 => 1,
        }
    }
}
const FAMILIES: [Family; 2] = [Family::V4, Family::V6];

/// Exact native ALE_APP_ID bytes; not a filename, hash, or normalized display
/// value. Only native event evidence or trusted native path resolution belongs
/// here. Retained bytes include the terminator and are never case-folded.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Hash)]
pub struct AppId(Vec<u8>);
impl AppId {
    pub fn from_event_blob(bytes: &[u8]) -> io::Result<Self> {
        if !(4..=MAX_APP_ID_BYTES).contains(&bytes.len()) || !bytes.len().is_multiple_of(2) {
            return Err(invalid("Invalid WFP app ID length"));
        }
        let utf16 = bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|b| u16::from_le_bytes(*b))
            .collect::<Vec<_>>();
        if utf16.last() != Some(&0) || utf16[..utf16.len() - 1].contains(&0) {
            return Err(invalid("WFP app ID needs one trailing terminator"));
        }
        let name = String::from_utf16(&utf16[..utf16.len() - 1])
            .map_err(|_| invalid("Invalid WFP app ID encoding"))?;
        if name.chars().any(char::is_control)
            || !(name.eq_ignore_ascii_case("system")
                || name
                    .get(..8)
                    .is_some_and(|p| p.eq_ignore_ascii_case(r"\Device\"))
                    && name.len() > 8)
        {
            return Err(invalid("Expected a native ALE app identity"));
        }
        Ok(Self(bytes.to_vec()))
    }
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
    pub fn device_path(&self) -> String {
        // Only constructed by from_event_blob, which verifies encoding.
        let units = self.0[..self.0.len() - 2]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|b| u16::from_le_bytes(*b))
            .collect::<Vec<_>>();
        String::from_utf16(&units).expect("validated AppId")
    }
    #[cfg(windows)]
    pub fn from_path(path: &std::path::Path) -> io::Result<Self> {
        native::resolve_app(path)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Row {
    key: Key,
    family: Family,
    app: Option<AppId>,
    id: u64,
    effective_weight: u64,
}

/// A verified native snapshot. Opaque ownership metadata and all paired
/// filter IDs participate in equality, so stale snapshots cannot authorize
/// changes even when an application-name list happens to look unchanged.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Snapshot {
    installation: Installation,
    allowed: Vec<AppId>,
    rows: Vec<Row>,
    default_drop_ids: Option<[u64; 2]>,
}
impl Snapshot {
    pub fn active(&self) -> bool {
        self.default_drop_ids.is_some()
    }
    pub fn allowed(&self) -> &[AppId] {
        &self.allowed
    }
    pub fn default_drop_ids(&self) -> Option<[u64; 2]> {
        self.default_drop_ids
    }
    pub fn owns_drop(&self, filter_id: u64) -> bool {
        self.default_drop_ids
            .is_some_and(|ids| ids.contains(&filter_id))
    }
}

fn derive_snapshot(
    installation: &Installation,
    provider_exists: bool,
    sublayer_exists: bool,
    mut rows: Vec<Row>,
) -> io::Result<Snapshot> {
    if !provider_exists && !sublayer_exists && rows.is_empty() {
        return Ok(Snapshot {
            installation: installation.clone(),
            allowed: vec![],
            rows,
            default_drop_ids: None,
        });
    }
    if !provider_exists || !sublayer_exists || rows.len() > MAX_ALLOWED_APPS * 2 + 2 {
        return Err(refusal("Partial or oversized WFP gate ownership"));
    }
    rows.sort_unstable_by_key(|r| r.key);
    let mut ids = std::collections::BTreeSet::new();
    let mut pairs: BTreeMap<Option<AppId>, [Option<(u64, u64)>; 2]> = BTreeMap::new();
    for row in &rows {
        if row.id == 0
            || !ids.insert(row.id)
            || row.key != installation.filter(row.family, row.app.as_ref())
        {
            return Err(refusal("Unexpected WFP filter identity"));
        }
        let pair = pairs.entry(row.app.clone()).or_default();
        if pair[row.family.index()]
            .replace((row.id, row.effective_weight))
            .is_some()
        {
            return Err(refusal("Duplicate WFP filter family"));
        }
    }
    let drop_pair = pairs
        .remove(&None)
        .ok_or_else(|| refusal("Missing WFP drop pair"))?;
    let (d4, d6) = (
        drop_pair[0].ok_or_else(|| refusal("Missing IPv4 drop"))?,
        drop_pair[1].ok_or_else(|| refusal("Missing IPv6 drop"))?,
    );
    let mut allowed = Vec::with_capacity(pairs.len());
    for (app, pair) in pairs {
        let (v4, v6) = (
            pair[0].ok_or_else(|| refusal("Incomplete IPv4 permit"))?,
            pair[1].ok_or_else(|| refusal("Incomplete IPv6 permit"))?,
        );
        if v4.1 <= d4.1 || v6.1 <= d6.1 {
            return Err(refusal("WFP permit does not outrank gate drop"));
        }
        allowed.push(app.unwrap());
    }
    if allowed.is_empty() {
        return Err(refusal("Unverified empty WFP baseline"));
    }
    Ok(Snapshot {
        installation: installation.clone(),
        allowed,
        rows,
        default_drop_ids: Some([d4.0, d6.0]),
    })
}

fn baseline(apps: &[AppId]) -> io::Result<Vec<AppId>> {
    if apps.is_empty() || apps.len() > MAX_ALLOWED_APPS {
        return Err(invalid("Empty or oversized Ask-to-Connect baseline"));
    }
    let mut result = apps.to_vec();
    result.sort_unstable();
    result.dedup();
    Ok(result)
}

fn ensure_current(expected: &Snapshot, current: &Snapshot) -> io::Result<()> {
    if !expected.active() || expected != current {
        return Err(refusal(
            "WFP gate changed since review; refresh verified status",
        ));
    }
    Ok(())
}

#[cfg(windows)]
mod native;
#[cfg(windows)]
pub use native::{
    allow, disable, enable, enable_reviewed, events_enabled, existing_ale_app_ids, revoke, snapshot,
};

#[cfg(test)]
mod tests {
    use super::*;
    const GUID: &str = "4d0a77e9-02ee-41d1-b041-2af1145cb9ad";
    fn app(path: &str) -> AppId {
        let bytes = path
            .encode_utf16()
            .chain(Some(0))
            .flat_map(u16::to_le_bytes)
            .collect::<Vec<_>>();
        AppId::from_event_blob(&bytes).unwrap()
    }
    fn fixture(i: &Installation, apps: &[AppId]) -> Vec<Row> {
        let mut rows = vec![];
        for (index, a) in std::iter::once(None)
            .chain(apps.iter().map(Some))
            .enumerate()
        {
            for family in FAMILIES {
                rows.push(Row {
                    key: i.filter(family, a),
                    family,
                    app: a.cloned(),
                    id: (index * 2 + family.index() + 1) as u64,
                    effective_weight: if a.is_some() { 12 } else { 1 },
                });
            }
        }
        rows
    }
    #[test]
    fn exact_app_identity_and_bounds() {
        assert_ne!(
            app(r"\Device\HarddiskVolume3\x\foo.exe"),
            app(r"\Device\HarddiskVolume3\y\foo.exe")
        );
        assert_eq!(app("System").device_path(), "System");
        for bad in [
            vec![],
            vec![1],
            vec![1, 0, 0, 0],
            vec![0, 0, 0, 0],
            vec![0xff; MAX_APP_ID_BYTES + 2],
        ] {
            assert!(AppId::from_event_blob(&bad).is_err());
        }
        let mut b = app(r"\device\disk\test.exe").0;
        b.extend_from_slice(&[0, 0]);
        assert!(AppId::from_event_blob(&b).is_err());
    }
    #[test]
    fn ownership_keys_are_exact_and_domain_separated() {
        let i = Installation::parse(GUID).unwrap();
        let a = app(r"\device\disk\app.exe");
        let test = Installation::for_loopback_test(GUID, 53233).unwrap();
        let keys = [
            i.provider(),
            i.sublayer(),
            i.filter(Family::V4, None),
            i.filter(Family::V6, None),
            i.filter(Family::V4, Some(&a)),
            i.filter(Family::V6, Some(&a)),
            test.provider(),
            test.sublayer(),
        ];
        assert_eq!(
            keys.iter().collect::<std::collections::BTreeSet<_>>().len(),
            keys.len()
        );
        assert_eq!(
            i.provider(),
            Installation::parse(&GUID.to_uppercase())
                .unwrap()
                .provider()
        );
        assert!(Installation::parse("00000000-0000-0000-0000-000000000000").is_err());
    }
    #[test]
    fn inventory_rejects_partial_duplicate_altered_and_misweighted() {
        let i = Installation::parse(GUID).unwrap();
        let a = app(r"\device\disk\app.exe");
        let rows = fixture(&i, std::slice::from_ref(&a));
        let snapshot = derive_snapshot(&i, true, true, rows.clone()).unwrap();
        assert!(snapshot.active());
        assert_eq!(snapshot.allowed(), &[a]);
        assert_eq!(snapshot.default_drop_ids(), Some([1, 2]));
        assert!(snapshot.owns_drop(2));
        assert!(!snapshot.owns_drop(3));
        for index in 0..rows.len() {
            let mut incomplete = rows.clone();
            incomplete.remove(index);
            assert!(derive_snapshot(&i, true, true, incomplete).is_err());
        }
        let mut duplicate = rows.clone();
        duplicate.push(rows[2].clone());
        assert!(derive_snapshot(&i, true, true, duplicate).is_err());
        let mut altered = rows.clone();
        altered[2].key = altered[3].key;
        assert!(derive_snapshot(&i, true, true, altered).is_err());
        let mut weak = rows.clone();
        weak[2].effective_weight = 1;
        assert!(derive_snapshot(&i, true, true, weak).is_err());
        assert!(derive_snapshot(&i, false, true, rows.clone()).is_err());
        assert!(derive_snapshot(&i, false, false, vec![]).is_ok());
    }
    #[test]
    fn stale_ids_refuse_mutation_after_native_replacement() {
        let i = Installation::parse(GUID).unwrap();
        let a = app(r"\device\disk\app.exe");
        let mut rows = fixture(&i, &[a]);
        let s = derive_snapshot(&i, true, true, rows.clone()).unwrap();
        rows[2].id += 100;
        let t = derive_snapshot(&i, true, true, rows).unwrap();
        assert!(ensure_current(&s, &t).is_err());
        assert!(ensure_current(&s, &s).is_ok());
    }
    #[test]
    fn baseline_is_bounded_and_deduplicated() {
        let a = app(r"\device\disk\app.exe");
        assert_eq!(baseline(&[a.clone(), a.clone()]).unwrap(), vec![a.clone()]);
        assert!(baseline(&[]).is_err());
        assert!(baseline(&vec![a; MAX_ALLOWED_APPS + 1]).is_err());
    }
}
