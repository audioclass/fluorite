//! Offline approximate IP-country enrichment. Never performs a DNS query,
//! contacts a service, adds telemetry, or attributes a service/owner to IP.
#[path = "geo_format.rs"]
mod format;
use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::{Mutex, OnceLock},
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Location {
    Country { code: String, name: String },
    Local(&'static str),
    Reserved(&'static str),
    Unknown,
}

impl Location {
    pub(super) fn label(&self) -> &str {
        match self {
            Self::Country { name, .. } => name,
            Self::Local(label) | Self::Reserved(label) => label,
            Self::Unknown => "Unknown",
        }
    }
    pub(super) fn code(&self) -> Option<&str> {
        match self {
            Self::Country { code, .. } => Some(code),
            _ => None,
        }
    }
}

const SOURCE: &str =
    "IP country estimates by DB-IP (includes GeoNames data), CC BY 4.0; modified format.";
pub(super) fn data_source() -> &'static str {
    SOURCE
}

#[cfg(fluorite_country_data)]
static DATA: &[u8] = include_bytes!(env!("FLUORITE_COUNTRY_DATA"));
#[cfg(not(fluorite_country_data))]
static DATA: &[u8] = &[];

fn database() -> Option<format::Database<'static>> {
    static DB: OnceLock<Option<format::Database<'static>>> = OnceLock::new();
    *DB.get_or_init(|| format::Database::parse(DATA))
}

pub(super) fn data_version() -> Option<&'static str> {
    database().map(|d| d.version)
}

pub(super) fn lookup(ip: IpAddr) -> Location {
    let ip = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        _ => ip,
    };
    if let Some(location) = special(ip) {
        return location;
    }
    let Some(db) = database() else {
        return Location::Unknown;
    };
    let code = match ip {
        IpAddr::V4(a) => db.country(&a.octets()),
        IpAddr::V6(a) => db.country(&a.octets()),
    };
    match code {
        Some(code) => Location::Country {
            code: String::from_utf8_lossy(&code).into_owned(),
            name: country_name(code),
        },
        None => Location::Unknown,
    }
}

fn special(ip: IpAddr) -> Option<Location> {
    match ip {
        IpAddr::V4(a) => special_v4(a),
        IpAddr::V6(a) => special_v6(a),
    }
}

// Conservative IP-purpose labels rather than attempting to geolocate
// protocol infrastructure, special Anycast prefixes, or translated IPs.
// https://www.iana.org/assignments/iana-ipv4-special-registry
fn special_v4(a: Ipv4Addr) -> Option<Location> {
    let [a, b, c, d] = a.octets();
    match (a, b, c, d) {
        (127, _, _, _) => Some(Location::Local("Loopback")),
        (10, _, _, _) | (172, 16..=31, _, _) | (192, 168, _, _) => {
            Some(Location::Local("Private network"))
        }
        (169, 254, _, _) => Some(Location::Local("Link-local")),
        (100, 64..=127, _, _) => Some(Location::Reserved("Shared address space")),
        (224..=239, _, _, _) => Some(Location::Reserved("Multicast")),
        (255, 255, 255, 255) => Some(Location::Reserved("Broadcast")),
        (0, _, _, _) | (240..=255, _, _, _) => Some(Location::Reserved("Reserved address")),
        (192, 0, 2, _) | (198, 51, 100, _) | (203, 0, 113, _) => {
            Some(Location::Reserved("Documentation"))
        }
        (198, 18..=19, _, _) => Some(Location::Reserved("Benchmarking")),
        (192, 0, 0, _)
        | (192, 31, 196, _)
        | (192, 52, 193, _)
        | (192, 88, 99, _)
        | (192, 175, 48, _) => Some(Location::Reserved("Special-purpose address")),
        _ => None,
    }
}

// https://www.iana.org/assignments/iana-ipv6-special-registry
fn special_v6(a: Ipv6Addr) -> Option<Location> {
    let s = a.segments();
    if a.is_loopback() {
        return Some(Location::Local("Loopback"));
    }
    if a.is_unspecified() {
        return Some(Location::Reserved("Unspecified address"));
    }
    match s {
        [0xfc00..=0xfdff, ..] => Some(Location::Local("Private network")),
        [0xfe80..=0xfebf, ..] => Some(Location::Local("Link-local")),
        [0xff00..=0xffff, ..] => Some(Location::Reserved("Multicast")),
        [0x2001, 0x0db8, ..] | [0x3fff, 0x0000..=0x0fff, ..] => {
            Some(Location::Reserved("Documentation"))
        }
        [0x2001, 0x0002, 0x0000, ..] => Some(Location::Reserved("Benchmarking")),
        [0x2001, 0x0000..=0x01ff, ..]
        | [0x2002, ..]
        | [0x2620, 0x004f, 0x8000, ..]
        | [0x0064, 0xff9b, ..]
        | [0x0100, ..]
        | [0x5f00, ..] => Some(Location::Reserved("Special-purpose address")),
        [0x2000..=0x3fff, ..] => None,
        _ => Some(Location::Reserved("Reserved address")),
    }
}

// Windows NLS supplies a localized country name using only local tables.
// https://learn.microsoft.com/windows/win32/api/winnls/nf-winnls-getgeoinfoex
#[cfg(windows)]
#[link(name = "kernel32")]
unsafe extern "system" {
    // Exact documented winnls.h signature; GEO_FRIENDLYNAME is 8.
    fn GetGeoInfoEx(geoname: *const u16, geotype: i32, data: *mut u16, count: i32) -> i32;
}

#[cfg(windows)]
fn local_country_name(code: [u8; 2]) -> Option<String> {
    let geo = [u16::from(code[0]), u16::from(code[1]), 0];
    let mut output = [0u16; 256];
    // SAFETY: valid null-terminated ISO code, writable output buffer, lengths
    // within documented range. Function uses only local NLS data.
    let n = unsafe { GetGeoInfoEx(geo.as_ptr(), 8, output.as_mut_ptr(), output.len() as i32) };
    if n <= 1 || n as usize > output.len() {
        return None;
    }
    String::from_utf16(&output[..n as usize - 1]).ok()
}
#[cfg(not(windows))]
fn local_country_name(_code: [u8; 2]) -> Option<String> {
    None
}

fn country_name(code: [u8; 2]) -> String {
    static NAMES: OnceLock<Mutex<HashMap<[u8; 2], String>>> = OnceLock::new();
    let make = || {
        local_country_name(code)
            .or_else(|| (code == *b"XK").then(|| "Kosovo".to_owned()))
            .unwrap_or_else(|| String::from_utf8_lossy(&code).into_owned())
    };
    match NAMES.get_or_init(Default::default).lock() {
        Ok(mut names) => names.entry(code).or_insert_with(make).clone(),
        Err(_) => make(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_and_special_before_country() {
        for (s, expected) in [
            ("127.0.0.1", Location::Local("Loopback")),
            ("::1", Location::Local("Loopback")),
            ("::ffff:127.0.0.1", Location::Local("Loopback")),
            ("192.168.1.4", Location::Local("Private network")),
            ("::ffff:192.168.1.4", Location::Local("Private network")),
            ("fc00::4", Location::Local("Private network")),
            ("fe80::1", Location::Local("Link-local")),
            ("169.254.1.1", Location::Local("Link-local")),
            (
                "100.127.255.255",
                Location::Reserved("Shared address space"),
            ),
            ("224.0.0.1", Location::Reserved("Multicast")),
            ("ff02::fb", Location::Reserved("Multicast")),
            ("255.255.255.255", Location::Reserved("Broadcast")),
            ("0.0.0.0", Location::Reserved("Reserved address")),
            ("::", Location::Reserved("Unspecified address")),
            ("192.0.2.1", Location::Reserved("Documentation")),
            ("2001:db8::1", Location::Reserved("Documentation")),
            ("3fff::1", Location::Reserved("Documentation")),
            ("203.0.113.5", Location::Reserved("Documentation")),
            ("198.18.0.0", Location::Reserved("Benchmarking")),
            ("240.0.0.1", Location::Reserved("Reserved address")),
            (
                "64:ff9b::808:808",
                Location::Reserved("Special-purpose address"),
            ),
        ] {
            assert_eq!(lookup(s.parse().unwrap()), expected, "{s}");
        }
    }

    #[test]
    fn build_with_or_without_country_data() {
        if let Some(db) = database() {
            assert!(db.validate());
            assert_eq!(data_version(), Some("2026-12"));
            assert_eq!(db.country(&[8, 8, 8, 8]), Some(*b"US"));
            assert_eq!(
                db.country(&"2001:4860:4860::8888".parse::<Ipv6Addr>().unwrap().octets()),
                Some(*b"CA")
            );
            assert!(
                matches!(lookup("8.8.8.8".parse().unwrap()), Location::Country{code,..} if code=="US")
            );
            assert_eq!(
                lookup("8.8.8.8".parse().unwrap()),
                lookup("::ffff:8.8.8.8".parse().unwrap())
            );
        } else {
            assert_eq!(data_version(), None);
            assert_eq!(lookup("8.8.8.8".parse().unwrap()), Location::Unknown);
        }
        assert!(data_source().contains("CC BY 4.0"));
    }
}
