//! Offline approximate IP-country enrichment. Never performs a DNS query,
//! contacts a service, adds telemetry, or attributes a service/owner to IP.
#[path = "geo_format.rs"]
mod format;
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::OnceLock,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Classification {
    Country([u8; 2]),
    Local(&'static str),
    Reserved(&'static str),
    Unknown,
}

const SOURCE: &str =
    "IP country estimates by DB-IP (includes GeoNames data), CC BY 4.0; modified format.";
pub fn data_source() -> &'static str {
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

pub fn data_version() -> Option<&'static str> {
    database().map(|d| d.version)
}

pub fn classify(ip: IpAddr) -> Classification {
    let ip = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        _ => ip,
    };
    if let Some(location) = special(ip) {
        return location;
    }
    let Some(db) = database() else {
        return Classification::Unknown;
    };
    let code = match ip {
        IpAddr::V4(a) => db.country(&a.octets()),
        IpAddr::V6(a) => db.country(&a.octets()),
    };
    match code {
        Some(code) => Classification::Country(code),
        None => Classification::Unknown,
    }
}

fn special(ip: IpAddr) -> Option<Classification> {
    match ip {
        IpAddr::V4(a) => special_v4(a),
        IpAddr::V6(a) => special_v6(a),
    }
}

// Conservative IP-purpose labels rather than attempting to geolocate
// protocol infrastructure, special Anycast prefixes, or translated IPs.
// https://www.iana.org/assignments/iana-ipv4-special-registry
fn special_v4(a: Ipv4Addr) -> Option<Classification> {
    let [a, b, c, d] = a.octets();
    match (a, b, c, d) {
        (127, _, _, _) => Some(Classification::Local("Loopback")),
        (10, _, _, _) | (172, 16..=31, _, _) | (192, 168, _, _) => {
            Some(Classification::Local("Private network"))
        }
        (169, 254, _, _) => Some(Classification::Local("Link-local")),
        (100, 64..=127, _, _) => Some(Classification::Reserved("Shared address space")),
        (224..=239, _, _, _) => Some(Classification::Reserved("Multicast")),
        (255, 255, 255, 255) => Some(Classification::Reserved("Broadcast")),
        (0, _, _, _) | (240..=255, _, _, _) => Some(Classification::Reserved("Reserved address")),
        (192, 0, 2, _) | (198, 51, 100, _) | (203, 0, 113, _) => {
            Some(Classification::Reserved("Documentation"))
        }
        (198, 18..=19, _, _) => Some(Classification::Reserved("Benchmarking")),
        (192, 0, 0, _)
        | (192, 31, 196, _)
        | (192, 52, 193, _)
        | (192, 88, 99, _)
        | (192, 175, 48, _) => Some(Classification::Reserved("Special-purpose address")),
        _ => None,
    }
}

// https://www.iana.org/assignments/iana-ipv6-special-registry
fn special_v6(a: Ipv6Addr) -> Option<Classification> {
    let s = a.segments();
    if a.is_loopback() {
        return Some(Classification::Local("Loopback"));
    }
    if a.is_unspecified() {
        return Some(Classification::Reserved("Unspecified address"));
    }
    match s {
        [0xfc00..=0xfdff, ..] => Some(Classification::Local("Private network")),
        [0xfe80..=0xfebf, ..] => Some(Classification::Local("Link-local")),
        [0xff00..=0xffff, ..] => Some(Classification::Reserved("Multicast")),
        [0x2001, 0x0db8, ..] | [0x3fff, 0x0000..=0x0fff, ..] => {
            Some(Classification::Reserved("Documentation"))
        }
        [0x2001, 0x0002, 0x0000, ..] => Some(Classification::Reserved("Benchmarking")),
        [0x2001, 0x0000..=0x01ff, ..]
        | [0x2002, ..]
        | [0x2620, 0x004f, 0x8000, ..]
        | [0x0064, 0xff9b, ..]
        | [0x0100, ..]
        | [0x5f00, ..] => Some(Classification::Reserved("Special-purpose address")),
        [0x2000..=0x3fff, ..] => None,
        _ => Some(Classification::Reserved("Reserved address")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn pinned_data_or_known_unknown() {
        if let Some(db) = database() {
            assert!(db.validate());
            assert_eq!(data_version(), Some("2026-12"));
            assert_eq!(
                classify("8.8.8.8".parse().unwrap()),
                Classification::Country(*b"US")
            );
        } else {
            assert_eq!(
                classify("8.8.8.8".parse().unwrap()),
                Classification::Unknown
            );
        }
        assert_eq!(
            classify("::ffff:127.0.0.1".parse().unwrap()),
            Classification::Local("Loopback")
        );
    }
}
