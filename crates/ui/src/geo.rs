//! Presentation of the shared offline approximate country classification.
//! Windows NLS country names are fetched locally only in the foreground.
use std::{
    collections::HashMap,
    net::IpAddr,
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
pub(super) fn data_source() -> &'static str {
    fluorite_geo::data_source()
}
pub(super) fn data_version() -> Option<&'static str> {
    fluorite_geo::data_version()
}
pub(super) fn lookup(ip: IpAddr) -> Location {
    use fluorite_geo::Classification;
    match fluorite_geo::classify(ip) {
        Classification::Country(code) => Location::Country {
            code: String::from_utf8_lossy(&code).into_owned(),
            name: country_name(code),
        },
        Classification::Local(s) => Location::Local(s),
        Classification::Reserved(s) => Location::Reserved(s),
        Classification::Unknown => Location::Unknown,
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

pub(super) fn country_name(code: [u8; 2]) -> String {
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
        if data_version().is_some() {
            assert_eq!(data_version(), Some("2026-12"));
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
