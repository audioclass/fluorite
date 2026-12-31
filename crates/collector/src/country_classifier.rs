//! Bounded ephemeral IP lookup cache. Only country buckets are persisted.
use crate::destination::Peer;
use fluorite_history::timeline::CountryKey;
use std::{collections::HashMap, net::IpAddr};
const MAX_IPS: usize = 4096;
#[derive(Default)]
pub(crate) struct CountryClassifier {
    cache: HashMap<IpAddr, CountryKey>,
}
impl CountryClassifier {
    pub(crate) fn get(&mut self, peer: Peer) -> CountryKey {
        if peer.is_loopback() {
            return CountryKey::Loopback;
        }
        let mut ip = peer.address.ip();
        if let IpAddr::V6(v) = ip
            && let Some(v4) = v.to_ipv4_mapped()
        {
            ip = IpAddr::V4(v4);
        }
        if let Some(key) = self.cache.get(&ip) {
            return *key;
        }
        let key = match fluorite_geo::classify(ip) {
            fluorite_geo::Classification::Country(c) => {
                CountryKey::from_code(c).unwrap_or(CountryKey::Unknown)
            }
            fluorite_geo::Classification::Local(_) => CountryKey::Local,
            _ => CountryKey::Unknown,
        };
        if self.cache.len() < MAX_IPS {
            self.cache.insert(ip, key);
        }
        key
    }
    pub(crate) fn trim(&mut self) {
        if self.cache.len() >= MAX_IPS {
            self.cache.clear();
        }
    }
}
