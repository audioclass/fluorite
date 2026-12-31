//! Internal packed database, shared by build-time validation and the UI.
//! Every complete partition starts at zero; a start-only record inherits up
//! to the next start (the last ends at the family maximum). ZZ is unknown.
use std::str;

pub const MAGIC: &[u8; 8] = b"FGEO1\0\0\0";
pub const HEADER: usize = 28;

#[derive(Clone, Copy)]
pub struct Database<'a> {
    pub version: &'a str,
    codes: &'a [u8],
    v4: &'a [u8],
    v6: &'a [u8],
}

impl<'a> Database<'a> {
    // Only inspect the header and dictionary here; the build script validated
    // every record before the immutable bytes were linked into the UI.
    pub fn parse(bytes: &'a [u8]) -> Option<Self> {
        let header = bytes.get(..HEADER)?;
        if header.get(..8)? != MAGIC || header[15] != 0 {
            return None;
        }
        let version = str::from_utf8(&header[8..15]).ok()?;
        let v = version.as_bytes();
        if v[4] != b'-'
            || v.iter()
                .enumerate()
                .any(|(i, b)| i != 4 && !b.is_ascii_digit())
            || !(1..=12).contains(&version[5..7].parse::<u8>().ok()?)
        {
            return None;
        }
        let count = |i: usize| -> Option<usize> {
            Some(u32::from_le_bytes(header.get(i..i + 4)?.try_into().ok()?) as usize)
        };
        let n4 = count(16)?;
        let n6 = count(20)?;
        let nc = count(24)?;
        if n4 == 0 || n6 == 0 || !(1..=255).contains(&nc) {
            return None;
        }
        let d = HEADER.checked_add(nc.checked_mul(2)?)?;
        let f = d.checked_add(n4.checked_mul(5)?)?;
        let e = f.checked_add(n6.checked_mul(17)?)?;
        if e != bytes.len() {
            return None;
        }
        let codes = &bytes[HEADER..d];
        let (pairs, remainder) = codes.as_chunks::<2>();
        if !remainder.is_empty()
            || pairs.iter().any(|c| !c.iter().all(u8::is_ascii_uppercase))
            || pairs.windows(2).any(|p| p[0] >= p[1])
        {
            return None;
        }
        Some(Self {
            version,
            codes,
            v4: &bytes[d..f],
            v6: &bytes[f..e],
        })
    }

    #[allow(dead_code)] // Used by the build script and tests, not runtime lookup.
    pub fn validate(self) -> bool {
        let count = self.codes.len() / 2;
        [(self.v4, 4), (self.v6, 16)].into_iter().all(|(data, w)| {
            data[..w].iter().all(|b| *b == 0)
                && data.chunks_exact(w + 1).all(|r| usize::from(r[w]) < count)
                && data
                    .chunks_exact(w + 1)
                    .zip(data.chunks_exact(w + 1).skip(1))
                    .all(|(a, b)| a[..w] < b[..w])
        })
    }

    pub fn country(self, ip: &[u8]) -> Option<[u8; 2]> {
        let (data, w) = match ip.len() {
            4 => (self.v4, 4),
            16 => (self.v6, 16),
            _ => return None,
        };
        let (mut lo, mut hi) = (0, data.len() / (w + 1));
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let p = mid * (w + 1);
            if &data[p..p + w] <= ip {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        let r = lo.checked_sub(1)? * (w + 1);
        let i = usize::from(data[r + w]) * 2;
        let code: [u8; 2] = self.codes.get(i..i + 2)?.try_into().ok()?;
        (code != *b"ZZ").then_some(code)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fixture() -> Vec<u8> {
        let mut b = MAGIC.to_vec();
        b.extend_from_slice(b"2026-12\0");
        for n in [3u32, 3, 3] {
            b.extend_from_slice(&n.to_le_bytes());
        }
        b.extend_from_slice(b"CAUSZZ");
        b.extend_from_slice(&[0, 0, 0, 0, 2, 1, 0, 0, 0, 1, 2, 0, 0, 0, 0]);
        for (n, c) in [(0u128, 2), (0x2000u128 << 112, 1), (0x3000u128 << 112, 0)] {
            b.extend_from_slice(&n.to_be_bytes());
            b.push(c);
        }
        b
    }

    #[test]
    fn complete_partition_bounds_and_unknown() {
        let b = fixture();
        let db = Database::parse(&b).unwrap();
        assert!(db.validate());
        assert_eq!(db.country(&[0, 255, 255, 255]), None);
        assert_eq!(db.country(&[1, 0, 0, 0]), Some(*b"US"));
        assert_eq!(db.country(&[1, 255, 255, 255]), Some(*b"US"));
        assert_eq!(db.country(&[2, 0, 0, 0]), Some(*b"CA"));
        assert_eq!(db.country(&[255; 4]), Some(*b"CA"));
        assert_eq!(db.country(&0u128.to_be_bytes()), None);
        assert_eq!(db.country(&(0x2000u128 << 112).to_be_bytes()), Some(*b"US"));
        assert_eq!(db.country(&u128::MAX.to_be_bytes()), Some(*b"CA"));
    }
    #[test]
    fn malformed_rejected() {
        let mut b = fixture();
        assert!(Database::parse(&b[..b.len() - 1]).is_none());
        b[HEADER + 6] = 1; // invalid nonzero first address
        assert!(!Database::parse(&b).unwrap().validate());
        let mut b = fixture();
        b[HEADER + 6 + 4] = 255;
        assert!(!Database::parse(&b).unwrap().validate());
        let mut b = fixture();
        b[HEADER + 6 + 5] = 0; // duplicate start
        assert!(!Database::parse(&b).unwrap().validate());
        let mut b = fixture();
        b[HEADER] = b'c';
        assert!(Database::parse(&b).is_none());
    }
}
