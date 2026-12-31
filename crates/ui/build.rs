//! No implicit downloads. Explicitly prepared, pinned local data is
//! validated once at build time and linked only into the foreground UI.
#[allow(dead_code)]
#[path = "src/geo_format.rs"]
mod format;
use std::{env, fs, path::PathBuf};

fn main() {
    println!("cargo:rustc-check-cfg=cfg(fluorite_country_data)");
    println!("cargo:rerun-if-changed=src/geo_format.rs");
    let path = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").expect("manifest dir"))
        .join("../../.local/geo/dbip-country-lite.bin");
    println!("cargo:rerun-if-changed={}", path.display());
    let data = match fs::read(&path) {
        Ok(data) => data,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
        Err(e) => panic!("Cannot read prepared country database: {e}"),
    };
    // The converter pins the input and output SHA256. A second cheap check
    // rejects stale/accidentally modified prepared files without adding
    // a build dependency or claiming a cryptographic signature.
    assert_eq!(
        data.len(),
        7_690_433,
        "unexpected prepared country data length"
    );
    let fingerprint = data.iter().fold(0xcbf29ce484222325u64, |acc, byte| {
        (acc ^ u64::from(*byte)).wrapping_mul(0x100000001b3)
    });
    assert_eq!(
        fingerprint, 0x610584ffadaf0d82,
        "prepared country data changed; rerun the pinned converter"
    );
    let db = format::Database::parse(&data).expect("invalid country database header");
    assert!(db.validate(), "invalid country database partition");
    assert_eq!(db.version, "2026-12", "country release not approved");
    let path = path.canonicalize().expect("country data path");
    println!("cargo:rustc-env=FLUORITE_COUNTRY_DATA={}", path.display());
    println!("cargo:rustc-cfg=fluorite_country_data");
}
