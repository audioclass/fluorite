//! Isolated VM fixture only. The binary refuses any physical computer name
//! other than Windows11-Lab and accepts no arbitrary path, port, or scope.
#[cfg(not(windows))]
fn main() {}

#[cfg(windows)]
fn main() -> std::io::Result<()> {
    lab::run()
}
#[cfg(windows)]
mod lab {
    use fluorite_gate::{self as gate, AppId, Installation};
    use std::{
        io::{self, Write},
        os::windows::fs::MetadataExt,
        path::Path,
        ptr,
    };
    use windows_sys::{
        Win32::{
            Foundation::{FWP_E_FILTER_NOT_FOUND, FWP_E_SUBLAYER_NOT_FOUND, HANDLE},
            NetworkManagement::WindowsFilteringPlatform::*,
            Security::{SID, SID_IDENTIFIER_AUTHORITY},
            System::SystemInformation::{ComputerNamePhysicalNetBIOS, GetComputerNameExW},
        },
        core::GUID,
    };
    const A: &str = r"C:\ProgramData\fluorite-lab-fixtures\account-A\traffic.exe";
    const B: &str = r"C:\ProgramData\fluorite-lab-fixtures\account-B\traffic.exe";
    const INSTALL: &str = "c3227efc-8ddd-4686-9fef-f74bee371153";
    const PORT: u16 = 53240;
    const DENY_SUB: GUID = GUID::from_u128(0xb36aadff_ef17_4974_9fb8_bd0d9819ec17);
    const DENY_V4: GUID = GUID::from_u128(0xd9168557_93c0_4f89_b021_e70e75ebc14e);
    const DENY_V6: GUID = GUID::from_u128(0xc7df8d23_070c_4b43_8724_196b06cca3eb);
    fn fail(s: &str) -> io::Error {
        io::Error::other(s)
    }
    fn check(code: u32) -> io::Result<()> {
        if code == 0 {
            Ok(())
        } else {
            Err(fail(&format!("WFP fixture error 0x{code:08x}")))
        }
    }
    fn host_guard() -> io::Result<()> {
        let mut buffer = [0u16; 256];
        let mut n = buffer.len() as u32;
        if unsafe { GetComputerNameExW(ComputerNamePhysicalNetBIOS, buffer.as_mut_ptr(), &mut n) }
            == 0
        {
            return Err(io::Error::last_os_error());
        }
        if !String::from_utf16_lossy(&buffer[..n as usize]).eq_ignore_ascii_case("Windows11-Lab") {
            return Err(fail("Native scoped fixture runs only on Windows11-Lab"));
        }
        Ok(())
    }
    fn resolve(path: &str) -> io::Result<AppId> {
        let path = Path::new(path);
        if !path.metadata()?.is_file() || path.symlink_metadata()?.file_attributes() & 0x400 != 0 {
            return Err(fail("Fixture must be an existing non-reparse file"));
        }
        let actual = path.canonicalize()?;
        let expected = format!(r"\\?\{}", path.display());
        if !actual.to_string_lossy().eq_ignore_ascii_case(&expected) {
            return Err(fail("Fixture canonical path changed"));
        }
        AppId::from_path(path)
    }
    fn fixtures() -> io::Result<(AppId, AppId)> {
        let a = resolve(A)?;
        let b = resolve(B)?;
        if a == b {
            return Err(fail("Fixture app IDs must be distinct"));
        }
        Ok((a, b))
    }
    fn status(i: &Installation) -> io::Result<()> {
        let s = gate::snapshot(i)?;
        println!("active={} drop_ids={:?}", s.active(), s.default_drop_ids());
        for a in s.allowed() {
            println!("permit={}", a.device_path());
        }
        Ok(())
    }
    pub fn run() -> io::Result<()> {
        host_guard()?;
        let i = Installation::for_loopback_test(INSTALL, PORT)?;
        let args: Vec<_> = std::env::args().collect();
        if args.len() != 2 {
            return Err(fail(
                "status | inventory | enable | allow | revoke | disable | deny-known",
            ));
        }
        match args[1].as_str() {
            "status" => {}
            "inventory" => {
                let ids = gate::existing_ale_app_ids()?;
                println!(
                    "ALE baseline count={} system={}",
                    ids.len(),
                    ids.iter()
                        .any(|a| a.device_path().eq_ignore_ascii_case("System"))
                );
                for id in ids
                    .iter()
                    .filter(|a| a.device_path().eq_ignore_ascii_case("System"))
                {
                    println!(
                        "System identity={:?} bytes={:02x?}",
                        id.device_path(),
                        id.as_bytes()
                    );
                }
                return Ok(());
            }
            "enable" => {
                let (a, _) = fixtures()?;
                gate::enable(&i, &[a])?;
            }
            "allow" => {
                let (a, b) = fixtures()?;
                let s = gate::snapshot(&i)?;
                if !s.active() || !s.allowed().contains(&a) {
                    return Err(fail("Expected fixture baseline A"));
                }
                gate::allow(&i, &s, &b)?;
            }
            "revoke" => {
                let (a, b) = fixtures()?;
                let s = gate::snapshot(&i)?;
                if !s.active() || !s.allowed().contains(&a) || !s.allowed().contains(&b) {
                    return Err(fail("Expected both fixtures permitted"));
                }
                gate::revoke(&i, &s, &b)?;
            }
            "disable" => {
                let s = gate::snapshot(&i)?;
                if s.active() {
                    gate::disable(&i, &s)?;
                }
            }
            "deny-known" => {
                let (a, _) = fixtures()?;
                let s = gate::snapshot(&i)?;
                if !s.active() || !s.allowed().contains(&a) {
                    return Err(fail("Fixture A must be gate-permitted"));
                }
                independent_deny(&a)?;
            }
            _ => return Err(fail("Unknown fixture operation")),
        }
        status(&i)
    }
    struct Engine(HANDLE);
    impl Engine {
        fn open(dynamic: bool) -> io::Result<Self> {
            let s = FWPM_SESSION0 {
                flags: if dynamic {
                    FWPM_SESSION_FLAG_DYNAMIC
                } else {
                    0
                },
                txnWaitTimeoutInMSec: 1000,
                ..Default::default()
            };
            let mut h = ptr::null_mut();
            check(unsafe { FwpmEngineOpen0(ptr::null(), 10, ptr::null(), &s, &mut h) })?;
            if h.is_null() {
                return Err(fail("Missing fixture engine"));
            }
            Ok(Self(h))
        }
    }
    impl Drop for Engine {
        fn drop(&mut self) {
            unsafe {
                FwpmEngineClose0(self.0);
            }
        }
    }
    fn absent(e: &Engine) -> io::Result<()> {
        let mut p = ptr::null_mut();
        let r = unsafe { FwpmSubLayerGetByKey0(e.0, &DENY_SUB, &mut p) };
        if !p.is_null() {
            unsafe {
                FwpmFreeMemory0((&mut p as *mut *mut FWPM_SUBLAYER0).cast());
            }
        }
        if r != FWP_E_SUBLAYER_NOT_FOUND as u32 {
            return Err(fail("Independent fixture sublayer not proven absent"));
        }
        for k in [DENY_V4, DENY_V6] {
            let mut p = ptr::null_mut();
            let r = unsafe { FwpmFilterGetByKey0(e.0, &k, &mut p) };
            if !p.is_null() {
                unsafe {
                    FwpmFreeMemory0((&mut p as *mut *mut FWPM_FILTER0).cast());
                }
            }
            if r != FWP_E_FILTER_NOT_FOUND as u32 {
                return Err(fail("Independent fixture filter not proven absent"));
            }
        }
        Ok(())
    }
    fn condition(key: GUID, ty: i32, value: FWP_CONDITION_VALUE0_0) -> FWPM_FILTER_CONDITION0 {
        FWPM_FILTER_CONDITION0 {
            fieldKey: key,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: ty,
                Anonymous: value,
            },
        }
    }
    fn independent_deny(app: &AppId) -> io::Result<()> {
        let e = Engine::open(true)?;
        check(unsafe { FwpmTransactionBegin0(e.0, 0) })?;
        absent(&e)?;
        let mut name: Vec<u16> = "fluorite isolated independent deny fixture"
            .encode_utf16()
            .chain(Some(0))
            .collect();
        let display = FWPM_DISPLAY_DATA0 {
            name: name.as_mut_ptr(),
            description: ptr::null_mut(),
        };
        let sub = FWPM_SUBLAYER0 {
            subLayerKey: DENY_SUB,
            displayData: display,
            weight: 0x1000,
            ..Default::default()
        };
        check(unsafe { FwpmSubLayerAdd0(e.0, &sub, ptr::null_mut()) })?;
        let mut app_bytes = app.as_bytes().to_vec();
        let mut app_blob = FWP_BYTE_BLOB {
            size: app_bytes.len() as u32,
            data: app_bytes.as_mut_ptr(),
        };
        let mut desktop = SID {
            Revision: 1,
            SubAuthorityCount: 1,
            IdentifierAuthority: SID_IDENTIFIER_AUTHORITY { Value: [0; 6] },
            SubAuthority: [0],
        };
        let mut v6 = FWP_BYTE_ARRAY16 {
            byteArray16: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
        };
        let mut ids = [0u64; 2];
        for (idx, (key, layer)) in [
            (DENY_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V4),
            (DENY_V6, FWPM_LAYER_ALE_AUTH_CONNECT_V6),
        ]
        .into_iter()
        .enumerate()
        {
            let mut conditions = [
                condition(
                    FWPM_CONDITION_ALE_PACKAGE_ID,
                    FWP_SID,
                    FWP_CONDITION_VALUE0_0 { sid: &mut desktop },
                ),
                condition(
                    FWPM_CONDITION_ALE_APP_ID,
                    FWP_BYTE_BLOB_TYPE,
                    FWP_CONDITION_VALUE0_0 {
                        byteBlob: &mut app_blob,
                    },
                ),
                condition(
                    FWPM_CONDITION_IP_REMOTE_PORT,
                    FWP_UINT16,
                    FWP_CONDITION_VALUE0_0 { uint16: PORT },
                ),
                if idx == 0 {
                    condition(
                        FWPM_CONDITION_IP_REMOTE_ADDRESS,
                        FWP_UINT32,
                        FWP_CONDITION_VALUE0_0 { uint32: 0x7f000001 },
                    )
                } else {
                    condition(
                        FWPM_CONDITION_IP_REMOTE_ADDRESS,
                        FWP_BYTE_ARRAY16_TYPE,
                        FWP_CONDITION_VALUE0_0 {
                            byteArray16: &mut v6,
                        },
                    )
                },
            ];
            let row = FWPM_FILTER0 {
                filterKey: key,
                displayData: display,
                layerKey: layer,
                subLayerKey: DENY_SUB,
                weight: FWP_VALUE0 {
                    r#type: FWP_UINT8,
                    Anonymous: FWP_VALUE0_0 { uint8: 1 },
                },
                numFilterConditions: conditions.len() as u32,
                filterCondition: conditions.as_mut_ptr(),
                action: FWPM_ACTION0 {
                    r#type: FWP_ACTION_BLOCK,
                    ..Default::default()
                },
                ..Default::default()
            };
            check(unsafe { FwpmFilterAdd0(e.0, &row, ptr::null_mut(), &mut ids[idx]) })?;
        }
        check(unsafe { FwpmTransactionCommit0(e.0) })?;
        println!("DENY_READY ids={ids:?}; expires in 45s or on process exit");
        io::stdout().flush()?;
        std::thread::sleep(std::time::Duration::from_secs(45));
        drop(e);
        absent(&Engine::open(false)?)?;
        println!("DENY_REMOVED");
        Ok(())
    }
}
