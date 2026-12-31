//! Disposable Windows11-Lab only. One scoped persistent WFP block fixture;
//! no policy-default changes, no arbitrary application/port inputs.
#[cfg(windows)]
pub mod win {
    use std::{io, ptr, slice};
    use windows_sys::{
        Win32::{
            Foundation::{FWP_E_FILTER_NOT_FOUND, FWP_E_SUBLAYER_NOT_FOUND, HANDLE},
            NetworkManagement::WindowsFilteringPlatform::*,
        },
        core::GUID,
    };
    const SUB: GUID = GUID::from_u128(0x33fc736a_7d8e_442c_8888_c384d1e858f3);
    const FILTER: GUID = GUID::from_u128(0x0b1ae1a1_4499_49e5_aec1_67b1201f4360);
    const PATH: &str = r"C:\ProgramData\fluorite-lab-fixtures\fw-A\traffic.exe";
    const NAME: &str = "fluorite isolated persistent WFP qualification";
    const PORT: u16 = 53231;
    const IP: u32 = 0x7f000001;
    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(Some(0)).collect()
    }
    fn check(n: u32) -> io::Result<()> {
        if n == 0 {
            Ok(())
        } else {
            Err(io::Error::other(format!("WFP error 0x{n:08x}")))
        }
    }
    fn same(a: &GUID, b: &GUID) -> bool {
        a.data1 == b.data1 && a.data2 == b.data2 && a.data3 == b.data3 && a.data4 == b.data4
    }
    struct Engine(HANDLE);
    impl Drop for Engine {
        fn drop(&mut self) {
            unsafe {
                FwpmEngineClose0(self.0);
            }
        }
    }
    struct Mem<T>(*mut T);
    impl<T> Drop for Mem<T> {
        fn drop(&mut self) {
            unsafe { FwpmFreeMemory0((&mut self.0 as *mut *mut T).cast()) }
        }
    }
    fn engine() -> io::Result<Engine> {
        let mut h = ptr::null_mut();
        let s = FWPM_SESSION0 {
            txnWaitTimeoutInMSec: 1000,
            ..Default::default()
        };
        check(unsafe { FwpmEngineOpen0(ptr::null(), 10, ptr::null(), &s, &mut h) })?;
        Ok(Engine(h))
    }
    fn app() -> io::Result<Mem<FWP_BYTE_BLOB>> {
        let mut p = ptr::null_mut();
        check(unsafe { FwpmGetAppIdFromFileName0(wide(PATH).as_ptr(), &mut p) })?;
        if p.is_null() {
            return Err(io::Error::other("Missing app ID"));
        }
        Ok(Mem(p))
    }
    fn sub(e: &Engine) -> io::Result<Option<Mem<FWPM_SUBLAYER0>>> {
        let mut p = ptr::null_mut();
        let r = unsafe { FwpmSubLayerGetByKey0(e.0, &SUB, &mut p) };
        if r == FWP_E_SUBLAYER_NOT_FOUND as u32 {
            return Ok(None);
        }
        check(r)?;
        if p.is_null() {
            return Err(io::Error::other("Missing sublayer"));
        }
        Ok(Some(Mem(p)))
    }
    fn filter(e: &Engine) -> io::Result<Option<Mem<FWPM_FILTER0>>> {
        let mut p = ptr::null_mut();
        let r = unsafe { FwpmFilterGetByKey0(e.0, &FILTER, &mut p) };
        if r == FWP_E_FILTER_NOT_FOUND as u32 {
            return Ok(None);
        }
        check(r)?;
        if p.is_null() {
            return Err(io::Error::other("Missing filter"));
        }
        Ok(Some(Mem(p)))
    }
    fn label(p: *mut u16) -> bool {
        if p.is_null() {
            return false;
        }
        let w = wide(NAME);
        for (i, v) in w.iter().enumerate() {
            if unsafe { *p.add(i) } != *v {
                return false;
            }
        }
        true
    }
    fn verify(e: &Engine, a: &Mem<FWP_BYTE_BLOB>) -> io::Result<bool> {
        match (sub(e)?, filter(e)?) {
            (None, None) => Ok(false),
            (Some(s), Some(f)) => {
                let (s, f) = unsafe { (&*s.0, &*f.0) };
                println!(
                    "Sublayer key={} label={} flags={} weight={} provider_null={}; filter key={} sub={} layer={} label={} flags={} action={} condition_count={} provider_null={}",
                    same(&s.subLayerKey, &SUB),
                    label(s.displayData.name),
                    s.flags,
                    s.weight,
                    s.providerKey.is_null(),
                    same(&f.filterKey, &FILTER),
                    same(&f.subLayerKey, &SUB),
                    same(&f.layerKey, &FWPM_LAYER_ALE_AUTH_CONNECT_V4),
                    label(f.displayData.name),
                    f.flags,
                    f.action.r#type,
                    f.numFilterConditions,
                    f.providerKey.is_null()
                );
                if !same(&s.subLayerKey, &SUB)
                    || !label(s.displayData.name)
                    || s.flags != FWPM_SUBLAYER_FLAG_PERSISTENT
                    || !matches!(s.weight, 0x2000 | 0x2001)
                    || !s.providerKey.is_null()
                    || !same(&f.filterKey, &FILTER)
                    || !same(&f.subLayerKey, &SUB)
                    || !same(&f.layerKey, &FWPM_LAYER_ALE_AUTH_CONNECT_V4)
                    || !label(f.displayData.name)
                    || !matches!(f.flags, 1 | 65)
                    || f.action.r#type != FWP_ACTION_BLOCK
                    || f.numFilterConditions != 4
                    || f.filterCondition.is_null()
                    || !f.providerKey.is_null()
                {
                    return Err(io::Error::other(
                        "WFP identity/scope mismatch; no modification",
                    ));
                }
                let mut seen = [false; 4];
                let expected = unsafe { &*a.0 };
                for c in unsafe { slice::from_raw_parts(f.filterCondition, 4) } {
                    if c.matchType != FWP_MATCH_EQUAL {
                        return Err(io::Error::other("Unexpected match type"));
                    }
                    let v = &c.conditionValue;
                    let index = if same(&c.fieldKey, &FWPM_CONDITION_ALE_APP_ID)
                        && v.r#type == FWP_BYTE_BLOB_TYPE
                    {
                        let blob = unsafe { v.Anonymous.byteBlob.as_ref() }
                            .ok_or_else(|| io::Error::other("Missing blob"))?;
                        if blob.size != expected.size
                            || blob.data.is_null()
                            || expected.data.is_null()
                            || unsafe { slice::from_raw_parts(blob.data, blob.size as usize) }
                                != unsafe {
                                    slice::from_raw_parts(expected.data, expected.size as usize)
                                }
                        {
                            return Err(io::Error::other("Unexpected app ID"));
                        }
                        0
                    } else if same(&c.fieldKey, &FWPM_CONDITION_IP_REMOTE_PORT)
                        && v.r#type == FWP_UINT16
                        && unsafe { v.Anonymous.uint16 } == PORT
                    {
                        1
                    } else if same(&c.fieldKey, &FWPM_CONDITION_IP_PROTOCOL)
                        && v.r#type == FWP_UINT8
                        && unsafe { v.Anonymous.uint8 } == 6
                    {
                        2
                    } else if same(&c.fieldKey, &FWPM_CONDITION_IP_REMOTE_ADDRESS)
                        && v.r#type == FWP_UINT32
                        && unsafe { v.Anonymous.uint32 } == IP
                    {
                        3
                    } else {
                        return Err(io::Error::other("Unexpected filter condition"));
                    };
                    if seen[index] {
                        return Err(io::Error::other("Duplicate condition"));
                    }
                    seen[index] = true;
                }
                Ok(seen.iter().all(|x| *x))
            }
            _ => Err(io::Error::other(
                "Partial WFP fixture; refusing modification",
            )),
        }
    }
    fn condition(
        field_key: GUID,
        ty: i32,
        value: FWP_CONDITION_VALUE0_0,
    ) -> FWPM_FILTER_CONDITION0 {
        FWPM_FILTER_CONDITION0 {
            fieldKey: field_key,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: ty,
                Anonymous: value,
            },
        }
    }
    fn add(e: &Engine, a: &Mem<FWP_BYTE_BLOB>) -> io::Result<()> {
        let mut name = wide(NAME);
        let display = FWPM_DISPLAY_DATA0 {
            name: name.as_mut_ptr(),
            description: ptr::null_mut(),
        };
        let sub = FWPM_SUBLAYER0 {
            subLayerKey: SUB,
            displayData: display,
            flags: FWPM_SUBLAYER_FLAG_PERSISTENT,
            weight: 0x2000,
            ..Default::default()
        };
        check(unsafe { FwpmSubLayerAdd0(e.0, &sub, ptr::null_mut()) })?;
        let mut conditions = [
            condition(
                FWPM_CONDITION_ALE_APP_ID,
                FWP_BYTE_BLOB_TYPE,
                FWP_CONDITION_VALUE0_0 { byteBlob: a.0 },
            ),
            condition(
                FWPM_CONDITION_IP_REMOTE_PORT,
                FWP_UINT16,
                FWP_CONDITION_VALUE0_0 { uint16: PORT },
            ),
            condition(
                FWPM_CONDITION_IP_PROTOCOL,
                FWP_UINT8,
                FWP_CONDITION_VALUE0_0 { uint8: 6 },
            ),
            condition(
                FWPM_CONDITION_IP_REMOTE_ADDRESS,
                FWP_UINT32,
                FWP_CONDITION_VALUE0_0 { uint32: IP },
            ),
        ];
        let f = FWPM_FILTER0 {
            filterKey: FILTER,
            displayData: display,
            flags: FWPM_FILTER_FLAG_PERSISTENT,
            layerKey: FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            subLayerKey: SUB,
            weight: FWP_VALUE0 {
                r#type: FWP_UINT8,
                Anonymous: FWP_VALUE0_0 { uint8: 1 },
            },
            numFilterConditions: 4,
            filterCondition: conditions.as_mut_ptr(),
            action: FWPM_ACTION0 {
                r#type: FWP_ACTION_BLOCK,
                ..Default::default()
            },
            ..Default::default()
        };
        check(unsafe { FwpmFilterAdd0(e.0, &f, ptr::null_mut(), ptr::null_mut()) })
    }

    fn events(e: &Engine, a: &Mem<FWP_BYTE_BLOB>) -> io::Result<()> {
        if !verify(e, a)? {
            return Err(io::Error::other("No verified fixture"));
        }
        let f = filter(e)?.ok_or_else(|| io::Error::other("Missing filter"))?;
        let id = unsafe { (*f.0).filterId };
        let mut option = ptr::null_mut();
        check(unsafe { FwpmEngineGetOption0(e.0, FWPM_ENGINE_COLLECT_NET_EVENTS, &mut option) })?;
        if option.is_null() {
            return Err(io::Error::other("Missing collection option"));
        }
        let option = Mem(option);
        let v = unsafe { &*option.0 };
        let enabled = if v.r#type == FWP_UINT32 {
            (unsafe { v.Anonymous.uint32 }) != 0
        } else if v.r#type == FWP_UINT8 {
            (unsafe { v.Anonymous.uint8 }) != 0
        } else {
            return Err(io::Error::other("Unexpected event option type"));
        };
        println!("Existing WFP event collection enabled={enabled} (not modified)");
        if !enabled {
            return Ok(());
        }
        let mut end = windows_sys::Win32::Foundation::FILETIME::default();
        unsafe { windows_sys::Win32::System::SystemInformation::GetSystemTimeAsFileTime(&mut end) };
        let ticks = ((end.dwHighDateTime as u64) << 32) | end.dwLowDateTime as u64;
        let start = ticks.saturating_sub(60 * 10_000_000);
        let mut conditions = [
            condition(
                FWPM_CONDITION_ALE_APP_ID,
                FWP_BYTE_BLOB_TYPE,
                FWP_CONDITION_VALUE0_0 { byteBlob: a.0 },
            ),
            condition(
                FWPM_CONDITION_IP_REMOTE_PORT,
                FWP_UINT16,
                FWP_CONDITION_VALUE0_0 { uint16: PORT },
            ),
        ];
        let template = FWPM_NET_EVENT_ENUM_TEMPLATE0 {
            startTime: windows_sys::Win32::Foundation::FILETIME {
                dwLowDateTime: start as u32,
                dwHighDateTime: (start >> 32) as u32,
            },
            endTime: end,
            numFilterConditions: 2,
            filterCondition: conditions.as_mut_ptr(),
        };
        let mut handle = ptr::null_mut();
        check(unsafe { FwpmNetEventCreateEnumHandle0(e.0, &template, &mut handle) })?;
        let result = (|| {
            let mut events = ptr::null_mut();
            let mut count = 0;
            check(unsafe { FwpmNetEventEnum0(e.0, handle, 128, &mut events, &mut count) })?;
            let events = Mem(events);
            if count > 128 || (count > 0 && events.0.is_null()) {
                return Err(io::Error::other("Invalid event results"));
            }
            let mut matches = 0;
            if count > 0 {
                for p in unsafe { slice::from_raw_parts(events.0, count as usize) } {
                    let row =
                        unsafe { p.as_ref() }.ok_or_else(|| io::Error::other("Missing event"))?;
                    if row.r#type != FWPM_NET_EVENT_TYPE_CLASSIFY_DROP {
                        continue;
                    }
                    let drop = unsafe { row.Anonymous.classifyDrop.as_ref() }
                        .ok_or_else(|| io::Error::other("Missing drop metadata"))?;
                    let blob = &row.header.appId;
                    let expected = unsafe { &*a.0 };
                    if drop.filterId == id
                        && row.header.flags & FWPM_NET_EVENT_FLAG_APP_ID_SET != 0
                        && row.header.remotePort == PORT
                        && !blob.data.is_null()
                        && !expected.data.is_null()
                        && blob.size == expected.size
                        && unsafe { slice::from_raw_parts(blob.data, blob.size as usize) }
                            == unsafe {
                                slice::from_raw_parts(expected.data, expected.size as usize)
                            }
                    {
                        matches += 1;
                    }
                }
            }
            println!("Exact owned-filter/app/port block events in past minute={matches}");
            Ok(())
        })();
        let _ = unsafe { FwpmNetEventDestroyEnumHandle0(e.0, handle) };
        result
    }

    const POLICY_SUB: GUID = GUID::from_u128(0xf28c3b85_3d51_43ad_87f8_97ebc6c9f644);
    const OTHER_SUB: GUID = GUID::from_u128(0x5c832321_b5cd_478f_9891_392eba3078f2);
    const DEFAULT_FILTER: GUID = GUID::from_u128(0x50c90e46_344c_4058_8545_5fef5b89787a);
    const ALLOW_FILTER: GUID = GUID::from_u128(0xcd267192_3512_4714_9725_7ddd88ac7f6e);
    const OTHER_FILTER: GUID = GUID::from_u128(0x16ff53ba_d492_4f9b_8b57_a65dd7548123);
    const POLICY_PORT: u16 = 53232;
    fn policy_absent(e: &Engine) -> io::Result<()> {
        for key in [POLICY_SUB, OTHER_SUB] {
            let mut p = ptr::null_mut();
            let r = unsafe { FwpmSubLayerGetByKey0(e.0, &key, &mut p) };
            if r != FWP_E_SUBLAYER_NOT_FOUND as u32 {
                if r == 0 {
                    let _owned = Mem(p);
                    return Err(io::Error::other(
                        "Arbitration fixture sublayer already exists",
                    ));
                }
                check(r)?;
            }
        }
        for key in [DEFAULT_FILTER, ALLOW_FILTER, OTHER_FILTER] {
            let mut p = ptr::null_mut();
            let r = unsafe { FwpmFilterGetByKey0(e.0, &key, &mut p) };
            if r != FWP_E_FILTER_NOT_FOUND as u32 {
                if r == 0 {
                    let _owned = Mem(p);
                    return Err(io::Error::other(
                        "Arbitration fixture filter already exists",
                    ));
                }
                check(r)?;
            }
        }
        Ok(())
    }
    fn add_policy_sub(e: &Engine, key: GUID, weight: u16) -> io::Result<()> {
        let mut name = wide(NAME);
        let d = FWPM_DISPLAY_DATA0 {
            name: name.as_mut_ptr(),
            description: ptr::null_mut(),
        };
        let s = FWPM_SUBLAYER0 {
            subLayerKey: key,
            weight,
            displayData: d,
            ..Default::default()
        };
        check(unsafe { FwpmSubLayerAdd0(e.0, &s, ptr::null_mut()) })
    }
    fn add_policy_filter(
        e: &Engine,
        key: GUID,
        sub: GUID,
        weight: u8,
        action: u32,
        app: Option<&Mem<FWP_BYTE_BLOB>>,
    ) -> io::Result<()> {
        let mut name = wide(NAME);
        let d = FWPM_DISPLAY_DATA0 {
            name: name.as_mut_ptr(),
            description: ptr::null_mut(),
        };
        let mut c = vec![
            condition(
                FWPM_CONDITION_IP_REMOTE_PORT,
                FWP_UINT16,
                FWP_CONDITION_VALUE0_0 {
                    uint16: POLICY_PORT,
                },
            ),
            condition(
                FWPM_CONDITION_IP_PROTOCOL,
                FWP_UINT8,
                FWP_CONDITION_VALUE0_0 { uint8: 6 },
            ),
            condition(
                FWPM_CONDITION_IP_REMOTE_ADDRESS,
                FWP_UINT32,
                FWP_CONDITION_VALUE0_0 { uint32: IP },
            ),
        ];
        if let Some(a) = app {
            c.push(condition(
                FWPM_CONDITION_ALE_APP_ID,
                FWP_BYTE_BLOB_TYPE,
                FWP_CONDITION_VALUE0_0 { byteBlob: a.0 },
            ));
        }
        let f = FWPM_FILTER0 {
            filterKey: key,
            displayData: d,
            layerKey: FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            subLayerKey: sub,
            weight: FWP_VALUE0 {
                r#type: FWP_UINT8,
                Anonymous: FWP_VALUE0_0 { uint8: weight },
            },
            numFilterConditions: c.len() as u32,
            filterCondition: c.as_mut_ptr(),
            action: FWPM_ACTION0 {
                r#type: action,
                ..Default::default()
            },
            ..Default::default()
        };
        check(unsafe { FwpmFilterAdd0(e.0, &f, ptr::null_mut(), ptr::null_mut()) })
    }
    // Dynamic lifetime only for the disposable arbitration experiment.
    // Production persistence was separately demonstrated.
    fn arbitration(independent_deny: bool) -> io::Result<()> {
        let mut h = ptr::null_mut();
        let s = FWPM_SESSION0 {
            flags: FWPM_SESSION_FLAG_DYNAMIC,
            txnWaitTimeoutInMSec: 1000,
            ..Default::default()
        };
        check(unsafe { FwpmEngineOpen0(ptr::null(), 10, ptr::null(), &s, &mut h) })?;
        let e = Engine(h);
        let a = app()?;
        policy_absent(&e)?;
        check(unsafe { FwpmTransactionBegin0(e.0, 0) })?;
        let result = (|| {
            add_policy_sub(&e, POLICY_SUB, 0x3000)?;
            add_policy_filter(&e, DEFAULT_FILTER, POLICY_SUB, 1, FWP_ACTION_BLOCK, None)?;
            add_policy_filter(
                &e,
                ALLOW_FILTER,
                POLICY_SUB,
                12,
                FWP_ACTION_PERMIT,
                Some(&a),
            )?;
            if independent_deny {
                add_policy_sub(&e, OTHER_SUB, 0x1000)?;
                add_policy_filter(&e, OTHER_FILTER, OTHER_SUB, 1, FWP_ACTION_BLOCK, Some(&a))?;
            }
            check(unsafe { FwpmTransactionCommit0(e.0) })
        })();
        if result.is_err() {
            unsafe { FwpmTransactionAbort0(e.0) };
            result?;
        }
        println!("ARBITRATION_READY independent_deny={independent_deny}");
        use std::io::Write;
        std::io::stdout().flush()?;
        std::thread::sleep(std::time::Duration::from_secs(20));
        drop(e);
        policy_absent(&engine()?)?;
        println!("Dynamic fixture safely removed");
        Ok(())
    }

    const FAMILY_SUB: GUID = GUID::from_u128(0x6cc3fbc2_4caa_4d73_9d92_742a666d90a3);
    const FAMILY_BASE: u128 = 0x9f7f7696_7845_49a5_ac5d_219505527010;
    fn family_cleanup_verified(e: &Engine) -> io::Result<()> {
        let mut sub = ptr::null_mut();
        let r = unsafe { FwpmSubLayerGetByKey0(e.0, &FAMILY_SUB, &mut sub) };
        if r != FWP_E_SUBLAYER_NOT_FOUND as u32 {
            if r == 0 {
                let _owned = Mem(sub);
                return Err(io::Error::other("Family sublayer still present"));
            }
            check(r)?;
        }
        for i in 0..8 {
            let key = GUID::from_u128(FAMILY_BASE + i);
            let mut p = ptr::null_mut();
            let r = unsafe { FwpmFilterGetByKey0(e.0, &key, &mut p) };
            if r != FWP_E_FILTER_NOT_FOUND as u32 {
                if r == 0 {
                    let _owned = Mem(p);
                    return Err(io::Error::other("Family filter still present"));
                }
                check(r)?;
            }
        }
        Ok(())
    }
    fn family_add(e: &Engine, index: u16, known: bool, a: &Mem<FWP_BYTE_BLOB>) -> io::Result<()> {
        let v6 = index >= 2;
        let port = 53233 + index;
        let protocol = if index.is_multiple_of(2) { 6 } else { 17 };
        let mut name = wide(NAME);
        let display = FWPM_DISPLAY_DATA0 {
            name: name.as_mut_ptr(),
            description: ptr::null_mut(),
        };
        let mut v6addr = FWP_BYTE_ARRAY16 {
            byteArray16: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
        };
        let address = if v6 {
            condition(
                FWPM_CONDITION_IP_REMOTE_ADDRESS,
                FWP_BYTE_ARRAY16_TYPE,
                FWP_CONDITION_VALUE0_0 {
                    byteArray16: &mut v6addr,
                },
            )
        } else {
            condition(
                FWPM_CONDITION_IP_REMOTE_ADDRESS,
                FWP_UINT32,
                FWP_CONDITION_VALUE0_0 { uint32: IP },
            )
        };
        let mut c = vec![
            condition(
                FWPM_CONDITION_IP_REMOTE_PORT,
                FWP_UINT16,
                FWP_CONDITION_VALUE0_0 { uint16: port },
            ),
            condition(
                FWPM_CONDITION_IP_PROTOCOL,
                FWP_UINT8,
                FWP_CONDITION_VALUE0_0 { uint8: protocol },
            ),
            address,
        ];
        if known {
            c.push(condition(
                FWPM_CONDITION_ALE_APP_ID,
                FWP_BYTE_BLOB_TYPE,
                FWP_CONDITION_VALUE0_0 { byteBlob: a.0 },
            ));
        }
        let f = FWPM_FILTER0 {
            filterKey: GUID::from_u128(FAMILY_BASE + u128::from(index) * 2 + u128::from(known)),
            displayData: display,
            layerKey: if v6 {
                FWPM_LAYER_ALE_AUTH_CONNECT_V6
            } else {
                FWPM_LAYER_ALE_AUTH_CONNECT_V4
            },
            subLayerKey: FAMILY_SUB,
            weight: FWP_VALUE0 {
                r#type: FWP_UINT8,
                Anonymous: FWP_VALUE0_0 {
                    uint8: if known { 12 } else { 1 },
                },
            },
            numFilterConditions: c.len() as u32,
            filterCondition: c.as_mut_ptr(),
            action: FWPM_ACTION0 {
                r#type: if known {
                    FWP_ACTION_PERMIT
                } else {
                    FWP_ACTION_BLOCK
                },
                ..Default::default()
            },
            ..Default::default()
        };
        check(unsafe { FwpmFilterAdd0(e.0, &f, ptr::null_mut(), ptr::null_mut()) })
    }
    fn families() -> io::Result<()> {
        let mut h = ptr::null_mut();
        let s = FWPM_SESSION0 {
            flags: FWPM_SESSION_FLAG_DYNAMIC,
            txnWaitTimeoutInMSec: 1000,
            ..Default::default()
        };
        check(unsafe { FwpmEngineOpen0(ptr::null(), 10, ptr::null(), &s, &mut h) })?;
        let e = Engine(h);
        family_cleanup_verified(&e)?;
        let mut p = ptr::null_mut();
        check(unsafe {
            FwpmGetAppIdFromFileName0(
                wide(r"C:\ProgramData\fluorite-lab-fixtures\account-A\traffic.exe").as_ptr(),
                &mut p,
            )
        })?;
        if p.is_null() {
            return Err(io::Error::other("Missing fixture identity"));
        }
        let a = Mem(p);
        check(unsafe { FwpmTransactionBegin0(e.0, 0) })?;
        let result = (|| {
            add_policy_sub(&e, FAMILY_SUB, 0x2800)?;
            for i in 0..4 {
                family_add(&e, i, false, &a)?;
                family_add(&e, i, true, &a)?;
            }
            check(unsafe { FwpmTransactionCommit0(e.0) })
        })();
        if result.is_err() {
            unsafe { FwpmTransactionAbort0(e.0) };
            result?;
        }
        println!("FAMILY_READY");
        use std::io::Write;
        std::io::stdout().flush()?;
        std::thread::sleep(std::time::Duration::from_secs(60));
        drop(e);
        family_cleanup_verified(&engine()?)?;
        println!("Family fixture absent");
        Ok(())
    }

    pub fn run_action(action: &str) -> io::Result<()> {
        if !std::env::var("COMPUTERNAME")
            .unwrap_or_default()
            .eq_ignore_ascii_case("windows11-lab")
        {
            return Err(io::Error::other("Disposable lab only"));
        }
        if action == "families" {
            return families();
        }
        if action == "families-status" {
            family_cleanup_verified(&engine()?)?;
            println!("Family fixture absent");
            return Ok(());
        }
        if action == "arbitration" || action == "arbitration-deny" {
            return arbitration(action == "arbitration-deny");
        }
        if action == "arbitration-status" {
            policy_absent(&engine()?)?;
            println!("Dynamic fixture absent");
            return Ok(());
        }
        let e = engine()?;
        let a = app()?;
        if action == "events" {
            return events(&e, &a);
        }
        if action == "status" {
            println!("Fixture present={}", verify(&e, &a)?);
            return Ok(());
        }
        if !matches!(action, "install" | "remove") {
            return Err(io::Error::other("Invalid operation"));
        }
        check(unsafe { FwpmTransactionBegin0(e.0, 0) })?;
        let result = (|| {
            let exists = verify(&e, &a)?;
            if action == "install" && !exists {
                add(&e, &a)?;
            }
            if action == "remove" && exists {
                check(unsafe { FwpmFilterDeleteByKey0(e.0, &FILTER) })?;
                check(unsafe { FwpmSubLayerDeleteByKey0(e.0, &SUB) })?;
            }
            check(unsafe { FwpmTransactionCommit0(e.0) })
        })();
        if result.is_err() {
            unsafe { FwpmTransactionAbort0(e.0) };
            result?;
        }
        let present = verify(&e, &a)?;
        if present != (action == "install") {
            return Err(io::Error::other("WFP readback mismatch"));
        }
        println!("Fixture present={present}");
        Ok(())
    }
}
#[cfg(windows)]
fn main() -> std::io::Result<()> {
    let args = std::env::args().collect::<Vec<_>>();
    if args.len() != 2 {
        return Err(std::io::Error::other("Expected one lab operation"));
    }
    win::run_action(&args[1])
}
#[cfg(not(windows))]
fn main() {}
