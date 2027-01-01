//! WFP operations only; all mutation entry points require an independently
//! authenticated, review-confirmed caller. No global firewall settings, no
//! callouts, no driver, no net-event collection changes.

use super::*;
use std::{os::windows::ffi::OsStrExt, path::Path, ptr, slice};
use windows_sys::{
    Win32::{
        Foundation::{
            FWP_E_FILTER_NOT_FOUND, FWP_E_PROVIDER_NOT_FOUND, FWP_E_SUBLAYER_NOT_FOUND, HANDLE,
        },
        NetworkManagement::WindowsFilteringPlatform::*,
        Security::{EqualSid, IsValidSid, SID, SID_IDENTIFIER_AUTHORITY},
    },
    core::GUID,
};

const LABEL: &str = "fluorite Ask to Connect desktop v1";
const SUB_WEIGHT: u16 = 0x3000;
const DROP_WEIGHT: u8 = 1;
const PERMIT_WEIGHT: u8 = 12;
const PAGE: u32 = 128;
const MAX_FILTER_ENUM: usize = 65536;
const MAX_OTHER_ENUM: usize = 4096;

fn check(code: u32) -> io::Result<()> {
    if code == 0 {
        Ok(())
    } else {
        Err(io::Error::other(format!("WFP error 0x{code:08x}")))
    }
}
fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(Some(0)).collect()
}
impl Key {
    fn guid(self) -> GUID {
        GUID::from_u128(u128::from_be_bytes(self.0))
    }
    fn native(guid: &GUID) -> Self {
        let mut b = [0; 16];
        b[..4].copy_from_slice(&guid.data1.to_be_bytes());
        b[4..6].copy_from_slice(&guid.data2.to_be_bytes());
        b[6..8].copy_from_slice(&guid.data3.to_be_bytes());
        b[8..].copy_from_slice(&guid.data4);
        Self(b)
    }
}
fn same(a: &GUID, b: &GUID) -> bool {
    Key::native(a) == Key::native(b)
}
fn layer(f: Family) -> GUID {
    match f {
        Family::V4 => FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        Family::V6 => FWPM_LAYER_ALE_AUTH_CONNECT_V6,
    }
}
fn family(key: &GUID) -> io::Result<Family> {
    FAMILIES
        .into_iter()
        .find(|f| same(key, &layer(*f)))
        .ok_or_else(|| refusal("Foreign WFP layer in gate"))
}
fn ptr_key(p: *const GUID, key: Key) -> bool {
    unsafe { p.as_ref() }.is_some_and(|g| Key::native(g) == key)
}

struct Engine(HANDLE);
impl Engine {
    fn open() -> io::Result<Self> {
        let mut h = ptr::null_mut();
        let s = FWPM_SESSION0 {
            txnWaitTimeoutInMSec: 1000,
            ..Default::default()
        };
        check(unsafe { FwpmEngineOpen0(ptr::null(), 10, ptr::null(), &s, &mut h) })?;
        if h.is_null() {
            return Err(invalid("Missing WFP engine handle"));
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
struct Mem<T>(*mut T);
impl<T> Drop for Mem<T> {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { FwpmFreeMemory0((&mut self.0 as *mut *mut T).cast()) }
        }
    }
}
impl<T> Mem<T> {
    fn get(&self) -> io::Result<&T> {
        unsafe { self.0.as_ref() }.ok_or_else(|| invalid("Missing WFP object"))
    }
}
fn blob_bytes(blob: &FWP_BYTE_BLOB, max: usize) -> io::Result<&[u8]> {
    let n = blob.size as usize;
    if n > max || (n > 0 && blob.data.is_null()) {
        return Err(refusal("Invalid WFP byte blob"));
    }
    Ok(if n == 0 {
        &[]
    } else {
        unsafe { slice::from_raw_parts(blob.data, n) }
    })
}
fn blob(bytes: &mut [u8]) -> FWP_BYTE_BLOB {
    FWP_BYTE_BLOB {
        size: bytes.len() as u32,
        data: if bytes.is_empty() {
            ptr::null_mut()
        } else {
            bytes.as_mut_ptr()
        },
    }
}

pub(super) fn resolve_app(path: &Path) -> io::Result<AppId> {
    if !path.is_absolute() || !path.is_file() {
        return Err(invalid(
            "WFP app resolution requires an existing absolute file",
        ));
    }
    let mut w = path.as_os_str().encode_wide().collect::<Vec<_>>();
    if w.is_empty() || w.contains(&0) || w.len() > 32766 {
        return Err(invalid("Invalid executable path"));
    }
    w.push(0);
    let mut p = ptr::null_mut();
    check(unsafe { FwpmGetAppIdFromFileName0(w.as_ptr(), &mut p) })?;
    let p = Mem(p);
    AppId::from_event_blob(blob_bytes(p.get()?, MAX_APP_ID_BYTES)?)
}

struct Tx<'a> {
    engine: &'a Engine,
    active: bool,
}
impl<'a> Tx<'a> {
    fn begin(engine: &'a Engine, write: bool) -> io::Result<Self> {
        check(unsafe {
            FwpmTransactionBegin0(engine.0, if write { 0 } else { FWPM_TXN_READ_ONLY })
        })?;
        Ok(Self {
            engine,
            active: true,
        })
    }
    fn commit(mut self) -> io::Result<()> {
        check(unsafe { FwpmTransactionCommit0(self.engine.0) })?;
        self.active = false;
        Ok(())
    }
}
impl Drop for Tx<'_> {
    fn drop(&mut self) {
        if self.active {
            unsafe {
                FwpmTransactionAbort0(self.engine.0);
            }
        }
    }
}

fn transaction<T>(write: bool, f: impl FnOnce(&Engine) -> io::Result<T>) -> io::Result<T> {
    let e = Engine::open()?;
    let tx = Tx::begin(&e, write)?;
    let result = f(&e)?;
    tx.commit()?;
    Ok(result)
}

struct Enumerator<'a> {
    e: &'a Engine,
    handle: HANDLE,
    destroy: unsafe extern "system" fn(HANDLE, HANDLE) -> u32,
}
impl Drop for Enumerator<'_> {
    fn drop(&mut self) {
        unsafe {
            (self.destroy)(self.e.0, self.handle);
        }
    }
}
fn enumerate<T>(
    e: &Engine,
    max: usize,
    create: impl FnOnce(*mut HANDLE) -> u32,
    next: unsafe extern "system" fn(HANDLE, HANDLE, u32, *mut *mut *mut T, *mut u32) -> u32,
    destroy: unsafe extern "system" fn(HANDLE, HANDLE) -> u32,
    mut f: impl FnMut(&T) -> io::Result<()>,
) -> io::Result<()> {
    let mut h = ptr::null_mut();
    check(create(&mut h))?;
    if h.is_null() {
        return Err(invalid("Missing WFP enumerator"));
    }
    let en = Enumerator {
        e,
        handle: h,
        destroy,
    };
    let mut total = 0usize;
    loop {
        let mut p = ptr::null_mut();
        let mut n = 0;
        let r = unsafe { next(e.0, en.handle, PAGE, &mut p, &mut n) };
        let p = Mem(p);
        check(r)?;
        total = total
            .checked_add(n as usize)
            .ok_or_else(|| refusal("WFP inventory overflow"))?;
        if n > PAGE || total > max || (n > 0 && p.0.is_null()) {
            return Err(refusal("Oversized or invalid WFP inventory; no change"));
        }
        if n > 0 {
            for row in unsafe { slice::from_raw_parts(p.0, n as usize) } {
                f(unsafe { row.as_ref() }.ok_or_else(|| invalid("Missing WFP inventory row"))?)?;
            }
        }
        if n < PAGE {
            break;
        }
    }
    Ok(())
}

fn provider(e: &Engine, i: &Installation) -> io::Result<Option<Mem<FWPM_PROVIDER0>>> {
    let mut p = ptr::null_mut();
    let r = unsafe { FwpmProviderGetByKey0(e.0, &i.provider().guid(), &mut p) };
    if r == FWP_E_PROVIDER_NOT_FOUND as u32 {
        return Ok(None);
    }
    check(r)?;
    let p = Mem(p);
    p.get()?;
    Ok(Some(p))
}
fn sublayer(e: &Engine, i: &Installation) -> io::Result<Option<Mem<FWPM_SUBLAYER0>>> {
    let mut p = ptr::null_mut();
    let r = unsafe { FwpmSubLayerGetByKey0(e.0, &i.sublayer().guid(), &mut p) };
    if r == FWP_E_SUBLAYER_NOT_FOUND as u32 {
        return Ok(None);
    }
    check(r)?;
    let p = Mem(p);
    p.get()?;
    Ok(Some(p))
}
fn filter(e: &Engine, key: Key) -> io::Result<Option<Mem<FWPM_FILTER0>>> {
    let mut p = ptr::null_mut();
    let r = unsafe { FwpmFilterGetByKey0(e.0, &key.guid(), &mut p) };
    if r == FWP_E_FILTER_NOT_FOUND as u32 {
        return Ok(None);
    }
    check(r)?;
    let p = Mem(p);
    p.get()?;
    Ok(Some(p))
}
fn label(p: *const u16) -> bool {
    if p.is_null() {
        return false;
    }
    wide(LABEL)
        .iter()
        .enumerate()
        .all(|(n, c)| unsafe { *p.add(n) } == *c)
}
fn empty_text(p: *const u16) -> bool {
    p.is_null() || unsafe { *p == 0 }
}
fn display_exact(d: &FWPM_DISPLAY_DATA0) -> bool {
    label(d.name) && empty_text(d.description)
}
fn provider_exact(row: &FWPM_PROVIDER0, i: &Installation) -> io::Result<()> {
    if Key::native(&row.providerKey) != i.provider()
        || !display_exact(&row.displayData)
        || row.flags != FWPM_PROVIDER_FLAG_PERSISTENT
        || blob_bytes(&row.providerData, 128)? != i.marker()
        || !empty_text(row.serviceName)
    {
        return Err(refusal(
            "WFP provider ownership or flags changed; no mutation",
        ));
    }
    Ok(())
}
fn sublayer_exact(row: &FWPM_SUBLAYER0, i: &Installation) -> io::Result<()> {
    if Key::native(&row.subLayerKey)!=i.sublayer()
        || !ptr_key(row.providerKey,i.provider())
        || !display_exact(&row.displayData)
        || row.flags!=FWPM_SUBLAYER_FLAG_PERSISTENT
        || blob_bytes(&row.providerData,128)?!=i.marker()
        // Earlier native lab showed normalization of an even requested
        // weight to the adjacent odd value. No other value is accepted.
        || ![SUB_WEIGHT,SUB_WEIGHT+1].contains(&row.weight)
    {
        return Err(refusal(
            "WFP sublayer ownership or flags changed; no mutation",
        ));
    }
    Ok(())
}
// S-1-0-0 is WinNullSid: WFP's native non-AppContainer scope.
// Use the SID representation, not a wildcard or null pointer.
fn desktop_sid() -> SID {
    SID {
        Revision: 1,
        SubAuthorityCount: 1,
        IdentifierAuthority: SID_IDENTIFIER_AUTHORITY { Value: [0; 6] },
        SubAuthority: [0],
    }
}
fn is_desktop_sid(p: *mut SID) -> bool {
    let mut expected = desktop_sid();
    !p.is_null()
        && unsafe {
            IsValidSid(p.cast()) != 0 && EqualSid(p.cast(), (&mut expected as *mut SID).cast()) != 0
        }
}
fn filter_exact(row: &FWPM_FILTER0, i: &Installation) -> io::Result<Row> {
    let f = family(&row.layerKey)?;
    if Key::native(&row.subLayerKey) != i.sublayer()
        || !ptr_key(row.providerKey, i.provider())
        || !display_exact(&row.displayData)
        || blob_bytes(&row.providerData, 128)? != i.marker()
        || !(row.flags == FWPM_FILTER_FLAG_PERSISTENT
            || row.flags == FWPM_FILTER_FLAG_PERSISTENT | FWPM_FILTER_FLAG_INDEXED)
        || !row.reserved.is_null()
        || unsafe { row.Anonymous.rawContext } != 0
        || Key::native(&unsafe { row.action.Anonymous.filterType }) != Key([0; 16])
        || !matches!(row.action.r#type, FWP_ACTION_BLOCK | FWP_ACTION_PERMIT)
    {
        return Err(refusal(
            "WFP filter ownership, action, or flags changed; no mutation",
        ));
    }
    let permit = row.action.r#type == FWP_ACTION_PERMIT;
    let expected_weight = if permit { PERMIT_WEIGHT } else { DROP_WEIGHT };
    if row.weight.r#type != FWP_UINT8
        || unsafe { row.weight.Anonymous.uint8 } != expected_weight
        || row.effectiveWeight.r#type != FWP_UINT64
    {
        return Err(refusal("WFP filter weight changed"));
    }
    let effective_weight = unsafe { row.effectiveWeight.Anonymous.uint64.as_ref() }
        .copied()
        .ok_or_else(|| refusal("Missing WFP effective weight"))?;
    let n = 1
        + usize::from(permit)
        + if matches!(i.scope, Scope::LoopbackTest(_)) {
            2
        } else {
            0
        };
    if row.numFilterConditions as usize != n || (n > 0 && row.filterCondition.is_null()) {
        return Err(refusal("WFP filter scope changed"));
    }
    let mut app = None;
    let mut desktop = false;
    let mut port = false;
    let mut address = false;
    let conditions = if n == 0 {
        &[][..]
    } else {
        unsafe { slice::from_raw_parts(row.filterCondition, n) }
    };
    for c in conditions {
        if c.matchType != FWP_MATCH_EQUAL {
            return Err(refusal("Foreign WFP condition match"));
        }
        let v = &c.conditionValue;
        if same(&c.fieldKey, &FWPM_CONDITION_ALE_PACKAGE_ID)
            && !desktop
            && v.r#type == FWP_SID
            && is_desktop_sid(unsafe { v.Anonymous.sid })
        {
            desktop = true;
        } else if same(&c.fieldKey, &FWPM_CONDITION_ALE_APP_ID)
            && permit
            && app.is_none()
            && v.r#type == FWP_BYTE_BLOB_TYPE
        {
            let b = unsafe { v.Anonymous.byteBlob.as_ref() }
                .ok_or_else(|| refusal("Missing WFP app condition"))?;
            app = Some(AppId::from_event_blob(blob_bytes(b, MAX_APP_ID_BYTES)?)?);
        } else if let Scope::LoopbackTest(expected) = i.scope {
            if same(&c.fieldKey, &FWPM_CONDITION_IP_REMOTE_PORT)
                && !port
                && v.r#type == FWP_UINT16
                && unsafe { v.Anonymous.uint16 } == expected
            {
                port = true;
            } else if same(&c.fieldKey, &FWPM_CONDITION_IP_REMOTE_ADDRESS) && !address {
                let yes = match f {
                    Family::V4 => {
                        v.r#type == FWP_UINT32 && unsafe { v.Anonymous.uint32 } == 0x7f000001
                    }
                    Family::V6 => {
                        v.r#type == FWP_BYTE_ARRAY16_TYPE
                            && unsafe { v.Anonymous.byteArray16.as_ref() }.is_some_and(|a| {
                                a.byteArray16 == [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]
                            })
                    }
                };
                if !yes {
                    return Err(refusal("Changed WFP loopback address condition"));
                }
                address = true;
            } else {
                return Err(refusal("Foreign or duplicate WFP loopback condition"));
            }
        } else {
            return Err(refusal("Foreign or duplicate WFP production condition"));
        }
    }
    if !desktop
        || permit != app.is_some()
        || (matches!(i.scope, Scope::LoopbackTest(_)) && !(port && address))
        || Key::native(&row.filterKey) != i.filter(f, app.as_ref())
    {
        return Err(refusal(
            "WFP filter scope or deterministic identity changed",
        ));
    }
    Ok(Row {
        key: Key::native(&row.filterKey),
        family: f,
        app,
        id: row.filterId,
        effective_weight,
    })
}

fn owned_inventory(e: &Engine, i: &Installation) -> io::Result<Snapshot> {
    let p = provider(e, i)?;
    if let Some(p) = &p {
        provider_exact(p.get()?, i)?;
    }
    let s = sublayer(e, i)?;
    if let Some(s) = &s {
        sublayer_exact(s.get()?, i)?;
    }
    let mut matching_subs = 0;
    enumerate(
        e,
        MAX_OTHER_ENUM,
        |h| unsafe { FwpmSubLayerCreateEnumHandle0(e.0, ptr::null(), h) },
        FwpmSubLayerEnum0,
        FwpmSubLayerDestroyEnumHandle0,
        |row| {
            if ptr_key(row.providerKey, i.provider())
                || Key::native(&row.subLayerKey) == i.sublayer()
            {
                sublayer_exact(row, i)?;
                matching_subs += 1;
            }
            Ok(())
        },
    )?;
    if matching_subs != usize::from(s.is_some()) {
        return Err(refusal("Unexpected WFP sublayer inventory"));
    }
    // This provider may own only the exact sublayer and verified filters.
    // It may not gain callouts or provider contexts as an incidental side effect.
    if p.is_some() {
        enumerate(
            e,
            MAX_OTHER_ENUM,
            |h| unsafe { FwpmCalloutCreateEnumHandle0(e.0, ptr::null(), h) },
            FwpmCalloutEnum0,
            FwpmCalloutDestroyEnumHandle0,
            |row| {
                if ptr_key(row.providerKey, i.provider()) {
                    Err(refusal("Unexpected gate-owned callout"))
                } else {
                    Ok(())
                }
            },
        )?;
        enumerate(
            e,
            MAX_OTHER_ENUM,
            |h| unsafe { FwpmProviderContextCreateEnumHandle0(e.0, ptr::null(), h) },
            FwpmProviderContextEnum0,
            FwpmProviderContextDestroyEnumHandle0,
            |row| {
                if ptr_key(row.providerKey, i.provider()) {
                    Err(refusal("Unexpected gate-owned provider context"))
                } else {
                    Ok(())
                }
            },
        )?;
    }
    let mut rows = vec![];
    enumerate(
        e,
        MAX_FILTER_ENUM,
        |h| unsafe { FwpmFilterCreateEnumHandle0(e.0, ptr::null(), h) },
        FwpmFilterEnum0,
        FwpmFilterDestroyEnumHandle0,
        |row| {
            let key = Key::native(&row.filterKey);
            if ptr_key(row.providerKey, i.provider())
                || Key::native(&row.subLayerKey) == i.sublayer()
                || FAMILIES.into_iter().any(|f| key == i.filter(f, None))
            {
                if rows.len() >= MAX_ALLOWED_APPS * 2 + 2 {
                    return Err(refusal("Oversized owned WFP inventory"));
                }
                rows.push(filter_exact(row, i)?);
            }
            Ok(())
        },
    )?;
    // Verify both deterministic default keys by direct lookup too; a foreign
    // object colliding at a key must never look like an inactive gate.
    for f in FAMILIES {
        let key = i.filter(f, None);
        let direct = filter(e, key)?;
        let expected = rows.iter().find(|r| r.key == key);
        match (direct, expected) {
            (None, None) => {}
            (Some(row), Some(expected)) if filter_exact(row.get()?, i)? == *expected => {}
            _ => return Err(refusal("WFP default drop lookup disagrees with inventory")),
        }
    }
    derive_snapshot(i, p.is_some(), s.is_some(), rows)
}

fn existing_event_collection(e: &Engine) -> io::Result<bool> {
    let mut option = ptr::null_mut();
    let result = unsafe { FwpmEngineGetOption0(e.0, FWPM_ENGINE_COLLECT_NET_EVENTS, &mut option) };
    let option = Mem(option);
    check(result)?;
    let value = option.get()?;
    match value.r#type {
        FWP_UINT32 => Ok(unsafe { value.Anonymous.uint32 } != 0),
        FWP_UINT8 => Ok(unsafe { value.Anonymous.uint8 } != 0),
        _ => Err(invalid("Unexpected WFP net-event collection value")),
    }
}

/// Read the existing native event collection setting. Never mutate the
/// engine-wide option or silently enable collection as part of the gate.
pub fn events_enabled() -> io::Result<bool> {
    let e = Engine::open()?;
    existing_event_collection(&e)
}

/// Read-only and transactional snapshot across both ALE connect layers.
pub fn snapshot(i: &Installation) -> io::Result<Snapshot> {
    transaction(false, |e| owned_inventory(e, i))
}

/// Collect every exact application condition on the native ALE connect and
/// receive/accept authorization layers, regardless of permit/block action or provider.
/// Unsupported app condition forms cannot establish a complete baseline.
pub fn existing_ale_app_ids() -> io::Result<Vec<AppId>> {
    transaction(false, existing_ale_app_ids_in)
}

fn existing_ale_app_ids_in(e: &Engine) -> io::Result<Vec<AppId>> {
    let mut apps = std::collections::BTreeSet::new();
    enumerate(
        e,
        MAX_FILTER_ENUM,
        |h| unsafe { FwpmFilterCreateEnumHandle0(e.0, ptr::null(), h) },
        FwpmFilterEnum0,
        FwpmFilterDestroyEnumHandle0,
        |row| {
            collect_ale_apps(row, &mut apps)?;
            Ok(())
        },
    )?;
    Ok(apps.into_iter().collect())
}

fn collect_ale_apps(
    row: &FWPM_FILTER0,
    apps: &mut std::collections::BTreeSet<AppId>,
) -> io::Result<()> {
    if family(&row.layerKey).is_err()
        && !same(&row.layerKey, &FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4)
        && !same(&row.layerKey, &FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6)
    {
        return Ok(());
    }
    let n = row.numFilterConditions as usize;
    if n > 256 || (n > 0 && row.filterCondition.is_null()) {
        return Err(refusal("Malformed or oversized ALE filter conditions"));
    }
    let conditions = if n == 0 {
        &[][..]
    } else {
        unsafe { slice::from_raw_parts(row.filterCondition, n) }
    };
    for c in conditions {
        if !same(&c.fieldKey, &FWPM_CONDITION_ALE_APP_ID) {
            continue;
        }
        if c.matchType != FWP_MATCH_EQUAL || c.conditionValue.r#type != FWP_BYTE_BLOB_TYPE {
            return Err(refusal(
                "Unsupported native ALE application condition; cannot establish baseline",
            ));
        }
        let b = unsafe { c.conditionValue.Anonymous.byteBlob.as_ref() }
            .ok_or_else(|| refusal("Missing ALE application condition"))?;
        let app = AppId::from_event_blob(blob_bytes(b, MAX_APP_ID_BYTES)?)?;
        apps.insert(app);
        if apps.len() > MAX_ALLOWED_APPS {
            return Err(refusal("Native ALE identity baseline exceeds limit"));
        }
    }
    Ok(())
}

fn add_provider(e: &Engine, i: &Installation) -> io::Result<()> {
    let mut name = wide(LABEL);
    let mut marker = i.marker();
    let row = FWPM_PROVIDER0 {
        providerKey: i.provider().guid(),
        displayData: FWPM_DISPLAY_DATA0 {
            name: name.as_mut_ptr(),
            description: ptr::null_mut(),
        },
        flags: FWPM_PROVIDER_FLAG_PERSISTENT,
        providerData: blob(&mut marker),
        serviceName: ptr::null_mut(),
    };
    check(unsafe { FwpmProviderAdd0(e.0, &row, ptr::null_mut()) })
}
fn add_sublayer(e: &Engine, i: &Installation) -> io::Result<()> {
    let mut name = wide(LABEL);
    let mut marker = i.marker();
    let mut provider = i.provider().guid();
    let row = FWPM_SUBLAYER0 {
        subLayerKey: i.sublayer().guid(),
        displayData: FWPM_DISPLAY_DATA0 {
            name: name.as_mut_ptr(),
            description: ptr::null_mut(),
        },
        flags: FWPM_SUBLAYER_FLAG_PERSISTENT,
        providerKey: &mut provider,
        providerData: blob(&mut marker),
        weight: SUB_WEIGHT,
    };
    check(unsafe { FwpmSubLayerAdd0(e.0, &row, ptr::null_mut()) })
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
fn add_filter(e: &Engine, i: &Installation, f: Family, app: Option<&AppId>) -> io::Result<()> {
    let mut name = wide(LABEL);
    let mut marker = i.marker();
    let mut provider = i.provider().guid();
    let mut app_bytes = app.map_or_else(Vec::new, |a| a.0.clone());
    let mut app_blob = blob(&mut app_bytes);
    let mut v6 = FWP_BYTE_ARRAY16 {
        byteArray16: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
    };
    let mut desktop = desktop_sid();
    let mut conditions = Vec::with_capacity(4);
    // Both drop and permit are explicitly limited to known non-AppContainer
    // identity. Existing AppContainer traffic remains under Windows policy.
    conditions.push(condition(
        FWPM_CONDITION_ALE_PACKAGE_ID,
        FWP_SID,
        FWP_CONDITION_VALUE0_0 { sid: &mut desktop },
    ));
    if let Scope::LoopbackTest(port) = i.scope {
        conditions.push(condition(
            FWPM_CONDITION_IP_REMOTE_PORT,
            FWP_UINT16,
            FWP_CONDITION_VALUE0_0 { uint16: port },
        ));
        conditions.push(match f {
            Family::V4 => condition(
                FWPM_CONDITION_IP_REMOTE_ADDRESS,
                FWP_UINT32,
                FWP_CONDITION_VALUE0_0 { uint32: 0x7f000001 },
            ),
            Family::V6 => condition(
                FWPM_CONDITION_IP_REMOTE_ADDRESS,
                FWP_BYTE_ARRAY16_TYPE,
                FWP_CONDITION_VALUE0_0 {
                    byteArray16: &mut v6,
                },
            ),
        });
    }
    if app.is_some() {
        conditions.push(condition(
            FWPM_CONDITION_ALE_APP_ID,
            FWP_BYTE_BLOB_TYPE,
            FWP_CONDITION_VALUE0_0 {
                byteBlob: &mut app_blob,
            },
        ));
    }
    let row = FWPM_FILTER0 {
        filterKey: i.filter(f, app).guid(),
        displayData: FWPM_DISPLAY_DATA0 {
            name: name.as_mut_ptr(),
            description: ptr::null_mut(),
        },
        // Soft permit: deliberately no CLEAR_ACTION_RIGHT. Other provider
        // denies still participate in the final native arbitration.
        flags: FWPM_FILTER_FLAG_PERSISTENT,
        providerKey: &mut provider,
        providerData: blob(&mut marker),
        subLayerKey: i.sublayer().guid(),
        layerKey: layer(f),
        weight: FWP_VALUE0 {
            r#type: FWP_UINT8,
            Anonymous: FWP_VALUE0_0 {
                uint8: if app.is_some() {
                    PERMIT_WEIGHT
                } else {
                    DROP_WEIGHT
                },
            },
        },
        numFilterConditions: conditions.len() as u32,
        filterCondition: if conditions.is_empty() {
            ptr::null_mut()
        } else {
            conditions.as_mut_ptr()
        },
        action: FWPM_ACTION0 {
            r#type: if app.is_some() {
                FWP_ACTION_PERMIT
            } else {
                FWP_ACTION_BLOCK
            },
            ..Default::default()
        },
        ..Default::default()
    };
    check(unsafe { FwpmFilterAdd0(e.0, &row, ptr::null_mut(), ptr::null_mut()) })
}
fn verify_commit(i: &Installation, expected: &Snapshot) -> io::Result<Snapshot> {
    let actual = snapshot(i).map_err(|e| {
        io::Error::other(format!(
            "WFP commit succeeded; readback unavailable, refresh before another action: {e}"
        ))
    })?;
    if expected != &actual {
        return Err(refusal(
            "WFP commit succeeded; policy changed before readback, refresh before another action",
        ));
    }
    Ok(actual)
}

/// Atomic first activation; an existing or foreign policy is never replaced.
/// The complete reviewed baseline is a mandatory caller responsibility.
pub fn enable(i: &Installation, apps: &[AppId]) -> io::Result<Snapshot> {
    enable_inner(i, apps, None)
}

/// Atomically validate the reviewed native baseline before creating a desktop gate.
pub fn enable_reviewed(i: &Installation, apps: &[AppId], native: &[AppId]) -> io::Result<Snapshot> {
    enable_inner(i, apps, Some(native))
}

fn enable_inner(
    i: &Installation,
    apps: &[AppId],
    native: Option<&[AppId]>,
) -> io::Result<Snapshot> {
    let apps = baseline(apps)?;
    let expected = transaction(true, |e| {
        let current = owned_inventory(e, i)?;
        if current.active() {
            return Err(refusal("WFP gate already active; no replacement"));
        }
        if let Some(reviewed) = native
            && existing_ale_app_ids_in(e)? != reviewed
        {
            return Err(refusal(
                "Native app rules changed since review; prepare again",
            ));
        }
        if matches!(i.scope, Scope::DesktopOutbound) && !existing_event_collection(e)? {
            return Err(refusal(
                "WFP event collection is unavailable; refusing to activate an unobservable gate",
            ));
        }
        add_provider(e, i)?;
        add_sublayer(e, i)?;
        // Both app and default pairs are in the same native transaction.
        for app in &apps {
            for f in FAMILIES {
                add_filter(e, i, f, Some(app))?;
            }
        }
        for f in FAMILIES {
            add_filter(e, i, f, None)?;
        }
        let verified = owned_inventory(e, i)?;
        if !verified.active() || verified.allowed() != apps.as_slice() {
            return Err(refusal(
                "WFP activation readback mismatch; transaction aborted",
            ));
        }
        Ok(verified)
    })?;
    verify_commit(i, &expected)
}
/// One exact pending native identity may be approved only against the latest
/// verified snapshot. This never creates a Windows Firewall allow override.
pub fn allow(i: &Installation, reviewed: &Snapshot, app: &AppId) -> io::Result<Snapshot> {
    let expected = transaction(true, |e| {
        let current = owned_inventory(e, i)?;
        ensure_current(reviewed, &current)?;
        if current.allowed().contains(app) {
            return Ok(current);
        }
        if current.allowed().len() >= MAX_ALLOWED_APPS {
            return Err(refusal("WFP app baseline capacity exceeded"));
        }
        let mut desired = current.allowed().to_vec();
        desired.push(app.clone());
        desired.sort_unstable();
        for f in FAMILIES {
            add_filter(e, i, f, Some(app))?;
        }
        let next = owned_inventory(e, i)?;
        if next.allowed() != desired.as_slice()
            || next.default_drop_ids() != current.default_drop_ids()
        {
            return Err(refusal(
                "WFP approval readback mismatch; transaction aborted",
            ));
        }
        Ok(next)
    })?;
    verify_commit(i, &expected)
}
/// Revoke only this gate's paired permit, not another Windows rule.
/// A separate native Firewall deny remains the caller's persistent explicit
/// deny across mode disable; this function only updates the active gate.
pub fn revoke(i: &Installation, reviewed: &Snapshot, app: &AppId) -> io::Result<Snapshot> {
    let expected = transaction(true, |e| {
        let current = owned_inventory(e, i)?;
        ensure_current(reviewed, &current)?;
        if !current.allowed().contains(app) {
            return Ok(current);
        }
        if current.allowed().len() == 1 {
            return Err(refusal("Cannot revoke the entire active baseline"));
        }
        let desired = current
            .allowed()
            .iter()
            .filter(|a| *a != app)
            .cloned()
            .collect::<Vec<_>>();
        for f in FAMILIES {
            check(unsafe { FwpmFilterDeleteByKey0(e.0, &i.filter(f, Some(app)).guid()) })?;
        }
        let next = owned_inventory(e, i)?;
        if next.allowed() != desired.as_slice()
            || next.default_drop_ids() != current.default_drop_ids()
        {
            return Err(refusal("WFP revoke readback mismatch; transaction aborted"));
        }
        Ok(next)
    })?;
    verify_commit(i, &expected)
}
/// Remove only the exact verified owned WFP objects. Caller authenticates and
/// confirms the disable/uninstall; the native transaction fails closed if a
/// foreign filter, sublayer, provider context or callout remains attached.
pub fn disable(i: &Installation, reviewed: &Snapshot) -> io::Result<Snapshot> {
    let expected = transaction(true, |e| {
        let current = owned_inventory(e, i)?;
        ensure_current(reviewed, &current)?;
        for row in &current.rows {
            check(unsafe { FwpmFilterDeleteByKey0(e.0, &row.key.guid()) })?;
        }
        check(unsafe { FwpmSubLayerDeleteByKey0(e.0, &i.sublayer().guid()) })?;
        check(unsafe { FwpmProviderDeleteByKey0(e.0, &i.provider().guid()) })?;
        let next = owned_inventory(e, i)?;
        if next.active() {
            return Err(refusal(
                "WFP disable readback mismatch; transaction aborted",
            ));
        }
        Ok(next)
    })?;
    verify_commit(i, &expected)
}

#[cfg(test)]
mod tests {
    use super::*;
    const INSTALL: &str = "4d0a77e9-02ee-41d1-b041-2af1145cb9ad";
    fn fixture_app() -> AppId {
        let b = r"\device\harddiskvolume3\fixture.exe"
            .encode_utf16()
            .chain(Some(0))
            .flat_map(u16::to_le_bytes)
            .collect::<Vec<_>>();
        AppId::from_event_blob(&b).unwrap()
    }

    #[test]
    fn native_permit_is_soft_exact_and_nonpersistent_or_foreign_flags_are_rejected() {
        let i = Installation::parse(INSTALL).unwrap();
        let app = fixture_app();
        let mut provider = i.provider().guid();
        let mut name = wide(LABEL);
        let mut marker = i.marker();
        let mut bytes = app.0.clone();
        let mut app_blob = blob(&mut bytes);
        let mut desktop = desktop_sid();
        let mut cond = [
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
        ];
        let mut effective = 16u64;
        let mut row = FWPM_FILTER0 {
            filterKey: i.filter(Family::V4, Some(&app)).guid(),
            displayData: FWPM_DISPLAY_DATA0 {
                name: name.as_mut_ptr(),
                description: ptr::null_mut(),
            },
            flags: FWPM_FILTER_FLAG_PERSISTENT,
            providerKey: &mut provider,
            providerData: blob(&mut marker),
            layerKey: layer(Family::V4),
            subLayerKey: i.sublayer().guid(),
            weight: FWP_VALUE0 {
                r#type: FWP_UINT8,
                Anonymous: FWP_VALUE0_0 {
                    uint8: PERMIT_WEIGHT,
                },
            },
            numFilterConditions: 2,
            filterCondition: cond.as_mut_ptr(),
            action: FWPM_ACTION0 {
                r#type: FWP_ACTION_PERMIT,
                ..Default::default()
            },
            effectiveWeight: FWP_VALUE0 {
                r#type: FWP_UINT64,
                Anonymous: FWP_VALUE0_0 {
                    uint64: &mut effective,
                },
            },
            filterId: 14,
            ..Default::default()
        };
        assert_eq!(filter_exact(&row, &i).unwrap().app, Some(app));
        row.flags |= FWPM_FILTER_FLAG_INDEXED;
        assert!(filter_exact(&row, &i).is_ok());
        for flags in [
            0,
            FWPM_FILTER_FLAG_PERSISTENT | FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT,
            FWPM_FILTER_FLAG_PERSISTENT | FWPM_FILTER_FLAG_DISABLED,
            FWPM_FILTER_FLAG_BOOTTIME,
        ] {
            row.flags = flags;
            assert!(filter_exact(&row, &i).is_err());
        }
        row.flags = FWPM_FILTER_FLAG_PERSISTENT;
        row.numFilterConditions = 0;
        assert!(filter_exact(&row, &i).is_err());
        row.numFilterConditions = 2;
        let mut wrong = desktop_sid();
        wrong.SubAuthority[0] = 1;
        cond[0].conditionValue.Anonymous.sid = &mut wrong;
        row.filterCondition = cond.as_mut_ptr();
        assert!(filter_exact(&row, &i).is_err());
        cond[0].conditionValue.Anonymous.sid = &mut desktop;
        row.filterCondition = cond.as_mut_ptr();
        assert!(filter_exact(&row, &i).is_ok());
        let original = row.filterKey;
        row.filterKey = i.filter(Family::V4, None).guid();
        assert!(filter_exact(&row, &i).is_err());
        row.filterKey = original;
        row.providerKey = ptr::null_mut();
        assert!(filter_exact(&row, &i).is_err());
    }

    #[test]
    fn isolated_scope_must_remain_exact_loopback_and_port() {
        let i = Installation::for_loopback_test(INSTALL, 53233).unwrap();
        let mut provider = i.provider().guid();
        let mut name = wide(LABEL);
        let mut marker = i.marker();
        let mut effective = 1u64;
        let mut desktop = desktop_sid();
        let mut cond = [
            condition(
                FWPM_CONDITION_ALE_PACKAGE_ID,
                FWP_SID,
                FWP_CONDITION_VALUE0_0 { sid: &mut desktop },
            ),
            condition(
                FWPM_CONDITION_IP_REMOTE_PORT,
                FWP_UINT16,
                FWP_CONDITION_VALUE0_0 { uint16: 53233 },
            ),
            condition(
                FWPM_CONDITION_IP_REMOTE_ADDRESS,
                FWP_UINT32,
                FWP_CONDITION_VALUE0_0 { uint32: 0x7f000001 },
            ),
        ];
        let mut row = FWPM_FILTER0 {
            filterKey: i.filter(Family::V4, None).guid(),
            displayData: FWPM_DISPLAY_DATA0 {
                name: name.as_mut_ptr(),
                description: ptr::null_mut(),
            },
            flags: FWPM_FILTER_FLAG_PERSISTENT,
            providerKey: &mut provider,
            providerData: blob(&mut marker),
            layerKey: layer(Family::V4),
            subLayerKey: i.sublayer().guid(),
            weight: FWP_VALUE0 {
                r#type: FWP_UINT8,
                Anonymous: FWP_VALUE0_0 { uint8: DROP_WEIGHT },
            },
            numFilterConditions: 3,
            filterCondition: cond.as_mut_ptr(),
            action: FWPM_ACTION0 {
                r#type: FWP_ACTION_BLOCK,
                ..Default::default()
            },
            effectiveWeight: FWP_VALUE0 {
                r#type: FWP_UINT64,
                Anonymous: FWP_VALUE0_0 {
                    uint64: &mut effective,
                },
            },
            filterId: 15,
            ..Default::default()
        };
        assert!(filter_exact(&row, &i).is_ok());
        assert!(filter_exact(&row, &Installation::parse(INSTALL).unwrap()).is_err());
        cond[1].conditionValue.Anonymous.uint16 = 53234;
        assert!(filter_exact(&row, &i).is_err());
        cond[1].conditionValue.Anonymous.uint16 = 53233;
        cond[2].conditionValue.Anonymous.uint32 = 0x7f000002;
        row.filterCondition = cond.as_mut_ptr();
        assert!(filter_exact(&row, &i).is_err());
    }

    #[test]
    fn native_baseline_collects_exact_ids_and_rejects_unsupported_conditions() {
        let app = fixture_app();
        let mut bytes = app.0.clone();
        let mut app_blob = blob(&mut bytes);
        let mut cond = [condition(
            FWPM_CONDITION_ALE_APP_ID,
            FWP_BYTE_BLOB_TYPE,
            FWP_CONDITION_VALUE0_0 {
                byteBlob: &mut app_blob,
            },
        )];
        let mut row = FWPM_FILTER0 {
            layerKey: layer(Family::V4),
            numFilterConditions: 1,
            filterCondition: cond.as_mut_ptr(),
            action: FWPM_ACTION0 {
                r#type: FWP_ACTION_BLOCK,
                ..Default::default()
            },
            ..Default::default()
        };
        let mut ids = std::collections::BTreeSet::new();
        collect_ale_apps(&row, &mut ids).unwrap();
        row.layerKey = layer(Family::V6);
        collect_ale_apps(&row, &mut ids).unwrap();
        row.layerKey = FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4;
        collect_ale_apps(&row, &mut ids).unwrap();
        row.layerKey = FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6;
        collect_ale_apps(&row, &mut ids).unwrap();
        assert_eq!(ids.into_iter().collect::<Vec<_>>(), vec![app]);
        let mut ids = std::collections::BTreeSet::new();
        cond[0].matchType = FWP_MATCH_NOT_EQUAL;
        row.filterCondition = cond.as_mut_ptr();
        assert!(collect_ale_apps(&row, &mut ids).is_err());
        row.filterCondition = ptr::null_mut();
        assert!(collect_ale_apps(&row, &mut ids).is_err());
    }

    #[test]
    fn provider_and_sublayer_marker_cannot_be_substituted() {
        let i = Installation::parse(INSTALL).unwrap();
        let mut name = wide(LABEL);
        let mut marker = i.marker();
        let mut provider_key = i.provider().guid();
        let display = FWPM_DISPLAY_DATA0 {
            name: name.as_mut_ptr(),
            description: ptr::null_mut(),
        };
        let mut provider = FWPM_PROVIDER0 {
            providerKey: provider_key,
            displayData: display,
            flags: FWPM_PROVIDER_FLAG_PERSISTENT,
            providerData: blob(&mut marker),
            serviceName: ptr::null_mut(),
        };
        assert!(provider_exact(&provider, &i).is_ok());
        provider.flags = 0;
        assert!(provider_exact(&provider, &i).is_err());
        let mut sub = FWPM_SUBLAYER0 {
            subLayerKey: i.sublayer().guid(),
            displayData: display,
            flags: FWPM_SUBLAYER_FLAG_PERSISTENT,
            providerKey: &mut provider_key,
            providerData: blob(&mut marker),
            weight: SUB_WEIGHT,
        };
        assert!(sublayer_exact(&sub, &i).is_ok());
        sub.weight = SUB_WEIGHT + 1;
        assert!(sublayer_exact(&sub, &i).is_ok());
        sub.weight = SUB_WEIGHT + 2;
        assert!(sublayer_exact(&sub, &i).is_err());
        sub.weight = SUB_WEIGHT;
        sub.providerKey = ptr::null_mut();
        assert!(sublayer_exact(&sub, &i).is_err());
    }
}
