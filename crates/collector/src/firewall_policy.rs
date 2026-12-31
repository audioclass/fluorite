//! Read-only native firewall policy inventory qualification. The source of
//! truth is the Windows policy provider, not a second firewall database.
use std::{
    collections::{HashMap, HashSet},
    io,
    time::{Duration, Instant},
};
use windows::{
    Win32::System::{
        Com::{
            CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx,
            CoSetProxyBlanket, CoUninitialize, EOAC_NONE, RPC_C_AUTHN_LEVEL_CALL,
            RPC_C_IMP_LEVEL_IMPERSONATE,
        },
        Variant::{VARIANT, VT_BSTR, VT_EMPTY, VT_NULL},
        Wmi::{
            IWbemClassObject, IWbemContext, IWbemLocator, WBEM_FLAG_CONNECT_USE_MAX_WAIT,
            WBEM_FLAG_FORWARD_ONLY, WBEM_FLAG_RETURN_IMMEDIATELY, WBEM_GENERIC_FLAG_TYPE,
            WBEM_S_FALSE, WBEM_S_TIMEDOUT, WbemContext, WbemLocator,
        },
    },
    core::{BSTR, PCWSTR, w},
};
const MAX_RULES: usize = 16384;
fn err(e: windows::core::Error) -> io::Error {
    io::Error::other(format!(
        "Windows firewall policy provider: 0x{:08X}",
        e.code().0 as u32
    ))
}
struct Apartment;
impl Apartment {
    fn new() -> io::Result<Self> {
        unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) }
            .ok()
            .map_err(err)?;
        Ok(Self)
    }
}
impl Drop for Apartment {
    fn drop(&mut self) {
        unsafe { CoUninitialize() }
    }
}
fn prop(row: &IWbemClassObject, name: PCWSTR) -> io::Result<VARIANT> {
    let mut v = VARIANT::default();
    unsafe { row.Get(name, 0, &mut v, None, None) }.map_err(err)?;
    Ok(v)
}
fn string(row: &IWbemClassObject, name: PCWSTR) -> io::Result<String> {
    let v = prop(row, name)?;
    if v.vt() != VT_BSTR {
        return Err(io::Error::other("Unexpected policy string type"));
    }
    let s = BSTR::try_from(&v).map_err(err)?.to_string();
    if s.len() > 4096 || s.is_empty() {
        return Err(io::Error::other("Invalid policy identity"));
    }
    Ok(s)
}
#[derive(Debug, Default, PartialEq, Eq)]
struct Counts {
    total: u32,
    local: u32,
    duplicate_labels: u32,
    duplicate_ids: u32,
}
fn inventory(store: &str, trace: bool) -> io::Result<Counts> {
    let _apartment = Apartment::new()?;
    let deadline = Instant::now() + Duration::from_millis(1500);
    let locator: IWbemLocator =
        unsafe { CoCreateInstance(&WbemLocator, None, CLSCTX_INPROC_SERVER) }.map_err(err)?;
    let empty = BSTR::new();
    let services = unsafe {
        locator.ConnectServer(
            &BSTR::from(r"ROOT\StandardCimv2"),
            &empty,
            &empty,
            &empty,
            WBEM_FLAG_CONNECT_USE_MAX_WAIT.0,
            &empty,
            None::<&IWbemContext>,
        )
    }
    .map_err(err)?;
    unsafe {
        CoSetProxyBlanket(
            &services,
            10,
            0,
            PCWSTR::null(),
            RPC_C_AUTHN_LEVEL_CALL,
            RPC_C_IMP_LEVEL_IMPERSONATE,
            None,
            EOAC_NONE,
        )
    }
    .map_err(err)?;
    let ctx: IWbemContext =
        unsafe { CoCreateInstance(&WbemContext, None, CLSCTX_INPROC_SERVER) }.map_err(err)?;
    unsafe { ctx.SetValue(w!("PolicyStore"), 0, &VARIANT::from(store)) }.map_err(err)?;
    if trace {
        unsafe { ctx.SetValue(w!("TracePolicyStore"), 0, &VARIANT::from(true)) }.map_err(err)?;
    }
    let rows = unsafe {
        services.ExecQuery(
            &BSTR::from("WQL"),
            &BSTR::from(
                "SELECT InstanceID, DisplayName, PolicyStoreSourceType FROM MSFT_NetFirewallRule",
            ),
            WBEM_GENERIC_FLAG_TYPE(WBEM_FLAG_RETURN_IMMEDIATELY.0 | WBEM_FLAG_FORWARD_ONLY.0),
            &ctx,
        )
    }
    .map_err(err)?;
    let mut counts = Counts::default();
    let mut ids = HashSet::new();
    let mut labels = HashMap::new();
    loop {
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "Policy inventory deadline",
            ));
        }
        let mut batch: [Option<IWbemClassObject>; 16] = std::array::from_fn(|_| None);
        let mut returned = 0;
        let result = unsafe { rows.Next(100, &mut batch, &mut returned) };
        result.ok().map_err(err)?;
        if returned as usize > batch.len() {
            return Err(io::Error::other("Invalid policy enumerator count"));
        }
        for row in batch.into_iter().take(returned as usize) {
            let row = row.ok_or_else(|| io::Error::other("Missing policy row"))?;
            counts.total += 1;
            if counts.total as usize > MAX_RULES {
                return Err(io::Error::other("Policy inventory limit"));
            }
            let id = string(&row, w!("InstanceID"))?;
            let label = string(&row, w!("DisplayName"))?;
            if !ids.insert(id) {
                counts.duplicate_ids += 1;
            }
            *labels.entry(label).or_insert(0u32) += 1;
            if u32::try_from(&prop(&row, w!("PolicyStoreSourceType"))?).map_err(err)? == 1 {
                counts.local += 1;
            }
        }
        if result.0 == WBEM_S_FALSE.0 {
            break;
        }
        if returned == 0 && result.0 != WBEM_S_TIMEDOUT.0 {
            break;
        }
    }
    counts.duplicate_labels = labels.values().filter(|&&n| n > 1).count() as u32;
    Ok(counts)
}
pub fn probe() -> io::Result<Vec<u8>> {
    let a = inventory("PersistentStore", false)?;
    let b = inventory("ActiveStore", true)?;
    let mut bytes = Vec::with_capacity(32);
    for c in [a, b] {
        for n in [c.total, c.local, c.duplicate_labels, c.duplicate_ids] {
            bytes.extend(n.to_le_bytes());
        }
    }
    Ok(bytes)
}
pub fn report(bytes: &[u8]) -> io::Result<()> {
    if bytes.len() != 32 {
        return Err(io::Error::other("Invalid policy inventory result"));
    }
    for (i, label) in ["PersistentStore", "ActiveStore"].into_iter().enumerate() {
        let n = |j: usize| {
            u32::from_le_bytes(
                bytes[i * 16 + j * 4..i * 16 + j * 4 + 4]
                    .try_into()
                    .unwrap(),
            )
        };
        println!(
            "{label}: total {}, local {}, duplicate display-name groups {}, duplicate stable IDs {}",
            n(0),
            n(1),
            n(2),
            n(3)
        );
    }
    Ok(())
}

// This qualification accepts only exact, simple provider IDs. General IDs
// requiring escaping remain read-only until tested.
fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 240
        && id
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_.:-{}".contains(&c))
}
struct Session {
    services: windows::Win32::System::Wmi::IWbemServices,
    ctx: IWbemContext,
    _apartment: Apartment,
}
impl Session {
    fn local() -> io::Result<Self> {
        Self::store("PersistentStore", false)
    }
    fn store(store: &str, trace: bool) -> io::Result<Self> {
        let apartment = Apartment::new()?;
        let locator: IWbemLocator =
            unsafe { CoCreateInstance(&WbemLocator, None, CLSCTX_INPROC_SERVER) }.map_err(err)?;
        let empty = BSTR::new();
        let services = unsafe {
            locator.ConnectServer(
                &BSTR::from(r"ROOT\StandardCimv2"),
                &empty,
                &empty,
                &empty,
                WBEM_FLAG_CONNECT_USE_MAX_WAIT.0,
                &empty,
                None::<&IWbemContext>,
            )
        }
        .map_err(err)?;
        unsafe {
            CoSetProxyBlanket(
                &services,
                10,
                0,
                PCWSTR::null(),
                RPC_C_AUTHN_LEVEL_CALL,
                RPC_C_IMP_LEVEL_IMPERSONATE,
                None,
                EOAC_NONE,
            )
        }
        .map_err(err)?;
        let ctx: IWbemContext =
            unsafe { CoCreateInstance(&WbemContext, None, CLSCTX_INPROC_SERVER) }.map_err(err)?;
        unsafe { ctx.SetValue(w!("PolicyStore"), 0, &VARIANT::from(store)) }.map_err(err)?;
        if trace {
            unsafe { ctx.SetValue(w!("TracePolicyStore"), 0, &VARIANT::from(true)) }
                .map_err(err)?;
        }
        Ok(Self {
            services,
            ctx,
            _apartment: apartment,
        })
    }
    fn rows(
        &self,
        query: &str,
        cap: usize,
        deadline: Instant,
    ) -> io::Result<Vec<IWbemClassObject>> {
        let rows = unsafe {
            self.services.ExecQuery(
                &BSTR::from("WQL"),
                &BSTR::from(query),
                WBEM_GENERIC_FLAG_TYPE(WBEM_FLAG_RETURN_IMMEDIATELY.0 | WBEM_FLAG_FORWARD_ONLY.0),
                &self.ctx,
            )
        }
        .map_err(err)?;
        let mut result = Vec::new();
        loop {
            if Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "Policy lookup timeout",
                ));
            }
            let mut batch: [Option<IWbemClassObject>; 8] = std::array::from_fn(|_| None);
            let mut n = 0;
            let status = unsafe { rows.Next(100, &mut batch, &mut n) };
            status.ok().map_err(err)?;
            if n as usize > batch.len() || result.len() + n as usize > cap {
                return Err(io::Error::other("Unexpected policy lookup cardinality"));
            }
            for r in batch.into_iter().take(n as usize) {
                result.push(r.ok_or_else(|| io::Error::other("Missing policy row"))?);
            }
            if status.0 == WBEM_S_FALSE.0 {
                break;
            }
            if n == 0 && status.0 != WBEM_S_TIMEDOUT.0 {
                break;
            }
        }
        Ok(result)
    }
    fn review(&self, id: &str, deadline: Instant) -> io::Result<Review> {
        if !valid_id(id) {
            return Err(io::Error::other("Unsupported exact rule identifier"));
        }
        // No quotes, escapes, wildcards, whitespace or query syntax.
        let rows = self.rows(
            &format!("SELECT * FROM MSFT_NetFirewallRule WHERE InstanceID='{id}'"),
            1,
            deadline,
        )?;
        let row = rows
            .first()
            .ok_or_else(|| io::Error::other("Local rule not found"))?;
        if string(row, w!("InstanceID"))? != id
            || string(row, w!("PolicyStoreSource"))? != "PersistentStore"
            || u32::try_from(&prop(row, w!("PolicyStoreSourceType"))?).map_err(err)? != 1
        {
            return Err(io::Error::other("Not an exact local persistent rule"));
        }
        let owner = prop(row, w!("Owner"))?;
        if !matches!(owner.vt(), VT_NULL | VT_EMPTY)
            && (owner.vt() != VT_BSTR || !BSTR::try_from(&owner).map_err(err)?.is_empty())
        {
            return Err(io::Error::other("Protected or owned rule is read-only"));
        }
        let rel = string(row, w!("__RELPATH"))?;
        let enabled = u32::try_from(&prop(row, w!("Enabled"))?).map_err(err)?;
        if !matches!(enabled, 1 | 2) {
            return Err(io::Error::other("Unsupported rule state"));
        }
        let direction = u32::try_from(&prop(row, w!("Direction"))?).map_err(err)?;
        let action = u32::try_from(&prop(row, w!("Action"))?).map_err(err)?;
        if !matches!(direction, 1 | 2) || !matches!(action, 2 | 4) {
            return Err(io::Error::other("Unsupported rule direction or action"));
        }
        let label = string(row, w!("DisplayName"))?;
        let filters = self.rows(&format!("ASSOCIATORS OF {{{rel}}}"), 32, deadline)?;
        let mut scopes = Vec::new();
        let mut path = None;
        for filter in filters {
            let class = string(&filter, w!("__CLASS"))?;
            if class == "MSFT_NetApplicationFilter" {
                if string(&filter, w!("InstanceID"))? != id || path.is_some() {
                    return Err(io::Error::other("Ambiguous application scope"));
                }
                let p = string(&filter, w!("AppPath"))?;
                path = Some(crate::firewall::path(&p)?);
            }
            let scope = unsafe { filter.GetObjectText(0) }.map_err(err)?.to_string();
            if scope.len() > 65536 {
                return Err(io::Error::other("Too large policy scope"));
            }
            scopes.push(scope);
        }
        let path =
            path.ok_or_else(|| io::Error::other("Rule does not identify a supported application"))?;
        let text = unsafe { row.GetObjectText(0) }.map_err(err)?.to_string();
        if text.len() > 65536 {
            return Err(io::Error::other("Too large rule"));
        }
        // Exclude only the exact enabled field for post-edit scope comparison.
        // The version token separately includes the state, so stale clicks fail.
        if text
            .lines()
            .filter(|s| s.trim_start().starts_with("Enabled ="))
            .count()
            != 1
        {
            return Err(io::Error::other("Cannot identify exact enabled field"));
        }
        let lines = text
            .lines()
            .filter(|s| !s.trim_start().starts_with("Enabled ="))
            .collect::<Vec<_>>();
        scopes.sort_unstable();
        use sha2::{Digest, Sha256};
        let mut hash = Sha256::new();
        for line in lines {
            hash.update((line.len() as u64).to_le_bytes());
            hash.update(line.as_bytes());
        }
        for scope in scopes {
            hash.update((scope.len() as u64).to_le_bytes());
            hash.update(scope.as_bytes());
        }
        let scope: [u8; 32] = hash.finalize().into();
        let mut version = Sha256::new();
        version.update(scope);
        version.update(enabled.to_le_bytes());
        Ok(Review {
            rel,
            enabled,
            direction,
            action,
            label,
            path,
            scope,
            version: version.finalize().into(),
        })
    }
}
struct Review {
    rel: String,
    enabled: u32,
    direction: u32,
    action: u32,
    label: String,
    path: String,
    scope: [u8; 32],
    version: [u8; 32],
}
impl Review {
    fn reply(&self) -> Vec<u8> {
        let label = self.label.replace(['\r', '\n', '\t'], " ");
        format!(
            "state={} direction={} action={}\nlabel={label}\npath={}\nversion={}\n",
            self.enabled,
            self.direction,
            self.action,
            self.path,
            hex(&self.version)
        )
        .into_bytes()
    }
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|n| format!("{n:02x}")).collect()
}
pub fn exact_review(id: &str) -> io::Result<Vec<u8>> {
    let session = Session::local()?;
    Ok(session
        .review(id, Instant::now() + Duration::from_secs(2))?
        .reply())
}
pub fn exact_toggle(id: &str, version: &str, enable: bool) -> io::Result<Vec<u8>> {
    let session = Session::local()?;
    let deadline = Instant::now() + Duration::from_secs(3);
    let before = session.review(id, deadline)?;
    if version != hex(&before.version) {
        return Err(io::Error::other("Rule changed since review; refresh"));
    }
    let desired = if enable { 1 } else { 2 };
    if desired == before.enabled {
        return Ok(before.reply());
    }
    let method = if enable { "Enable" } else { "Disable" };
    let mut out = None;
    unsafe {
        session.services.ExecMethod(
            &BSTR::from(&before.rel),
            &BSTR::from(method),
            WBEM_GENERIC_FLAG_TYPE(0),
            &session.ctx,
            None::<&IWbemClassObject>,
            Some(&mut out),
            None,
        )
    }
    .map_err(err)?;
    // The Windows provider may return no out object for Enable/Disable even
    // though the call succeeds. A result code, when supplied, must agree;
    // the actual persisted state and unchanged scope are always authoritative.
    if let Some(out) = out {
        let code = u32::try_from(&prop(&out, w!("ReturnValue"))?).map_err(err)?;
        if code != 0 {
            return Err(io::Error::other(format!("Policy method returned {code}")));
        }
    }
    let after = session.review(id, deadline)?;
    if after.enabled != desired || after.scope != before.scope {
        return Err(io::Error::other(
            "Policy changed or readback disagrees; refresh actual state",
        ));
    }
    Ok(after.reply())
}
pub fn parse_review(body: &[u8]) -> io::Result<Vec<u8>> {
    let id = std::str::from_utf8(body).map_err(|_| io::Error::other("Invalid rule ID"))?;
    exact_review(id)
}
pub fn parse_toggle(body: &[u8], enable: bool) -> io::Result<Vec<u8>> {
    let v = std::str::from_utf8(body).map_err(|_| io::Error::other("Invalid rule edit"))?;
    let (id, token) = v
        .split_once('\n')
        .ok_or_else(|| io::Error::other("Missing rule token"))?;
    if !valid_id(id) || token.len() != 64 || !token.bytes().all(|x| x.is_ascii_hexdigit()) {
        return Err(io::Error::other("Invalid exact edit selector"));
    }
    exact_toggle(id, token, enable)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ids_reject_query_and_wildcard_syntax() {
        for id in ["", "a'b", "a*", "x\\y", "x\nz", "a b", "a?b", "a;b"] {
            assert!(!valid_id(id));
        }
        assert!(valid_id("fluorite-lab-editor-A"));
        assert!(valid_id("{a7eff9fe-f0c4-42c3-99c4-00cafe44fc00}"));
    }
}

const MAX_POLICY_BYTES: usize = 2 * 1024 * 1024;
const PAGE_BUDGET: usize = 96 * 1024;
#[derive(Default)]
pub struct RuleCache {
    generation: u64,
    snapshot: Option<(Instant, Vec<Vec<u8>>)>,
}
fn nullable_string(row: &IWbemClassObject, name: PCWSTR) -> io::Result<String> {
    let v = prop(row, name)?;
    if matches!(v.vt(), VT_EMPTY | VT_NULL) {
        return Ok(String::new());
    }
    if v.vt() != VT_BSTR {
        return Err(io::Error::other("Unexpected policy string type"));
    }
    let s = BSTR::try_from(&v).map_err(err)?.to_string();
    if s.len() > 4096 || s.contains('\0') {
        return Err(io::Error::other("Oversized policy string"));
    }
    Ok(s)
}
fn number(row: &IWbemClassObject, name: PCWSTR) -> io::Result<u32> {
    u32::try_from(&prop(row, name)?).map_err(err)
}
fn encode_string(b: &mut Vec<u8>, s: &str) -> io::Result<()> {
    if s.len() > 4096 {
        return Err(io::Error::other("Oversized policy field"));
    }
    b.extend((s.len() as u16).to_le_bytes());
    b.extend(s.as_bytes());
    Ok(())
}
fn list_rules(active: bool) -> io::Result<Vec<Vec<u8>>> {
    let session = Session::store(
        if active {
            "ActiveStore"
        } else {
            "PersistentStore"
        },
        active,
    )?;
    let deadline = Instant::now() + Duration::from_millis(3000);
    let filters = session.rows(
        "SELECT InstanceID,AppPath,Package FROM MSFT_NetApplicationFilter",
        MAX_RULES,
        deadline,
    )?;
    let mut paths = HashMap::<String, Option<(String, String)>>::new();
    for r in filters {
        let id = string(&r, w!("InstanceID"))?;
        let path = nullable_string(&r, w!("AppPath"))?;
        let package = nullable_string(&r, w!("Package"))?;
        paths
            .entry(id)
            .and_modify(|v| *v = None)
            .or_insert(Some((path, package)));
    }
    let rules=session.rows("SELECT InstanceID,DisplayName,PolicyStoreSource,PolicyStoreSourceType,Enabled,Direction,Action,Profiles,Owner,RuleGroup FROM MSFT_NetFirewallRule",MAX_RULES,deadline)?;
    let mut result = Vec::new();
    let mut size = 0usize;
    let mut ids = HashSet::new();
    for r in rules {
        let id = string(&r, w!("InstanceID"))?;
        let label = nullable_string(&r, w!("DisplayName"))?;
        let source = nullable_string(&r, w!("PolicyStoreSource"))?;
        let source_type = number(&r, w!("PolicyStoreSourceType"))?;
        let enabled = number(&r, w!("Enabled"))?;
        let direction = number(&r, w!("Direction"))?;
        let action = number(&r, w!("Action"))?;
        let profiles = number(&r, w!("Profiles"))?;
        let owner = nullable_string(&r, w!("Owner"))?;
        let group = nullable_string(&r, w!("RuleGroup"))?;
        let (path, package) = paths.remove(&id).flatten().unwrap_or_default();
        let unique = ids.insert(id.clone());
        if !unique {
            return Err(io::Error::other("Ambiguous provider rule identity"));
        }
        let eligible = !active
            && source == "PersistentStore"
            && source_type == 1
            && owner.is_empty()
            && package.is_empty()
            && valid_id(&id)
            && matches!(enabled, 1 | 2)
            && matches!(direction, 1 | 2)
            && matches!(action, 2 | 4)
            && crate::firewall::path(&path).is_ok();
        let mut b = Vec::new();
        for n in [source_type, enabled, direction, action, profiles] {
            b.extend(n.to_le_bytes());
        }
        b.push(u8::from(eligible));
        for s in [&id, &label, &source, &group, &path, &package] {
            encode_string(&mut b, s)?;
        }
        size = size
            .checked_add(b.len())
            .ok_or_else(|| io::Error::other("Policy inventory overflow"))?;
        if size > MAX_POLICY_BYTES {
            return Err(io::Error::other(
                "Policy inventory exceeds bounded snapshot size",
            ));
        }
        result.push((id, b));
    }
    result.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    Ok(result.into_iter().map(|(_, b)| b).collect())
}
impl RuleCache {
    pub fn clear(&mut self) {
        self.snapshot = None;
    }
    pub fn refresh(&mut self, body: &[u8]) -> io::Result<Vec<u8>> {
        self.clear();
        let active = match body {
            [0] => false,
            [1] => true,
            _ => return Err(io::Error::other("Invalid policy store selector")),
        };
        let rows = list_rules(active)?;
        self.generation = self
            .generation
            .checked_add(1)
            .ok_or_else(|| io::Error::other("Policy generation overflow"))?;
        self.snapshot = Some((Instant::now(), rows));
        self.page(self.generation, 0)
    }
    pub fn next(&mut self, body: &[u8]) -> io::Result<Vec<u8>> {
        if body.len() != 12 {
            return Err(io::Error::other("Invalid policy page"));
        }
        let generation = u64::from_le_bytes(body[..8].try_into().unwrap());
        let offset = u32::from_le_bytes(body[8..].try_into().unwrap()) as usize;
        self.page(generation, offset)
    }
    fn page(&mut self, generation: u64, offset: usize) -> io::Result<Vec<u8>> {
        if generation != self.generation {
            return Err(io::Error::other("Stale policy snapshot"));
        }
        if self
            .snapshot
            .as_ref()
            .is_some_and(|(t, _)| t.elapsed() > Duration::from_secs(30))
        {
            self.clear();
            return Err(io::Error::other("Policy snapshot expired"));
        }
        let (_, rows) = self
            .snapshot
            .as_ref()
            .ok_or_else(|| io::Error::other("No policy snapshot"))?;
        if offset > rows.len() {
            return Err(io::Error::other("Invalid policy page offset"));
        }
        let mut b = Vec::new();
        b.extend(generation.to_le_bytes());
        b.extend((rows.len() as u32).to_le_bytes());
        b.extend((offset as u32).to_le_bytes());
        b.extend(0u32.to_le_bytes());
        let mut count = 0usize;
        for row in rows.iter().skip(offset).take(128) {
            if b.len() + row.len() + 4 > PAGE_BUDGET {
                break;
            }
            b.extend((row.len() as u32).to_le_bytes());
            b.extend(row);
            count += 1;
        }
        if offset < rows.len() && count == 0 {
            return Err(io::Error::other("Policy row too large"));
        }
        b[16..20].copy_from_slice(&(count as u32).to_le_bytes());
        if offset + count == rows.len() {
            self.clear();
        }
        Ok(b)
    }
}

// Provider arrays are copied out using SafeArrayGetElement, never borrowed
// after the owning VARIANT is released. Bounds/types are checked first.
unsafe fn array_values<T: Default>(v: &VARIANT, allowed: &[u16]) -> io::Result<Vec<T>> {
    use windows::Win32::System::{Ole::*, Variant::VT_ARRAY};
    if matches!(v.vt(), VT_EMPTY | VT_NULL) {
        return Ok(Vec::new());
    }
    if !allowed.iter().any(|t| v.vt().0 == (VT_ARRAY.0 | t)) {
        return Err(io::Error::other("Unsupported provider array type"));
    }
    let a = unsafe { v.Anonymous.Anonymous.Anonymous.parray };
    if a.is_null() || unsafe { SafeArrayGetDim(a) } != 1 {
        return Err(io::Error::other("Unsupported provider array dimensions"));
    }
    let lo = unsafe { SafeArrayGetLBound(a, 1) }.map_err(err)?;
    let hi = unsafe { SafeArrayGetUBound(a, 1) }.map_err(err)?;
    if i64::from(hi) - i64::from(lo) > 511 {
        return Err(io::Error::other("Provider array too large"));
    }
    let mut out = Vec::new();
    for i in lo..=hi {
        let mut x = T::default();
        unsafe { SafeArrayGetElement(a, &i, (&mut x as *mut T).cast()) }.map_err(err)?;
        out.push(x);
    }
    Ok(out)
}
fn strings(row: &IWbemClassObject, name: PCWSTR) -> io::Result<Vec<String>> {
    let v = prop(row, name)?;
    let values = unsafe { array_values::<BSTR>(&v, &[VT_BSTR.0]) }?;
    values
        .into_iter()
        .map(|x| {
            let s = x.to_string();
            if s.len() > 4096 || s.contains('\0') {
                Err(io::Error::other("Invalid provider array string"))
            } else {
                Ok(s)
            }
        })
        .collect()
}
fn enforcement(row: &IWbemClassObject) -> io::Result<bool> {
    use windows::Win32::System::Variant::{VT_ARRAY, VT_I2, VT_I4, VT_UI2, VT_UI4};
    let v = prop(row, w!("EnforcementStatus"))?;
    match v.vt().0 ^ VT_ARRAY.0 {
        x if x == VT_I4.0 || x == VT_UI4.0 => Ok(unsafe { array_values::<u32>(&v, &[x]) }? == [1]),
        x if x == VT_UI2.0 || x == VT_I2.0 => Ok(unsafe { array_values::<u16>(&v, &[x]) }? == [1]),
        _ => Ok(false),
    }
}
// A Full status alongside InactiveProfile applies to current active
// profiles; every other status or an all-inactive result is insufficient.
fn full_enforcement_values<T: Copy + Into<u32>>(values: &[T]) -> bool {
    values.iter().any(|v| (*v).into() == 1) && values.iter().all(|v| matches!((*v).into(), 1 | 5))
}
fn full_block_enforcement(row: &IWbemClassObject) -> io::Result<bool> {
    use windows::Win32::System::Variant::{VT_ARRAY, VT_I2, VT_I4, VT_UI2, VT_UI4};
    let v = prop(row, w!("EnforcementStatus"))?;
    let values = match v.vt().0 ^ VT_ARRAY.0 {
        x if x == VT_I4.0 || x == VT_UI4.0 => unsafe { array_values::<u32>(&v, &[x]) }?,
        x if x == VT_UI2.0 || x == VT_I2.0 => unsafe { array_values::<u16>(&v, &[x]) }?
            .into_iter()
            .map(u32::from)
            .collect(),
        _ => return Err(io::Error::other("Unrecognized enforcement status type")),
    };
    if values.is_empty() {
        return Err(io::Error::other("Enforcement status absent"));
    }
    Ok(full_enforcement_values(&values))
}
fn false_or_empty(row: &IWbemClassObject, name: PCWSTR) -> io::Result<bool> {
    let v = prop(row, name)?;
    Ok(matches!(v.vt(), VT_EMPTY | VT_NULL) || !bool::try_from(&v).map_err(err)?)
}
fn unrestricted(s: &str) -> bool {
    s.is_empty() || s.eq_ignore_ascii_case("Any")
}
fn unrestricted_array(v: &[String]) -> bool {
    v.is_empty() || (v.len() == 1 && v[0].eq_ignore_ascii_case("Any"))
}
fn inspect_scope(
    session: &Session,
    row: &IWbemClassObject,
    deadline: Instant,
) -> io::Result<crate::firewall_scope::Scope> {
    use crate::firewall_scope as scope;
    let id = string(row, w!("InstanceID"))?;
    let rel = string(row, w!("__RELPATH"))?;
    let mut result = scope::Scope {
        app: scope::Application::Unknown,
        direction: number(row, w!("Direction"))?,
        profiles: scope::profiles(number(row, w!("Profiles"))?),
        protocol: None,
        local_ports: None,
        remote_ports: None,
        local_addr: None,
        remote_addr: None,
        simple: false,
    };
    let mut simple = number(row, w!("EdgeTraversalPolicy"))? == 0
        && false_or_empty(row, w!("LocalOnlyMapping"))?
        && false_or_empty(row, w!("LooseSourceMapping"))?;
    let mut seen = HashSet::new();
    for f in session.rows(&format!("ASSOCIATORS OF {{{rel}}}"), 32, deadline)? {
        let class = string(&f, w!("__CLASS"))?;
        if class == "MSFT_NetFirewallProfile" {
            continue;
        }
        if string(&f, w!("InstanceID"))? != id || !seen.insert(class.clone()) {
            return Err(io::Error::other("Ambiguous scope association"));
        }
        simple &= false_or_empty(&f, w!("IsNegated")).unwrap_or(false);
        match class.as_str() {
            "MSFT_NetApplicationFilter" => {
                let app = nullable_string(&f, w!("AppPath"))?;
                simple &= unrestricted(&nullable_string(&f, w!("Package"))?);
                result.app = if unrestricted(&app) {
                    scope::Application::Any
                } else if crate::firewall::path(&app).is_ok() {
                    scope::Application::Exact(app)
                } else {
                    scope::Application::Unknown
                };
            }
            "MSFT_NetProtocolPortFilter" => {
                result.protocol = scope::protocol(&nullable_string(&f, w!("Protocol"))?);
                let local = strings(&f, w!("LocalPort"))?;
                let remote = strings(&f, w!("RemotePort"))?;
                result.local_ports = scope::ports(&local);
                result.remote_ports = scope::ports(&remote);
                simple &= number(&f, w!("DynamicTransport"))? == 0
                    && unrestricted_array(&strings(&f, w!("IcmpType"))?)
                    && (result.protocol != Some(256)
                        || (unrestricted_array(&local) && unrestricted_array(&remote)));
            }
            "MSFT_NetAddressFilter" => {
                result.local_addr = scope::addresses(&strings(&f, w!("LocalAddress"))?);
                result.remote_addr = scope::addresses(&strings(&f, w!("RemoteAddress"))?);
            }
            "MSFT_NetServiceFilter" => {
                simple &= unrestricted(&nullable_string(&f, w!("ServiceName"))?)
            }
            "MSFT_NetInterfaceFilter" => {
                simple &= unrestricted_array(&strings(&f, w!("InterfaceAlias"))?)
            }
            "MSFT_NetInterfaceTypeFilter" => simple &= number(&f, w!("InterfaceType"))? == 0,
            "MSFT_NetNetworkLayerSecurityFilter" => {
                simple &= number(&f, w!("Authentication"))? == 0
                    && number(&f, w!("Encryption"))? == 0
                    && false_or_empty(&f, w!("OverrideBlockRules"))?
                    && unrestricted(&nullable_string(&f, w!("LocalUsers"))?)
                    && unrestricted(&nullable_string(&f, w!("RemoteUsers"))?)
                    && unrestricted(&nullable_string(&f, w!("RemoteMachines"))?);
            }
            _ => simple = false,
        }
    }
    result.simple = simple && seen.len() == 7;
    Ok(result)
}
#[derive(Clone, Debug)]
struct FullBlockSelector {
    id: String,
    source: String,
    source_type: u32,
    app: String,
    direction: u32,
}
fn parse_full_block_selectors(body: &[u8]) -> io::Result<Vec<FullBlockSelector>> {
    let invalid = || io::Error::other("Invalid full-block selector");
    let (&count, mut remaining) = body.split_first().ok_or_else(invalid)?;
    if !(1..=8).contains(&count) || body.len() > crate::protocol::REQUEST_MAX {
        return Err(invalid());
    }
    fn field(body: &mut &[u8]) -> io::Result<String> {
        let invalid = || io::Error::other("Invalid full-block selector field");
        let n = u16::from_le_bytes(body.get(..2).ok_or_else(invalid)?.try_into().unwrap()) as usize;
        let s =
            std::str::from_utf8(body.get(2..2 + n).ok_or_else(invalid)?).map_err(|_| invalid())?;
        if s.contains(['\0', '\r', '\n']) {
            return Err(invalid());
        }
        *body = &body[2 + n..];
        Ok(s.to_owned())
    }
    let mut selectors = Vec::with_capacity(count as usize);
    for _ in 0..count {
        let direction = u32::from(*remaining.first().ok_or_else(invalid)?);
        let source_type =
            u32::from_le_bytes(remaining.get(1..5).ok_or_else(invalid)?.try_into().unwrap());
        remaining = &remaining[5..];
        let id = field(&mut remaining)?;
        let source = field(&mut remaining)?;
        let app = field(&mut remaining)?;
        if !valid_id(&id)
            || source.is_empty()
            || source.len() > 700
            || !matches!(direction, 1 | 2)
            || app.is_empty()
        {
            return Err(invalid());
        }
        selectors.push(FullBlockSelector {
            id,
            source,
            source_type,
            app,
            direction,
        });
    }
    if !remaining.is_empty() {
        return Err(invalid());
    }
    Ok(selectors)
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
enum FullProof {
    NotFull = 0,
    Proven = 1,
    Indeterminate = 2,
}
fn full_block_proof(
    session: &Session,
    selector: &FullBlockSelector,
    deadline: Instant,
) -> io::Result<FullProof> {
    use crate::firewall_scope::Overlap;
    if crate::firewall::path(&selector.app).is_err() {
        return Ok(FullProof::Indeterminate);
    }
    let rows = session.rows(
        &format!(
            "SELECT * FROM MSFT_NetFirewallRule WHERE InstanceID='{}'",
            selector.id
        ),
        1,
        deadline,
    )?;
    let Some(row) = rows.first() else {
        return Ok(FullProof::NotFull);
    };
    if string(row, w!("InstanceID"))? != selector.id
        || nullable_string(row, w!("PolicyStoreSource"))? != selector.source
        || number(row, w!("PolicyStoreSourceType"))? != selector.source_type
    {
        return Ok(FullProof::Indeterminate);
    }
    if number(row, w!("Enabled"))? != 1
        || number(row, w!("Action"))? != 4
        || number(row, w!("Direction"))? != selector.direction
        || !full_block_enforcement(row)?
    {
        return Ok(FullProof::NotFull);
    }
    let scope = inspect_scope(session, row, deadline)?;
    Ok(
        match scope.app_block_coverage(&selector.app, selector.direction) {
            Overlap::Covered => FullProof::Proven,
            Overlap::Partial | Overlap::Disjoint => FullProof::NotFull,
            Overlap::Unknown => FullProof::Indeterminate,
        },
    )
}
// Independent MTA provider sessions avoid serializing slow ASSOCIATORS queries.
// Two process-wide permits also bound work if a provider ignores its deadline.
// After the reply deadline, an uncancellable native lookup can still be active,
// but it cannot publish stale results or spawn another worker until it returns.
use std::sync::atomic::{AtomicUsize, Ordering};
static PROOF_SLOTS: AtomicUsize = AtomicUsize::new(0);
struct ProofPermit(&'static AtomicUsize);
impl ProofPermit {
    fn acquire(slots: &'static AtomicUsize) -> Option<Self> {
        let mut n = slots.load(Ordering::Acquire);
        loop {
            if n >= 2 {
                return None;
            }
            match slots.compare_exchange_weak(n, n + 1, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => return Some(Self(slots)),
                Err(actual) => n = actual,
            }
        }
    }
}
impl Drop for ProofPermit {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}
fn bounded_probe(
    selectors: &[FullBlockSelector],
    deadline: Instant,
    slots: &'static AtomicUsize,
    query: impl Fn(&FullBlockSelector, Instant) -> FullProof + Send + Copy + 'static,
) -> Vec<FullProof> {
    let mut result = vec![FullProof::Indeterminate; selectors.len()];
    for (batch, out) in selectors.chunks(2).zip(result.chunks_mut(2)) {
        if Instant::now() >= deadline {
            break;
        }
        let (send, receive) = std::sync::mpsc::channel();
        let mut started = 0;
        for (idx, selector) in batch.iter().enumerate() {
            let Some(permit) = ProofPermit::acquire(slots) else {
                continue;
            };
            let (selector, send) = (selector.clone(), send.clone());
            if std::thread::Builder::new()
                .name("firewall-proof".into())
                .spawn(move || {
                    let value = if Instant::now() < deadline {
                        query(&selector, deadline)
                    } else {
                        FullProof::Indeterminate
                    };
                    // Publish only within the original request's time window.
                    drop(permit);
                    if Instant::now() < deadline {
                        let _ = send.send((idx, value));
                    }
                })
                .is_ok()
            {
                started += 1;
            }
        }
        drop(send);
        for _ in 0..started {
            let remaining = deadline.saturating_duration_since(Instant::now());
            match receive.recv_timeout(remaining) {
                Ok((idx, value)) if Instant::now() < deadline => out[idx] = value,
                _ => break,
            }
        }
        // Do not repeatedly attempt to spawn while prior COM calls are stuck.
        if started == 0 {
            break;
        }
    }
    result
}
fn probe_selectors(selectors: &[FullBlockSelector], deadline: Instant) -> Vec<FullProof> {
    bounded_probe(selectors, deadline, &PROOF_SLOTS, |s, deadline| {
        Session::store("ActiveStore", true)
            .and_then(|session| full_block_proof(&session, s, deadline))
            .unwrap_or(FullProof::Indeterminate)
    })
}
pub fn full_block_proofs(body: &[u8]) -> io::Result<Vec<u8>> {
    Ok(full_block_results(body)?
        .into_iter()
        .map(|proof| u8::from(proof == FullProof::Proven as u8))
        .collect())
}
pub fn full_block_results(body: &[u8]) -> io::Result<Vec<u8>> {
    let selectors = parse_full_block_selectors(body)?;
    let deadline = Instant::now() + Duration::from_millis(3250);
    Ok(probe_selectors(&selectors, deadline)
        .into_iter()
        .map(|p| p as u8)
        .collect())
}
#[cfg(test)]
mod full_block_tests {
    use super::*;
    fn request(id: &str, source: &str, source_type: u32, app: &str, direction: u8) -> Vec<u8> {
        let mut b = vec![1, direction];
        b.extend(source_type.to_le_bytes());
        for s in [id, source, app] {
            encode_string(&mut b, s).unwrap();
        }
        b
    }
    #[test]
    fn native_proof_timeout_leaves_only_two_slots_and_no_stale_reply() {
        static SLOTS: AtomicUsize = AtomicUsize::new(0);
        let selector = parse_full_block_selectors(&request(
            "test-rule",
            "PersistentStore",
            1,
            r"C:\test.exe",
            2,
        ))
        .unwrap()
        .remove(0);
        let selectors = vec![selector; 8];
        let time = Instant::now();
        let result = bounded_probe(
            &selectors,
            time + Duration::from_millis(60),
            &SLOTS,
            |_, _| {
                std::thread::sleep(Duration::from_millis(250));
                FullProof::Proven
            },
        );
        assert_eq!(result, vec![FullProof::Indeterminate; 8]);
        assert!(time.elapsed() < Duration::from_millis(200));
        assert_eq!(SLOTS.load(Ordering::Acquire), 2);
        let second = bounded_probe(
            &selectors,
            Instant::now() + Duration::from_millis(60),
            &SLOTS,
            |_, _| panic!("saturated slot launched"),
        );
        assert_eq!(second, vec![FullProof::Indeterminate; 8]);
        std::thread::sleep(Duration::from_millis(300));
        assert_eq!(SLOTS.load(Ordering::Acquire), 0);
        assert_eq!(
            bounded_probe(
                &selectors,
                Instant::now() + Duration::from_secs(1),
                &SLOTS,
                |_, _| FullProof::Proven
            ),
            vec![FullProof::Proven; 8]
        );
    }
    #[test]
    fn enforcement_requires_active_and_no_other_codes() {
        assert!(full_enforcement_values(&[1u16]));
        assert!(full_enforcement_values(&[5u32, 1, 1, 1]));
        assert!(!full_enforcement_values(&[5u32, 5]));
        assert!(!full_enforcement_values(&[] as &[u32]));
        for v in [0u32, 2, 3, 4, 6, 7, 8, 9, 10, 99] {
            assert!(!full_enforcement_values(&[1, 5, v]));
        }
    }
    #[test]
    fn selectors_are_exact_bounded_and_complete() {
        let b = request("test-rule", "PersistentStore", 1, r"C:\test.exe", 2);
        let selectors = parse_full_block_selectors(&b).unwrap();
        assert_eq!(selectors[0].id, "test-rule");
        assert_eq!(selectors[0].source, "PersistentStore");
        assert_eq!(selectors[0].source_type, 1);
        assert_eq!(selectors[0].app, r"C:\test.exe");
        assert_eq!(selectors[0].direction, 2);
        for n in 0..b.len() {
            assert!(parse_full_block_selectors(&b[..n]).is_err());
        }
        let mut excessive = b.clone();
        excessive[0] = 9;
        assert!(parse_full_block_selectors(&excessive).is_err());
        let mut trailer = b.clone();
        trailer.push(0);
        assert!(parse_full_block_selectors(&trailer).is_err());
        assert!(
            parse_full_block_selectors(&request("x' OR", "PersistentStore", 1, r"C:\test.exe", 2))
                .is_err()
        );
        assert!(
            parse_full_block_selectors(&request("x", "PersistentStore", 1, r"C:\test.exe", 3))
                .is_err()
        );
        assert!(parse_full_block_selectors(&request("x", "PersistentStore", 1, "", 2)).is_err());
        assert!(parse_full_block_selectors(&request("x", "", 1, r"C:\test.exe", 2)).is_err());
        let mut eight = vec![8];
        for _ in 0..8 {
            eight.extend(&b[1..]);
        }
        assert_eq!(parse_full_block_selectors(&eight).unwrap().len(), 8);
    }
    #[test]
    #[ignore = "Read-only native provider scope timing; explicit fixture required"]
    fn native_proof_profile_read_only() {
        let value = |name| std::env::var(name).expect("fixture variable missing");
        let id = value("FLUORITE_PROOF_ID");
        let second = value("FLUORITE_PROOF_SECOND_ID");
        let source = value("FLUORITE_PROOF_SOURCE");
        let source_type = value("FLUORITE_PROOF_SOURCE_TYPE").parse().unwrap();
        let app = value("FLUORITE_PROOF_APP");
        let direction = value("FLUORITE_PROOF_DIRECTION").parse().unwrap();
        let a = request(&id, &source, source_type, &app, direction);
        let b = request(&second, &source, source_type, &app, 3 - direction);
        let mut both = vec![2];
        both.extend(&a[1..]);
        both.extend(&b[1..]);
        let selectors = parse_full_block_selectors(&both).unwrap();
        for _ in 0..3 {
            let start = Instant::now();
            let session = Session::store("ActiveStore", true).unwrap();
            println!("session_ms={}", start.elapsed().as_millis());
            let deadline = Instant::now() + Duration::from_secs(15);
            for selector in &selectors {
                let q = Instant::now();
                let rows = session
                    .rows(
                        &format!(
                            "SELECT * FROM MSFT_NetFirewallRule WHERE InstanceID='{}'",
                            selector.id
                        ),
                        1,
                        deadline,
                    )
                    .unwrap();
                println!("rule_ms={}", q.elapsed().as_millis());
                let s = Instant::now();
                let scope = inspect_scope(&session, &rows[0], deadline).unwrap();
                assert_eq!(
                    scope.app_block_coverage(&selector.app, selector.direction),
                    crate::firewall_scope::Overlap::Covered
                );
                println!("assoc_ms={}", s.elapsed().as_millis());
            }
            let q = Instant::now();
            let query = format!(
                "SELECT * FROM MSFT_NetFirewallRule WHERE InstanceID='{}' OR InstanceID='{}'",
                id, second
            );
            match session.rows(&query, 2, deadline) {
                Ok(rows) => println!(
                    "batch_rule_ms={} count={}",
                    q.elapsed().as_millis(),
                    rows.len()
                ),
                Err(_) => println!("batch_rule_unsupported_ms={}", q.elapsed().as_millis()),
            }
            let q = Instant::now();
            let parallel = std::thread::scope(|threads| {
                selectors
                    .iter()
                    .map(|selector| {
                        threads.spawn(move || {
                            let started = Instant::now();
                            let session = Session::store("ActiveStore", true).unwrap();
                            let result = full_block_proof(
                                &session,
                                selector,
                                Instant::now() + Duration::from_secs(10),
                            );
                            (
                                started.elapsed().as_millis(),
                                result.unwrap_or(FullProof::Indeterminate),
                            )
                        })
                    })
                    .collect::<Vec<_>>()
                    .into_iter()
                    .map(|t| t.join().unwrap())
                    .collect::<Vec<_>>()
            });
            println!(
                "parallel_ms={} per_rule={:?}",
                q.elapsed().as_millis(),
                parallel
            );
            let q = Instant::now();
            let proofs = full_block_proofs(&both).unwrap();
            println!(
                "legacy_batch_ms={} proofs={:?}",
                q.elapsed().as_millis(),
                proofs
            );
        }
    }
    #[test]
    #[ignore = "Read-only paired proof qualification, explicit fixture required"]
    fn native_pair_proof_read_only() {
        let value = |name| std::env::var(name).expect("fixture variable missing");
        let id = value("FLUORITE_PROOF_ID");
        let second = value("FLUORITE_PROOF_SECOND_ID");
        let source = value("FLUORITE_PROOF_SOURCE");
        let source_type = value("FLUORITE_PROOF_SOURCE_TYPE").parse().unwrap();
        let app = value("FLUORITE_PROOF_APP");
        let direction = value("FLUORITE_PROOF_DIRECTION").parse().unwrap();
        let first = request(&id, &source, source_type, &app, direction);
        let second = request(&second, &source, source_type, &app, 3 - direction);
        let mut both = vec![2];
        both.extend(&first[1..]);
        both.extend(&second[1..]);
        for _ in 0..3 {
            let t = Instant::now();
            let result = full_block_results(&both).unwrap();
            println!(
                "paired_tri_state_ms={} result={result:?}",
                t.elapsed().as_millis()
            );
            assert_eq!(result, [1, 1]);
        }
        let t = Instant::now();
        assert_eq!(full_block_proofs(&both).unwrap(), [1, 1]);
        println!("paired_legacy_ms={}", t.elapsed().as_millis());
    }
    #[test]
    #[ignore = "Read-only live native policy proof, requires explicit fixture environment"]
    fn native_full_block_read_only() {
        let value = |name| std::env::var(name).expect("fixture variable missing");
        let id = value("FLUORITE_PROOF_ID");
        let source = value("FLUORITE_PROOF_SOURCE");
        let source_type = value("FLUORITE_PROOF_SOURCE_TYPE").parse().unwrap();
        let app = value("FLUORITE_PROOF_APP");
        let direction = value("FLUORITE_PROOF_DIRECTION").parse().unwrap();
        let b = request(&id, &source, source_type, &app, direction);
        assert_eq!(full_block_proofs(&b).unwrap(), [1]);
        let wrong_direction = request(&id, &source, source_type, &app, 3 - direction);
        assert_eq!(full_block_proofs(&wrong_direction).unwrap(), [0]);
        let wrong_app = request(
            &id,
            &source,
            source_type,
            r"C:\fluorite-proof-wrong.exe",
            direction,
        );
        assert_eq!(full_block_proofs(&wrong_app).unwrap(), [0]);
        let wrong_source = request(&id, "WrongStore", source_type, &app, direction);
        assert_eq!(full_block_proofs(&wrong_source).unwrap(), [0]);
    }
}
fn clean(s: &str) -> String {
    s.replace(['\n', '\r', '\t'], " ")
}
fn status_reply(status: &str, reason: &str, conflicts: &[String]) -> Vec<u8> {
    let mut lines = vec![status.to_owned(), clean(reason)];
    lines.extend(conflicts.iter().take(12).map(|s| clean(s)));
    lines.join("\n").into_bytes()
}
pub fn scope_status(body: &[u8]) -> io::Result<Vec<u8>> {
    use crate::firewall_scope::{Application, Overlap};
    let selector = std::str::from_utf8(body).map_err(|_| io::Error::other("Invalid rule ID"))?;
    let (id, expected_source) = selector
        .split_once('\n')
        .ok_or_else(|| io::Error::other("Missing policy origin"))?;
    if !valid_id(id) || expected_source.len() > 700 || expected_source.contains(['\r', '\n', '\0'])
    {
        return Err(io::Error::other("Unsupported exact rule identifier"));
    }
    let unknown = |reason: &str| Ok(status_reply("Unknown / conditional", reason, &[]));
    let session = Session::store("ActiveStore", true)?;
    let deadline = Instant::now() + Duration::from_millis(3000);
    let selected = session.rows(
        &format!("SELECT * FROM MSFT_NetFirewallRule WHERE InstanceID='{id}'"),
        1,
        deadline,
    )?;
    let Some(row) = selected.first() else {
        return unknown("No matching effective-store rule; local policy may be excluded.");
    };
    if nullable_string(row, w!("PolicyStoreSource"))? != expected_source {
        return unknown(
            "Effective policy origin differs from the selected rule; do not infer its precedence.",
        );
    }
    if number(row, w!("Enabled"))? == 2 {
        return Ok(status_reply(
            "Disabled",
            "Windows reports the effective rule disabled.",
            &[],
        ));
    }
    if !enforcement(row).unwrap_or(false) {
        return unknown(
            "Windows does not report full current enforcement. The rule may be profile-specific, excluded, or optimized out.",
        );
    }
    if number(row, w!("Action"))? == 4 {
        return Ok(status_reply(
            "Active",
            "Windows reports full current enforcement of this block rule. This is not a per-connection verdict.",
            &[],
        ));
    }
    if number(row, w!("Action"))? != 2 {
        return unknown("Unsupported rule action.");
    }
    let selected = match inspect_scope(&session, row, deadline) {
        Ok(s)
            if s.simple
                && !matches!(s.app, Application::Unknown)
                && s.compare(&s) == Overlap::Covered =>
        {
            s
        }
        _ => return unknown("Rule scope has predicates that cannot yet be compared reliably."),
    };
    // Pre-filter only exact, distinct app paths without a package. Other
    // scope classes stay candidates; never infer a full result from their absence.
    let apps = session.rows(
        "SELECT InstanceID,AppPath,Package FROM MSFT_NetApplicationFilter",
        MAX_RULES,
        deadline,
    )?;
    let mut paths = HashMap::<String, Option<(String, String)>>::new();
    for a in apps {
        let key = string(&a, w!("InstanceID"))?;
        let value = (
            nullable_string(&a, w!("AppPath"))?,
            nullable_string(&a, w!("Package"))?,
        );
        paths
            .entry(key)
            .and_modify(|v| *v = None)
            .or_insert(Some(value));
    }
    let candidates = session.rows(
        "SELECT * FROM MSFT_NetFirewallRule WHERE Enabled=1 AND Action=4",
        MAX_RULES,
        deadline,
    )?;
    let mut uncertain = false;
    let mut partial = false;
    let mut conflicts = Vec::new();
    let mut inspected = 0;
    for b in candidates {
        let bid = string(&b, w!("InstanceID"))?;
        if number(&b, w!("Direction"))? != selected.direction {
            continue;
        }
        let profiles = crate::firewall_scope::profiles(number(&b, w!("Profiles"))?);
        if let (Some(a), Some(b)) = (selected.profiles, profiles)
            && a & b == 0
        {
            continue;
        }
        if let Application::Exact(ref a) = selected.app
            && let Some(Some((b, package))) = paths.get(&bid)
            && unrestricted(package)
            && crate::firewall::path(b).is_ok()
            && !a.eq_ignore_ascii_case(b)
        {
            continue;
        }
        // Only fully enforced denies can support a proven inference.
        if !enforcement(&b).unwrap_or(false) {
            uncertain = true;
            continue;
        }
        if inspected >= 24 || Instant::now() >= deadline {
            uncertain = true;
            break;
        }
        inspected += 1;
        let bs = match inspect_scope(&session, &b, deadline) {
            Ok(s) => s,
            Err(_) => {
                uncertain = true;
                continue;
            }
        };
        let relation = selected.compare(&bs);
        if matches!(relation, Overlap::Covered | Overlap::Partial) {
            let label = nullable_string(&b, w!("DisplayName"))?;
            let source = nullable_string(&b, w!("PolicyStoreSource"))?;
            let info = format!(
                "{label} | {source} | ID {bid} | {}",
                if relation == Overlap::Covered {
                    "covers all compared scope"
                } else {
                    "overlaps part of compared scope"
                }
            );
            conflicts.push(format!(
                "{info} | block scope: {} | allow scope: {}",
                bs.describe(),
                selected.describe()
            ));
        }
        match relation {
            Overlap::Covered => {
                return Ok(status_reply(
                    "Superseded",
                    "Inferred: one fully enforced Windows block covers the entire compared allow scope. A matching explicit block takes precedence; this is not an observed connection decision.",
                    &conflicts,
                ));
            }
            Overlap::Partial => partial = true,
            Overlap::Unknown => uncertain = true,
            Overlap::Disjoint => {}
        }
    }
    if partial && !uncertain && conflicts.len() == 1 {
        Ok(status_reply(
            "Partially overridden",
            "Inferred: the matching explicit block covers part, not all, of the allow scope. Remaining traffic can still be subject to other policy.",
            &conflicts,
        ))
    } else if partial {
        Ok(status_reply(
            "Unknown / conditional",
            "A partial overlap is known; additional rules or predicates prevent a reliable complete-coverage conclusion.",
            &conflicts,
        ))
    } else if uncertain {
        unknown(
            "Potential overlapping block rules could not all be compared; no coverage claim can be made.",
        )
    } else {
        Ok(status_reply(
            "Active",
            "Windows reports full current enforcement; no overlapping block was found within the supported comparison. Other providers or connection-specific policy may still apply.",
            &[],
        ))
    }
}
