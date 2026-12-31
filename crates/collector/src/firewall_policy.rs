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
        unsafe { ctx.SetValue(w!("PolicyStore"), 0, &VARIANT::from("PersistentStore")) }
            .map_err(err)?;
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
