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
/// Windows consent prompts create rule IDs of the form
/// TCP/UDP Query User{GUID}C:\path with spaces\app.exe. Keep the older,
/// narrow proof-selector grammar intact; edit/review only additionally
/// recognize this exact native format. Never interpret an ID as WQL.
fn query_user_app(id: &str) -> Option<&str> {
    let suffix = id
        .strip_prefix("TCP Query User{")
        .or_else(|| id.strip_prefix("UDP Query User{"))?;
    let (guid, path) = suffix.split_once('}')?;
    if guid.len() != 36
        || !guid.bytes().enumerate().all(|(i, b)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        })
    {
        return None;
    }
    if path.chars().any(char::is_control) || crate::firewall::path(path).is_err() {
        return None;
    }
    Some(path)
}
fn valid_exact_id(id: &str) -> bool {
    valid_id(id) || (id.len() <= 1220 && query_user_app(id).is_some())
}
fn exact_rule_query(id: &str, select: &str) -> io::Result<String> {
    if !valid_exact_id(id) || !matches!(select, "*" | "InstanceID") {
        return Err(io::Error::other("Unsupported exact rule identifier"));
    }
    // WQL escapes both literal backslashes and single quotes with backslash.
    let escaped = id.replace('\\', "\\\\").replace('\'', "\\'");
    Ok(format!(
        "SELECT {select} FROM MSFT_NetFirewallRule WHERE InstanceID='{escaped}'"
    ))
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
    // Forward-only streaming for bulk snapshots. The consumer retains only
    // candidate records and bounded identity keys, never a COM row inventory.
    fn visit_rows(
        &self,
        query: &str,
        cap: usize,
        deadline: Instant,
        mut visit: impl FnMut(IWbemClassObject) -> io::Result<()>,
    ) -> io::Result<()> {
        let rows = unsafe {
            self.services.ExecQuery(
                &BSTR::from("WQL"),
                &BSTR::from(query),
                WBEM_GENERIC_FLAG_TYPE(WBEM_FLAG_RETURN_IMMEDIATELY.0 | WBEM_FLAG_FORWARD_ONLY.0),
                &self.ctx,
            )
        }
        .map_err(err)?;
        let mut seen = 0usize;
        loop {
            time_check(deadline)?;
            let mut batch: [Option<IWbemClassObject>; 8] = std::array::from_fn(|_| None);
            let mut n = 0;
            let status = unsafe { rows.Next(100, &mut batch, &mut n) };
            status.ok().map_err(err)?;
            if n as usize > batch.len() || seen + n as usize > cap {
                return Err(io::Error::other("Bulk policy lookup limit"));
            }
            seen += n as usize;
            for r in batch.into_iter().take(n as usize) {
                time_check(deadline)?;
                visit(r.ok_or_else(|| io::Error::other("Missing bulk policy row"))?)?;
            }
            if status.0 == WBEM_S_FALSE.0 {
                break;
            }
            if n == 0 && status.0 != WBEM_S_TIMEDOUT.0 {
                return Err(io::Error::other("Incomplete bulk policy enumerator"));
            }
        }
        time_check(deadline)
    }
    fn review(&self, id: &str, deadline: Instant) -> io::Result<Review> {
        self.review_mode(id, deadline, false)
    }
    fn review_mode(&self, id: &str, deadline: Instant, profile_edit: bool) -> io::Result<Review> {
        if !valid_exact_id(id) {
            return Err(io::Error::other("Unsupported exact rule identifier"));
        }
        // No quotes, escapes, wildcards, whitespace or query syntax.
        let rows = self.rows(&exact_rule_query(id, "*")?, 1, deadline)?;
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
        let profiles = if profile_edit {
            let group = nullable_string(row, w!("RuleGroup"))?;
            if managed_profile_rule(id, &label, &group) {
                return Err(io::Error::other("Managed rule profiles are read-only"));
            }
            let raw = number(row, w!("Profiles"))?;
            canonical_profiles(raw)?;
            Some(raw)
        } else {
            None
        };
        let filters = self.rows(&format!("ASSOCIATORS OF {{{rel}}}"), 32, deadline)?;
        let mut scopes = Vec::new();
        let mut path = None;
        let mut seen = HashSet::new();
        for filter in filters {
            let class = string(&filter, w!("__CLASS"))?;
            if profile_edit {
                // Profile associations are the only associations intentionally
                // affected by a profile edit; verify all seven filter classes.
                if class == "MSFT_NetFirewallProfile" {
                    continue;
                }
                if !profile_filter_class(&class)
                    || !seen.insert(class.clone())
                    || string(&filter, w!("InstanceID"))? != id
                {
                    return Err(io::Error::other(
                        "Unsupported or ambiguous filter association",
                    ));
                }
            }
            if class == "MSFT_NetApplicationFilter" {
                if profile_edit && !nullable_string(&filter, w!("Package"))?.is_empty() {
                    return Err(io::Error::other("Package rule profiles are read-only"));
                }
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
        if profile_edit && seen.len() != 7 {
            return Err(io::Error::other("Incomplete rule filter associations"));
        }
        let path =
            path.ok_or_else(|| io::Error::other("Rule does not identify a supported application"))?;
        if let Some(embedded) = query_user_app(id)
            && !crate::firewall::path(embedded)?.eq_ignore_ascii_case(&path)
        {
            return Err(io::Error::other(
                "Consent rule identifier differs from exact application scope",
            ));
        }
        let text = unsafe { row.GetObjectText(0) }.map_err(err)?.to_string();
        if text.len() > 65536 {
            return Err(io::Error::other("Too large rule"));
        }
        // Preserve Enabled when reviewing a profile edit. Never reuse the
        // legacy toggle token across these different mutation operations.
        let (scope, version) = review_fingerprint(&text, scopes, enabled, profiles)?;
        Ok(Review {
            profiles,
            row: row.clone(),
            rel,
            enabled,
            direction,
            action,
            label,
            path,
            scope,
            version,
        })
    }
}
fn review_fingerprint(
    text: &str,
    mut scopes: Vec<String>,
    enabled: u32,
    profiles: Option<u32>,
) -> io::Result<([u8; 32], [u8; 32])> {
    let excluded_field = if profiles.is_some() {
        "Profiles ="
    } else {
        "Enabled ="
    };
    if text
        .lines()
        .filter(|s| s.trim_start().starts_with(excluded_field))
        .count()
        != 1
    {
        return Err(io::Error::other("Cannot identify exact editable field"));
    }
    scopes.sort_unstable();
    use sha2::{Digest, Sha256};
    let mut hash = Sha256::new();
    for line in text
        .lines()
        .filter(|s| !s.trim_start().starts_with(excluded_field))
    {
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
    if let Some(raw) = profiles {
        version.update(b"profile-edit-v1");
        version.update(raw.to_le_bytes());
    }
    Ok((scope, version.finalize().into()))
}
struct Review {
    profiles: Option<u32>,
    row: IWbemClassObject,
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
fn canonical_profiles(raw: u32) -> io::Result<u32> {
    match raw {
        0 => Ok(7), // CIM Any, not COM NET_FW_PROFILE2_ALL.
        1..=7 => Ok(raw),
        _ => Err(io::Error::other("Unsupported native profile scope")),
    }
}
fn managed_profile_rule(id: &str, label: &str, group: &str) -> bool {
    [id, label, group]
        .iter()
        .any(|value| value.to_ascii_lowercase().starts_with("fluorite-managed-"))
}
fn profile_filter_class(class: &str) -> bool {
    matches!(
        class,
        "MSFT_NetApplicationFilter"
            | "MSFT_NetProtocolPortFilter"
            | "MSFT_NetAddressFilter"
            | "MSFT_NetServiceFilter"
            | "MSFT_NetInterfaceFilter"
            | "MSFT_NetInterfaceTypeFilter"
            | "MSFT_NetNetworkLayerSecurityFilter"
    )
}
impl Review {
    fn profile_reply(&self) -> io::Result<Vec<u8>> {
        let raw = self
            .profiles
            .ok_or_else(|| io::Error::other("Missing profile scope"))?;
        let mut reply = self.reply();
        reply.extend(format!("profiles={raw}\n").as_bytes());
        Ok(reply)
    }
    fn validate_profile_edit(
        &self,
        version: &str,
        expected: u32,
        desired: u32,
    ) -> io::Result<bool> {
        validate_profile_edit_state(self.profiles, &self.version, version, expected, desired)
    }
}

fn validate_profile_edit_state(
    current: Option<u32>,
    hash: &[u8; 32],
    version: &str,
    expected: u32,
    desired: u32,
) -> io::Result<bool> {
    if !(1..=7).contains(&desired) {
        return Err(io::Error::other("Select at least one supported profile"));
    }
    if current != Some(expected) || version != hex(hash) {
        return Err(io::Error::other("Rule changed since review; refresh"));
    }
    Ok(canonical_profiles(expected)? == desired)
}

// Request a provider-supported atomic partial update of exactly Profiles. No
// fallback to an ordinary full-instance write is permitted.
fn profile_put_context(ctx: &IWbemContext) -> io::Result<IWbemContext> {
    use windows::Win32::System::{
        Ole::{SafeArrayCreateVector, SafeArrayDestroy, SafeArrayPutElement},
        Variant::VT_ARRAY,
    };
    let ctx = unsafe { ctx.Clone() }.map_err(err)?;
    for flag in [
        "__PUT_EXTENSIONS",
        "__PUT_EXT_CLIENT_REQUEST",
        "__PUT_EXT_ATOMIC",
    ] {
        let flag: Vec<u16> = flag.encode_utf16().chain([0]).collect();
        unsafe { ctx.SetValue(PCWSTR(flag.as_ptr()), 0, &VARIANT::from(true)) }.map_err(err)?;
    }
    let arr = unsafe { SafeArrayCreateVector(VT_BSTR, 0, 1) };
    if arr.is_null() {
        return Err(io::Error::other(
            "Could not allocate profile property selector",
        ));
    }
    let name = BSTR::from("Profiles");
    // SafeArrayPutElement copies a BSTR (pass its value, not a pointer to it).
    if let Err(e) = unsafe { SafeArrayPutElement(arr, &0, name.as_ptr().cast()) } {
        let _ = unsafe { SafeArrayDestroy(arr) };
        return Err(err(e));
    }
    let mut v = VARIANT::default();
    // VARIANT owns the array once it is assigned. SetValue copies the VARIANT.
    unsafe {
        let inner = &mut *v.Anonymous.Anonymous;
        inner.vt = windows::Win32::System::Variant::VARENUM(VT_ARRAY.0 | VT_BSTR.0);
        inner.Anonymous.parray = arr;
    }
    unsafe { ctx.SetValue(w!("__PUT_EXT_PROPERTIES"), 0, &v) }.map_err(err)?;
    Ok(ctx)
}
pub fn parse_profile_review(body: &[u8]) -> io::Result<Vec<u8>> {
    let id = std::str::from_utf8(body).map_err(|_| io::Error::other("Invalid rule ID"))?;
    let session = Session::local()?;
    session
        .review_mode(id, Instant::now() + Duration::from_secs(2), true)?
        .profile_reply()
}
fn profile_edit_selector(body: &[u8]) -> io::Result<(&str, &str, u32, u32)> {
    let invalid = || io::Error::other("Invalid profile edit selector");
    let s = std::str::from_utf8(body).map_err(|_| invalid())?;
    let mut parts = s.split('\n');
    let id = parts.next().ok_or_else(invalid)?;
    let token = parts.next().ok_or_else(invalid)?;
    let expected = parts
        .next()
        .ok_or_else(invalid)?
        .parse::<u32>()
        .map_err(|_| invalid())?;
    let desired = parts
        .next()
        .ok_or_else(invalid)?
        .parse::<u32>()
        .map_err(|_| invalid())?;
    if parts.next().is_some()
        || !valid_exact_id(id)
        || token.len() != 64
        || !token.bytes().all(|b| b.is_ascii_hexdigit())
        || expected > 7
        || !(1..=7).contains(&desired)
    {
        return Err(invalid());
    }
    Ok((id, token, expected, desired))
}
enum ProfileEditError {
    Rejected(io::Error),
    Indeterminate(io::Error),
}
impl From<io::Error> for ProfileEditError {
    fn from(e: io::Error) -> Self {
        Self::Rejected(e)
    }
}
fn execute_profile_edit(
    body: &[u8],
    deadline: Instant,
    stopping: &std::sync::atomic::AtomicBool,
) -> Result<Vec<u8>, ProfileEditError> {
    use windows::Win32::System::{
        Variant::{VT_I4, VT_UI2},
        Wmi::WBEM_FLAG_UPDATE_ONLY,
    };
    let (id, token, expected, desired) = profile_edit_selector(body)?;
    let session = Session::local()?;
    time_check(deadline)?;
    let before = session.review_mode(id, deadline, true)?;
    if before.validate_profile_edit(token, expected, desired)? {
        return Ok(before.profile_reply()?);
    }
    let ctx = profile_put_context(&session.ctx)?;
    let row = unsafe { before.row.Clone() }.map_err(err)?;
    let variant = match prop(&row, w!("Profiles"))?.vt() {
        VT_I4 => VARIANT::from(desired as i32),
        VT_UI2 => VARIANT::from(desired as u16),
        _ => return Err(io::Error::other("Unsupported native profile property type").into()),
    };
    unsafe { row.Put(w!("Profiles"), 0, &variant, 0) }.map_err(err)?;
    time_check(deadline)?;
    if stopping.load(Ordering::Acquire) {
        return Err(io::Error::other("Broker stopping; profile edit not applied").into());
    }
    // From here the operation may have reached Windows even on error. The
    // operator must refresh rather than automatically repeat an uncertain edit.
    unsafe {
        session.services.PutInstance(
            &row,
            WBEM_GENERIC_FLAG_TYPE(WBEM_FLAG_UPDATE_ONLY.0),
            &ctx,
            None,
        )
    }
    .map_err(|e| {
        ProfileEditError::Indeterminate(io::Error::other(format!(
            "Profile update unverified; refresh actual state: {}",
            err(e)
        )))
    })?;
    let after = session.review_mode(id, deadline, true).map_err(|_| {
        ProfileEditError::Indeterminate(io::Error::other(
            "Profile update unverified; refresh actual state",
        ))
    })?;
    if after.profiles.and_then(|raw| canonical_profiles(raw).ok()) != Some(desired)
        || after.scope != before.scope
    {
        return Err(ProfileEditError::Indeterminate(io::Error::other(
            "Profile update or scope readback disagrees; refresh actual state",
        )));
    }
    after
        .profile_reply()
        .map_err(ProfileEditError::Indeterminate)
}

fn rule_delete_selector(body: &[u8]) -> io::Result<(&str, &str, u32)> {
    let invalid = || io::Error::other("Invalid exact rule removal selector");
    let text = std::str::from_utf8(body).map_err(|_| invalid())?;
    let mut parts = text.split('\n');
    let id = parts.next().ok_or_else(invalid)?;
    let token = parts.next().ok_or_else(invalid)?;
    let expected = parts
        .next()
        .ok_or_else(invalid)?
        .parse::<u32>()
        .map_err(|_| invalid())?;
    if parts.next().is_some()
        || !valid_exact_id(id)
        || token.len() != 64
        || !token.bytes().all(|b| b.is_ascii_hexdigit())
        || expected > 7
    {
        return Err(invalid());
    }
    Ok((id, token, expected))
}
fn execute_rule_delete(
    body: &[u8],
    deadline: Instant,
    stopping: &std::sync::atomic::AtomicBool,
) -> Result<Vec<u8>, ProfileEditError> {
    let (id, token, expected) = rule_delete_selector(body)?;
    let session = Session::local()?;
    time_check(deadline)?;
    // Reuse the strict profile review: exact local PersistentStore identity,
    // all supported filters, no managed owners, package or unsupported rules.
    let before = session.review_mode(id, deadline, true)?;
    before.validate_profile_edit(token, expected, canonical_profiles(expected)?)?;
    time_check(deadline)?;
    if stopping.load(Ordering::Acquire) {
        return Err(io::Error::other("Broker stopping; rule not removed").into());
    }
    // No display-name or wildcard deletion, no broad COM fallback. Use the
    // exact relative object path furnished by the native provider.
    unsafe {
        session.services.DeleteInstance(
            &BSTR::from(before.rel.as_str()),
            WBEM_GENERIC_FLAG_TYPE(0),
            &session.ctx,
            None,
        )
    }
    .map_err(|e| {
        ProfileEditError::Indeterminate(io::Error::other(format!(
            "Rule removal unverified; refresh actual state: {}",
            err(e)
        )))
    })?;
    let remaining = session
        .rows(&exact_rule_query(id, "InstanceID")?, 1, deadline)
        .map_err(|_| {
            ProfileEditError::Indeterminate(io::Error::other(
                "Rule removal unverified; refresh actual state",
            ))
        })?;
    if !remaining.is_empty() {
        return Err(ProfileEditError::Indeterminate(io::Error::other(
            "Rule still present after removal; refresh actual state",
        )));
    }
    Ok(b"deleted".to_vec())
}
// A single mutation job, independently authenticated by the broker's normal
// operator ACL. Never release its serialization slot while native code may be
// running, even if the client disappears or the result deadline passes.
const PROFILE_EDIT_BUDGET: Duration = Duration::from_secs(14);
const PROFILE_REPLY_LIFETIME: Duration = Duration::from_secs(30);
struct ProfileEditTask {
    token: [u8; 16],
    expires: Instant,
    receiver: std::sync::mpsc::Receiver<Result<Vec<u8>, ProfileEditError>>,
    result: Option<Result<Vec<u8>, ProfileEditError>>,
}
#[derive(Default)]
pub(crate) struct ProfileEditJob {
    task: Option<ProfileEditTask>,
}
impl ProfileEditJob {
    fn collect(&mut self) {
        if let Some(task) = &mut self.task {
            if task.result.is_none() {
                match task.receiver.try_recv() {
                    Ok(result) => task.result = Some(result),
                    Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                        task.result = Some(Err(ProfileEditError::Indeterminate(io::Error::other(
                            "Profile edit worker ended; refresh actual state",
                        ))))
                    }
                    Err(std::sync::mpsc::TryRecvError::Empty) => {}
                }
            }
            if task.result.is_some() && Instant::now() >= task.expires {
                self.task = None;
            }
        }
    }
    pub(crate) fn busy(&mut self) -> bool {
        self.collect();
        self.task.is_some()
    }
    pub(crate) fn start(
        &mut self,
        body: &[u8],
        cache: &PolicyCache,
        stopping: &'static std::sync::atomic::AtomicBool,
    ) -> io::Result<Vec<u8>> {
        profile_edit_selector(body)?;
        if self.busy() {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "Profile edit already active; refresh actual state",
            ));
        }
        let token = bulk_token()?;
        let body = body.to_vec();
        let started = Instant::now();
        // Invalidate synchronously before acknowledging or scheduling work.
        let guard = cache.mutation();
        self.start_with(token, started + PROFILE_REPLY_LIFETIME, move || {
            let result = execute_profile_edit(&body, started + PROFILE_EDIT_BUDGET, stopping);
            drop(guard);
            result
        })
    }
    pub(crate) fn start_delete(
        &mut self,
        body: &[u8],
        cache: &PolicyCache,
        stopping: &'static std::sync::atomic::AtomicBool,
    ) -> io::Result<Vec<u8>> {
        rule_delete_selector(body)?;
        if self.busy() {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "Firewall rule operation already active",
            ));
        }
        let token = bulk_token()?;
        let body = body.to_vec();
        let started = Instant::now();
        let guard = cache.mutation();
        self.start_with(token, started + PROFILE_REPLY_LIFETIME, move || {
            let result = execute_rule_delete(&body, started + PROFILE_EDIT_BUDGET, stopping);
            drop(guard);
            result
        })
    }
    // A read-only review has the same bounded, token-bound transport as an
    // edit, but does not invalidate policy caches or mutate Windows.
    pub(crate) fn start_review(&mut self, body: &[u8]) -> io::Result<Vec<u8>> {
        let id = std::str::from_utf8(body).map_err(|_| io::Error::other("Invalid rule ID"))?;
        if !valid_exact_id(id) {
            return Err(io::Error::other("Invalid exact rule ID"));
        }
        let token = bulk_token()?;
        let id = id.to_owned();
        let started = Instant::now();
        self.start_with(token, started + PROFILE_REPLY_LIFETIME, move || {
            Ok(retry_policy_read(
                started + PROFILE_EDIT_BUDGET,
                |deadline| {
                    let session = Session::local()?;
                    time_check(deadline)?;
                    session.review_mode(&id, deadline, true)?.profile_reply()
                },
            )?)
        })
    }
    fn start_with(
        &mut self,
        token: [u8; 16],
        expires: Instant,
        work: impl FnOnce() -> Result<Vec<u8>, ProfileEditError> + Send + 'static,
    ) -> io::Result<Vec<u8>> {
        if token == [0; 16] || expires <= Instant::now() || self.busy() {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "Profile edit already active or invalid",
            ));
        }
        let (sender, receiver) = std::sync::mpsc::sync_channel(1);
        std::thread::Builder::new()
            .name("firewall-profile-edit".into())
            .spawn(move || {
                let result = work();
                let _ = sender.send(result);
            })?;
        self.task = Some(ProfileEditTask {
            token,
            expires,
            receiver,
            result: None,
        });
        Ok(token.to_vec())
    }
    pub(crate) fn poll(&mut self, body: &[u8]) -> io::Result<Vec<u8>> {
        let token: [u8; 16] = body
            .try_into()
            .map_err(|_| io::Error::other("Invalid profile edit poll token"))?;
        self.collect();
        let task = self.task.as_mut().ok_or_else(|| {
            io::Error::other("Profile edit token missing or expired; refresh actual state")
        })?;
        if task.token != token {
            return Err(io::Error::other(
                "Profile edit token mismatch; refresh actual state",
            ));
        }
        let mut out = vec![0];
        out.extend(token);
        let Some(result) = task.result.take() else {
            return Ok(out);
        };
        self.task = None;
        match result {
            Ok(reply) => {
                out[0] = 1;
                out.extend(reply);
            }
            Err(e) => {
                let (status, error) = match e {
                    ProfileEditError::Rejected(error) => (2, error),
                    ProfileEditError::Indeterminate(error) => (3, error),
                };
                out[0] = status;
                // Bounded diagnostics without exposing paths or credentials.
                let message = error.to_string();
                let message: String = message.chars().take(400).collect();
                out.extend(message.as_bytes());
            }
        }
        Ok(out)
    }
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
    if !valid_exact_id(id) || token.len() != 64 || !token.bytes().all(|x| x.is_ascii_hexdigit()) {
        return Err(io::Error::other("Invalid exact edit selector"));
    }
    exact_toggle(id, token, enable)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn profile_masks_and_exact_stale_token() {
        assert_eq!(canonical_profiles(0).unwrap(), 7);
        for mask in 1..=7 {
            assert_eq!(canonical_profiles(mask).unwrap(), mask);
        }
        for mask in [8, 255, 0x7fffffff, u32::MAX] {
            assert!(canonical_profiles(mask).is_err());
        }
        let hash = [0x12; 32];
        let token = hex(&hash);
        assert!(validate_profile_edit_state(Some(0), &hash, &token, 0, 7).unwrap());
        assert!(!validate_profile_edit_state(Some(2), &hash, &token, 2, 7).unwrap());
        assert!(validate_profile_edit_state(Some(0), &hash, &token, 7, 2).is_err());
        assert!(validate_profile_edit_state(Some(2), &hash, &hex(&[3; 32]), 2, 4).is_err());
        assert!(validate_profile_edit_state(Some(2), &hash, &token, 2, 0).is_err());
        for invalid in [
            format!("bad'id\n{token}\n2\n4"),
            format!("fixture\n{token}\n2\n0"),
            format!("fixture\n{token}\n8\n4"),
            format!("fixture\n{token}\n2\n8"),
            format!("fixture\n{token}\n2\n4\nextra"),
            "fixture".into(),
        ] {
            assert!(profile_edit_selector(invalid.as_bytes()).is_err());
        }
        let valid = format!("fixture\n{token}\n2\n4");
        assert_eq!(
            profile_edit_selector(valid.as_bytes()).unwrap(),
            ("fixture", token.as_str(), 2, 4)
        );
    }
    #[test]
    fn profile_fingerprint_changes_only_excluded_field() {
        let rule = "Enabled = 1;\nProfiles = 2;\nAction = 2;\n";
        let filters = vec!["RemotePort = Any;".to_owned(), "LocalPort = 53;".to_owned()];
        let (scope, version) = review_fingerprint(rule, filters.clone(), 1, Some(2)).unwrap();
        let (changed, new_version) = review_fingerprint(
            &rule.replace("Profiles = 2", "Profiles = 4"),
            filters.clone(),
            1,
            Some(4),
        )
        .unwrap();
        assert_eq!(scope, changed);
        assert_ne!(version, new_version);
        assert_ne!(
            scope,
            review_fingerprint(
                &rule.replace("Enabled = 1", "Enabled = 2"),
                filters.clone(),
                2,
                Some(2)
            )
            .unwrap()
            .0
        );
        assert_ne!(
            scope,
            review_fingerprint(
                &rule.replace("Action = 2", "Action = 4"),
                filters.clone(),
                1,
                Some(2)
            )
            .unwrap()
            .0
        );
        assert_ne!(
            scope,
            review_fingerprint(rule, vec!["LocalPort = 54;".into()], 1, Some(2))
                .unwrap()
                .0
        );
        assert_ne!(
            version,
            review_fingerprint(rule, filters.clone(), 1, None)
                .unwrap()
                .1
        );
        assert!(review_fingerprint("Enabled = 1;", filters.clone(), 1, Some(2)).is_err());
        assert!(review_fingerprint(&format!("{rule}Profiles = 4;"), filters, 1, Some(2)).is_err());
        assert!(managed_profile_rule("abc", "Fluorite-Managed-foo", ""));
        assert!(managed_profile_rule(
            "abc",
            "ordinary",
            "fluorite-managed-group"
        ));
        assert!(managed_profile_rule("fluorite-managed-id", "ordinary", ""));
        assert!(!managed_profile_rule("abc", "ordinary", "group"));
        assert!(!profile_filter_class("UnknownFilter"));
        assert!(!profile_filter_class("MSFT_NetFirewallProfile"));
    }
    #[test]
    fn rule_removal_selector_is_exact_and_bounded() {
        let token = "12".repeat(32);
        let good = format!("fixture\n{token}\n4");
        assert_eq!(
            rule_delete_selector(good.as_bytes()).unwrap(),
            ("fixture", token.as_str(), 4)
        );
        for invalid in [
            format!("fixture*\n{token}\n4"),
            format!("fixture\n{token}\n8"),
            format!("fixture\n{token}\n4\nextra"),
            "fixture\ninvalid\n4".into(),
        ] {
            assert!(rule_delete_selector(invalid.as_bytes()).is_err());
        }
    }
    #[test]
    fn profile_job_token_and_one_shot_result() {
        let mut job = ProfileEditJob::default();
        let token = [4; 16];
        let (release, wait) = std::sync::mpsc::channel();
        let deadline = Instant::now() + Duration::from_secs(1);
        assert_eq!(
            job.start_with(token, deadline, move || {
                wait.recv().unwrap();
                Ok(vec![42])
            })
            .unwrap(),
            token
        );
        assert!(job.busy());
        assert!(job.start_with([5; 16], deadline, || Ok(vec![])).is_err());
        assert!(job.poll(&[5; 16]).is_err());
        assert!(job.poll(&[4; 15]).is_err());
        assert_eq!(job.poll(&token).unwrap(), [&[0][..], &token].concat());
        release.send(()).unwrap();
        loop {
            let b = job.poll(&token).unwrap();
            if b[0] == 1 {
                assert_eq!(b, [&[1][..], &token, &[42]].concat());
                break;
            }
            assert!(Instant::now() < deadline);
            std::thread::yield_now();
        }
        assert!(!job.busy());
        assert!(job.poll(&token).is_err());
    }
    #[test]
    fn profile_job_expiration_never_releases_running_mutator() {
        let mut job = ProfileEditJob::default();
        let (release, wait) = std::sync::mpsc::channel();
        job.start_with(
            [1; 16],
            Instant::now() + Duration::from_millis(20),
            move || {
                wait.recv().unwrap();
                Err(ProfileEditError::Indeterminate(io::Error::other(
                    "uncertain",
                )))
            },
        )
        .unwrap();
        std::thread::sleep(Duration::from_millis(30));
        assert!(job.busy()); // Still running even after result expiry.
        assert!(
            job.start_with([2; 16], Instant::now() + Duration::from_secs(1), || Ok(
                vec![]
            ))
            .is_err()
        );
        release.send(()).unwrap();
        let deadline = Instant::now() + Duration::from_secs(1);
        while job.busy() {
            assert!(Instant::now() < deadline);
            std::thread::yield_now();
        }
        assert!(job.poll(&[1; 16]).is_err());
        job.start_with([2; 16], deadline, || {
            Err(ProfileEditError::Rejected(io::Error::other("stale")))
        })
        .unwrap();
        loop {
            let b = job.poll(&[2; 16]).unwrap();
            if b[0] != 0 {
                assert_eq!(b[0], 2);
                assert_eq!(&b[17..], b"stale");
                break;
            }
            assert!(Instant::now() < deadline);
        }
    }
    #[test]
    fn profile_partial_context_selects_only_profiles() {
        let _apartment = Apartment::new().unwrap();
        let ctx: IWbemContext =
            unsafe { CoCreateInstance(&WbemContext, None, CLSCTX_INPROC_SERVER) }.unwrap();
        unsafe { ctx.SetValue(w!("PolicyStore"), 0, &VARIANT::from("PersistentStore")) }.unwrap();
        let scoped = profile_put_context(&ctx).unwrap();
        for flag in [
            w!("__PUT_EXTENSIONS"),
            w!("__PUT_EXT_CLIENT_REQUEST"),
            w!("__PUT_EXT_ATOMIC"),
        ] {
            let v = unsafe { scoped.GetValue(flag, 0) }.unwrap();
            assert!(bool::try_from(&v).unwrap());
            assert!(unsafe { ctx.GetValue(flag, 0) }.is_err());
        }
        let v = unsafe { scoped.GetValue(w!("__PUT_EXT_PROPERTIES"), 0) }.unwrap();
        let fields = unsafe { array_values::<BSTR>(&v, &[VT_BSTR.0]) }.unwrap();
        assert_eq!(
            fields.iter().map(|b| b.to_string()).collect::<Vec<_>>(),
            ["Profiles"]
        );
        let v = unsafe { scoped.GetValue(w!("PolicyStore"), 0) }.unwrap();
        assert_eq!(BSTR::try_from(&v).unwrap().to_string(), "PersistentStore");
    }
    #[test]
    #[ignore = "read-only native provider review; supply FLUORITE_PROFILE_TEST_ID"]
    fn native_profile_review_read_only() {
        let id = std::env::var("FLUORITE_PROFILE_TEST_ID").unwrap();
        let session = Session::local().unwrap();
        let started = Instant::now();
        let before = session
            .review_mode(&id, Instant::now() + Duration::from_secs(14), true)
            .unwrap();
        let after = session
            .review_mode(&id, Instant::now() + Duration::from_secs(14), true)
            .unwrap();
        assert_eq!(before.version, after.version);
        assert_eq!(before.scope, after.scope);
        println!(
            "profile review stable, two reads elapsed_ms={}",
            started.elapsed().as_millis()
        );
    }
    #[test]
    fn consent_rule_ids_are_exact_and_escaped() {
        let id =
            r"TCP Query User{f97097cf-3111-48ce-bf02-d8699bdb6aca}D:\games\it's a game\app.exe";
        assert!(!valid_id(id)); // Do not broaden unescaped full-block selectors.
        assert!(valid_exact_id(id));
        assert_eq!(query_user_app(id), Some(r"D:\games\it's a game\app.exe"));
        assert_eq!(
            exact_rule_query(id, "*").unwrap(),
            r"SELECT * FROM MSFT_NetFirewallRule WHERE InstanceID='TCP Query User{f97097cf-3111-48ce-bf02-d8699bdb6aca}D:\\games\\it\'s a game\\app.exe'"
        );
        for invalid in [
            r"TCP Query User{not-guid}D:\games\app.exe",
            r"TCP Query User{f97097cf-3111-48ce-bf02-d8699bdb6aca}D:\games\*.exe",
            r"TCP Query User{f97097cf-3111-48ce-bf02-d8699bdb6aca}D:\games\app.exe' OR 1=1",
            "rule\nselector",
        ] {
            assert!(!valid_exact_id(invalid));
            assert!(exact_rule_query(invalid, "*").is_err());
        }
        assert!(exact_rule_query("fixture", "* FROM Other").is_err());
    }
    #[test]
    fn completed_timeout_read_is_retried_but_validation_failure_is_not() {
        let deadline = Instant::now() + Duration::from_secs(14);
        let mut calls = 0;
        let value = retry_policy_read(deadline, |_| {
            calls += 1;
            if calls == 1 {
                Err(io::Error::new(io::ErrorKind::TimedOut, "fixture timeout"))
            } else {
                Ok(42)
            }
        })
        .unwrap();
        assert_eq!(value, 42);
        assert_eq!(calls, 2);
        calls = 0;
        let invalid = retry_policy_read::<()>(deadline, |_| {
            calls += 1;
            Err(io::Error::other("invalid fixture"))
        });
        assert!(invalid.is_err());
        assert_eq!(calls, 1);
    }
    #[test]
    fn pending_inventory_is_token_bound_and_mutation_invalidates_it() {
        let token = [9; 16];
        let (sender, receiver) = std::sync::mpsc::sync_channel(1);
        let mut cache = RuleCache {
            pending: Some(PendingInventory {
                token,
                expires: Instant::now() + Duration::from_secs(30),
                invalidated: false,
                receiver,
                result: None,
            }),
            ..Default::default()
        };
        assert_eq!(
            cache.poll_inventory(&token).unwrap(),
            [&[0][..], &token].concat()
        );
        assert!(cache.poll_inventory(&[8; 16]).is_err());
        cache.clear();
        assert!(cache.poll_inventory(&token).is_err());
        assert!(cache.pending.is_some()); // Never detach an unfinished worker.
        sender.send(Ok(vec![])).unwrap();
        cache.collect_inventory();
        assert!(cache.pending.is_none());
        assert!(cache.snapshot.is_none());
        let (sender, receiver) = std::sync::mpsc::sync_channel(1);
        cache.pending = Some(PendingInventory {
            token,
            expires: Instant::now() + Duration::from_secs(30),
            invalidated: false,
            receiver,
            result: None,
        });
        sender.send(Ok(vec![])).unwrap();
        let page = cache.poll_inventory(&token).unwrap();
        assert_eq!(page[0], 1);
        assert_eq!(&page[1..17], &token);
        assert_eq!(page.len(), 37);
    }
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
    pending: Option<PendingInventory>,
}
struct PendingInventory {
    token: [u8; 16],
    expires: Instant,
    invalidated: bool,
    receiver: std::sync::mpsc::Receiver<io::Result<Vec<Vec<u8>>>>,
    result: Option<io::Result<Vec<Vec<u8>>>>,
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
    list_rules_until(active, Instant::now() + Duration::from_secs(3))
}
fn list_rules_until(active: bool, deadline: Instant) -> io::Result<Vec<Vec<u8>>> {
    let session = Session::store(
        if active {
            "ActiveStore"
        } else {
            "PersistentStore"
        },
        active,
    )?;
    time_check(deadline)?;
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
            && valid_exact_id(&id)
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
/// Retry only a completed, timed-out read, never an edit or deletion.
/// Both attempts share a hard deadline and exactly one native worker.
fn retry_policy_read<T>(
    deadline: Instant,
    mut read: impl FnMut(Instant) -> io::Result<T>,
) -> io::Result<T> {
    let first = (Instant::now() + Duration::from_secs(7)).min(deadline);
    match read(first) {
        Err(e) if e.kind() == io::ErrorKind::TimedOut && Instant::now() < deadline => {
            read(deadline)
        }
        result => result,
    }
}
impl RuleCache {
    pub fn clear(&mut self) {
        self.snapshot = None;
        if let Some(task) = &mut self.pending {
            task.invalidated = true;
        }
    }
    fn collect_inventory(&mut self) {
        if let Some(task) = &mut self.pending {
            if task.result.is_none() {
                match task.receiver.try_recv() {
                    Ok(result) => task.result = Some(result),
                    Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                        task.result = Some(Err(io::Error::other("Policy inventory worker ended")))
                    }
                    Err(std::sync::mpsc::TryRecvError::Empty) => {}
                }
            }
            if task.result.is_some() && (task.invalidated || Instant::now() >= task.expires) {
                self.pending = None;
            }
        }
    }
    pub fn start_inventory(&mut self, body: &[u8]) -> io::Result<Vec<u8>> {
        let active = match body {
            [0] => false,
            [1] => true,
            _ => return Err(io::Error::other("Invalid policy store selector")),
        };
        self.collect_inventory();
        if self.pending.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "Policy inventory already active",
            ));
        }
        self.snapshot = None;
        let token = bulk_token()?;
        let started = Instant::now();
        let (sender, receiver) = std::sync::mpsc::sync_channel(1);
        std::thread::Builder::new()
            .name("firewall-inventory".into())
            .spawn(move || {
                let result = retry_policy_read(started + Duration::from_secs(14), |deadline| {
                    list_rules_until(active, deadline)
                });
                let _ = sender.send(result);
            })?;
        self.pending = Some(PendingInventory {
            token,
            expires: started + Duration::from_secs(30),
            invalidated: false,
            receiver,
            result: None,
        });
        Ok(token.to_vec())
    }
    pub fn poll_inventory(&mut self, body: &[u8]) -> io::Result<Vec<u8>> {
        let token: [u8; 16] = body
            .try_into()
            .map_err(|_| io::Error::other("Invalid policy inventory token"))?;
        self.collect_inventory();
        let task = self
            .pending
            .as_mut()
            .ok_or_else(|| io::Error::other("Stale policy snapshot"))?;
        if task.token != token || task.invalidated {
            return Err(io::Error::other("Stale policy snapshot"));
        }
        let mut reply = vec![0];
        reply.extend(token);
        let Some(result) = task.result.take() else {
            return Ok(reply);
        };
        self.pending = None;
        let rows = result?;
        self.generation = self
            .generation
            .checked_add(1)
            .ok_or_else(|| io::Error::other("Policy generation overflow"))?;
        self.snapshot = Some((Instant::now(), rows));
        reply[0] = 1;
        reply.extend(self.page(self.generation, 0)?);
        Ok(reply)
    }
    pub fn refresh(&mut self, body: &[u8]) -> io::Result<Vec<u8>> {
        self.collect_inventory();
        if self.pending.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "Policy inventory already active",
            ));
        }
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
    let rel = string(row, w!("__RELPATH"))?;
    scope_from_filters(
        row,
        session.rows(&format!("ASSOCIATORS OF {{{rel}}}"), 32, deadline)?,
    )
}
fn scope_from_filters(
    row: &IWbemClassObject,
    filters: Vec<IWbemClassObject>,
) -> io::Result<crate::firewall_scope::Scope> {
    use crate::firewall_scope as scope;
    let id = string(row, w!("InstanceID"))?;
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
    for f in filters {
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
// A strict subset of native WMI object paths. Reorder the four known
// composite key fields, preserving each raw quoted value byte-for-byte.
// Any unfamiliar escaping or form is unsupported, never guessed.
fn local_reference<'a>(value: &'a str, local_server: &str) -> Option<&'a str> {
    if value.len() > 4096 || value.contains(['\0', '\r', '\n']) {
        return None;
    }
    let (prefix, rest) = value.split_once(':')?;
    let (server, namespace) = prefix.strip_prefix(r"\\")?.split_once('\\')?;
    if !(server == "." || server.eq_ignore_ascii_case(local_server))
        || !namespace.eq_ignore_ascii_case(r"ROOT\StandardCimv2")
    {
        return None;
    }
    Some(rest)
}
fn rule_reference_key(value: &str, local_server: &str) -> Option<[String; 4]> {
    let rest = local_reference(value, local_server)?;
    let (class, mut rest) = rest.split_once('.')?;
    if !class.eq_ignore_ascii_case("MSFT_NetFirewallRule") {
        return None;
    }
    let mut keys: [Option<String>; 4] = Default::default();
    for n in 0..4 {
        let (name, tail) = rest.split_once('=')?;
        let idx = [
            "SystemCreationClassName",
            "SystemName",
            "CreationClassName",
            "PolicyRuleName",
        ]
        .iter()
        .position(|k| k.eq_ignore_ascii_case(name))?;
        let raw = tail.strip_prefix('"')?;
        let mut escape = false;
        let mut close = None;
        for (i, c) in raw.char_indices() {
            if escape {
                if !matches!(c, '\\' | '"') {
                    return None;
                }
                escape = false;
                continue;
            }
            match c {
                '\\' => escape = true,
                '"' => {
                    close = Some(i);
                    break;
                }
                _ => {}
            }
        }
        let end = close?;
        if keys[idx].replace(raw[..end].to_owned()).is_some() {
            return None;
        }
        rest = &raw[end + 1..];
        if n < 3 {
            rest = rest.strip_prefix(',')?;
        } else if !rest.is_empty() {
            return None;
        }
    }
    let keys = keys.map(|k| k.unwrap());
    if keys.iter().all(String::is_empty) {
        return None;
    }
    Some(keys)
}

const BULK_RULE_CAP: usize = 4096;
const BULK_CANDIDATE_CAP: usize = 256;
const BULK_BYTES_CAP: usize = 96 * 1024;
const BULK_ASSOC_CAP: usize = BULK_RULE_CAP * 7;
type ReferenceKey = [String; 4];
type AssociationParts = Vec<(String, String, String)>;

struct BulkProofRow {
    selector: FullBlockSelector,
    profiles: u32,
    proof: FullProof,
}
struct CandidateScope {
    selector: FullBlockSelector,
    row: IWbemClassObject,
    parts: AssociationParts,
}
fn expected_filter_class(association: &str) -> Option<&'static str> {
    Some(match association {
        "MSFT_NetFirewallRuleFilterByApplication" => "MSFT_NetApplicationFilter",
        "MSFT_NetFirewallRuleFilterByProtocolPort" => "MSFT_NetProtocolPortFilter",
        "MSFT_NetFirewallRuleFilterByAddress" => "MSFT_NetAddressFilter",
        "MSFT_NetFirewallRuleFilterByService" => "MSFT_NetServiceFilter",
        "MSFT_NetFirewallRuleFilterByInterface" => "MSFT_NetInterfaceFilter",
        "MSFT_NetFirewallRuleFilterByInterfaceType" => "MSFT_NetInterfaceTypeFilter",
        "MSFT_NetFirewallRuleFilterBySecurity" => "MSFT_NetNetworkLayerSecurityFilter",
        _ => return None,
    })
}
fn time_check(deadline: Instant) -> io::Result<()> {
    if Instant::now() >= deadline {
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "Bulk firewall proof deadline",
        ))
    } else {
        Ok(())
    }
}
fn native_reference(
    session: &Session,
    reference: &str,
    local_server: &str,
    expected_class: &str,
    deadline: Instant,
) -> io::Result<IWbemClassObject> {
    time_check(deadline)?;
    let rest = local_reference(reference, local_server)
        .ok_or_else(|| io::Error::other("Unsupported local policy reference"))?;
    if !rest
        .split_once('.')
        .is_some_and(|(class, _)| class.eq_ignore_ascii_case(expected_class))
    {
        return Err(io::Error::other("Reference class mismatch"));
    }
    let mut row = None;
    unsafe {
        session.services.GetObject(
            &BSTR::from(reference),
            WBEM_GENERIC_FLAG_TYPE(0),
            &session.ctx,
            Some(&mut row),
            None,
        )
    }
    .map_err(err)?;
    time_check(deadline)?;
    let row = row.ok_or_else(|| io::Error::other("Missing native reference"))?;
    if string(&row, w!("__CLASS"))? != expected_class {
        return Err(io::Error::other("Resolved class mismatch"));
    }
    Ok(row)
}
fn candidate_proof(
    session: &Session,
    candidate: &CandidateScope,
    key: &ReferenceKey,
    local_server: &str,
    deadline: Instant,
) -> io::Result<FullProof> {
    use crate::firewall_scope::Overlap;
    let s = &candidate.selector;
    if candidate.parts.len() != 7 {
        return Ok(FullProof::Indeterminate);
    }
    // Exactly one authoritative association for every known predicate.
    let mut seen = HashSet::new();
    for (group, class, part) in &candidate.parts {
        if rule_reference_key(group, local_server).as_ref() != Some(key) {
            return Ok(FullProof::Indeterminate);
        }
        let Some(expected) = expected_filter_class(class) else {
            return Ok(FullProof::Indeterminate);
        };
        if !seen.insert(expected)
            || !local_reference(part, local_server)
                .and_then(|r| r.split_once('.'))
                .is_some_and(|(class, _)| class.eq_ignore_ascii_case(expected))
        {
            return Ok(FullProof::Indeterminate);
        }
    }
    let group = native_reference(
        session,
        &candidate.parts[0].0,
        local_server,
        "MSFT_NetFirewallRule",
        deadline,
    )?;
    if rule_reference_key(&string(&group, w!("__PATH"))?, local_server).as_ref() != Some(key)
        || string(&group, w!("InstanceID"))? != s.id
        || nullable_string(&group, w!("PolicyStoreSource"))? != s.source
        || number(&group, w!("PolicyStoreSourceType"))? != s.source_type
        || number(&group, w!("Direction"))? != s.direction
    {
        return Ok(FullProof::Indeterminate);
    }
    // Direct GetObject lacks current effective enforcement status; use only
    // ActiveStore SELECT's native array. Cross-check every rule field that
    // can affect the existing scope parser against the resolved group.
    for field in [
        w!("Enabled"),
        w!("Action"),
        w!("Direction"),
        w!("Profiles"),
        w!("EdgeTraversalPolicy"),
    ] {
        if number(&group, field)? != number(&candidate.row, field)? {
            return Ok(FullProof::Indeterminate);
        }
    }
    for field in [w!("LocalOnlyMapping"), w!("LooseSourceMapping")] {
        if false_or_empty(&group, field)? != false_or_empty(&candidate.row, field)? {
            return Ok(FullProof::Indeterminate);
        }
    }
    if number(&group, w!("Enabled"))? != 1
        || number(&group, w!("Action"))? != 4
        || !full_block_enforcement(&candidate.row)?
    {
        return Ok(FullProof::NotFull);
    }
    let mut filters = Vec::with_capacity(7);
    for (_, class, part) in &candidate.parts {
        let expected =
            expected_filter_class(class).ok_or_else(|| io::Error::other("Unknown association"))?;
        filters.push(native_reference(
            session,
            part,
            local_server,
            expected,
            deadline,
        )?);
    }
    // The existing parser checks InstanceID, exact app, negation, profile,
    // protocol, ports, addresses, service/package/interface/security, and
    // complete presence of all seven predicates. No second inference model.
    Ok(
        match scope_from_filters(&candidate.row, filters)?.app_block_coverage(&s.app, s.direction) {
            Overlap::Covered => FullProof::Proven,
            Overlap::Disjoint | Overlap::Partial => FullProof::NotFull,
            Overlap::Unknown => FullProof::Indeterminate,
        },
    )
}
struct NativePolicyRead {
    rows: Vec<Vec<u8>>,
    proofs: Vec<BulkProofRow>,
    owner_paths: Vec<String>,
}
fn read_bulk_snapshot(deadline: Instant) -> io::Result<Vec<BulkProofRow>> {
    Ok(read_native_policy(deadline, false)?.proofs)
}
fn encode_effective_row(
    row: &IWbemClassObject,
    id: &str,
    app: &str,
    package: &str,
) -> io::Result<Vec<u8>> {
    let mut b = Vec::new();
    for field in [
        w!("PolicyStoreSourceType"),
        w!("Enabled"),
        w!("Direction"),
        w!("Action"),
        w!("Profiles"),
    ] {
        b.extend(number(row, field)?.to_le_bytes());
    }
    b.push(0); // effective policy is always read-only
    for field in [
        id,
        &nullable_string(row, w!("DisplayName"))?,
        &nullable_string(row, w!("PolicyStoreSource"))?,
        &nullable_string(row, w!("RuleGroup"))?,
        app,
        package,
    ] {
        encode_string(&mut b, field)?;
    }
    Ok(b)
}
fn read_native_policy(deadline: Instant, compact: bool) -> io::Result<NativePolicyRead> {
    let invalid = || io::Error::other("Incomplete bulk policy snapshot");
    let session = Session::store("ActiveStore", true)?;
    let mut app_map = HashMap::new();
    session.visit_rows(
        "SELECT InstanceID,AppPath,Package FROM MSFT_NetApplicationFilter",
        BULK_RULE_CAP,
        deadline,
        |row| {
            if app_map
                .insert(
                    string(&row, w!("InstanceID"))?,
                    (
                        nullable_string(&row, w!("AppPath"))?,
                        nullable_string(&row, w!("Package"))?,
                    ),
                )
                .is_some()
            {
                return Err(invalid());
            }
            Ok(())
        },
    )?;
    let mut local_server: Option<String> = None;
    let mut all = HashSet::new();
    let mut ids = HashSet::new();
    let mut candidates = HashMap::<ReferenceKey, CandidateScope>::new();
    let mut inventory = Vec::new();
    let mut inventory_bytes = 0usize;
    let mut owner_paths = HashMap::<String, String>::new();
    session.visit_rows(
        "SELECT * FROM MSFT_NetFirewallRule",
        BULK_RULE_CAP,
        deadline,
        |row| {
            let id = string(&row, w!("InstanceID"))?;
            if !ids.insert(id.clone()) {
                return Err(invalid());
            }
            let server = string(&row, w!("__SERVER"))?;
            if server.is_empty() || server.contains(['\\', '/', '\0', ':']) {
                return Err(invalid());
            }
            let local_server = local_server.get_or_insert_with(|| server.clone());
            let key = rule_reference_key(&string(&row, w!("__PATH"))?, local_server)
                .ok_or_else(invalid)?;
            if !server.eq_ignore_ascii_case(local_server) || !all.insert(key.clone()) {
                return Err(invalid());
            }
            let (app, package) = app_map.remove(&id).ok_or_else(invalid)?;
            if compact {
                let b = encode_effective_row(&row, &id, &app, &package)?;
                inventory_bytes = inventory_bytes
                    .checked_add(b.len() + 4)
                    .ok_or_else(invalid)?;
                if inventory_bytes > MAX_POLICY_BYTES {
                    return Err(io::Error::other("Policy inventory exceeds cache size cap"));
                }
                let marker = nullable_string(&row, w!("RuleGroup"))?
                    .starts_with("fluorite-managed-")
                    || nullable_string(&row, w!("DisplayName"))?.starts_with("fluorite-managed-");
                if marker && crate::firewall::path(&app).is_ok() {
                    owner_paths
                        .entry(app.to_ascii_lowercase())
                        .or_insert_with(|| app.clone());
                    if owner_paths.len() > BULK_CANDIDATE_CAP {
                        return Err(io::Error::other("Policy owner candidate cap"));
                    }
                }
                inventory.push(b);
            }

            if number(&row, w!("Enabled"))? != 1
                || number(&row, w!("Action"))? != 4
                || crate::firewall::path(&app).is_err()
            {
                return Ok(());
            }
            let source = nullable_string(&row, w!("PolicyStoreSource"))?;
            let source_type = number(&row, w!("PolicyStoreSourceType"))?;
            let direction = number(&row, w!("Direction"))?;
            if !valid_id(&id)
                || source.is_empty()
                || source.len() > 700
                || source.contains(['\0', '\r', '\n'])
                || app.contains(['\0', '\r', '\n'])
                || !matches!(direction, 1 | 2)
            {
                return Ok(());
            }
            if candidates.len() >= BULK_CANDIDATE_CAP {
                return Err(io::Error::other("Bulk candidate limit"));
            }
            candidates.insert(
                key,
                CandidateScope {
                    selector: FullBlockSelector {
                        id,
                        source,
                        source_type,
                        app,
                        direction,
                    },
                    row,
                    parts: Vec::with_capacity(7),
                },
            );
            Ok(())
        },
    )?;
    if !app_map.is_empty() {
        return Err(invalid());
    }
    if candidates.is_empty() {
        time_check(deadline)?;
        return Ok(NativePolicyRead {
            rows: inventory,
            proofs: Vec::new(),
            owner_paths: owner_paths.into_values().collect(),
        });
    }
    let local_server = local_server.ok_or_else(invalid)?;
    // The documented base association supplies exact native relationships;
    // consume forward-only, retaining seven refs only per candidate.
    let mut group_counts = HashMap::<ReferenceKey, usize>::new();
    session.visit_rows(
        "SELECT * FROM MSFT_NetFirewallRuleFilters",
        BULK_ASSOC_CAP,
        deadline,
        |assoc| {
            let group = string(&assoc, w!("GroupComponent"))?;
            let key = rule_reference_key(&group, &local_server).ok_or_else(invalid)?;
            if !all.contains(&key) {
                return Err(invalid());
            }
            *group_counts.entry(key.clone()).or_default() += 1;
            if let Some(c) = candidates.get_mut(&key) {
                if c.parts.len() >= 8 {
                    return Err(invalid());
                }
                c.parts.push((
                    group,
                    string(&assoc, w!("__CLASS"))?,
                    string(&assoc, w!("PartComponent"))?,
                ));
            }
            Ok(())
        },
    )?;
    if group_counts.len() != all.len() || group_counts.values().any(|n| *n < 7) {
        return Err(invalid());
    }
    let mut result = Vec::with_capacity(candidates.len());
    for (key, candidate) in candidates {
        time_check(deadline)?;
        // Individual native failures are uncertainty, not a false positive.
        let proof = candidate_proof(&session, &candidate, &key, &local_server, deadline)
            .unwrap_or(FullProof::Indeterminate);
        time_check(deadline)?;
        result.push(BulkProofRow {
            profiles: number(&candidate.row, w!("Profiles"))?,
            selector: candidate.selector,
            proof,
        });
    }
    result.sort_unstable_by(|a, b| a.selector.id.cmp(&b.selector.id));
    Ok(NativePolicyRead {
        rows: inventory,
        proofs: result,
        owner_paths: owner_paths.into_values().collect(),
    })
}
fn encode_bulk_rows(rows: &[BulkProofRow]) -> io::Result<Vec<u8>> {
    if rows.len() > BULK_CANDIDATE_CAP {
        return Err(io::Error::other("Bulk candidate limit"));
    }
    let mut b = (rows.len() as u16).to_le_bytes().to_vec();
    for r in rows {
        b.push(r.proof as u8);
        b.push(r.selector.direction as u8);
        b.extend(r.selector.source_type.to_le_bytes());
        b.extend(r.profiles.to_le_bytes());
        for s in [&r.selector.id, &r.selector.source, &r.selector.app] {
            encode_string(&mut b, s)?;
        }
        if b.len() > BULK_BYTES_CAP {
            return Err(io::Error::other("Bulk proof response limit"));
        }
    }
    Ok(b)
}
fn bounded_bulk(
    deadline: Instant,
    slots: &'static AtomicUsize,
    query: impl FnOnce() -> io::Result<Vec<u8>> + Send + 'static,
) -> io::Result<Vec<u8>> {
    time_check(deadline)?;
    let permit = ProofPermit::acquire(slots)
        .ok_or_else(|| io::Error::new(io::ErrorKind::WouldBlock, "Native policy provider busy"))?;
    let (send, receive) = std::sync::mpsc::channel();
    std::thread::Builder::new()
        .name("firewall-proof-snapshot".into())
        .spawn(move || {
            let value = query();
            drop(permit);
            if Instant::now() < deadline {
                let _ = send.send(value);
            }
        })?;
    let value = receive
        .recv_timeout(deadline.saturating_duration_since(Instant::now()))
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "Bulk firewall proof deadline"))??;
    time_check(deadline)?;
    Ok(value)
}
pub fn bulk_full_block_results(body: &[u8]) -> io::Result<Vec<u8>> {
    if !body.is_empty() {
        return Err(io::Error::other("Invalid bulk proof request"));
    }
    let deadline = Instant::now() + Duration::from_millis(3250);
    bounded_bulk(deadline, &PROOF_SLOTS, move || {
        encode_bulk_rows(&read_bulk_snapshot(deadline)?)
    })
}
// One transient asynchronous native snapshot per broker. The result is
// consumed once by the exact random token, and expires even without a client.
use std::sync::{Arc, Condvar, Mutex};
const BULK_ASYNC_LIMIT: Duration = Duration::from_secs(10);
#[derive(Default)]
struct BulkAsyncState {
    cancelled: bool,
    result: Option<io::Result<Vec<u8>>>,
}
type SharedBulk = Arc<(Mutex<BulkAsyncState>, Condvar)>;
struct BulkAsyncJob {
    token: [u8; 16],
    deadline: Instant,
    shared: SharedBulk,
}
#[derive(Default)]
pub(crate) struct BulkProofJob {
    job: Option<BulkAsyncJob>,
}
fn bulk_token() -> io::Result<[u8; 16]> {
    let mut guid = windows::core::GUID::from_u128(0);
    let hr = unsafe { windows_sys::Win32::System::Com::CoCreateGuid((&raw mut guid).cast()) };
    let mut token = [0; 16];
    token[..4].copy_from_slice(&guid.data1.to_le_bytes());
    token[4..6].copy_from_slice(&guid.data2.to_le_bytes());
    token[6..8].copy_from_slice(&guid.data3.to_le_bytes());
    token[8..].copy_from_slice(&guid.data4);
    if hr < 0 || token == [0; 16] {
        return Err(io::Error::other("Bulk proof token generation failed"));
    }
    Ok(token)
}
impl BulkProofJob {
    pub(crate) fn invalidate(&mut self) {
        if let Some(job) = self.job.take() {
            let (lock, wake) = &*job.shared;
            if let Ok(mut state) = lock.lock() {
                state.cancelled = true;
                state.result = None;
                wake.notify_all();
            }
        }
    }
    pub(crate) fn expire(&mut self) {
        if self
            .job
            .as_ref()
            .is_some_and(|j| Instant::now() >= j.deadline)
        {
            self.invalidate();
        }
    }
    pub(crate) fn start(&mut self, body: &[u8]) -> io::Result<Vec<u8>> {
        if !body.is_empty() {
            return Err(io::Error::other("Invalid bulk proof start request"));
        }
        self.start_with(
            bulk_token()?,
            Instant::now() + BULK_ASYNC_LIMIT,
            &PROOF_SLOTS,
            |deadline| encode_bulk_rows(&read_bulk_snapshot(deadline)?),
        )
    }
    fn start_with(
        &mut self,
        token: [u8; 16],
        deadline: Instant,
        slots: &'static AtomicUsize,
        query: impl FnOnce(Instant) -> io::Result<Vec<u8>> + Send + 'static,
    ) -> io::Result<Vec<u8>> {
        self.expire();
        time_check(deadline)?;
        if token == [0; 16] {
            return Err(io::Error::other("Invalid bulk proof token"));
        }
        if self.job.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "Bulk proof already running",
            ));
        }
        let permit = ProofPermit::acquire(slots).ok_or_else(|| {
            io::Error::new(io::ErrorKind::WouldBlock, "Native policy provider busy")
        })?;
        let shared = Arc::new((Mutex::new(BulkAsyncState::default()), Condvar::new()));
        let worker = Arc::clone(&shared);
        std::thread::Builder::new()
            .name("firewall-proof-async".into())
            .spawn(move || {
                let result = query(deadline).and_then(|b| {
                    if b.len() > BULK_BYTES_CAP {
                        Err(io::Error::other("Bulk proof response limit"))
                    } else {
                        Ok(b)
                    }
                });
                let (lock, wake) = &*worker;
                if let Ok(mut state) = lock.lock()
                    && !state.cancelled
                    && Instant::now() < deadline
                {
                    state.result = Some(result);
                    // No idle result survives the absolute deadline; notify
                    // immediately on poll or invalidation. Hold the permit
                    // while waiting so even abandoned jobs stay bounded.
                    if let Ok((mut state, _)) = wake.wait_timeout_while(
                        state,
                        deadline.saturating_duration_since(Instant::now()),
                        |s| !s.cancelled,
                    ) {
                        state.cancelled = true;
                        state.result = None;
                    }
                }
                drop(permit);
            })?;
        self.job = Some(BulkAsyncJob {
            token,
            deadline,
            shared,
        });
        Ok(token.to_vec())
    }
    pub(crate) fn poll(&mut self, body: &[u8]) -> io::Result<Vec<u8>> {
        let token: [u8; 16] = body
            .try_into()
            .map_err(|_| io::Error::other("Invalid bulk proof poll token"))?;
        self.expire();
        let job = self
            .job
            .as_ref()
            .ok_or_else(|| io::Error::other("Bulk proof token expired or absent"))?;
        if job.token != token {
            return Err(io::Error::other("Bulk proof token mismatch"));
        }
        let (lock, wake) = &*job.shared;
        let mut state = lock
            .lock()
            .map_err(|_| io::Error::other("Bulk proof state unavailable"))?;
        if Instant::now() >= job.deadline || state.cancelled {
            drop(state);
            self.invalidate();
            return Err(io::Error::other("Bulk proof token expired"));
        }
        let Some(result) = state.result.take() else {
            let mut out = vec![0];
            out.extend(token);
            return Ok(out);
        };
        state.cancelled = true;
        wake.notify_all();
        drop(state);
        self.job = None;
        let result = result?;
        let mut out = vec![1];
        out.extend(token);
        out.extend(result);
        Ok(out)
    }
}
impl Drop for BulkProofJob {
    fn drop(&mut self) {
        self.invalidate();
    }
}
const CACHE_SOFT: Duration = Duration::from_secs(30);
const CACHE_HARD: Duration = Duration::from_secs(45);
const CACHE_RETRY: Duration = Duration::from_secs(8);
const CACHE_PAGE: usize = 192 * 1024;
const CACHE_BYTES: usize = 2 * 1024 * 1024;
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct CachedProfile {
    active: u32,
    all_enabled: bool,
    block_all_inbound: bool,
    default_allow: [u32; 2],
}
fn read_profile() -> io::Result<CachedProfile> {
    use windows::Win32::{Foundation::VARIANT_TRUE, NetworkManagement::WindowsFirewall::*};
    let _apartment = Apartment::new()?;
    let policy: INetFwPolicy2 =
        unsafe { CoCreateInstance(&NetFwPolicy2, None, CLSCTX_INPROC_SERVER) }.map_err(err)?;
    let active = u32::try_from(unsafe { policy.CurrentProfileTypes() }.map_err(err)?)
        .map_err(|_| io::Error::other("Unsupported active profile"))?;
    if !(1..=7).contains(&active) {
        return Err(io::Error::other("Unsupported active profile"));
    }
    let mut p = CachedProfile {
        active,
        all_enabled: true,
        block_all_inbound: false,
        default_allow: [0; 2],
    };
    for mask in [1, 2, 4] {
        if active & mask == 0 {
            continue;
        }
        let profile = NET_FW_PROFILE_TYPE2(mask as i32);
        p.all_enabled &=
            unsafe { policy.get_FirewallEnabled(profile) }.map_err(err)? == VARIANT_TRUE;
        p.block_all_inbound |=
            unsafe { policy.get_BlockAllInboundTraffic(profile) }.map_err(err)? == VARIANT_TRUE;
        for (i, action) in [
            unsafe { policy.get_DefaultInboundAction(profile) }.map_err(err)?,
            unsafe { policy.get_DefaultOutboundAction(profile) }.map_err(err)?,
        ]
        .into_iter()
        .enumerate()
        {
            if action == NET_FW_ACTION_ALLOW {
                p.default_allow[i] |= mask;
            } else if action != NET_FW_ACTION_BLOCK {
                return Err(io::Error::other("Unsupported firewall profile action"));
            }
        }
    }
    Ok(p)
}
fn build_policy_cache(install: &str, deadline: Instant) -> io::Result<Vec<u8>> {
    let profile = read_profile()?;
    let NativePolicyRead {
        rows,
        proofs,
        owner_paths,
    } = read_native_policy(deadline, true)?;
    let mut owners = Vec::with_capacity(owner_paths.len());
    for app in owner_paths {
        time_check(deadline)?;
        // Existing exact native ownership proof, read-only operation 16.
        let mask = crate::firewall::apply_direction(install, 16, app.as_bytes()).ok();
        owners.push((app, mask));
    }
    time_check(deadline)?;
    if read_profile()? != profile {
        return Err(io::Error::other("Firewall profile changed during snapshot"));
    }
    let mut b = Vec::new();
    b.extend(profile.active.to_le_bytes());
    b.push(u8::from(profile.all_enabled));
    b.push(u8::from(profile.block_all_inbound));
    for v in profile.default_allow {
        b.extend(v.to_le_bytes());
    }
    b.extend((rows.len() as u32).to_le_bytes());
    for r in rows {
        b.extend((r.len() as u32).to_le_bytes());
        b.extend(r);
        if b.len() > CACHE_BYTES {
            return Err(io::Error::other("Policy cache size limit"));
        }
    }
    let proofs = encode_bulk_rows(&proofs)?;
    b.extend((proofs.len() as u32).to_le_bytes());
    b.extend(proofs);
    b.extend((owners.len() as u16).to_le_bytes());
    for (app, mask) in owners {
        encode_string(&mut b, &app)?;
        b.push(mask.filter(|v| *v <= 3).unwrap_or(255));
    }
    if b.len() > CACHE_BYTES {
        return Err(io::Error::other("Policy cache size limit"));
    }
    time_check(deadline)?;
    Ok(b)
}
struct CachedGeneration {
    token: [u8; 16],
    started: Instant,
    bytes: Vec<u8>,
}
#[derive(Default)]
struct CacheState {
    active: bool,
    stop: bool,
    epoch: u64,
    suspended: usize,
    snapshot: Option<CachedGeneration>,
    retry_at: Option<Instant>,
}
type SharedCache = Arc<(Mutex<CacheState>, Condvar)>;
pub(crate) struct PolicyCache {
    shared: SharedCache,
}
pub(crate) struct CacheMutation {
    shared: SharedCache,
}
impl Drop for CacheMutation {
    fn drop(&mut self) {
        let (lock, wake) = &*self.shared;
        if let Ok(mut s) = lock.lock() {
            s.suspended = s.suspended.saturating_sub(1);
            s.retry_at = None;
            wake.notify_all();
        }
    }
}
impl PolicyCache {
    pub(crate) fn new(install: String) -> io::Result<Self> {
        let shared = Arc::new((Mutex::new(CacheState::default()), Condvar::new()));
        let worker = Arc::clone(&shared);
        std::thread::Builder::new()
            .name("firewall-cache".into())
            .spawn(move || {
                policy_cache_worker(worker, move |deadline| {
                    build_policy_cache(&install, deadline)
                })
            })?;
        Ok(Self { shared })
    }
    pub(crate) fn activate(&self) {
        let (lock, wake) = &*self.shared;
        if let Ok(mut s) = lock.lock() {
            s.active = true;
            wake.notify_all();
        }
    }
    pub(crate) fn invalidate(&self) {
        let (lock, wake) = &*self.shared;
        if let Ok(mut s) = lock.lock() {
            s.epoch = s.epoch.wrapping_add(1);
            s.snapshot = None;
            s.retry_at = None;
            wake.notify_all();
        }
    }
    pub(crate) fn mutation(&self) -> CacheMutation {
        let (lock, wake) = &*self.shared;
        if let Ok(mut s) = lock.lock() {
            s.epoch = s.epoch.wrapping_add(1);
            s.snapshot = None;
            s.suspended += 1;
            s.retry_at = None;
            wake.notify_all();
        }
        CacheMutation {
            shared: Arc::clone(&self.shared),
        }
    }
    pub(crate) fn page(&self, body: &[u8], next: bool) -> io::Result<Vec<u8>> {
        if (!next && !matches!(body.len(), 0 | 16)) || (next && body.len() != 20) {
            return Err(io::Error::other("Invalid policy cache page"));
        }
        let (lock, _) = &*self.shared;
        let s = lock
            .lock()
            .map_err(|_| io::Error::other("Policy cache unavailable"))?;
        let Some(snapshot) = s
            .snapshot
            .as_ref()
            .filter(|g| g.started.elapsed() < CACHE_HARD)
        else {
            return Ok(vec![0]);
        };
        let age = snapshot.started.elapsed().as_millis().min(u32::MAX as u128) as u32;
        if !next && body == snapshot.token {
            let mut b = vec![2];
            b.extend(snapshot.token);
            b.extend(age.to_le_bytes());
            return Ok(b);
        }
        let offset = if next {
            if body[..16] != snapshot.token {
                return Err(io::Error::other("Policy cache generation changed"));
            }
            u32::from_le_bytes(body[16..].try_into().unwrap()) as usize
        } else {
            0
        };
        if offset >= snapshot.bytes.len() || offset % CACHE_PAGE != 0 {
            return Err(io::Error::other("Invalid policy cache offset"));
        }
        let end = (offset + CACHE_PAGE).min(snapshot.bytes.len());
        let mut b = vec![1];
        b.extend(snapshot.token);
        b.extend(age.to_le_bytes());
        b.extend((snapshot.bytes.len() as u32).to_le_bytes());
        b.extend((offset as u32).to_le_bytes());
        b.extend(&snapshot.bytes[offset..end]);
        Ok(b)
    }
}
impl Drop for PolicyCache {
    fn drop(&mut self) {
        let (lock, wake) = &*self.shared;
        if let Ok(mut s) = lock.lock() {
            s.stop = true;
            s.snapshot = None;
            wake.notify_all();
        }
    }
}
fn policy_cache_worker(shared: SharedCache, build: impl Fn(Instant) -> io::Result<Vec<u8>>) {
    let (lock, wake) = &*shared;
    loop {
        let Ok(mut s) = lock.lock() else {
            return;
        };
        loop {
            if s.stop {
                return;
            }
            if !s.active || s.suspended > 0 {
                let Ok(next) = wake.wait(s) else {
                    return;
                };
                s = next;
                continue;
            }
            let now = Instant::now();
            let due = s
                .retry_at
                .or_else(|| s.snapshot.as_ref().map(|g| g.started + CACHE_SOFT))
                .unwrap_or(now);
            if due > now {
                let Ok((next, _)) = wake.wait_timeout(s, due - now) else {
                    return;
                };
                s = next;
                continue;
            }
            break;
        }
        let epoch = s.epoch;
        drop(s);
        let started = Instant::now();
        let result = if let Some(permit) = ProofPermit::acquire(&PROOF_SLOTS) {
            let data = build(started + BULK_ASYNC_LIMIT).and_then(|bytes| {
                Ok(CachedGeneration {
                    token: bulk_token()?,
                    started,
                    bytes,
                })
            });
            drop(permit);
            data
        } else {
            Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "Native policy provider busy",
            ))
        };
        let Ok(mut s) = lock.lock() else {
            return;
        };
        if s.stop {
            return;
        }
        // Mutation/review invalidation or a suspended write discards any
        // generation started earlier. Never publish a pre-edit snapshot.
        if s.epoch != epoch || s.suspended > 0 {
            continue;
        }
        match result {
            Ok(g) if g.started.elapsed() < CACHE_HARD => {
                s.snapshot = Some(g);
                s.retry_at = None;
            }
            _ => {
                s.retry_at = Some(Instant::now() + CACHE_RETRY);
            }
        }
    }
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
    fn reference_key_requires_complete_exact_identity() {
        let a = r#"\\ANVIL\ROOT\StandardCimv2:MSFT_NetFirewallRule.SystemCreationClassName="one",SystemName="two",CreationClassName="three",PolicyRuleName="four""#;
        let b = r#"\\anvil\root\standardcimv2:MSFT_NetFirewallRule.CreationClassName="three",PolicyRuleName="four",SystemCreationClassName="one",SystemName="two""#;
        fn key(v: &str) -> Option<[String; 4]> {
            rule_reference_key(v, "ANVIL")
        }
        assert_eq!(key(a), key(b));
        assert!(key(a).is_some());
        assert!(key(&a.replace("PolicyRuleName", "SystemName")).is_none());
        assert!(key(&a.replace("PolicyRuleName", "Unknown")).is_none());
        assert_ne!(key(a), key(&a.replace("four", "five")));
        assert_ne!(key(a), key(&a.replace("ANVIL", "remote")));
        assert!(key(&format!("{a},Other=\"x\"")).is_none());
    }
    #[test]
    fn cache_pages_are_generation_bound_and_expire() {
        let shared = Arc::new((Mutex::new(CacheState::default()), Condvar::new()));
        let cache = PolicyCache {
            shared: shared.clone(),
        };
        assert_eq!(cache.page(&[], false).unwrap(), [0]);
        {
            let mut s = shared.0.lock().unwrap();
            s.snapshot = Some(CachedGeneration {
                token: [7; 16],
                started: Instant::now(),
                bytes: vec![9; CACHE_PAGE + 7],
            });
        }
        let page = cache.page(&[], false).unwrap();
        assert_eq!(page[0], 1);
        assert_eq!(&page[1..17], &[7; 16]);
        assert_eq!(page.len(), 29 + CACHE_PAGE);
        assert_eq!(cache.page(&[7; 16], false).unwrap().len(), 21);
        assert_eq!(cache.page(&[7; 16], false).unwrap()[0], 2);
        let mut second = vec![7; 16];
        second.extend((CACHE_PAGE as u32).to_le_bytes());
        assert_eq!(&cache.page(&second, true).unwrap()[29..], &[9; 7]);
        second[0] = 8;
        assert!(cache.page(&second, true).is_err());
        assert!(cache.page(&[0; 15], false).is_err());
        shared.0.lock().unwrap().snapshot.as_mut().unwrap().started = Instant::now() - CACHE_HARD;
        assert_eq!(cache.page(&[7; 16], false).unwrap(), [0]);
        cache.invalidate();
        assert!(shared.0.lock().unwrap().snapshot.is_none());
    }
    #[test]
    fn cache_does_not_publish_pre_mutation_generation() {
        let shared = Arc::new((Mutex::new(CacheState::default()), Condvar::new()));
        let cache = PolicyCache {
            shared: shared.clone(),
        };
        let calls = Arc::new(AtomicUsize::new(0));
        let counted = calls.clone();
        let worker = shared.clone();
        let thread = std::thread::spawn(move || {
            policy_cache_worker(worker, move |_| {
                let n = counted.fetch_add(1, Ordering::AcqRel) + 1;
                if n == 1 {
                    std::thread::sleep(Duration::from_millis(150));
                }
                Ok(vec![n as u8])
            })
        });
        cache.activate();
        let start = Instant::now();
        while calls.load(Ordering::Acquire) == 0 {
            assert!(start.elapsed() < Duration::from_secs(2));
            std::thread::sleep(Duration::from_millis(5));
        }
        let write = cache.mutation();
        std::thread::sleep(Duration::from_millis(200));
        assert_eq!(cache.page(&[], false).unwrap(), [0]);
        assert_eq!(calls.load(Ordering::Acquire), 1);
        drop(write);
        let start = Instant::now();
        loop {
            let b = cache.page(&[], false).unwrap();
            if b[0] == 1 {
                assert_eq!(b[29], 2);
                break;
            }
            assert!(start.elapsed() < Duration::from_secs(2));
            std::thread::sleep(Duration::from_millis(5));
        }
        drop(cache);
        thread.join().unwrap();
    }
    #[test]
    #[ignore = "Read-only native prewarmed cache latency and footprint"]
    fn native_prewarmed_cache_read_only() {
        // Same read-only native cache worker as installed service. This
        // fixture has no managed paths on ANVIL; use an explicit install ID
        // only if testing existing managed ownership.
        let install = std::env::var("FLUORITE_CACHE_INSTALL_ID")
            .unwrap_or_else(|_| "00000000-0000-4000-8000-000000000000".into());
        let start = Instant::now();
        let cache = PolicyCache::new(install).unwrap();
        cache.activate();
        let first = loop {
            let b = cache.page(&[], false).unwrap();
            if b[0] == 1 {
                break b;
            }
            assert!(start.elapsed() < Duration::from_secs(15));
            std::thread::sleep(Duration::from_millis(20));
        };
        let elapsed = start.elapsed();
        let total = u32::from_le_bytes(first[21..25].try_into().unwrap());
        println!("cache_prewarm_ms={} bytes={total}", elapsed.as_millis());
        let token: [u8; 16] = first[1..17].try_into().unwrap();
        let t = Instant::now();
        for _ in 0..1000 {
            assert_eq!(cache.page(&token, false).unwrap()[0], 2);
        }
        println!(
            "1000 cache unchanged reads total_us={}",
            t.elapsed().as_micros()
        );
        crate::metrics::print(elapsed).unwrap();
        let seconds = std::env::var("FLUORITE_CACHE_TEST_SECONDS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0)
            .min(300);
        if seconds > 0 {
            let t = Instant::now();
            while t.elapsed() < Duration::from_secs(seconds) {
                std::thread::sleep(Duration::from_secs(5));
                let page = cache.page(&[], false).unwrap();
                println!(
                    "cached state={} elapsed_s={}",
                    page[0],
                    t.elapsed().as_secs()
                );
            }
            crate::metrics::print(start.elapsed()).unwrap();
        }
    }
    #[test]
    fn async_bulk_tokens_are_single_use_and_cancelled_on_invalidation() {
        static SLOTS: AtomicUsize = AtomicUsize::new(0);
        let mut job = BulkProofJob::default();
        let start = Instant::now();
        assert!(job.start(&[0]).is_err());
        assert_eq!(
            job.start_with([1; 16], start + Duration::from_secs(2), &SLOTS, |_| {
                std::thread::sleep(Duration::from_millis(50));
                Ok(vec![0, 0])
            })
            .unwrap(),
            [1; 16]
        );
        assert!(job.poll(&[1; 15]).is_err());
        assert!(job.poll(&[2; 16]).is_err());
        assert!(
            job.start_with([2; 16], start + Duration::from_secs(2), &SLOTS, |_| panic!(
                "second job"
            ))
            .is_err()
        );
        let response = loop {
            let b = job.poll(&[1; 16]).unwrap();
            assert_eq!(&b[1..17], &[1; 16]);
            if b[0] == 1 {
                break b;
            }
            assert_eq!(b.len(), 17);
            assert!(start.elapsed() < Duration::from_secs(1));
            std::thread::sleep(Duration::from_millis(5));
        };
        assert_eq!(&response[17..], &[0, 0]);
        assert!(job.poll(&[1; 16]).is_err());
        job.start_with(
            [2; 16],
            Instant::now() + Duration::from_secs(1),
            &SLOTS,
            |_| Ok(vec![0, 0]),
        )
        .unwrap();
        job.invalidate();
        assert!(job.poll(&[2; 16]).is_err());
        let start = Instant::now();
        while SLOTS.load(Ordering::Acquire) != 0 {
            assert!(start.elapsed() < Duration::from_secs(1));
            std::thread::sleep(Duration::from_millis(5));
        }
    }
    #[test]
    fn async_bulk_abandoned_result_expires_and_stuck_worker_keeps_permit() {
        static SLOTS: AtomicUsize = AtomicUsize::new(0);
        let mut job = BulkProofJob::default();
        job.start_with(
            [1; 16],
            Instant::now() + Duration::from_millis(80),
            &SLOTS,
            |_| Ok(vec![0, 0]),
        )
        .unwrap();
        // No poll; worker drops abandoned response and permit on expiry.
        std::thread::sleep(Duration::from_millis(150));
        assert_eq!(SLOTS.load(Ordering::Acquire), 0);
        assert!(
            job.job
                .as_ref()
                .unwrap()
                .shared
                .0
                .lock()
                .unwrap()
                .result
                .is_none()
        );
        assert!(job.poll(&[1; 16]).is_err());
        job.start_with(
            [2; 16],
            Instant::now() + Duration::from_millis(60),
            &SLOTS,
            |_| {
                std::thread::sleep(Duration::from_millis(250));
                Ok(vec![0, 0])
            },
        )
        .unwrap();
        std::thread::sleep(Duration::from_millis(100));
        assert!(job.poll(&[2; 16]).is_err());
        assert_eq!(SLOTS.load(Ordering::Acquire), 1);
        let hold = ProofPermit::acquire(&SLOTS).unwrap();
        assert!(
            job.start_with(
                [3; 16],
                Instant::now() + Duration::from_secs(1),
                &SLOTS,
                |_| panic!("saturated")
            )
            .is_err()
        );
        drop(hold);
        std::thread::sleep(Duration::from_millis(250));
        assert_eq!(SLOTS.load(Ordering::Acquire), 0);
    }
    #[test]
    #[ignore = "Read-only native async snapshot qualification"]
    fn native_bulk_async_handler_read_only() {
        let mut job = BulkProofJob::default();
        for _ in 0..3 {
            let start = Instant::now();
            let token = job.start(&[]).unwrap();
            let response = loop {
                let b = job.poll(&token).unwrap();
                if b[0] == 1 {
                    break b;
                }
                assert_eq!(b[0], 0);
                assert!(start.elapsed() < BULK_ASYNC_LIMIT);
                std::thread::sleep(Duration::from_millis(250));
            };
            let count = u16::from_le_bytes(response[17..19].try_into().unwrap());
            println!(
                "async_handler_ms={} candidates={count} bytes={}",
                start.elapsed().as_millis(),
                response.len()
            );
            assert!(count > 0);
        }
    }
    #[test]
    fn bulk_limits_request_and_worker_timeout() {
        assert!(bulk_full_block_results(&[0]).is_err());
        let build = |id: String, app: String| BulkProofRow {
            selector: FullBlockSelector {
                id,
                source: "PersistentStore".into(),
                source_type: 1,
                app,
                direction: 2,
            },
            profiles: 0,
            proof: FullProof::Proven,
        };
        let one = build("test-rule".into(), r"C:\test.exe".into());
        let b = encode_bulk_rows(&[one]).unwrap();
        assert_eq!(&b[..2], &[1, 0]);
        assert_eq!(b[2], 1);
        let excessive = (0..257)
            .map(|i| build(format!("rule-{i}"), r"C:\test.exe".into()))
            .collect::<Vec<_>>();
        assert!(encode_bulk_rows(&excessive).is_err());
        let excessive = (0..256)
            .map(|i| build(format!("rule-{i}"), "a".repeat(750)))
            .collect::<Vec<_>>();
        assert!(encode_bulk_rows(&excessive).is_err());
        static SLOTS: AtomicUsize = AtomicUsize::new(0);
        let start = Instant::now();
        let result = bounded_bulk(start + Duration::from_millis(50), &SLOTS, || {
            std::thread::sleep(Duration::from_millis(200));
            Ok(vec![1])
        });
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert!(start.elapsed() < Duration::from_millis(170));
        assert_eq!(SLOTS.load(Ordering::Acquire), 1);
        let hold = ProofPermit::acquire(&SLOTS).unwrap();
        assert_eq!(
            bounded_bulk(Instant::now() + Duration::from_secs(1), &SLOTS, || panic!(
                "spawned while saturated"
            ))
            .unwrap_err()
            .kind(),
            io::ErrorKind::WouldBlock
        );
        drop(hold);
        std::thread::sleep(Duration::from_millis(250));
        assert_eq!(SLOTS.load(Ordering::Acquire), 0);
        assert_eq!(
            bounded_bulk(Instant::now() + Duration::from_secs(1), &SLOTS, || Ok(
                vec![9]
            ))
            .unwrap(),
            [9]
        );
    }
    #[test]
    #[ignore = "Read-only bulk versus exact native policy proof qualification"]
    fn native_bulk_exact_proof_read_only() {
        let start = Instant::now();
        let snapshots = read_bulk_snapshot(start + Duration::from_secs(90)).unwrap();
        println!(
            "bulk_ms={} candidates={}",
            start.elapsed().as_millis(),
            snapshots.len()
        );
        let session = Session::store("ActiveStore", true).unwrap();
        let start = Instant::now();
        let mut counts = [0; 3];
        for row in snapshots {
            let exact = full_block_proof(&session, &row.selector, start + Duration::from_secs(90))
                .unwrap_or(FullProof::Indeterminate);
            assert_eq!(row.proof, exact);
            counts[exact as usize] += 1;
        }
        println!(
            "exact_equivalence_ms={} verdict_counts_not_full_proven_indeterminate={counts:?}",
            start.elapsed().as_millis()
        );
        assert!(counts.iter().sum::<usize>() > 0);
    }
    #[test]
    #[ignore = "Read-only native provider latency diagnostic, ten-second limit"]
    fn native_bulk_latency_read_only() {
        for _ in 0..3 {
            let start = Instant::now();
            let result = read_bulk_snapshot(start + Duration::from_secs(10));
            match result {
                Ok(rows) => println!(
                    "native_bulk_ms={} candidates={}",
                    start.elapsed().as_millis(),
                    rows.len()
                ),
                Err(e) => println!("native_bulk_ms={} error={e}", start.elapsed().as_millis()),
            }
        }
    }
    #[test]
    #[ignore = "Read-only complete broker handler timing"]
    fn native_bulk_handler_read_only() {
        crate::metrics::print(Duration::from_secs(1)).unwrap();
        for _ in 0..3 {
            let start = Instant::now();
            let body = bulk_full_block_results(&[]).unwrap();
            let count = u16::from_le_bytes(body[..2].try_into().unwrap());
            println!(
                "handler_ms={} candidates={count} bytes={}",
                start.elapsed().as_millis(),
                body.len()
            );
            crate::metrics::print(start.elapsed()).unwrap();
            assert!(count > 0);
        }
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
    if !valid_exact_id(id)
        || expected_source.len() > 700
        || expected_source.contains(['\r', '\n', '\0'])
    {
        return Err(io::Error::other("Unsupported exact rule identifier"));
    }
    let unknown = |reason: &str| Ok(status_reply("Unknown / conditional", reason, &[]));
    let session = Session::store("ActiveStore", true)?;
    let deadline = Instant::now() + Duration::from_millis(3000);
    let selected = session.rows(&exact_rule_query(id, "*")?, 1, deadline)?;
    let Some(row) = selected.first() else {
        return unknown("No matching effective-store rule; local policy may be excluded.");
    };
    if string(row, w!("InstanceID"))? != id
        || nullable_string(row, w!("PolicyStoreSource"))? != expected_source
    {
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
