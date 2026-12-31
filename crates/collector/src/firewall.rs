//! Narrow Windows Defender Firewall rule controller. No policy-wide
//! operations, no shell commands, no explicit allow rules, no remote input.
//! This module is exercised with an in-memory store before VM qualification.
use sha2::{Digest, Sha256};
use std::{collections::HashSet, io};

const DESCRIPTION: &str = "fluorite managed application block v1";
const MAX_PATH: usize = 1020;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    Status = 1,
    Block = 2,
    Unblock = 3,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Unmanaged = 0,
    Blocked = 1,
    Partial = 2,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Direction {
    In,
    Out,
}
#[derive(Clone, Debug, PartialEq, Eq)]
struct Rule {
    name: String,
    path: String,
    group: String,
    dir: Direction,
}
fn invalid(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg)
}
fn conflict() -> io::Error {
    io::Error::other("Existing rule identity or scope differs; refusing to modify it")
}

/// Use ordinary absolute local executable paths only. Never open an
/// arbitrary client-supplied file from the privileged process.
pub fn path(value: &str) -> io::Result<String> {
    if value.starts_with(r"\") {
        return Err(invalid("Device and network paths unsupported"));
    }
    let p = crate::identity::normalize_dos(value)
        .ok_or_else(|| invalid("Expected absolute executable path"))?;
    if p.len() > MAX_PATH
        || p[3..]
            .chars()
            .any(|ch| matches!(ch, ':' | '%' | '*' | '?' | '"' | '<' | '>' | '|' | '/'))
        || p[3..].split('\\').any(|part| {
            part.ends_with(['.', ' '])
                || part.split('.').next().is_some_and(|n| {
                    let n = n.to_ascii_uppercase();
                    matches!(
                        n.as_str(),
                        "CON"
                            | "PRN"
                            | "AUX"
                            | "NUL"
                            | "COM1"
                            | "COM2"
                            | "COM3"
                            | "COM4"
                            | "COM5"
                            | "COM6"
                            | "COM7"
                            | "COM8"
                            | "COM9"
                            | "LPT1"
                            | "LPT2"
                            | "LPT3"
                            | "LPT4"
                            | "LPT5"
                            | "LPT6"
                            | "LPT7"
                            | "LPT8"
                            | "LPT9"
                    )
                })
        })
        || !p.to_ascii_lowercase().ends_with(".exe")
        || p[3..].to_ascii_lowercase().contains("\\fluorite\\")
        || p[3..]
            .to_ascii_lowercase()
            .contains("\\fluorite-firewall\\")
        || p[3..].to_ascii_lowercase().starts_with("windows\\")
    {
        return Err(invalid("Unsupported or protected executable path"));
    }
    Ok(p)
}
pub fn parse(kind: u8, body: &[u8]) -> io::Result<(Op, String)> {
    let op = match kind {
        1 => Op::Status,
        2 => Op::Block,
        3 => Op::Unblock,
        _ => return Err(invalid("Unknown firewall request")),
    };
    if body.is_empty() || body.len() > MAX_PATH {
        return Err(invalid("Invalid firewall path length"));
    }
    Ok((
        op,
        path(std::str::from_utf8(body).map_err(|_| invalid("Invalid UTF-8 firewall path"))?)?,
    ))
}
fn rules(install: &str, path: &str) -> [Rule; 2] {
    let group = format!("fluorite-managed-{install}");
    let digest = format!("{:x}", Sha256::digest(path.to_ascii_lowercase().as_bytes()));
    [Direction::In, Direction::Out].map(|dir| Rule {
        name: format!(
            "{group}-{digest}-{}",
            if dir == Direction::In { "in" } else { "out" }
        ),
        path: path.to_owned(),
        group: group.clone(),
        dir,
    })
}
trait Store {
    /// None means a proven absent name, not a failed query. If the name
    /// exists but its full expected scope disagrees this returns an error.
    fn owned(&mut self, rule: &Rule) -> io::Result<bool>;
    fn create(&mut self, rule: &Rule) -> io::Result<()>;
    fn remove(&mut self, rule: &Rule) -> io::Result<()>;
}
fn state(store: &mut impl Store, r: &[Rule; 2]) -> io::Result<State> {
    let (a, b) = (store.owned(&r[0])?, store.owned(&r[1])?);
    Ok(match (a, b) {
        (false, false) => State::Unmanaged,
        (true, true) => State::Blocked,
        _ => State::Partial,
    })
}
fn operate(store: &mut impl Store, install: &str, op: Op, p: &str) -> io::Result<State> {
    let r = rules(install, p);
    let old = [store.owned(&r[0])?, store.owned(&r[1])?];
    match op {
        Op::Status => {}
        Op::Block => {
            let mut added = HashSet::new();
            for (i, rule) in r.iter().enumerate() {
                if !old[i] {
                    // The store verifies absence immediately before Add.
                    if let Err(error) = store.create(rule) {
                        for j in added {
                            if store.owned(&r[j])? {
                                store.remove(&r[j])?
                            }
                        }
                        return Err(error);
                    }
                    added.insert(i);
                }
            }
        }
        Op::Unblock => {
            // Preflight both names before any removal. An interrupted
            // removal is idempotently retryable; never create allow rules.
            for (i, rule) in r.iter().enumerate() {
                if old[i] {
                    store.remove(rule)?
                }
            }
        }
    }
    let current = state(store, &r)?;
    if (op == Op::Block && current != State::Blocked)
        || (op == Op::Unblock && current != State::Unmanaged)
    {
        return Err(io::Error::other(
            "Firewall rule state differs after operation",
        ));
    }
    Ok(current)
}

use windows::{
    Win32::{
        Foundation::{VARIANT_FALSE, VARIANT_TRUE},
        NetworkManagement::WindowsFirewall::*,
        System::Com::{
            CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx,
            CoUninitialize,
        },
    },
    core::BSTR,
};
fn win(e: windows::core::Error) -> io::Error {
    io::Error::other(format!("Windows Firewall API: 0x{:08X}", e.code().0 as u32))
}
struct Apartment;
impl Apartment {
    fn new() -> io::Result<Self> {
        unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) }
            .ok()
            .map_err(win)?;
        Ok(Self)
    }
}
impl Drop for Apartment {
    fn drop(&mut self) {
        unsafe { CoUninitialize() }
    }
}
struct WindowsStore {
    rules: INetFwRules,
    policy: INetFwPolicy2,
    _apartment: Apartment,
}
impl WindowsStore {
    fn new() -> io::Result<Self> {
        let apartment = Apartment::new()?;
        let policy: INetFwPolicy2 =
            unsafe { CoCreateInstance(&NetFwPolicy2, None, CLSCTX_INPROC_SERVER) }.map_err(win)?;
        let rules = unsafe { policy.Rules() }.map_err(win)?;
        Ok(Self {
            rules,
            policy,
            _apartment: apartment,
        })
    }
    fn get(&self, r: &Rule) -> io::Result<Option<INetFwRule>> {
        match unsafe { self.rules.Item(&BSTR::from(&r.name)) } {
            Ok(rule) => Ok(Some(rule)),
            Err(e) if e.code().0 as u32 == 0x80070002 => Ok(None),
            Err(e) => Err(win(e)),
        }
    }
    fn check(&self, r: &Rule, rule: &INetFwRule) -> io::Result<()> {
        // Read back all authored scope; refuse a collision or modification.
        let expected_dir = if r.dir == Direction::In {
            NET_FW_RULE_DIR_IN
        } else {
            NET_FW_RULE_DIR_OUT
        };
        let result = (|| -> windows::core::Result<bool> {
            unsafe {
                Ok(rule.Name()? == r.name
                    && rule
                        .ApplicationName()?
                        .to_string()
                        .eq_ignore_ascii_case(&r.path)
                    && rule.Grouping()? == r.group
                    && rule.Description()? == DESCRIPTION
                    && rule.Action()? == NET_FW_ACTION_BLOCK
                    && rule.Direction()? == expected_dir
                    && rule.Protocol()? == NET_FW_IP_PROTOCOL_ANY.0
                    && matches!(rule.Profiles()?, 7 | 2147483647)
                    && rule.Enabled()? == VARIANT_TRUE
                    && rule.EdgeTraversal()? == VARIANT_FALSE
                    && rule.ServiceName()?.is_empty()
                    && rule.LocalAddresses()? == "*"
                    && rule.RemoteAddresses()? == "*"
                    && rule
                        .InterfaceTypes()?
                        .to_string()
                        .eq_ignore_ascii_case("All"))
            }
        })()
        .map_err(win)?;
        if result { Ok(()) } else { Err(conflict()) }
    }
    fn writable(&self) -> io::Result<()> {
        if unsafe { self.policy.LocalPolicyModifyState() }.map_err(win)? != NET_FW_MODIFY_STATE_OK {
            return Err(io::Error::other(
                "Local firewall policy is not modifiable/effective",
            ));
        }
        Ok(())
    }
}
impl Store for WindowsStore {
    fn owned(&mut self, r: &Rule) -> io::Result<bool> {
        if let Some(rule) = self.get(r)? {
            self.check(r, &rule)?;
            Ok(true)
        } else {
            Ok(false)
        }
    }
    fn create(&mut self, r: &Rule) -> io::Result<()> {
        self.writable()?;
        if self.get(r)?.is_some() {
            return Err(conflict());
        }
        let rule: INetFwRule =
            unsafe { CoCreateInstance(&NetFwRule, None, CLSCTX_INPROC_SERVER) }.map_err(win)?;
        let d = if r.dir == Direction::In {
            NET_FW_RULE_DIR_IN
        } else {
            NET_FW_RULE_DIR_OUT
        };
        let result: windows::core::Result<()> = (|| unsafe {
            rule.SetName(&BSTR::from(&r.name))?;
            rule.SetDescription(&BSTR::from(DESCRIPTION))?;
            rule.SetGrouping(&BSTR::from(&r.group))?;
            rule.SetApplicationName(&BSTR::from(&r.path))?;
            rule.SetProtocol(NET_FW_IP_PROTOCOL_ANY.0)?;
            rule.SetDirection(d)?;
            rule.SetAction(NET_FW_ACTION_BLOCK)?;
            rule.SetProfiles(NET_FW_PROFILE2_ALL.0)?;
            rule.SetLocalAddresses(&BSTR::from("*"))?;
            rule.SetRemoteAddresses(&BSTR::from("*"))?;
            rule.SetInterfaceTypes(&BSTR::from("All"))?;
            rule.SetEdgeTraversal(VARIANT_FALSE)?;
            rule.SetEnabled(VARIANT_TRUE)?;
            self.rules.Add(&rule)
        })();
        result.map_err(win)?;
        if !self.owned(r)? {
            return Err(io::Error::other("Rule not present after Add"));
        }
        Ok(())
    }
    fn remove(&mut self, r: &Rule) -> io::Result<()> {
        self.writable()?;
        if !self.owned(r)? {
            return Ok(());
        }
        unsafe { self.rules.Remove(&BSTR::from(&r.name)) }.map_err(win)?;
        if self.get(r)?.is_some() {
            return Err(io::Error::other("Rule remains after Remove"));
        }
        Ok(())
    }
}
pub fn probe() -> io::Result<()> {
    let _store = WindowsStore::new()?;
    Ok(())
}

pub fn apply(install: &str, op: Op, p: &str) -> io::Result<State> {
    let p = path(p)?;
    let root = [p.as_bytes()[0] as u16, b':' as u16, b'\\' as u16, 0];
    // Reject network/removable/nonlocal drive letters without opening the path.
    let drive = unsafe { windows_sys::Win32::Storage::FileSystem::GetDriveTypeW(root.as_ptr()) };
    if drive != 3 {
        return Err(invalid(
            "Firewall application must be on a fixed local drive",
        ));
    }
    let mut store = WindowsStore::new()?;
    operate(&mut store, install, op, &p)
}

// Directional controls operate on exactly the same owned rule identities as
// whole-app block/unblock and never introduce an explicit permit.
fn directional(store: &mut impl Store, install: &str, kind: u8, path: &str) -> io::Result<u8> {
    let r = rules(install, path);
    // Preflight both to detect ambiguous or altered ownership before any change.
    let old = [store.owned(&r[0])?, store.owned(&r[1])?];
    let action = match kind {
        16 => None,
        17 => Some((0, true)),
        18 => Some((0, false)),
        19 => Some((1, true)),
        20 => Some((1, false)),
        _ => return Err(invalid("Unknown direction operation")),
    };
    if let Some((i, wanted)) = action
        && old[i] != wanted
    {
        if wanted {
            store.create(&r[i])?;
        } else {
            store.remove(&r[i])?;
        }
    }
    let new = [store.owned(&r[0])?, store.owned(&r[1])?];
    if let Some((i, wanted)) = action
        && (new[i] != wanted || new[1 - i] != old[1 - i])
    {
        return Err(io::Error::other(
            "Directional firewall state differs after operation",
        ));
    }
    Ok(u8::from(new[0]) | (u8::from(new[1]) << 1))
}
pub fn apply_direction(install: &str, kind: u8, value: &[u8]) -> io::Result<u8> {
    let (_, p) = parse(1, value)?;
    let root = [p.as_bytes()[0] as u16, b':' as u16, b'\\' as u16, 0];
    if unsafe { windows_sys::Win32::Storage::FileSystem::GetDriveTypeW(root.as_ptr()) } != 3 {
        return Err(invalid(
            "Firewall application must be on a fixed local drive",
        ));
    }
    let mut store = WindowsStore::new()?;
    directional(&mut store, install, kind, &p)
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    #[derive(Default)]
    struct Mock {
        rows: HashMap<String, Rule>,
        fail_create: Option<Direction>,
        fail_remove: Option<Direction>,
    }
    impl Store for Mock {
        fn owned(&mut self, r: &Rule) -> io::Result<bool> {
            match self.rows.get(&r.name) {
                None => Ok(false),
                Some(a) if a == r => Ok(true),
                _ => Err(conflict()),
            }
        }
        fn create(&mut self, r: &Rule) -> io::Result<()> {
            if self.fail_create == Some(r.dir) {
                return Err(io::Error::other("injected failure"));
            }
            if self.rows.contains_key(&r.name) {
                return Err(conflict());
            }
            self.rows.insert(r.name.clone(), r.clone());
            Ok(())
        }
        fn remove(&mut self, r: &Rule) -> io::Result<()> {
            if self.fail_remove == Some(r.dir) {
                return Err(io::Error::other("injected failure"));
            }
            if self.owned(r)? {
                self.rows.remove(&r.name);
            }
            Ok(())
        }
    }
    const P: &str = r"C:\Apps\demo.exe";
    const INSTALL: &str = "3d604f1a-fda4-4440-9abb-2354b14e3da2";
    #[test]
    fn directional_changes_preserve_other_direction_and_foreign_rules() {
        let mut m = Mock::default();
        let foreign = rules("other-install", P)[0].clone();
        m.rows.insert(foreign.name.clone(), foreign.clone());
        assert_eq!(directional(&mut m, INSTALL, 16, P).unwrap(), 0);
        assert_eq!(directional(&mut m, INSTALL, 19, P).unwrap(), 2);
        assert_eq!(directional(&mut m, INSTALL, 17, P).unwrap(), 3);
        assert_eq!(directional(&mut m, INSTALL, 18, P).unwrap(), 2);
        assert_eq!(directional(&mut m, INSTALL, 18, P).unwrap(), 2);
        let a = rules(INSTALL, P)[0].clone();
        let mut changed = a.clone();
        changed.group = "not expected".into();
        m.rows.insert(a.name.clone(), changed);
        assert!(directional(&mut m, INSTALL, 20, P).is_err());
        assert!(m.rows.contains_key(&rules(INSTALL, P)[1].name));
        m.rows.remove(&a.name);
        assert_eq!(directional(&mut m, INSTALL, 20, P).unwrap(), 0);
        assert_eq!(m.rows.len(), 1);
        assert_eq!(m.rows[&foreign.name], foreign);
    }
    #[test]
    fn pair_idempotent_and_noninterfering() {
        let mut m = Mock::default();
        let foreign = rules("other-install", P)[0].clone();
        m.rows.insert(foreign.name.clone(), foreign.clone());
        assert_eq!(
            operate(&mut m, INSTALL, Op::Block, P).unwrap(),
            State::Blocked
        );
        assert_eq!(
            operate(&mut m, INSTALL, Op::Block, P).unwrap(),
            State::Blocked
        );
        assert_eq!(m.rows.len(), 3);
        assert_eq!(
            operate(&mut m, INSTALL, Op::Unblock, P).unwrap(),
            State::Unmanaged
        );
        assert_eq!(m.rows.len(), 1);
        assert_eq!(m.rows[&foreign.name], foreign);
        assert_eq!(
            operate(&mut m, INSTALL, Op::Unblock, P).unwrap(),
            State::Unmanaged
        );
    }
    #[test]
    fn collision_and_partial_failure_do_not_touch_foreign_rules() {
        let mut m = Mock::default();
        let mut foreign = rules(INSTALL, P)[1].clone();
        foreign.path = r"C:\other.exe".into();
        m.rows.insert(foreign.name.clone(), foreign.clone());
        assert!(operate(&mut m, INSTALL, Op::Block, P).is_err());
        assert!(operate(&mut m, INSTALL, Op::Unblock, P).is_err());
        assert_eq!(m.rows.len(), 1);
        m.rows.clear();
        m.fail_create = Some(Direction::Out);
        assert!(operate(&mut m, INSTALL, Op::Block, P).is_err());
        assert!(m.rows.is_empty());
        m.fail_create = None;
        operate(&mut m, INSTALL, Op::Block, P).unwrap();
        m.fail_remove = Some(Direction::Out);
        assert!(operate(&mut m, INSTALL, Op::Unblock, P).is_err());
        assert_eq!(
            operate(&mut m, INSTALL, Op::Status, P).unwrap(),
            State::Partial
        );
        m.fail_remove = None;
        assert_eq!(
            operate(&mut m, INSTALL, Op::Unblock, P).unwrap(),
            State::Unmanaged
        );
    }
    #[test]
    fn malformed_and_protected_targets_rejected() {
        for p in [
            r"\\server\share\app.exe",
            r"C:\Windows\System32\svchost.exe",
            r"C:\Apps\..\app.exe",
            r"C:\Apps\app.exe:stream",
            r"C:\Apps\app%.exe",
            r"C:\Apps\NUL.exe",
            r"C:\Apps\bad. \app.exe",
            r"c:\Program Files\fluorite\fluorite-collector.exe",
            r"C:\foo.txt",
        ] {
            assert!(path(p).is_err(), "{p}")
        }
        assert!(parse(4, P.as_bytes()).is_err());
        assert_eq!(parse(2, P.as_bytes()).unwrap(), (Op::Block, P.to_owned()));
    }
}
