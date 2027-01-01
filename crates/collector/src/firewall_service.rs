//! Privileged firewall broker only. No monitoring database, arbitrary
//! commands, network listener, policy-wide writes or install function.
//! The service's exact operator SID and install ID come from SCM config.
use crate::{firewall, pipe, service, service_security};
use std::{
    io, ptr,
    sync::{
        OnceLock,
        atomic::{AtomicBool, AtomicU32, Ordering},
    },
};
use windows_sys::Win32::{
    Foundation::{ERROR_CALL_NOT_IMPLEMENTED, ERROR_SERVICE_SPECIFIC_ERROR},
    System::Services::*,
};
pub const NAME: &str = "fluorite-firewall";
pub const PIPE: &str = r"\\.\pipe\fluorite-firewall-v1";
struct Config {
    operator: String,
    install: String,
}
static CONFIG: OnceLock<Config> = OnceLock::new();
static STOP: AtomicBool = AtomicBool::new(false);
static EXIT: AtomicU32 = AtomicU32::new(0);
fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}
fn report(handle: SERVICE_STATUS_HANDLE, state: u32, code: u32) -> io::Result<()> {
    let status = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: if state == SERVICE_RUNNING {
            SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN
        } else {
            0
        },
        dwWin32ExitCode: if code == 0 {
            0
        } else {
            ERROR_SERVICE_SPECIFIC_ERROR
        },
        dwServiceSpecificExitCode: code,
        dwCheckPoint: if state == SERVICE_START_PENDING || state == SERVICE_STOP_PENDING {
            1
        } else {
            0
        },
        dwWaitHint: if state == SERVICE_START_PENDING || state == SERVICE_STOP_PENDING {
            15000
        } else {
            0
        },
    };
    if unsafe { SetServiceStatus(handle, &status) } == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}
unsafe extern "system" fn control(
    kind: u32,
    _event: u32,
    _data: *mut core::ffi::c_void,
    _ctx: *mut core::ffi::c_void,
) -> u32 {
    match kind {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => STOP.store(true, Ordering::Release),
        SERVICE_CONTROL_INTERROGATE => {}
        _ => return ERROR_CALL_NOT_IMPLEMENTED,
    }
    0
}
fn run(h: SERVICE_STATUS_HANDLE, c: &Config) -> io::Result<()> {
    report(h, SERVICE_START_PENDING, 0)?;
    let sid = service_security::firewall_identity()?;
    service_security::firewall_binary(&sid, &c.operator)?;
    service_security::grant_process_pin(&c.operator)?;
    firewall::probe()?;
    let cache = crate::firewall_policy::PolicyCache::new(c.install.clone())?;
    let mut bulk = crate::firewall_policy::BulkProofJob::default();
    let mut ask = crate::ask_broker::AskBroker::new(&c.install)?;
    let mut profile_edit = crate::firewall_policy::ProfileEditJob::default();
    let mut rules = crate::firewall_policy::RuleCache::default();
    pipe::firewall_serve(
        PIPE,
        &c.operator,
        &sid,
        &STOP,
        || {
            report(h, SERVICE_RUNNING, 0)?;
            cache.activate();
            Ok(())
        },
        |kind, body| {
            if (fluorite_ipc::ask::STATUS_OP..=fluorite_ipc::ask::POLL_OPERATION_OP).contains(&kind)
            {
                let mutation = matches!(
                    kind,
                    fluorite_ipc::ask::DECIDE_OP
                        | fluorite_ipc::ask::ENABLE_OP
                        | fluorite_ipc::ask::DISABLE_OP
                );
                if mutation && profile_edit.busy() {
                    return Err(io::Error::new(
                        io::ErrorKind::WouldBlock,
                        "Firewall edit active",
                    ));
                }
                if mutation {
                    bulk.invalidate();
                    rules.clear();
                    let _mutation = cache.mutation();
                    return ask.handle(kind, body);
                }
                return ask.handle(kind, body);
            }
            // Serialize native Windows writes with an in-flight WFP gate
            // enable/disable transaction, including asynchronous rule edits.
            if ask.busy() && matches!(kind, 2 | 3 | 6 | 7 | 17 | 18 | 19 | 20 | 29 | 32) {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "Ask to Connect policy change active",
                ));
            }
            // All other native mutations are serialized with the asynchronous
            // profile edit. Never block the pipe waiting for native completion.
            if kind == 30 {
                return profile_edit.poll(body);
            }
            if kind == 31 {
                return profile_edit.start_review(body);
            }
            if kind == 32 {
                bulk.invalidate();
                rules.clear();
                return profile_edit.start_delete(body, &cache, &STOP);
            }
            if kind == 29 {
                bulk.invalidate();
                rules.clear();
                return profile_edit.start(body, &cache, &STOP);
            }
            // Avoid returning a legacy inventory or proof captured mid-edit,
            // including a paged snapshot that could outlive the mutation.
            // The cache-only read remains responsive and returns Pending.
            if profile_edit.busy() && !matches!(kind, 26 | 27) {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "Profile edit active; refresh actual state",
                ));
            }
            // Cached generations are independent of legacy inventory paging.
            // A write guard stops publication until the native edit is done.
            let _cache_mutation = if matches!(kind, 2 | 3 | 6 | 7 | 17 | 18 | 19 | 20) {
                Some(cache.mutation())
            } else {
                None
            };
            #[cfg(feature = "lab-wfp")]
            let _cache_lab_mutation = if matches!(kind, 9 | 10) {
                Some(cache.mutation())
            } else {
                None
            };
            if matches!(kind, 5 | 28) {
                cache.invalidate();
            }
            if kind == 33 {
                return rules.start_inventory(body);
            }
            if kind == 34 {
                return rules.poll_inventory(body);
            }
            if kind == 26 {
                return cache.page(body, false);
            }
            if kind == 27 {
                return cache.page(body, true);
            }
            bulk.expire();
            // Any policy mutation, or a new inventory/review generation, makes
            // an outstanding proof snapshot stale. Never return it afterward.
            if matches!(kind, 2 | 3 | 5 | 6 | 7 | 12 | 14 | 17 | 18 | 19 | 20 | 28) {
                bulk.invalidate();
            }
            #[cfg(feature = "lab-wfp")]
            if matches!(kind, 9 | 10) {
                bulk.invalidate();
            }
            if kind == 24 {
                return bulk.start(body);
            }
            if kind == 25 {
                return bulk.poll(body);
            }
            #[cfg(feature = "lab-wfp")]
            if (8..=11).contains(&kind) {
                if !body.is_empty() {
                    return Err(io::Error::other("Invalid lab scope request"));
                }
                let op = match kind {
                    8 => "status",
                    9 => "install",
                    10 => "remove",
                    11 => "events",
                    _ => unreachable!(),
                };
                crate::lab_wfp::win::run_action(op)?;
                return Ok(vec![0]);
            }
            match kind {
                12 => return rules.refresh(body),
                13 => return rules.next(body),
                14 if body.is_empty() => {
                    rules.clear();
                    return Ok(vec![0]);
                }
                _ => rules.clear(),
            }
            if kind == 21 {
                return crate::firewall_policy::full_block_proofs(body);
            }
            if kind == 22 {
                return crate::firewall_policy::full_block_results(body);
            }
            if kind == 23 {
                return crate::firewall_policy::bulk_full_block_results(body);
            }
            if kind == 15 {
                return crate::firewall_policy::scope_status(body);
            }
            if kind == 4 {
                if !body.is_empty() {
                    return Err(io::Error::other("Invalid policy probe request"));
                }
                return crate::firewall_policy::probe();
            }
            if kind == 5 {
                return crate::firewall_policy::parse_review(body);
            }
            if kind == 6 || kind == 7 {
                return crate::firewall_policy::parse_toggle(body, kind == 6);
            }
            if kind == 28 {
                return crate::firewall_policy::parse_profile_review(body);
            }
            if (16..=20).contains(&kind) {
                return Ok(vec![firewall::apply_direction(&c.install, kind, body)?]);
            }
            let (op, path) = firewall::parse(kind, body)?;
            let result = firewall::apply(&c.install, op, &path)?;
            Ok(vec![result as u8])
        },
    )?;
    report(h, SERVICE_STOP_PENDING, 0)?;
    Ok(())
}
unsafe extern "system" fn main(_argc: u32, _argv: *mut *mut u16) {
    let Some(config) = CONFIG.get() else {
        EXIT.store(1, Ordering::Release);
        return;
    };
    let h =
        unsafe { RegisterServiceCtrlHandlerExW(wide(NAME).as_ptr(), Some(control), ptr::null()) };
    if h.is_null() {
        EXIT.store(1, Ordering::Release);
        return;
    }
    let result = std::panic::catch_unwind(|| run(h, config));
    let code = if matches!(result, Ok(Ok(()))) { 0 } else { 1 };
    EXIT.store(code, Ordering::Release);
    let _ = report(h, SERVICE_STOPPED, code);
}
pub fn dispatch(operator: &str, install: &str) -> io::Result<()> {
    let operator = service_security::operator_sid(operator)?;
    service::parse_manifest_guid(install)?;
    CONFIG
        .set(Config {
            operator,
            install: install.to_ascii_lowercase(),
        })
        .map_err(|_| io::Error::other("Broker already initialized"))?;
    let mut name = wide(NAME);
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: name.as_mut_ptr(),
            lpServiceProc: Some(main),
        },
        SERVICE_TABLE_ENTRYW {
            lpServiceName: ptr::null_mut(),
            lpServiceProc: None,
        },
    ];
    if unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) } == 0 {
        return Err(io::Error::last_os_error());
    }
    if EXIT.load(Ordering::Acquire) != 0 {
        return Err(io::Error::other(
            "Firewall broker failed to start or terminated",
        ));
    }
    Ok(())
}
pub fn request(op: &str, p: &str) -> io::Result<u8> {
    let kind = match op {
        "status" => 1,
        "block" => 2,
        "unblock" => 3,
        _ => return Err(io::Error::other("Unknown firewall operation")),
    };
    let (_, path) = firewall::parse(kind, p.as_bytes())?;
    service::pinned_server(NAME, |pid, verify| {
        let response = pipe::query_named(PIPE, pid, verify, kind, path.as_bytes())?;
        if response.len() != 1 || response[0] > 2 {
            return Err(io::Error::other("Invalid broker reply"));
        }
        Ok(response[0])
    })
}

pub fn policy_test() -> io::Result<()> {
    service::pinned_server(NAME, |pid, verify| {
        let reply = pipe::query_named(PIPE, pid, verify, 4, &[])?;
        crate::firewall_policy::report(&reply)
    })
}

pub fn rule_test(kind: u8, id: &str, token: Option<&str>) -> io::Result<()> {
    let body = if let Some(t) = token {
        format!("{id}\n{t}")
    } else {
        id.to_owned()
    };
    service::pinned_server(NAME, |pid, verify| {
        let reply = pipe::query_named(PIPE, pid, verify, kind, body.as_bytes())?;
        let text =
            String::from_utf8(reply).map_err(|_| io::Error::other("Invalid rule review reply"))?;
        print!("{text}");
        Ok(())
    })
}

#[cfg(feature = "lab-wfp")]
pub fn wfp_lab_test(op: &str) -> io::Result<()> {
    let kind = match op {
        "status" => 8,
        "install" => 9,
        "remove" => 10,
        "events" => 11,
        _ => return Err(io::Error::other("Unknown lab operation")),
    };
    service::pinned_server(NAME, |pid, verify| {
        let reply = pipe::query_named(PIPE, pid, verify, kind, &[])?;
        if reply != [0] {
            return Err(io::Error::other("Invalid lab response"));
        }
        println!("Lab-only WFP {op} succeeded");
        Ok(())
    })
}
