#[cfg(windows)]
mod ask_broker;
mod ask_events;
mod attribution;
#[cfg(windows)]
mod bench;
#[cfg(windows)]
mod country_classifier;
#[cfg(windows)]
mod destination;
#[cfg(windows)]
mod dns;
mod dns_store;
#[cfg(windows)]
mod etw;
#[cfg(windows)]
mod firewall;
#[cfg(windows)]
mod firewall_policy;
#[cfg(windows)]
mod firewall_scope;
#[cfg(windows)]
mod firewall_service;
#[cfg(windows)]
mod identity;
#[cfg(all(windows, feature = "lab-wfp"))]
#[allow(dead_code)]
#[path = "../examples/wfp-lab.rs"]
mod lab_wfp;
#[cfg(windows)]
mod lifecycle;
#[cfg(windows)]
mod metrics;
mod net;
#[cfg(windows)]
mod pipe;
#[cfg(windows)]
mod preview;
#[cfg(windows)]
mod process_etw;
#[cfg(windows)]
mod protocol;
#[cfg(windows)]
mod service;
#[cfg(windows)]
mod service_security;
#[cfg(windows)]
mod stream;
#[cfg(windows)]
mod traffic;

#[cfg(windows)]
fn report(capture: &etw::Capture) -> bool {
    let s = &capture.stats;
    println!("Send: {} events, {} ETW bytes", s.sent.events, s.sent.bytes);
    println!(
        "Receive: {} events, {} ETW bytes",
        s.received.events, s.received.bytes
    );
    println!("Distinct directional PID/endpoint keys: {}", s.flows.len());
    println!(
        "Flow cap overflow: {} events, {} ETW bytes",
        s.over_cap.events, s.over_cap.bytes
    );
    println!(
        "Unsupported version: {}; truncated events: {}",
        s.unsupported, s.truncated
    );
    println!(
        "ETW events lost: {}; real-time buffers lost: {}",
        capture.events_lost, capture.realtime_buffers_lost
    );
    println!(
        "ETW allocated buffers: {} x {} KiB",
        capture.buffers_allocated, capture.buffer_size_kib
    );
    capture.events_lost == 0
        && capture.realtime_buffers_lost == 0
        && s.over_cap.events == 0
        && s.unsupported == 0
        && s.truncated == 0
}

#[cfg(windows)]
fn report_attribution(
    capture: &mut etw::Capture,
) -> Result<(attribution::Attribution, bool), Box<dyn std::error::Error>> {
    let audit = capture
        .audit
        .take()
        .ok_or_else(|| std::io::Error::other("No process audit"))?;
    let lost = capture.events_lost != 0 || capture.realtime_buffers_lost != 0;
    let r = audit.reconcile(lost);
    let known = r.known_totals();
    let total = r.totals();
    let conserved = total.sent == capture.stats.sent.bytes
        && total.received == capture.stats.received.bytes
        && total.events == capture.stats.sent.events + capture.stats.received.events;
    println!(
        "Process transitions: {} start, {} end, {} startup rundown",
        r.starts, r.ends, r.rundown
    );
    println!(
        "Metadata errors: {}, labels unavailable: {}, lifecycle-cap overflow: {}, ambiguous window: {}",
        r.metadata_errors, r.labels_unavailable, r.lifecycle_overflow, r.metadata_unreliable
    );
    if let Some(error) = &capture.process_metadata_error {
        println!("First process metadata error: {error}");
    }
    println!(
        "Known lifetimes: {}, known TX/RX bytes: {}/{}; Unknown TX/RX: {}/{}",
        r.known.len(),
        known.sent,
        known.received,
        r.unknown.sent,
        r.unknown.received
    );
    println!(
        "Audit buffer overflow: {} events, {}/{} TX/RX bytes (included in Unknown)",
        r.overflow.events, r.overflow.sent, r.overflow.received
    );
    let coverage =
        (known.sent + known.received) as f64 / (total.sent + total.received).max(1) as f64 * 100.0;
    println!("Known-lifetime byte coverage: {coverage:.2}%; totals conserved: {conserved}");
    let clean = conserved && !r.metadata_unreliable && r.overflow.events == 0 && r.rundown > 0;
    Ok((r, clean))
}

#[cfg(windows)]
fn verify_attribution(
    capture: &mut etw::Capture,
    cases: &[traffic::TestCase],
) -> Result<bool, Box<dyn std::error::Error>> {
    let (r, clean) = report_attribution(capture)?;
    let executable = std::env::current_exe()?;
    let basename = executable
        .file_name()
        .ok_or_else(|| std::io::Error::other("Missing executable name"))?
        .to_string_lossy();
    let mut expected = std::collections::HashMap::<u32, u64>::new();
    let mut parent_expected = 0u64;
    for case in cases {
        *expected.entry(case.client_pid).or_default() += case.expected_each_way;
        parent_expected += case.expected_each_way;
    }
    expected.insert(std::process::id(), parent_expected);
    let mut matches = true;
    for (pid, expected) in expected {
        let mut found = attribution::Totals::default();
        let mut lifetimes = 0;
        for (k, v) in &r.known {
            if k.pid == pid
                && k.label
                    .rsplit(['\\', '/'])
                    .next()
                    .is_some_and(|name| name.eq_ignore_ascii_case(&basename))
            {
                found.merge(*v);
                lifetimes += 1;
            }
        }
        let pass = found.sent == expected && found.received == expected && lifetimes >= 1;
        matches &= pass;
        let role = if pid == std::process::id() {
            "startup process"
        } else {
            "short-lived child"
        };
        println!(
            "{role}: expected each direction={expected}, known TX/RX={}/{}, lifetimes={lifetimes}; {}",
            found.sent,
            found.received,
            if pass { "MATCH" } else { "DIFFERENCE" }
        );
    }
    Ok(clean && r.starts > 0 && r.ends > 0 && matches)
}

#[cfg(windows)]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use std::{
        io, thread,
        time::{Duration, Instant},
    };
    let args: Vec<String> = std::env::args().collect();
    let command = args.get(1).map(String::as_str);
    if command == Some("ipc-live-client") {
        let pid = args
            .get(2)
            .ok_or_else(|| io::Error::other("Missing test PID"))?
            .parse()?;
        let seconds = args
            .get(3)
            .ok_or_else(|| io::Error::other("Missing test duration"))?
            .parse()?;
        return Ok(pipe::live_client(pid, seconds)?);
    }
    if command == Some("ipc-live-selftest") {
        return pipe::live_selftest();
    }
    if matches!(
        command,
        Some("trace-lease-test" | "manifest-trace-lease-test")
    ) {
        return Ok(etw::test_service_trace_lease(
            command == Some("manifest-trace-lease-test"),
        )?);
    }
    if command == Some("service") {
        let operator = args
            .get(2)
            .ok_or_else(|| io::Error::other("Missing configured operator SID"))?;
        if args.len() != 3 {
            return Err(io::Error::other("Invalid service arguments").into());
        }
        return Ok(service::dispatch(operator, None)?);
    }
    if command == Some("service-manifest") {
        if args.len() != 4 {
            return Err(io::Error::other(
                "Manifest service needs exact operator SID and installer GUID",
            )
            .into());
        }
        let guid = service::parse_manifest_guid(&args[3])?;
        return Ok(service::dispatch(&args[2], Some(guid))?);
    }
    if command == Some("firewall-service") {
        if args.len() != 4 {
            return Err(io::Error::other(
                "Firewall service needs exact operator SID and installer UUID",
            )
            .into());
        }
        return Ok(firewall_service::dispatch(&args[2], &args[3])?);
    }
    #[cfg(feature = "lab-wfp")]
    if command == Some("firewall-wfp-lab") {
        if args.len() != 3 {
            return Err(io::Error::other("Expected one lab scope operation").into());
        }
        return Ok(firewall_service::wfp_lab_test(&args[2])?);
    }
    if command == Some("retention-test") {
        let value = match args.len() {
            2 => fluorite_ipc::model::retention()?,
            4 => fluorite_ipc::model::set_retention(args[2].parse()?, args[3].parse()?)?,
            _ => {
                return Err(io::Error::other(
                    "Expected optional exact current and desired seconds",
                )
                .into());
            }
        };
        println!("Retention seconds: {value}");
        return Ok(());
    }
    if command == Some("firewall-rule-status-test") {
        if args.len() != 4 {
            return Err(io::Error::other("Expected rule ID and origin").into());
        }
        let result = fluorite_ipc::model::rule_status(&args[2], &args[3])?;
        println!("{}: {}", result.label, result.reason);
        for line in result.conflicts {
            println!("{line}");
        }
        return Ok(());
    }
    if command == Some("firewall-rule-test") {
        if args.len() == 4 && args[2] == "review" {
            return Ok(firewall_service::rule_test(5, &args[3], None)?);
        }
        if args.len() == 5 && matches!(args[2].as_str(), "enable" | "disable") {
            return Ok(firewall_service::rule_test(
                if args[2] == "enable" { 6 } else { 7 },
                &args[3],
                Some(&args[4]),
            )?);
        }
        return Err(io::Error::other(
            "Expected firewall-rule-test review ID or enable|disable ID VERSION",
        )
        .into());
    }
    if command == Some("firewall-policy-test") {
        if args.len() != 2 {
            return Err(io::Error::other("Unexpected policy test arguments").into());
        }
        return Ok(firewall_service::policy_test()?);
    }
    if command == Some("firewall-policy-probe") {
        if args.len() != 2 {
            return Err(io::Error::other("Unexpected policy probe arguments").into());
        }
        return Ok(firewall_policy::report(&firewall_policy::probe()?)?);
    }
    if command == Some("firewall-request") {
        if args.len() != 4 {
            return Err(
                io::Error::other("Expected firewall-request status|block|unblock path").into(),
            );
        }
        let state = firewall_service::request(&args[2], &args[3])?;
        println!("Managed firewall state: {state} (0 unmanaged, 1 block pair present, 2 partial)");
        return Ok(());
    }
    if command == Some("service-path-test") {
        if args.len() != 4 {
            return Err(io::Error::other("Expected service-path-test path expected-bytes").into());
        }
        return Ok(service::path_test(&args[2], args[3].parse()?)?);
    }
    if command == Some("firewall-direction-test") {
        use fluorite_ipc::model::{DirectionalOperation as Op, directional_block};
        if args.len() != 4 {
            return Err(io::Error::other("Expected firewall-direction-test path operation").into());
        }
        let op = match args[3].as_str() {
            "status" => Op::Status,
            "block-in" => Op::BlockInbound,
            "remove-in" => Op::UnblockInbound,
            "block-out" => Op::BlockOutbound,
            "remove-out" => Op::UnblockOutbound,
            _ => return Err(io::Error::other("Unknown directional test operation").into()),
        };
        let result = directional_block(&args[2], op)?;
        println!(
            "Exact managed block status: inbound={} outbound={}",
            result.inbound, result.outbound
        );
        return Ok(());
    }
    if command == Some("service-cadence-test") {
        if args.len() != 2 {
            return Err(io::Error::other("Unexpected cadence test arguments").into());
        }
        let origin = Instant::now();
        let mut previous: Option<(i64, Instant)> = None;
        let mut advances = 0u32;
        let mut max_bins = 0i64;
        let mut max_interval = 0.0f64;
        let mut failures = 0u32;
        while origin.elapsed() < Duration::from_secs(25) {
            match fluorite_ipc::model::live_state() {
                Ok((fluorite_ipc::model::LiveState::Available, Some(end))) => {
                    if let Some((last, at)) = previous {
                        if end > last {
                            advances += 1;
                            max_bins = max_bins.max(end - last);
                            max_interval = max_interval.max(at.elapsed().as_secs_f64());
                            previous = Some((end, Instant::now()));
                        } else if end < last {
                            failures += 1;
                        }
                    } else {
                        previous = Some((end, Instant::now()));
                    }
                }
                _ => failures += 1,
            }
            std::thread::sleep(Duration::from_millis(150));
        }
        println!(
            "Cadence: {advances} advances; largest advance {max_bins}s; longest interval {max_interval:.2}s; unavailable/failures {failures}"
        );
        return Ok(());
    }
    if command == Some("service-read-test") {
        if args.len() != 2 {
            return Err(io::Error::other("Invalid service read arguments").into());
        }
        return Ok(service::read_test()?);
    }
    if command == Some("ipc-selftest") {
        return pipe::selftest();
    }
    if command == Some("ipc-client-test") {
        let pid = args
            .get(2)
            .ok_or_else(|| io::Error::other("Missing test PID"))?
            .parse()?;
        let op = args
            .get(3)
            .ok_or_else(|| io::Error::other("Missing test operation"))?
            .parse()?;
        return Ok(pipe::client_test(pid, op)?);
    }
    if command == Some("load-server") {
        let blocks: u64 = args
            .get(2)
            .ok_or_else(|| io::Error::other("Missing blocks"))?
            .parse()?;
        return Ok(traffic::load_server(blocks)?);
    }
    if command == Some("load-client") {
        let port: u16 = args
            .get(2)
            .ok_or_else(|| io::Error::other("Missing port"))?
            .parse()?;
        let blocks: u64 = args
            .get(3)
            .ok_or_else(|| io::Error::other("Missing blocks"))?
            .parse()?;
        let rate: u64 = args
            .get(4)
            .ok_or_else(|| io::Error::other("Missing rate"))?
            .parse()?;
        return Ok(traffic::load_client(port, blocks, rate)?);
    }
    if command == Some("load-fixture") {
        let exe = std::env::current_exe()?;
        let seconds: u64 = args.get(2).map(String::as_str).unwrap_or("2").parse()?;
        let rate: u64 = args.get(3).map(String::as_str).unwrap_or("32").parse()?;
        traffic::run_load(
            &exe,
            &exe,
            seconds,
            rate,
            &std::sync::atomic::AtomicBool::new(false),
        )?;
        return Ok(());
    }
    if command == Some("traffic-client") {
        let protocol = args
            .get(2)
            .ok_or_else(|| io::Error::other("missing protocol"))?;
        let peer = args
            .get(3)
            .ok_or_else(|| io::Error::other("missing peer"))?
            .parse()?;
        return Ok(traffic::client(protocol, peer)?);
    }
    if command == Some("traffic-test") {
        let cases = traffic::run()?;
        println!(
            "{} controlled IPv4/IPv6 TCP/UDP transfers passed content validation without ETW",
            cases.len()
        );
        return Ok(());
    }
    if command == Some("lan-worker") {
        return Ok(bench::worker(bench::Peer::parse(&args[2..])?)?);
    }
    let start = Instant::now();
    let clean = match command {
        Some("capture") => {
            let seconds: u64 = args.get(2).map(String::as_str).unwrap_or("15").parse()?;
            if !(1..=120).contains(&seconds) {
                return Err(io::Error::other("duration must be 1-120 seconds").into());
            }
            let (capture, ()) = etw::capture(|| {
                thread::sleep(Duration::from_secs(seconds));
                Ok(())
            })?;
            let clean = report(&capture);
            metrics::print(start.elapsed())?;
            clean
        }
        Some("lan-test") => {
            let (capture, (pid, receipts)) = etw::capture(|| {
                let result = bench::lan(&args[2..])?;
                thread::sleep(Duration::from_secs(1));
                Ok(result)
            })?;
            let clean = report(&capture);
            let matches = bench::verify_lan(&capture.stats, pid, &receipts);
            metrics::print(start.elapsed())?;
            println!(
                "LAN comparison: {}",
                if clean && matches {
                    "PASS"
                } else {
                    "NOT QUALIFIED"
                }
            );
            clean && matches
        }
        Some("download-test") => {
            let (capture, (pid, body, rate)) = etw::capture(|| {
                let result = bench::download()?;
                thread::sleep(Duration::from_secs(1));
                Ok(result)
            })?;
            let clean = report(&capture);
            let plausible = bench::verify_download(&capture.stats, pid, body, rate);
            metrics::print(start.elapsed())?;
            println!(
                "HTTPS download plausibility: {}",
                if clean && plausible {
                    "PASS"
                } else {
                    "NOT QUALIFIED"
                }
            );
            clean && plausible
        }
        Some("stream-lifecycle") | Some("manifest-stream-lifecycle") => {
            let clean = stream::run_lifecycle(command == Some("manifest-stream-lifecycle"))?;
            metrics::print(start.elapsed())?;
            println!(
                "Graceful stop/restart while streaming: {}",
                if clean { "PASS" } else { "NOT QUALIFIED" }
            );
            clean
        }
        Some("stream-ipc-capture") => {
            let seconds: u64 = args.get(2).map(String::as_str).unwrap_or("90").parse()?;
            let clean = stream::run_live_ordinary(seconds)?;
            metrics::print(start.elapsed())?;
            println!(
                "Live ordinary collector/IPC/history comparison: {}",
                if clean { "PASS" } else { "NOT QUALIFIED" }
            );
            clean
        }
        Some("manifest-stream-ipc") => {
            let seconds: u64 = args.get(2).map(String::as_str).unwrap_or("60").parse()?;
            let rate: u64 = args.get(3).map(String::as_str).unwrap_or("64").parse()?;
            let clean = stream::run_manifest_live(seconds, rate)?;
            metrics::print(start.elapsed())?;
            println!(
                "Manifest sustained load and IPC comparison: {}",
                if clean { "PASS" } else { "NOT QUALIFIED" }
            );
            clean
        }
        Some("stream-ipc") => {
            let seconds: u64 = args.get(2).map(String::as_str).unwrap_or("60").parse()?;
            let rate: u64 = args.get(3).map(String::as_str).unwrap_or("64").parse()?;
            let clean = stream::run_live(seconds, rate)?;
            metrics::print(start.elapsed())?;
            println!(
                "Live collector/IPC/history comparison: {}",
                if clean { "PASS" } else { "NOT QUALIFIED" }
            );
            clean
        }
        Some("stream-load") => {
            let seconds: u64 = args.get(2).map(String::as_str).unwrap_or("60").parse()?;
            let rate: u64 = args.get(3).map(String::as_str).unwrap_or("64").parse()?;
            let clean = stream::run_load(seconds, rate)?;
            metrics::print(start.elapsed())?;
            println!(
                "Sustained streaming collector/history comparison: {}",
                if clean { "PASS" } else { "NOT QUALIFIED" }
            );
            clean
        }
        Some("manifest-stream-test") | Some("manifest-stream-capture") => {
            let controlled = command == Some("manifest-stream-test");
            let seconds: u64 = args
                .get(2)
                .map(String::as_str)
                .unwrap_or(if controlled { "15" } else { "60" })
                .parse()?;
            let clean = stream::run_manifest(seconds, controlled)?;
            metrics::print(start.elapsed())?;
            println!(
                "Manifest candidate collector/history comparison: {}",
                if clean { "PASS" } else { "NOT QUALIFIED" }
            );
            clean
        }
        Some("stream-test") | Some("stream-capture") => {
            let controlled = command == Some("stream-test");
            let seconds: u64 = args
                .get(2)
                .map(String::as_str)
                .unwrap_or(if controlled { "15" } else { "60" })
                .parse()?;
            let clean = stream::run(seconds, controlled)?;
            metrics::print(start.elapsed())?;
            println!(
                "Continuous collector/history comparison: {}",
                if clean { "PASS" } else { "NOT QUALIFIED" }
            );
            clean
        }
        Some("identity-test") => {
            let fixture = identity::Fixture::new()?;
            let expected = fixture.expected()?;
            let (mut capture, cases) = etw::capture_identity(|| {
                let cases = traffic::run_with_executables(fixture.paths())?;
                thread::sleep(Duration::from_secs(1));
                Ok(cases)
            })?;
            let transport = report(&capture) && traffic::verify(&capture.stats, &cases);
            let verified = identity::verify(&mut capture, &cases, &expected)?;
            metrics::print(start.elapsed())?;
            println!(
                "Canonical identity comparison: {}",
                if transport && verified {
                    "PASS"
                } else {
                    "NOT QUALIFIED"
                }
            );
            transport && verified
        }
        Some("identity-capture") => {
            let seconds: u64 = args.get(2).map(String::as_str).unwrap_or("30").parse()?;
            if !(1..=120).contains(&seconds) {
                return Err(io::Error::other("duration must be 1-120 seconds").into());
            }
            let (mut capture, ()) = etw::capture_identity(|| {
                thread::sleep(Duration::from_secs(seconds));
                Ok(())
            })?;
            let transport = report(&capture);
            let (_, clean) = identity::audit(&mut capture)?;
            metrics::print(start.elapsed())?;
            println!(
                "Canonical identity accounting: {}",
                if clean && transport {
                    "PASS"
                } else {
                    "NOT QUALIFIED"
                }
            );
            clean && transport
        }
        Some("attribution-capture") => {
            let seconds: u64 = args.get(2).map(String::as_str).unwrap_or("30").parse()?;
            if !(1..=120).contains(&seconds) {
                return Err(io::Error::other("duration must be 1-120 seconds").into());
            }
            let (mut capture, ()) = etw::capture_attribution(|| {
                thread::sleep(Duration::from_secs(seconds));
                Ok(())
            })?;
            let clean = report(&capture);
            let (_, attribution_ok) = report_attribution(&mut capture)?;
            metrics::print(start.elapsed())?;
            println!(
                "Attribution window accounting: {}",
                if clean && attribution_ok {
                    "PASS"
                } else {
                    "NOT QUALIFIED"
                }
            );
            clean && attribution_ok
        }
        Some("attribution-test") => {
            let (mut capture, cases) = etw::capture_attribution(|| {
                // Keep this already-running process in the initial rundown,
                // and use short-lived children for the known transfer cases.
                let cases = traffic::run()?;
                thread::sleep(Duration::from_secs(1));
                Ok(cases)
            })?;
            let clean = report(&capture);
            let bytes = traffic::verify(&capture.stats, &cases);
            let names = verify_attribution(&mut capture, &cases)?;
            metrics::print(start.elapsed())?;
            println!(
                "Process attribution comparison: {}",
                if clean && bytes && names {
                    "PASS"
                } else {
                    "NOT QUALIFIED"
                }
            );
            clean && bytes && names
        }
        Some("self-test") => {
            let (capture, cases) = etw::capture(|| {
                let cases = traffic::run()?;
                thread::sleep(Duration::from_secs(1));
                Ok(cases)
            })?;
            let clean = report(&capture);
            let matches = traffic::verify(&capture.stats, &cases);
            metrics::print(start.elapsed())?;
            println!(
                "Controlled transfer comparison: {}",
                if clean && matches {
                    "PASS"
                } else {
                    "NOT QUALIFIED"
                }
            );
            clean && matches
        }
        _ => {
            println!(
                "fluorite-collector capture [seconds] | self-test | attribution-test | attribution-capture [seconds] | traffic-test | lan-test <ip> <tcp> <udp> <token> | download-test"
            );
            return Ok(());
        }
    };
    if !clean {
        return Err(
            io::Error::other("Incomplete or unqualified capture; inspect diagnostics").into(),
        );
    }
    Ok(())
}

#[cfg(not(windows))]
fn main() {
    eprintln!("fluorite's native collector requires Windows");
}
