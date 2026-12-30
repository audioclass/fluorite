#[cfg(windows)]
mod bench;
#[cfg(windows)]
mod etw;
#[cfg(windows)]
mod metrics;
mod net;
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
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use std::{
        io, thread,
        time::{Duration, Instant},
    };
    let args: Vec<String> = std::env::args().collect();
    let command = args.get(1).map(String::as_str);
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
                "fluorite-collector capture [seconds] | self-test | traffic-test | lan-test <ip> <tcp> <udp> <token> | download-test"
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
