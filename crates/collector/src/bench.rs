//! Experimental benchmark fixture. Live network history remains in memory,
//! and output is aggregate or controlled test data only.
use crate::net::{Direction, Protocol, Stats};
use std::{
    io::{self, Read, Write},
    net::{Ipv4Addr, SocketAddr, TcpStream, UdpSocket},
    os::windows::process::CommandExt,
    path::PathBuf,
    process::{Command, Stdio},
    time::{Duration, Instant},
};

const TCP_UP: usize = 128 * 1024 * 1024;
const TCP_DOWN: usize = 256 * 1024 * 1024;
const UDP_COUNT: usize = 2048;
const UDP_UP: usize = 1200;
const UDP_DOWN: usize = 600;
const BLOCK: usize = 64 * 1024;
const IO_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_RUN: Duration = Duration::from_secs(120);
const PAYLOAD: u8 = b'B';
const DOWNLOAD_BYTES: u64 = 64 * 1024 * 1024;

pub struct Peer {
    ip: Ipv4Addr,
    tcp: u16,
    udp: u16,
    token: [u8; 16],
}

impl Peer {
    pub fn parse(args: &[String]) -> io::Result<Self> {
        if args.len() != 4 {
            return Err(io::Error::other(
                "Expected peer IPv4, TCP port, UDP port, token",
            ));
        }
        let bad = |_| io::Error::other("Invalid private peer or port");
        let ip = args[0].parse::<Ipv4Addr>().map_err(bad)?;
        let port = |s: &str| {
            s.parse::<u16>()
                .ok()
                .filter(|&p| p != 0)
                .ok_or_else(|| io::Error::other("Invalid port"))
        };
        if !ip.is_private()
            || args[3].len() != 32
            || !args[3].bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(io::Error::other(
                "Peer must be RFC1918 IPv4 and token 32 hex digits",
            ));
        }
        let mut token = [0u8; 16];
        for (i, byte) in token.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&args[3][i * 2..i * 2 + 2], 16)
                .map_err(|_| io::Error::other("Invalid token"))?;
        }
        Ok(Self {
            ip,
            tcp: port(&args[1])?,
            udp: port(&args[2])?,
            token,
        })
    }
}

fn remaining(start: Instant) -> io::Result<()> {
    if start.elapsed() >= MAX_RUN {
        Err(io::Error::other("Test deadline exceeded"))
    } else {
        Ok(())
    }
}

fn check(data: &[u8]) -> io::Result<()> {
    if data.iter().all(|&b| b == PAYLOAD) {
        Ok(())
    } else {
        Err(io::Error::other("Payload mismatch"))
    }
}

pub fn worker(peer: Peer) -> io::Result<()> {
    let start = Instant::now();
    let tcp_peer = SocketAddr::from((peer.ip, peer.tcp));
    let mut stream = TcpStream::connect_timeout(&tcp_peer, IO_TIMEOUT)?;
    stream.set_read_timeout(Some(IO_TIMEOUT))?;
    stream.set_write_timeout(Some(IO_TIMEOUT))?;
    let tcp_local = stream.local_addr()?;
    stream.write_all(&peer.token)?;
    let send_start = Instant::now();
    let data = [PAYLOAD; BLOCK];
    for _ in 0..TCP_UP / BLOCK {
        remaining(start)?;
        stream.write_all(&data)?;
    }
    let sent_seconds = send_start.elapsed().as_secs_f64();
    let recv_start = Instant::now();
    let mut data = [0; BLOCK];
    for _ in 0..TCP_DOWN / BLOCK {
        remaining(start)?;
        stream.read_exact(&mut data)?;
        check(&data)?;
    }
    let recv_seconds = recv_start.elapsed().as_secs_f64();
    drop(stream);
    println!(
        "tcp {tcp_local} {tcp_peer} {} {TCP_DOWN} {sent_seconds:.9} {recv_seconds:.9}",
        TCP_UP + peer.token.len()
    );

    let udp_peer = SocketAddr::from((peer.ip, peer.udp));
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?;
    socket.connect(udp_peer)?;
    socket.set_read_timeout(Some(IO_TIMEOUT))?;
    socket.set_write_timeout(Some(IO_TIMEOUT))?;
    let udp_local = socket.local_addr()?;
    let mut data = [PAYLOAD; UDP_UP];
    data[..16].copy_from_slice(&peer.token);
    let mut response = [0u8; UDP_DOWN + 1];
    let udp_start = Instant::now();
    for i in 0..UDP_COUNT {
        remaining(start)?;
        let sequence = (i as u32).to_be_bytes();
        data[16..20].copy_from_slice(&sequence);
        if socket.send(&data)? != UDP_UP {
            return Err(io::Error::other("Short datagram"));
        }
        let size = socket.recv(&mut response)?;
        if size != UDP_DOWN || response[..4] != sequence {
            return Err(io::Error::other("Unexpected UDP response"));
        }
        check(&response[4..size])?;
    }
    let duration = udp_start.elapsed().as_secs_f64();
    println!(
        "udp {udp_local} {udp_peer} {} {} {duration:.9} {duration:.9}",
        UDP_UP * UDP_COUNT,
        UDP_DOWN * UDP_COUNT
    );
    Ok(())
}

#[derive(Debug)]
pub struct Receipt {
    protocol: Protocol,
    local: SocketAddr,
    remote: SocketAddr,
    sent: u64,
    received: u64,
    send_seconds: f64,
    receive_seconds: f64,
}

fn parse_receipt(line: &str) -> io::Result<Receipt> {
    let tokens: Vec<_> = line.split_whitespace().collect();
    let invalid = || io::Error::other("Malformed test-worker receipt");
    if tokens.len() != 7 {
        return Err(invalid());
    }
    let protocol = match tokens[0] {
        "tcp" => Protocol::Tcp,
        "udp" => Protocol::Udp,
        _ => return Err(invalid()),
    };
    let expected = if protocol == Protocol::Tcp {
        (TCP_UP as u64 + 16, TCP_DOWN as u64)
    } else {
        ((UDP_UP * UDP_COUNT) as u64, (UDP_DOWN * UDP_COUNT) as u64)
    };
    let local = tokens[1].parse().map_err(|_| invalid())?;
    let remote = tokens[2].parse().map_err(|_| invalid())?;
    let sent = tokens[3].parse().map_err(|_| invalid())?;
    let received = tokens[4].parse().map_err(|_| invalid())?;
    let send_seconds = tokens[5].parse::<f64>().map_err(|_| invalid())?;
    let receive_seconds = tokens[6].parse::<f64>().map_err(|_| invalid())?;
    if (sent, received) != expected
        || !send_seconds.is_finite()
        || !receive_seconds.is_finite()
        || send_seconds <= 0.0
        || receive_seconds <= 0.0
    {
        return Err(invalid());
    }
    Ok(Receipt {
        protocol,
        local,
        remote,
        sent,
        received,
        send_seconds,
        receive_seconds,
    })
}

pub fn lan(args: &[String]) -> io::Result<(u32, Vec<Receipt>)> {
    let peer = Peer::parse(args)?;
    let child = Command::new(std::env::current_exe()?)
        .arg("lan-worker")
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .creation_flags(0x08000000)
        .spawn()?;
    let pid = child.id();
    let result = child.wait_with_output()?;
    if !result.status.success() {
        return Err(io::Error::other(format!(
            "LAN worker failed: {}",
            String::from_utf8_lossy(&result.stderr)
        )));
    }
    let stdout = std::str::from_utf8(&result.stdout).map_err(io::Error::other)?;
    let receipts: Vec<_> = stdout
        .lines()
        .map(parse_receipt)
        .collect::<io::Result<_>>()?;
    if receipts.len() != 2
        || receipts[0].protocol != Protocol::Tcp
        || receipts[1].protocol != Protocol::Udp
        || receipts[0].remote != SocketAddr::from((peer.ip, peer.tcp))
        || receipts[1].remote != SocketAddr::from((peer.ip, peer.udp))
    {
        return Err(io::Error::other("Wrong LAN test receipts"));
    }
    Ok((pid, receipts))
}

pub fn verify_lan(stats: &Stats, pid: u32, receipts: &[Receipt]) -> bool {
    let mut ok = true;
    for r in receipts {
        println!(
            "{:?} LAN application send={} receive={}",
            r.protocol, r.sent, r.received
        );
        println!(
            "Worker transfer rates: send={:.1} receive={:.1} Mbit/s{}",
            r.sent as f64 * 8.0 / r.send_seconds / 1e6,
            r.received as f64 * 8.0 / r.receive_seconds / 1e6,
            if r.protocol == Protocol::Udp {
                " (round-trip paced)"
            } else {
                ""
            }
        );
        for (direction, src, dst, expected) in [
            (Direction::Send, r.local, r.remote, r.sent),
            (Direction::Receive, r.remote, r.local, r.received),
        ] {
            let mut bytes = 0;
            let mut reversed = 0;
            let mut events = 0;
            for (flow, count) in &stats.flows {
                if flow.pid == pid && flow.protocol == r.protocol && flow.direction == direction {
                    if flow.source == src && flow.destination == dst {
                        bytes += count.bytes;
                        events += count.events;
                    } else if flow.destination == src && flow.source == dst {
                        reversed += count.bytes;
                    }
                }
            }
            let pass = bytes == expected && reversed == 0 && events > 0;
            ok &= pass;
            println!(
                "  {direction:?}: expected={expected}, ETW={bytes}, reversed={reversed}, events={events}; {}",
                if pass { "MATCH" } else { "DIFFERENCE" }
            );
        }
    }
    ok
}

pub fn download() -> io::Result<(u32, u64, f64)> {
    // A single size-limited public speed-test download, only to NUL.
    let root =
        std::env::var_os("SystemRoot").ok_or_else(|| io::Error::other("Missing SystemRoot"))?;
    let curl = PathBuf::from(root).join("System32").join("curl.exe");
    let child = Command::new(curl)
        .args([
            "-q",
            "-4",
            "--http1.1",
            "--proto",
            "=https",
            "--connect-timeout",
            "10",
            "--max-time",
            "90",
            "--max-filesize",
            "67108864",
            "--fail",
            "--silent",
            "--show-error",
            "--output",
            "NUL",
            "--write-out",
            "%{http_code} %{size_download} %{speed_download}",
            "https://speed.cloudflare.com/__down?bytes=67108864",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .creation_flags(0x08000000)
        .spawn()?;
    let pid = child.id();
    let result = child.wait_with_output()?;
    if !result.status.success() {
        return Err(io::Error::other(format!(
            "Download failed: {}",
            String::from_utf8_lossy(&result.stderr)
        )));
    }
    let output = std::str::from_utf8(&result.stdout).map_err(io::Error::other)?;
    let mut words = output.split_whitespace();
    let invalid = || io::Error::other("Invalid curl measurement");
    if words.next() != Some("200") {
        return Err(invalid());
    }
    let size = words
        .next()
        .ok_or_else(invalid)?
        .parse::<u64>()
        .map_err(|_| invalid())?;
    let rate = words
        .next()
        .ok_or_else(invalid)?
        .parse::<f64>()
        .map_err(|_| invalid())?;
    if size != DOWNLOAD_BYTES || !rate.is_finite() || rate <= 0.0 {
        return Err(invalid());
    }
    Ok((pid, size, rate))
}

pub fn verify_download(stats: &Stats, pid: u32, body: u64, rate: f64) -> bool {
    let mut sent = 0;
    let mut received = 0;
    let mut events = 0;
    for (flow, count) in &stats.flows {
        if flow.pid == pid && flow.protocol == Protocol::Tcp {
            match flow.direction {
                Direction::Send => sent += count.bytes,
                Direction::Receive => received += count.bytes,
            }
            events += count.events;
        }
    }
    let ratio = received as f64 / body as f64;
    println!(
        "HTTPS body={body} bytes, application rate={:.1} Mbit/s",
        rate * 8.0 / 1e6
    );
    println!(
        "ETW TCP for curl PID: sent={sent}, received={received}, {events} events; received/body={ratio:.6}"
    );
    // TLS and HTTP overhead make exact equality inappropriate. This is a
    // bounded plausibility check only, not proof of encrypted payload accounting.
    events > 0 && sent > 0 && (1.0..=1.05).contains(&ratio)
}
