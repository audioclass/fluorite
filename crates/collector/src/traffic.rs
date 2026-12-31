use crate::net::{Direction, Protocol, Stats};
use std::{
    io::{self, Read, Write},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, UdpSocket},
    os::windows::process::CommandExt,
    path::Path,
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

const TCP_BYTES: usize = 1024 * 1024;
const UDP_BYTES: usize = 1024;
const UDP_PACKETS: usize = 64;
const DEADLINE: Duration = Duration::from_secs(5);
const PAYLOAD: u8 = 0x42;

struct ChildGuard(Child);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        if !matches!(self.0.try_wait(), Ok(Some(_))) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}
impl ChildGuard {
    fn wait(&mut self) -> io::Result<()> {
        let start = Instant::now();
        loop {
            if let Some(status) = self.0.try_wait()? {
                return if status.success() {
                    Ok(())
                } else {
                    Err(io::Error::other(format!("Test client exited: {status}")))
                };
            }
            if start.elapsed() >= DEADLINE {
                return Err(io::Error::other("Test client timed out"));
            }
            thread::sleep(Duration::from_millis(10));
        }
    }
}

#[derive(Debug)]
pub struct TestCase {
    pub(crate) protocol: Protocol,
    pub(crate) server: SocketAddr,
    pub(crate) client: SocketAddr,
    pub client_pid: u32,
    pub expected_each_way: u64,
}

fn spawn_client(protocol: Protocol, peer: SocketAddr, executable: &Path) -> io::Result<ChildGuard> {
    let protocol = match protocol {
        Protocol::Tcp => "tcp",
        Protocol::Udp => "udp",
    };
    let process = Command::new(executable)
        .args(["traffic-client", protocol, &peer.to_string()])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(0x08000000) // CREATE_NO_WINDOW
        .spawn()?;
    Ok(ChildGuard(process))
}

fn check(data: &[u8]) -> io::Result<()> {
    if data.iter().all(|&b| b == PAYLOAD) {
        Ok(())
    } else {
        Err(io::Error::other("Controlled transfer content mismatch"))
    }
}

fn tcp(address: IpAddr, executable: &Path) -> io::Result<TestCase> {
    let listener = TcpListener::bind(SocketAddr::new(address, 0))?;
    let server = listener.local_addr()?;
    listener.set_nonblocking(true)?;
    let mut child = spawn_client(Protocol::Tcp, server, executable)?;
    let start = Instant::now();
    let (mut socket, client) = loop {
        match listener.accept() {
            Ok(pair) => break pair,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock && start.elapsed() < DEADLINE => {
                thread::sleep(Duration::from_millis(10))
            }
            Err(e) => return Err(e),
        }
    };
    if !client.ip().is_loopback() {
        return Err(io::Error::other("Unexpected non-loopback peer"));
    }
    socket.set_nonblocking(false)?;
    socket.set_read_timeout(Some(DEADLINE))?;
    socket.set_write_timeout(Some(DEADLINE))?;
    let mut data = vec![0; TCP_BYTES];
    socket.read_exact(&mut data)?;
    check(&data)?;
    socket.write_all(&data)?;
    child.wait()?;
    Ok(TestCase {
        protocol: Protocol::Tcp,
        server,
        client,
        client_pid: child.0.id(),
        expected_each_way: TCP_BYTES as u64,
    })
}

fn udp(address: IpAddr, executable: &Path) -> io::Result<TestCase> {
    let socket = UdpSocket::bind(SocketAddr::new(address, 0))?;
    socket.set_read_timeout(Some(DEADLINE))?;
    socket.set_write_timeout(Some(DEADLINE))?;
    let server = socket.local_addr()?;
    let mut child = spawn_client(Protocol::Udp, server, executable)?;
    let mut client = None;
    let mut data = [0; UDP_BYTES + 1];
    for _ in 0..UDP_PACKETS {
        let (n, remote) = socket.recv_from(&mut data)?;
        if n != UDP_BYTES || !remote.ip().is_loopback() || client.is_some_and(|p| p != remote) {
            return Err(io::Error::other("Unexpected UDP test datagram"));
        }
        client = Some(remote);
        check(&data[..n])?;
        if socket.send_to(&data[..n], remote)? != n {
            return Err(io::Error::other("Short UDP send"));
        }
    }
    child.wait()?;
    Ok(TestCase {
        protocol: Protocol::Udp,
        server,
        client: client.ok_or_else(|| io::Error::other("No UDP peer"))?,
        client_pid: child.0.id(),
        expected_each_way: (UDP_BYTES * UDP_PACKETS) as u64,
    })
}

pub fn run() -> io::Result<Vec<TestCase>> {
    let exe = std::env::current_exe()?;
    run_with_executables([&exe, &exe, &exe, &exe])
}
pub fn run_with_executables(exes: [&Path; 4]) -> io::Result<Vec<TestCase>> {
    Ok(vec![
        tcp(IpAddr::V4(Ipv4Addr::LOCALHOST), exes[0])?,
        udp(IpAddr::V4(Ipv4Addr::LOCALHOST), exes[1])?,
        tcp(IpAddr::V6(Ipv6Addr::LOCALHOST), exes[2])?,
        udp(IpAddr::V6(Ipv6Addr::LOCALHOST), exes[3])?,
    ])
}

pub fn client(protocol: &str, peer: SocketAddr) -> io::Result<()> {
    if !peer.ip().is_loopback() || peer.port() == 0 {
        return Err(io::Error::other(
            "Test client accepts only a nonzero loopback endpoint",
        ));
    }
    match protocol {
        "tcp" => {
            let mut stream = TcpStream::connect_timeout(&peer, DEADLINE)?;
            stream.set_read_timeout(Some(DEADLINE))?;
            stream.set_write_timeout(Some(DEADLINE))?;
            let mut data = vec![PAYLOAD; TCP_BYTES];
            stream.write_all(&data)?;
            data.fill(0);
            stream.read_exact(&mut data)?;
            check(&data)
        }
        "udp" => {
            let socket = UdpSocket::bind(SocketAddr::new(peer.ip(), 0))?;
            socket.connect(peer)?;
            socket.set_read_timeout(Some(DEADLINE))?;
            socket.set_write_timeout(Some(DEADLINE))?;
            for _ in 0..UDP_PACKETS {
                if socket.send(&[PAYLOAD; UDP_BYTES])? != UDP_BYTES {
                    return Err(io::Error::other("Short UDP send"));
                }
                let mut response = [0; UDP_BYTES + 1];
                let n = socket.recv(&mut response)?;
                if n != UDP_BYTES {
                    return Err(io::Error::other("UDP response length mismatch"));
                }
                check(&response[..n])?;
            }
            Ok(())
        }
        _ => Err(io::Error::other("Invalid test protocol")),
    }
}

/// Report both orientations: the expected source/destination direction and
/// any reversed records. Never silently reinterpret a platform discrepancy.
pub fn verify(stats: &Stats, cases: &[TestCase]) -> bool {
    let mut ok = true;
    for c in cases {
        let family = if c.server.is_ipv6() { "IPv6" } else { "IPv4" };
        println!(
            "{:?} {family}: application bytes each direction={}",
            c.protocol, c.expected_each_way
        );
        for (role, pid, local, remote) in [
            ("server", std::process::id(), c.server, c.client),
            ("client", c.client_pid, c.client, c.server),
        ] {
            for direction in [Direction::Send, Direction::Receive] {
                let (src, dst) = if direction == Direction::Send {
                    (local, remote)
                } else {
                    (remote, local)
                };
                let mut expected = 0u64;
                let mut reversed = 0u64;
                let mut events = 0u64;
                for (key, count) in &stats.flows {
                    if key.pid != pid || key.protocol != c.protocol || key.direction != direction {
                        continue;
                    }
                    if key.source == src && key.destination == dst {
                        expected += count.bytes;
                        events += count.events;
                    } else if key.source == dst && key.destination == src {
                        reversed += count.bytes;
                    }
                }
                // Exact payload-byte agreement is an initial hypothesis, not
                // an assertion about the ETW size field. Report discrepancies.
                let matched = expected == c.expected_each_way && reversed == 0 && events > 0;
                ok &= matched;
                println!(
                    "  {role} {direction:?}: ETW bytes={expected}, reversed bytes={reversed}, events={events}; {}",
                    if matched { "MATCH" } else { "DIFFERENCE" }
                );
            }
        }
    }
    ok
}

/// Sustained synthetic traffic, without Internet or disk writes. Both
/// endpoints run as independent child processes; collector resource
/// measurements do not include their payload generation.
const LOAD_BLOCK: usize = 1024 * 1024;
pub fn load_server(blocks: u64) -> io::Result<()> {
    use std::io::Write;
    if !(1..=15360).contains(&blocks) {
        return Err(io::Error::other("Invalid loopback load size"));
    }
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    println!("{}", listener.local_addr()?.port());
    io::stdout().flush()?;
    let (mut socket, peer) = listener.accept()?;
    if !peer.ip().is_loopback() {
        return Err(io::Error::other("Load peer is not loopback"));
    }
    socket.set_read_timeout(Some(DEADLINE))?;
    socket.set_write_timeout(Some(DEADLINE))?;
    let mut data = vec![0; LOAD_BLOCK];
    for _ in 0..blocks {
        socket.read_exact(&mut data)?;
        check(&data)?;
        socket.write_all(&data)?;
    }
    Ok(())
}
pub fn load_client(port: u16, blocks: u64, mib_per_second: u64) -> io::Result<()> {
    if port == 0 || !(1..=15360).contains(&blocks) || !(1..=128).contains(&mib_per_second) {
        return Err(io::Error::other("Invalid loopback load parameters"));
    }
    let address = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let mut socket = TcpStream::connect_timeout(&address, DEADLINE)?;
    socket.set_read_timeout(Some(DEADLINE))?;
    socket.set_write_timeout(Some(DEADLINE))?;
    let mut data = vec![PAYLOAD; LOAD_BLOCK];
    let start = Instant::now();
    for i in 0..blocks {
        socket.write_all(&data)?;
        data.fill(0);
        socket.read_exact(&mut data)?;
        check(&data)?;
        let due = Duration::from_secs_f64((i + 1) as f64 / mib_per_second as f64);
        if let Some(remaining) = due.checked_sub(start.elapsed()) {
            thread::sleep(remaining);
        }
    }
    Ok(())
}
pub fn run_load(
    server_exe: &Path,
    client_exe: &Path,
    seconds: u64,
    rate: u64,
    failed: &std::sync::atomic::AtomicBool,
) -> io::Result<u64> {
    use std::{
        io::{BufRead, BufReader},
        sync::{atomic::Ordering, mpsc},
    };
    if !(1..=120).contains(&seconds) || !(1..=128).contains(&rate) {
        return Err(io::Error::other("Invalid paced load duration/rate"));
    }
    let blocks = seconds * rate;
    let command = Command::new(server_exe)
        .args(["load-server", &blocks.to_string()])
        .stdout(Stdio::piped())
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(0x08000000)
        .spawn()?;
    let mut server = ChildGuard(command);
    let output = server
        .0
        .stdout
        .take()
        .ok_or_else(|| io::Error::other("Missing fixture readiness pipe"))?;
    let (tx, rx) = mpsc::sync_channel(1);
    let ready = thread::spawn(move || {
        let mut reader = BufReader::new(output);
        let mut line = String::new();
        let result = reader.read_line(&mut line).and_then(|n| {
            if n == 0 {
                Err(io::Error::other("Load server exited before readiness"))
            } else {
                line.trim().parse::<u16>().map_err(io::Error::other)
            }
        });
        let _ = tx.send(result);
    });
    let port = rx
        .recv_timeout(DEADLINE)
        .map_err(|_| io::Error::other("Load server readiness timeout"))??;
    ready
        .join()
        .map_err(|_| io::Error::other("Load server readiness failed"))?;
    let start = Instant::now();
    let mut client = ChildGuard(
        Command::new(client_exe)
            .args([
                "load-client",
                &port.to_string(),
                &blocks.to_string(),
                &rate.to_string(),
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .stdin(Stdio::null())
            .creation_flags(0x08000000)
            .spawn()?,
    );
    loop {
        if failed.load(Ordering::Acquire) {
            return Err(io::Error::other("Collector health stopped paced load"));
        }
        let c = client.0.try_wait()?;
        let s = server.0.try_wait()?;
        if c.is_some_and(|status| !status.success()) || s.is_some_and(|status| !status.success()) {
            return Err(io::Error::other("Synthetic load child failed"));
        }
        if c.is_some() && s.is_some() {
            break;
        }
        if start.elapsed() > Duration::from_secs(seconds + 15) {
            return Err(io::Error::other("Paced load fixture timed out"));
        }
        thread::sleep(Duration::from_millis(25));
    }
    let bytes = blocks * LOAD_BLOCK as u64;
    let elapsed = start.elapsed().as_secs_f64();
    println!(
        "Controlled independent-child loopback: {bytes} bytes each direction; {elapsed:.2}s; {:.1} Mbit/s each direction",
        bytes as f64 * 8. / elapsed / 1_000_000.
    );
    Ok(bytes)
}
