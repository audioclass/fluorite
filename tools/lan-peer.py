"""One-shot private LAN fixture. Synthetic bytes only, no file or system access."""
import argparse
import ipaddress
import secrets
import socket
import threading
import time

parser = argparse.ArgumentParser()
parser.add_argument("--bind", required=True)
parser.add_argument("--client", required=True)
args = parser.parse_args()
bind = ipaddress.IPv4Address(args.bind)
client = ipaddress.IPv4Address(args.client)
# RFC1918 only; no wildcard or public address.
PRIVATE = [ipaddress.IPv4Network(x) for x in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]
if not all(any(addr in subnet for subnet in PRIVATE) for addr in (bind, client)):
    raise SystemExit("Fixture requires two private IPv4 addresses")
TOKEN = secrets.token_bytes(16)
UP = 128 * 1024 * 1024
DOWN = 256 * 1024 * 1024
UDP_COUNT = 2048
UDP_UP = 1200
UDP_DOWN = 600
BLOCK = b"B" * (64 * 1024)
DEADLINE = time.monotonic() + 240

def timeout():
    remaining = DEADLINE - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("Fixture deadline")
    return min(15, remaining)

def receive_exact(s, count):
    result = bytearray()
    while count:
        s.settimeout(timeout())
        data = s.recv(min(count, 65536))
        if not data:
            raise EOFError("Peer closed before expected data")
        result.extend(data)
        count -= len(data)
    return bytes(result)

def receive_payload(s, count):
    while count:
        s.settimeout(timeout())
        data = s.recv(min(count, 65536))
        if not data or data != BLOCK[:len(data)]:
            raise ValueError("TCP payload mismatch")
        count -= len(data)

def send_payload(s, count):
    while count:
        s.settimeout(timeout())
        chunk = BLOCK[:min(count, len(BLOCK))]
        s.sendall(chunk)
        count -= len(chunk)

def tcp_run(sock):
    sock.settimeout(max(1, DEADLINE - time.monotonic()))
    conn, addr = sock.accept()
    with conn:
        if addr[0] != str(client):
            raise PermissionError("Unexpected TCP source")
        if receive_exact(conn, len(TOKEN)) != TOKEN:
            raise PermissionError("Incorrect test token")
        receive_payload(conn, UP)
        send_payload(conn, DOWN)
    print(f"TCP verified upload={UP + len(TOKEN)} download={DOWN}", flush=True)

def udp_run(sock):
    sock.settimeout(max(1, DEADLINE - time.monotonic()))
    peer = None
    for i in range(UDP_COUNT):
        data, addr = sock.recvfrom(UDP_UP + 1)
        seq = i.to_bytes(4, "big")
        expected = TOKEN + seq + b"B" * (UDP_UP - len(TOKEN) - 4)
        if addr[0] != str(client) or (peer is not None and addr != peer) or data != expected:
            raise ValueError("Unexpected UDP datagram")
        peer = addr
        response = seq + b"B" * (UDP_DOWN - 4)
        if sock.sendto(response, addr) != len(response):
            raise IOError("Short UDP send")
        sock.settimeout(timeout())
    print(f"UDP verified upload={UDP_UP * UDP_COUNT} download={UDP_DOWN * UDP_COUNT}", flush=True)

with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as tcp, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
    tcp.bind((str(bind), 0))
    tcp.listen(1)
    udp.bind((str(bind), 0))
    print(f"READY tcp={tcp.getsockname()[1]} udp={udp.getsockname()[1]} token={TOKEN.hex()}", flush=True)
    # Sequential client protocol: run both workers concurrently to bind both
    # sockets before the client starts, but each processes just one test.
    errors = []
    def checked(fn, sock):
        try:
            fn(sock)
        except Exception as error:
            errors.append(error)
            print(f"ERROR {type(error).__name__}: {error}", flush=True)
    workers = [threading.Thread(target=checked, args=(fn, sock)) for fn, sock in ((tcp_run, tcp), (udp_run, udp))]
    for worker in workers:
        worker.start()
    for worker in workers:
        worker.join()
    if errors:
        raise SystemExit(1)
print("PEER PASS", flush=True)
