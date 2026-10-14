#!/usr/bin/env python3
"""
bench.py - Throughput and latency benchmarks for the custom VPN.

Three modes:

  datapath   Packet-processing capacity of the VPN code itself, with no
             network and no root. It drives the real VPNServer through a fake
             TUN (Linux only, because vpn_server needs fcntl). Answers: "how
             many packets/s can this CPU encrypt, decrypt and forward in Python?"

                 python3 bench.py datapath

  sink       Receiver for the live test. Run it on the Pi (no root needed):

                 python3 bench.py sink

  send       Sender for the live test. Run it on the client. Compare the same
             test with and without the VPN:

                 python bench.py send --target 192.168.137.42   # direct (no VPN): baseline
                 python bench.py send --target 10.8.0.1         # through the VPN tunnel

The live test measures TCP goodput (the bytes the receiving application
actually got, as reported back by the sink) and the TCP connect time
(about one round trip). Adding --udp-rate 20 also sends UDP at a fixed
20 Mbit/s and reports packet loss, which shows the point where the tunnel saturates.
"""

from __future__ import annotations

import argparse
import json
import os
import socket
import statistics
import struct
import sys
import threading
import time

DEFAULT_PORT = 5201
CHUNK = 64 * 1024
UDP_PAYLOAD = 1392          # 1420 tunnel MTU - 20 (IPv4) - 8 (UDP): fits without fragmentation


# =========================================================================== #
# Live test: sink (receiver)
# =========================================================================== #
def _tcp_sink_conn(conn: socket.socket, addr) -> None:
    """Receive until the sender shuts down its side, then report the byte count back."""
    total = 0
    start = time.perf_counter()
    with conn:
        while True:
            data = conn.recv(CHUNK)
            if not data:
                break
            total += len(data)
        elapsed = time.perf_counter() - start
        conn.sendall(struct.pack("!Qd", total, elapsed))
    mbps = total * 8 / elapsed / 1e6 if elapsed else 0
    print(f"[tcp] {addr[0]}: {total / 1e6:.1f} MB in {elapsed:.2f} s = {mbps:.1f} Mbit/s", flush=True)


def _udp_sink(sock: socket.socket) -> None:
    """
    Count sequence-numbered datagrams per test run. An "END" datagram
    returns the stats (received, highest seq, bytes, duration) as JSON.
    """
    runs: dict[tuple, dict] = {}
    while True:
        data, addr = sock.recvfrom(65535)
        if data.startswith(b"END"):
            st = runs.pop(addr, None) or {"received": 0, "max_seq": -1, "bytes": 0,
                                          "first": time.perf_counter(), "last": time.perf_counter()}
            reply = {"received": st["received"], "sent": st["max_seq"] + 1, "bytes": st["bytes"],
                     "duration": st["last"] - st["first"]}
            for _ in range(3):              # the reply itself could be lost; send it a few times
                sock.sendto(json.dumps(reply).encode(), addr)
            lost = reply["sent"] - reply["received"]
            print(f"[udp] {addr[0]}: {reply['received']} pkts, loss {lost} "
                  f"({100 * lost / max(reply['sent'], 1):.2f}%)", flush=True)
            continue
        if len(data) < 8:
            continue
        seq = struct.unpack_from("!Q", data)[0]
        now = time.perf_counter()
        st = runs.setdefault(addr, {"received": 0, "max_seq": -1, "bytes": 0, "first": now, "last": now})
        st["received"] += 1
        st["bytes"] += len(data)
        st["max_seq"] = max(st["max_seq"], seq)
        st["last"] = now


def run_sink(bind: str, port: int) -> int:
    tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    tcp.bind((bind, port))
    tcp.listen(8)
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
    udp.bind((bind, port))
    threading.Thread(target=_udp_sink, args=(udp,), daemon=True).start()
    print(f"bench sink listening on {bind}:{port} (tcp+udp). Ctrl+C to stop.", flush=True)
    try:
        while True:
            conn, addr = tcp.accept()
            threading.Thread(target=_tcp_sink_conn, args=(conn, addr), daemon=True).start()
    except KeyboardInterrupt:
        return 0


# =========================================================================== #
# Live test: send (client)
# =========================================================================== #
def tcp_connect_rtt(target: str, port: int, samples: int = 10) -> list[float]:
    """TCP handshake time (SYN -> SYN/ACK) is about one network round trip."""
    rtts = []
    for _ in range(samples):
        t0 = time.perf_counter()
        with socket.create_connection((target, port), timeout=3) as s:
            rtts.append((time.perf_counter() - t0) * 1000)
            s.shutdown(socket.SHUT_WR)
            s.recv(16)
        time.sleep(0.05)
    return rtts


def run_tcp_send(target: str, port: int, seconds: float) -> dict:
    payload = os.urandom(CHUNK)            # incompressible, like real encrypted/streamed data
    with socket.create_connection((target, port), timeout=5) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 1024 * 1024)
        sent = 0
        start = time.perf_counter()
        while time.perf_counter() - start < seconds:
            s.sendall(payload)
            sent += len(payload)
        s.shutdown(socket.SHUT_WR)         # tell the sink we're done, then wait for its report
        s.settimeout(30)
        reply = b""
        while len(reply) < 16:
            chunk = s.recv(16 - len(reply))
            if not chunk:
                break
            reply += chunk
    received, elapsed = struct.unpack("!Qd", reply)
    return {"bytes": received, "seconds": elapsed, "mbit_s": received * 8 / elapsed / 1e6}


def run_udp_send(target: str, port: int, seconds: float, rate_mbit: float) -> dict:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4 * 1024 * 1024)
    pkt_interval = UDP_PAYLOAD * 8 / (rate_mbit * 1e6)
    body = os.urandom(UDP_PAYLOAD - 8)
    seq = 0
    start = time.perf_counter()
    next_t = start
    while (now := time.perf_counter()) - start < seconds:
        if now < next_t:
            continue                         # busy-wait pacing; sleep() is far too coarse on Windows
        try:
            s.sendto(struct.pack("!Q", seq) + body, (target, port))
        except OSError:
            pass                             # local buffer full counts as loss
        seq += 1
        next_t += pkt_interval
    time.sleep(0.5)                          # let in-flight packets land
    s.settimeout(2)
    for _ in range(5):
        s.sendto(b"END", (target, port))
        try:
            data, _ = s.recvfrom(65535)
            st = json.loads(data)
            break
        except (socket.timeout, ValueError):
            continue
    else:
        raise RuntimeError("no UDP report from sink (is `bench.py sink` running?)")
    s.close()
    st["sent"] = seq
    st["loss_pct"] = 100 * (seq - st["received"]) / max(seq, 1)
    st["mbit_s"] = st["bytes"] * 8 / max(st["duration"], 1e-9) / 1e6
    return st


def run_send(args) -> int:
    print(f"Target {args.target}:{args.port}")
    rtts = tcp_connect_rtt(args.target, args.port)
    print(f"  TCP connect RTT: median {statistics.median(rtts):.2f} ms "
          f"(min {min(rtts):.2f}, max {max(rtts):.2f})")
    results = {"target": args.target, "rtt_ms_median": statistics.median(rtts), "tcp": []}
    for i in range(args.repeat):
        r = run_tcp_send(args.target, args.port, args.seconds)
        results["tcp"].append(r["mbit_s"])
        print(f"  TCP run {i + 1}/{args.repeat}: {r['mbit_s']:.1f} Mbit/s "
              f"({r['bytes'] / 1e6:.1f} MB in {r['seconds']:.1f} s)")
    if args.repeat > 1:
        print(f"  TCP median: {statistics.median(results['tcp']):.1f} Mbit/s")
    if args.proto == "udp" or args.udp_rate:
        rate = args.udp_rate or 20
        u = run_udp_send(args.target, args.port, args.seconds, rate)
        results["udp"] = u
        print(f"  UDP @ {rate} Mbit/s offered: received {u['mbit_s']:.1f} Mbit/s, "
              f"loss {u['loss_pct']:.2f}% ({u['sent'] - u['received']}/{u['sent']})")
    if args.json:
        print(json.dumps(results))
    return 0


# =========================================================================== #
# Datapath microbenchmark (no root, no network)
# =========================================================================== #
def _server_path(vpn_server, PeerRegistry, hs, pkt: bytes, seconds: float, telemetry: str | None):
    """
    Time VPNServer.handle_datagram() on an established v2 session.

    telemetry=None      : data path only.
    telemetry="thread"  : the real TelemetryWorker runs alongside (what the live
                          server does), with a consumer draining the ML queue the
                          way the inference thread will.
    telemetry="process" : the same, but with parsing/entropy in a separate process.

    Returns (data_path_pps, info). "sustained_pps" counts only packets that BOTH
    went through the data path and got a telemetry record, divided by the time
    until telemetry caught up: the honest rate if every packet must be telemetered.
    """
    import ipaddress
    import json
    import queue
    import tempfile
    from pathlib import Path

    tmp = tempfile.TemporaryDirectory()
    server_static, client_static = hs.generate_private_key(), hs.generate_private_key()
    peers_path = Path(tmp.name) / "peers.json"
    peers_path.write_text(json.dumps({"peers": [{
        "name": "bench", "tunnel_ip": "10.8.0.2",
        "public_key": hs.encode_key(hs.public_bytes(client_static))}]}))
    iface = ipaddress.IPv4Interface("10.8.0.1/24")
    # Fake TUN = /dev/null: every write succeeds and still costs one real
    # write() syscall, like writing to tun0.
    null_fd = os.open(os.devnull, os.O_WRONLY)
    srv_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    srv_sock.bind(("127.0.0.1", 0))
    cli_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    cli_sock.bind(("127.0.0.1", 0))
    cli_sock.settimeout(5)

    worker = None
    consumed = {"n": 0}
    stop = threading.Event()
    if telemetry:
        ml_q: queue.Queue = queue.Queue(maxsize=vpn_server.TELEMETRY_QUEUE_SIZE)
        if telemetry == "process":
            worker = vpn_server.ProcessTelemetryWorker(ml_q)
        else:
            worker = vpn_server.TelemetryWorker(ml_q)
        worker.start()

        def consume():                       # stands in for the ML inference thread
            while not stop.is_set():
                try:
                    ml_q.get(timeout=0.2)
                    consumed["n"] += 1
                except queue.Empty:
                    pass

        threading.Thread(target=consume, daemon=True).start()

    server = vpn_server.VPNServer(srv_sock, null_fd, server_static,
                                  PeerRegistry(peers_path, iface.network, "10.8.0.1"), iface,
                                  telemetry=worker)
    addr = cli_sock.getsockname()
    init, st = hs.create_initiation(client_static, hs.public_bytes(server_static))
    server.handle_datagram(init, addr)                       # real handshake...
    remote, send_key, recv_key = hs.consume_response(st, client_static, cli_sock.recv(65535))
    sess = hs.Session(st.sender_index, remote, send_key, recv_key, is_initiator=True)
    server.handle_datagram(sess.seal(b""), addr)             # ...and key confirmation

    wires = [sess.seal(pkt) for _ in range(200_000)]
    n, t0 = 0, time.perf_counter()
    for w in wires:
        server.handle_datagram(w, addr)
        n += 1
        if n % 500 == 0 and time.perf_counter() - t0 > seconds:
            break
    t_data = time.perf_counter() - t0
    delivered = server.peers.get_by_ip("10.8.0.2").rx_packets
    info = {}
    if worker is not None:
        dropped = worker.dropped_raw
        # Wait until every accepted packet has a record (or 60 s).
        deadline = time.perf_counter() + 60
        while consumed["n"] < n - dropped and time.perf_counter() < deadline:
            time.sleep(0.01)
        t_total = time.perf_counter() - t0
        info = {"sustained_pps": consumed["n"] / t_total,
                "dropped_pct": 100 * dropped / max(n, 1)}
        stop.set()
        worker.stop()
    os.close(null_fd)
    for s_ in (srv_sock, cli_sock):
        s_.close()
    tmp.cleanup()
    if delivered != n:
        print(f"  warning: only {delivered}/{n} packets were delivered to the TUN")
    return n / t_data, info


def run_datapath(seconds: float, sizes: list[int], telemetry_modes: tuple[str, ...] = ()) -> int:
    """
    Protocol v2 data path. The server-path test establishes a real session
    through VPNServer.handle_datagram() (INITIATION -> RESPONSE -> key
    confirmation), exactly as on the wire, and then times DATA packets.
    """
    import ipaddress
    import json
    import tempfile
    from pathlib import Path
    import handshake as hs
    try:
        import vpn_server
        from peers import PeerRegistry
    except ImportError:
        print("datapath mode needs Linux (vpn_server imports fcntl). Run it on the Pi.")
        return 1

    k1, k2 = os.urandom(32), os.urandom(32)
    print(f"CPU: {os.cpu_count()} cores | Python {sys.version.split()[0]} | protocol v2")
    print(f"{'size':>6} | {'encrypt (seal)':>18} | {'decrypt+replay':>18} | {'server inbound path':>22}")

    for size in sizes:
        pkt = struct.pack("!BBHHHBBH4s4s", 0x45, 0, size, 0, 0x4000, 64, 17, 0,
                          socket.inet_aton("10.8.0.2"), socket.inet_aton("10.8.0.1"))
        pkt += os.urandom(size - 20)

        # 1. Encryption: Session.seal() (v2 header + crypto_utils record) in a tight loop.
        tx = hs.Session(1, 2, k1, k2, is_initiator=True)
        n, t0 = 0, time.perf_counter()
        while time.perf_counter() - t0 < seconds:
            for _ in range(200):
                tx.seal(pkt)
            n += 200
        enc_pps = n / (time.perf_counter() - t0)

        # 2. Decryption plus the per-session anti-replay check: Session.open().
        # Only the open() calls are timed; sealing the input batches is excluded.
        n, busy = 0, 0.0
        while busy < seconds:
            src = hs.Session(1, 2, k1, k2, is_initiator=True)
            dst = hs.Session(2, 1, k2, k1, is_initiator=False)
            wires = [src.seal(pkt) for _ in range(2000)]
            t_batch = time.perf_counter()
            for w in wires:
                dst.open(w)
            busy += time.perf_counter() - t_batch
            n += len(wires)
        dec_pps = n / busy

        # 3. The real v2 server inbound path (fake TUN = /dev/null), without
        #    and optionally with the real telemetry worker competing for the CPU.
        srv_pps, _ = _server_path(vpn_server, PeerRegistry, hs, pkt, seconds, None)
        tel = {mode: _server_path(vpn_server, PeerRegistry, hs, pkt, seconds, mode)
               for mode in telemetry_modes}

        def fmt(pps):
            return f"{pps:>7,.0f} pps {pps * size * 8 / 1e6:>6.1f} Mb/s"

        print(f"{size:>6} | {fmt(enc_pps)} | {fmt(dec_pps)} | {fmt(srv_pps):>22}")
        for mode, (pps, info) in tel.items():
            print(f"{'':>6} |   + telemetry ({mode}): data path {fmt(pps)} | sustained with "
                  f"telemetry {fmt(info['sustained_pps'])} | telemetry dropped "
                  f"{info['dropped_pct']:.1f}%")
    print("\nThe server inbound path is an upper bound for one direction: it includes a real")
    print("write() syscall per packet but excludes the UDP recvfrom(), which the live test adds.")
    return 0


def main() -> int:
    p = argparse.ArgumentParser(description="VPN benchmarks")
    sub = p.add_subparsers(dest="mode", required=True)
    s = sub.add_parser("sink", help="receiver (run on the Pi)")
    s.add_argument("--bind", default="0.0.0.0")
    s.add_argument("--port", type=int, default=DEFAULT_PORT)
    c = sub.add_parser("send", help="sender (run on the client)")
    c.add_argument("--target", required=True, help="10.8.0.1 = via VPN, 192.168.137.42 = direct")
    c.add_argument("--port", type=int, default=DEFAULT_PORT)
    c.add_argument("--seconds", type=float, default=10)
    c.add_argument("--repeat", type=int, default=3)
    c.add_argument("--proto", choices=["tcp", "udp"], default="tcp")
    c.add_argument("--udp-rate", type=float, default=None, help="also run UDP at this many Mbit/s")
    c.add_argument("--json", action="store_true")
    d = sub.add_parser("datapath", help="CPU capacity of the VPN code (Linux, no root)")
    d.add_argument("--seconds", type=float, default=2)
    d.add_argument("--sizes", type=int, nargs="+", default=[64, 512, 1420])
    d.add_argument("--with-telemetry", nargs="*", choices=["thread", "process"], default=None,
                   help="also measure with the telemetry worker running (default: thread)")
    args = p.parse_args()

    if args.mode == "sink":
        return run_sink(args.bind, args.port)
    if args.mode == "send":
        return run_send(args)
    modes = () if args.with_telemetry is None else tuple(args.with_telemetry or ["thread"])
    return run_datapath(args.seconds, args.sizes, modes)


if __name__ == "__main__":
    sys.exit(main())
