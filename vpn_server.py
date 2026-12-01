#!/usr/bin/env python3
"""
vpn_server.py - Custom Layer-3 VPN server for the Raspberry Pi edge gateway.

Run as root (creating tun0, enabling forwarding and installing NAT rules all
need CAP_NET_ADMIN):

    (umask 077; python3 handshake.py genkey > server.key)     # once
    python3 peers.py add --name alok-laptop --pubkey <client public key> --ip 10.8.0.2
    sudo python3 vpn_server.py

Self-tests (no root needed; uses a fake TUN device):

    python3 vpn_server.py --selftest

Packet flow
-----------

  INBOUND (client -> Internet)

    VPN client ──UDP:5555──> [eth0] ──kernel UDP stack──> socket.recvfrom()      (kernel -> user copy #1)
        │  look up the session by receiver index, decrypt with that session's key
        │  AntiReplayFilter.accept(seq)   (only AFTER authentication)
        │  access control: inner source IP must be THIS peer's own tunnel IP
        ▼
    os.write(tun_fd, ip_packet) ─────────────────────────────────────────────── (user -> kernel copy #2)
        │  kernel treats the packet as if it had arrived on interface tun0
        ▼
    routing decision -> nftables forward chain -> masquerade (SNAT to the uplink IP) -> eth0 or wlan0 -> Internet

  OUTBOUND (Internet -> client)

    reply arrives on eth0 -> conntrack reverses the NAT (dst becomes 10.8.0.x)
        │  route lookup: 10.8.0.0/24 is a connected route on tun0
        ▼
    kernel queues the packet on tun0; the fd becomes readable
    os.read(tun_fd) ─────────────────────────────────────────────────────────── (kernel -> user copy #3)
        │  look up which client owns the destination 10.8.0.x
        │  encrypt with that client's current session key and next counter
        ▼
    socket.sendto(client_endpoint) ──────────────────────────────────────────── (user -> kernel copy #4)

Each forwarded packet crosses the kernel/user boundary twice per direction.
That is the cost of implementing the protocol in user space instead of as a
kernel module like WireGuard. In exchange, every packet is visible to Python,
which is what lets us generate telemetry for the ML pipeline.

Threads
-------
  * main thread      - single non-blocking epoll loop (selectors) over the UDP
                       socket and the TUN fd, plus periodic status.json writes.
  * telemetry thread - parses headers and computes payload entropy off the data
                       path, then pushes telemetry dicts (AGENTS.md contract #2)
                       into a bounded queue.Queue for ML ingestion.
  * ml-flows thread  - drains that queue into per-flow features (ml_flows.py)
                       and sends them once a second to ml_worker.py on
                       127.0.0.1:5599, which runs the model. Never blocks.

Security (protocol v2: see handshake.py for the full design)
------------------------------------------------------------
  * Every client has its own X25519 key pair, listed with its tunnel IP in
    peers.json (peers.py). Unknown keys can't complete a handshake (access
    control), and removing a key from the file revokes it within ~1 s.
  * Each connection runs a 1-RTT handshake (Noise "IK" pattern, implemented
    from scratch) that yields fresh per-session keys: forward secrecy.
    Clients rekey every 2 minutes; keys are never used past 3 minutes.
  * Anti-replay windows are per session, and handshakes carry authenticated
    timestamps, so captured traffic can't be replayed, even across restarts.
  * DoS: mac1 rejects junk cheaply, cookies are required under load,
    and a per-source rate limit applies, all before any expensive X25519 work.
  * Every security decision is written to runtime/security.jsonl (security_log.py).
  * Devices can sign themselves up (handshake.py types 5/6) with a username
    and password from users.json; peers.py's Enroller checks it and adds the
    device to peers.json. The slow part runs on EnrollWorker, off the packet loop.
  * A DNS forwarder on 10.8.0.1:53 lets clients resolve names through the
    tunnel (DNS-leak protection together with the client's kill switch).
"""

from __future__ import annotations

import argparse
import collections
import fcntl
import ipaddress
import json
import logging
import math
import os
import queue
import secrets
import selectors
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path

import crypto_utils as cu
import handshake as hs
import ml_flows
from peers import ENROLL_REPLAYED, Enroller, Peer, PeerRegistry
from security_log import SecurityLog

log = logging.getLogger("vpn_server")

# --------------------------------------------------------------------------- #
# Linux ioctl constants (linux/if_tun.h, linux/sockios.h, linux/if.h)
# --------------------------------------------------------------------------- #
TUNSETIFF = 0x400454CA      # _IOW('T', 202, int): attach this fd to a TUN/TAP interface
IFF_TUN = 0x0001            # Layer-3 device: we read and write raw IP packets (TAP would be Ethernet frames)
IFF_NO_PI = 0x1000          # no 4-byte packet-info prefix, so each read() returns exactly one IP packet
SIOCGIFFLAGS = 0x8913
SIOCSIFFLAGS = 0x8914
SIOCSIFADDR = 0x8916
SIOCSIFNETMASK = 0x891C
SIOCSIFMTU = 0x8922
IFF_UP = 0x0001
IFF_RUNNING = 0x0040
IFNAMSIZ = 16

# Outer overhead: IPv4 (20) + UDP (8) + v2 header: type/index (8) + seq/nonce (20)
# + Poly1305 tag (16) = 72 bytes. Inner MTU 1420 -> 1492-byte outer packets, which
# fit a 1500-byte Ethernet MTU. Must match the client's tunnel MTU (vpn_client.py).
DEFAULT_MTU = 1420

MAX_READ = 65535            # largest possible IP datagram
RX_BATCH = 64               # packets drained per readiness event before yielding to the other fd
TELEMETRY_QUEUE_SIZE = 10_000
STATUS_INTERVAL = 1.0       # seconds between status.json writes

SCRIPT_DIR = Path(__file__).resolve().parent


# =========================================================================== #
# TUN device
# =========================================================================== #
class TunDevice:
    """
    A Linux TUN interface created through /dev/net/tun.

    How the kernel <-> user-space hand-off works:
      * open("/dev/net/tun") gives us a file descriptor attached to the TUN
        driver's character device (major 10, minor 200).
      * ioctl(TUNSETIFF) creates the network interface "tun0" and binds it to
        that fd. From then on:
          - os.write(fd, pkt): the driver injects `pkt` into the network stack
            as if it had been received on tun0 (via netif_rx). Routing, netfilter
            and NAT then process it like any other incoming packet.
          - os.read(fd): returns the next packet the kernel decided to *send*
            out of tun0, i.e. anything routed to 10.8.0.0/24.
      * Each read or write is a system call, so the CPU switches from user mode
        to kernel mode and back, and the packet bytes are copied across.
      * The fd is opened with O_NONBLOCK. An empty queue makes read() raise
        BlockingIOError (EAGAIN) instead of putting the thread to sleep. That
        lets one epoll loop serve both the TUN fd and the UDP socket.
      * The interface is non-persistent. Closing the fd makes the kernel delete
        tun0 together with its address and routes, so teardown is just close().
    """

    def __init__(self, name: str, address: ipaddress.IPv4Interface, mtu: int = DEFAULT_MTU):
        self.requested_name = name
        self.name = name
        self.address = address
        self.mtu = mtu
        self.fd = -1

    def open(self) -> int:
        self.fd = os.open("/dev/net/tun", os.O_RDWR | os.O_NONBLOCK | os.O_CLOEXEC)
        try:
            # struct ifreq { char ifr_name[16]; short ifr_flags; ...padding to 40 bytes }
            ifr = struct.pack("16sH22x", self.requested_name.encode(), IFF_TUN | IFF_NO_PI)
            result = fcntl.ioctl(self.fd, TUNSETIFF, ifr)
            # The kernel writes back the actual name (relevant if "tun%d" was requested).
            self.name = result[:IFNAMSIZ].rstrip(b"\0").decode()
            self._configure()
        except Exception:
            os.close(self.fd)
            self.fd = -1
            raise
        log.info("TUN %s up: %s mtu %d", self.name, self.address.with_prefixlen, self.mtu)
        return self.fd

    @staticmethod
    def _ifreq_sockaddr(name: bytes, ip: str) -> bytes:
        # ifreq with the union holding a struct sockaddr_in:
        #   name[16] | sin_family (u16) | sin_port[2] | sin_addr[4] | padding
        return struct.pack("16sH2s4s16x", name, socket.AF_INET, b"\0\0", socket.inet_aton(ip))

    def _configure(self) -> None:
        """
        Assign the address and netmask, set the MTU and bring the link UP using
        ioctls on an ordinary AF_INET socket. That socket is just a handle into
        the kernel's network-device configuration API; this is what `ip addr`
        and `ifconfig` do internally. Bringing the link up makes the kernel
        install the connected route 10.8.0.0/24 dev tun0 automatically.
        """
        name = self.name.encode()
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            fcntl.ioctl(s, SIOCSIFADDR, self._ifreq_sockaddr(name, str(self.address.ip)))
            fcntl.ioctl(s, SIOCSIFNETMASK, self._ifreq_sockaddr(name, str(self.address.netmask)))
            fcntl.ioctl(s, SIOCSIFMTU, struct.pack("16si20x", name, self.mtu))
            flags_ifr = fcntl.ioctl(s, SIOCGIFFLAGS, struct.pack("16sH22x", name, 0))
            flags = struct.unpack_from("H", flags_ifr, IFNAMSIZ)[0]
            fcntl.ioctl(s, SIOCSIFFLAGS, struct.pack("16sH22x", name, flags | IFF_UP | IFF_RUNNING))

    def close(self) -> None:
        if self.fd >= 0:
            os.close(self.fd)      # the kernel removes tun0 and its routes
            self.fd = -1
            log.info("TUN %s closed", self.name)


# =========================================================================== #
# Forwarding + NAT (nftables preferred, iptables fallback)
# =========================================================================== #
def _which(binary: str) -> str | None:
    """shutil.which that also searches sbin (not always on a non-login PATH)."""
    return shutil.which(binary, path=os.environ.get("PATH", "") + ":/usr/sbin:/sbin")


def detect_wan_interface(default: str = "eth0") -> str:
    """Return the interface carrying the IPv4 default route (eth0 on the Pi)."""
    ip_bin = _which("ip")
    if ip_bin:
        try:
            out = subprocess.run([ip_bin, "-4", "route", "show", "default"],
                                 capture_output=True, text=True, timeout=5).stdout.split()
            if "dev" in out:
                return out[out.index("dev") + 1]
        except (OSError, subprocess.SubprocessError):
            pass
    return default


class Firewall:
    """
    Enables IPv4 forwarding and installs NAT masquerade and forward rules.
    teardown() restores the original state.

    nftables backend (Debian 13 default): everything lives in one private table
    "ip vpn_gateway", so teardown is a single `nft delete table` and never
    touches rules that belong to anyone else.

    iptables backend: rules are inserted with -I and removed with -D.

    Rules (S = tunnel subnet, T = tun0, "!T" = any interface except tun0):
      * forward:     TCP SYN MSS clamping (both rules only ever lower the MSS):
                       - SYNs entering from T are clamped to tunnel MTU - 40. The SYN
                         carries the MSS the *remote* host will use when sending back,
                         and the remote's replies must fit through T. Clamping to
                         eth0's route MTU (1460) would not help here.
                       - all SYNs are clamped to the route MTU of their egress interface.
      * forward:     T -> !T accept                         (clients reach the LAN/Internet)
      * forward:     !T -> T accept if ESTABLISHED,RELATED  (only replies come back)
      * forward:     !T -> T drop                           (no unsolicited inbound into the tunnel)
      * postrouting: from S out !T -> masquerade            (SNAT to the egress interface's address)

    The rules match "anything but the tunnel" rather than one named WAN
    interface, so the gateway keeps working when the uplink changes while the
    server runs (Ethernet unplugged -> Wi-Fi, phone hotspot -> home Wi-Fi).
    The kernel's routing table picks the egress; masquerade uses its address.
    `wan_iface` is only reported in the log and status.json.

    Note: in nftables, an accept in our chain doesn't override a drop in
    another table hooked at forward. That's fine on a stock Pi, which has none.
    """

    NFT_TABLE = "vpn_gateway"
    IP_FORWARD = Path("/proc/sys/net/ipv4/ip_forward")

    def __init__(self, subnet: ipaddress.IPv4Network, tun_name: str, wan_iface: str,
                 tun_mtu: int = DEFAULT_MTU):
        self.subnet = str(subnet)
        self.tun = tun_name
        self.wan = wan_iface
        self.mss = tun_mtu - 40         # 20-byte IPv4 header + 20-byte TCP header
        self.nft = _which("nft")
        self.iptables = _which("iptables")
        self.backend = "nft" if self.nft else "iptables" if self.iptables else None
        self._orig_forward: str | None = None
        self._installed = False

    # -- sysctl ------------------------------------------------------------- #
    def _enable_forwarding(self) -> None:
        # Equivalent to `sysctl -w net.ipv4.ip_forward=1`. Writing /proc
        # directly avoids depending on the sysctl binary.
        self._orig_forward = self.IP_FORWARD.read_text().strip()
        self.IP_FORWARD.write_text("1\n")
        log.info("net.ipv4.ip_forward: %s -> 1", self._orig_forward)

    def _restore_forwarding(self) -> None:
        if self._orig_forward is not None:
            self.IP_FORWARD.write_text(self._orig_forward + "\n")
            log.info("net.ipv4.ip_forward restored to %s", self._orig_forward)
            self._orig_forward = None

    # -- nftables ----------------------------------------------------------- #
    def _nft_ruleset(self) -> str:
        return f"""
table ip {self.NFT_TABLE} {{
    chain forward {{
        type filter hook forward priority filter; policy accept;
        iifname "{self.tun}" tcp flags syn tcp option maxseg size > {self.mss} tcp option maxseg size set {self.mss}
        tcp flags syn tcp option maxseg size set rt mtu
        iifname "{self.tun}" oifname != "{self.tun}" accept
        iifname != "{self.tun}" oifname "{self.tun}" ct state established,related accept
        iifname != "{self.tun}" oifname "{self.tun}" drop
    }}
    chain postrouting {{
        type nat hook postrouting priority srcnat; policy accept;
        ip saddr {self.subnet} oifname != "{self.tun}" masquerade
    }}
}}
"""

    def _nft_delete_table(self) -> None:
        subprocess.run([self.nft, "delete", "table", "ip", self.NFT_TABLE],
                       capture_output=True, check=False)

    # -- iptables ----------------------------------------------------------- #
    def _iptables_rules(self) -> list[tuple[str, str, list[str]]]:
        return [
            ("mangle", "FORWARD", ["-i", self.tun, "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN",
                                   "-m", "tcpmss", "--mss", f"{self.mss + 1}:65535",
                                   "-j", "TCPMSS", "--set-mss", str(self.mss)]),
            ("mangle", "FORWARD", ["-p", "tcp", "--tcp-flags", "SYN,RST", "SYN",
                                   "-j", "TCPMSS", "--clamp-mss-to-pmtu"]),
            ("filter", "FORWARD", ["-i", self.tun, "!", "-o", self.tun, "-j", "ACCEPT"]),
            ("filter", "FORWARD", ["!", "-i", self.tun, "-o", self.tun, "-m", "conntrack",
                                   "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"]),
            ("filter", "FORWARD", ["!", "-i", self.tun, "-o", self.tun, "-j", "DROP"]),
            ("nat", "POSTROUTING", ["-s", self.subnet, "!", "-o", self.tun, "-j", "MASQUERADE"]),
        ]

    # -- public API --------------------------------------------------------- #
    def setup(self) -> None:
        if self.backend is None:
            raise RuntimeError("Neither nft nor iptables found; install nftables")
        self._enable_forwarding()
        if self.backend == "nft":
            self._nft_delete_table()            # remove leftovers from a crashed run
            subprocess.run([self.nft, "-f", "-"], input=self._nft_ruleset(),
                           text=True, check=True, capture_output=True)
        else:
            # Insert in reverse so the final chain order matches the list order.
            for table, chain, spec in reversed(self._iptables_rules()):
                subprocess.run([self.iptables, "-t", table, "-I", chain, *spec],
                               check=True, capture_output=True)
        self._installed = True
        log.info("Firewall (%s): NAT %s out of any uplink (now %s), forwarding %s <-> uplink",
                 self.backend, self.subnet, self.wan, self.tun)

    def teardown(self) -> None:
        if self._installed:
            if self.backend == "nft":
                self._nft_delete_table()
            else:
                for table, chain, spec in self._iptables_rules():
                    subprocess.run([self.iptables, "-t", table, "-D", chain, *spec],
                                   capture_output=True, check=False)
            self._installed = False
            log.info("Firewall rules removed")
        self._restore_forwarding()


# =========================================================================== #
# Telemetry (off the data path)
# =========================================================================== #
try:
    import numpy as _np
except ImportError:                     # numpy is optional; fall back to pure Python
    _np = None
if _np is not None:
    # _LOG2_TABLE[c] = log2(c), with log2(0) defined as 0 (0 * log 0 = 0).
    # 65536 entries covers any byte count in an IP packet.
    _LOG2_TABLE = _np.zeros(65536)
    _LOG2_TABLE[1:] = _np.log2(_np.arange(1, 65536))


def _shannon_entropy_py(data: bytes) -> float:
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in collections.Counter(data).values())


def shannon_entropy(data: bytes) -> float:
    """
    Shannon entropy in bits per byte (0 = constant, 8 = uniformly random/encrypted).

    Computed for every tunnelled packet, so speed matters. On a Pi 3 the
    pure-Python version costs ~1.6 ms per 1400-byte packet, which capped the
    whole VPN at ~400 packets/s in the first live benchmark. numpy's bincount
    does the per-byte counting in C and gives the same value.
    """
    n = len(data)
    if n == 0:
        return 0.0
    if _np is None:
        return _shannon_entropy_py(data)
    # H = -sum(c/n * log2(c/n)) = log2(n) - sum(c * log2(c)) / n.
    # With log2(c) precomputed in a table, this is just bincount + one dot
    # product: ~171 us instead of ~1613 us per 1400-byte packet on a Pi 3.
    counts = _np.bincount(_np.frombuffer(data, dtype=_np.uint8), minlength=256)
    return math.log2(n) - float(counts @ _LOG2_TABLE[counts]) / n


def parse_packet(ts: float, direction: str, pkt: bytes) -> dict | None:
    """
    Build a telemetry record (AGENTS.md contract #2) from a cleartext IPv4 packet.
    Returns None for non-IPv4 or truncated packets.
    """
    if len(pkt) < 20 or pkt[0] >> 4 != 4:
        return None
    ihl = (pkt[0] & 0x0F) * 4
    if ihl < 20 or len(pkt) < ihl:
        return None

    proto = pkt[9]
    sport = dport = tcp_flags = None
    payload_off = ihl

    # Only the first fragment (offset 0) carries the TCP/UDP header.
    frag_offset = struct.unpack_from("!H", pkt, 6)[0] & 0x1FFF
    if frag_offset == 0:
        if proto == 6 and len(pkt) >= ihl + 20:            # TCP
            sport, dport = struct.unpack_from("!HH", pkt, ihl)
            tcp_flags = pkt[ihl + 13]
            payload_off = ihl + (pkt[ihl + 12] >> 4) * 4
        elif proto == 17 and len(pkt) >= ihl + 8:          # UDP
            sport, dport = struct.unpack_from("!HH", pkt, ihl)
            payload_off = ihl + 8

    return {
        "ts": ts,
        "src": socket.inet_ntoa(pkt[12:16]),
        "dst": socket.inet_ntoa(pkt[16:20]),
        "proto": proto,
        "length": len(pkt),
        "sport": sport,
        "dport": dport,
        "tcp_flags": tcp_flags,
        "ttl": pkt[8],
        "entropy": round(shannon_entropy(pkt[payload_off:]), 4),
        "direction": direction,
    }


class TelemetryWorker(threading.Thread):
    """
    Turns raw packets into telemetry records without slowing the data path.

    The data path only calls submit(): an O(1) put_nowait of (ts, direction,
    packet). Header parsing and the per-byte entropy count happen here. Both
    queues are bounded and drop when full. Under overload we lose telemetry
    samples, never tunnel throughput.

    Raw payload bytes are deliberately NOT forwarded to the ML queue. Only their
    entropy is. This keeps memory small on the Pi and avoids retaining users'
    cleartext.
    """

    def __init__(self, out_queue: queue.Queue | None, log_path: Path | None = None,
                 raw_maxsize: int = TELEMETRY_QUEUE_SIZE):
        super().__init__(name="telemetry", daemon=True)
        self.raw: queue.Queue = queue.Queue(maxsize=raw_maxsize)
        self.out = out_queue
        self.log_path = log_path
        # Open the log here, in the caller's thread, so a bad path fails at
        # startup with a visible error. If it were opened inside run(), the
        # exception would kill the thread silently.
        self._log_fh = None
        if log_path is not None:
            log_path.parent.mkdir(parents=True, exist_ok=True)
            self._log_fh = open(log_path, "a", buffering=1)
        self.stop_event = threading.Event()
        self.dropped_raw = 0       # written by the data-path thread only
        self.dropped_out = 0       # written by this thread only
        self.produced = 0

    def submit(self, ts: float, direction: str, packet: bytes) -> None:
        try:
            self.raw.put_nowait((ts, direction, packet))
        except queue.Full:
            self.dropped_raw += 1

    def run(self) -> None:
        fh = self._log_fh
        try:
            while not (self.stop_event.is_set() and self.raw.empty()):
                try:
                    ts, direction, pkt = self.raw.get(timeout=0.5)
                except queue.Empty:
                    continue
                if fh is None and (self.out is None or self.out.full()):
                    # Nobody would receive this record (no log file, and the ML
                    # queue is full or absent), so skip the parsing work.
                    self.dropped_out += 1
                    continue
                record = parse_packet(ts, direction, pkt)
                if record is None:
                    continue
                self.produced += 1
                if self.out is not None:
                    try:
                        self.out.put_nowait(record)
                    except queue.Full:
                        self.dropped_out += 1
                if fh:
                    fh.write(json.dumps(record) + "\n")
        finally:
            if fh:
                fh.close()

    def stop(self, timeout: float = 2.0) -> None:
        self.stop_event.set()
        if self.is_alive():
            self.join(timeout)


def _die_with_parent() -> None:
    """
    Linux: ask the kernel to send us SIGTERM the moment our parent dies
    (prctl PR_SET_PDEATHSIG). Covers SIGKILL / OOM-kill of the server, where the
    parent never gets a chance to send the stop sentinel. No-op elsewhere.
    """
    if not sys.platform.startswith("linux"):
        return
    try:
        import ctypes
        libc = ctypes.CDLL(None, use_errno=True)
        PR_SET_PDEATHSIG = 1
        libc.prctl(PR_SET_PDEATHSIG, int(signal.SIGTERM), 0, 0, 0)
    except (OSError, AttributeError):
        pass                                             # fall back to the polling check below


def _parent_gone(parent_pid: int) -> bool:
    """Portable fallback: has our original parent exited?"""
    if os.name != "posix":
        return False                                     # (the server only runs on Linux)
    if os.getppid() != parent_pid:                       # we were re-parented (to init or a subreaper)
        return True
    try:
        os.kill(parent_pid, 0)                           # signal 0 = existence check, sends nothing
    except ProcessLookupError:
        return True
    except PermissionError:
        pass
    return False


def _telemetry_process_main(in_q, out_q, parent_pid: int | None = None) -> None:
    """Child-process loop: batches of (ts, direction, packet) in, lists of records out."""
    import signal as _signal
    _signal.signal(_signal.SIGINT, _signal.SIG_IGN)      # the parent handles Ctrl+C and stops us
    _die_with_parent()
    if parent_pid is not None and _parent_gone(parent_pid):
        return                                           # parent died before we even started
    while True:
        try:
            batch = in_q.get(timeout=1.0)
        except queue.Empty:
            # Never wait forever: if the server was killed without sending the
            # stop sentinel, exit instead of lingering as an orphan.
            if parent_pid is not None and _parent_gone(parent_pid):
                return
            continue
        if batch is None:
            break
        out_q.put([r for r in (parse_packet(*item) for item in batch) if r is not None])


class ProcessTelemetryWorker:
    """
    Same job and interface as TelemetryWorker, but header parsing and the
    per-byte entropy run in a SEPARATE PROCESS.

    Why: the in-thread worker shares Python's GIL with the VPN loop, so its
    CPU time is taken from the data path. A Pi 3 has 4 cores; a second process
    has its own interpreter and GIL, so the work runs in parallel.

    Cost on the VPN side: submit() appends to a list. Every 64 packets the
    batch is handed to a multiprocessing.Queue (pickled once per batch, not per
    packet). A relay thread moves finished records into the same bounded ML
    queue the in-thread worker uses. Contract #2 (the record format) is identical.

    Never blocks: if the inter-process queue is full, the whole batch is dropped
    and counted in dropped_raw, exactly like the thread worker's raw queue.
    """

    BATCH = 64

    def __init__(self, out_queue: queue.Queue | None, log_path: Path | None = None,
                 raw_maxsize: int = TELEMETRY_QUEUE_SIZE):
        import multiprocessing as mp
        ctx = mp.get_context("spawn")        # clean child: no copied threads or sockets
        self._in = ctx.Queue(maxsize=max(1, raw_maxsize // self.BATCH))
        self._results = ctx.Queue()
        self._proc = ctx.Process(target=_telemetry_process_main,
                                 args=(self._in, self._results, os.getpid()),
                                 name="telemetry-proc", daemon=True)
        self.out = out_queue
        self.log_path = log_path
        self._log_fh = None
        if log_path is not None:
            log_path.parent.mkdir(parents=True, exist_ok=True)
            self._log_fh = open(log_path, "a", buffering=1)
        self._batch: list = []
        self._lock = threading.Lock()
        self._pending = 0                    # packets handed to the child, not yet returned
        self.stop_event = threading.Event()
        self._relay = threading.Thread(target=self._relay_loop, name="telemetry-relay", daemon=True)
        self.dropped_raw = 0
        self.dropped_out = 0
        self.produced = 0

    class _Depth:
        """status.json reads telemetry.raw.qsize(); report packets in flight."""

        def __init__(self, owner):
            self.owner = owner

        def qsize(self) -> int:
            return self.owner._pending + len(self.owner._batch)

    @property
    def raw(self):
        return self._Depth(self)

    def start(self) -> None:
        self._proc.start()
        self._relay.start()

    def is_alive(self) -> bool:
        return self._proc.is_alive()

    def submit(self, ts: float, direction: str, packet: bytes) -> None:
        if self._log_fh is None and (self.out is None or self.out.full()):
            self.dropped_out += 1            # nobody would receive the record: skip the work
            return
        with self._lock:
            self._batch.append((ts, direction, packet))
            if len(self._batch) >= self.BATCH:
                self._flush_locked()

    def _flush_locked(self) -> None:
        batch, self._batch = self._batch, []
        if not batch:
            return
        try:
            self._in.put_nowait(batch)
            self._pending += len(batch)
        except queue.Full:
            self.dropped_raw += len(batch)

    def _relay_loop(self) -> None:
        while not (self.stop_event.is_set() and self._pending == 0):
            try:
                records = self._results.get(timeout=0.1)
            except queue.Empty:
                # Quiet period: push out a partial batch so records aren't delayed.
                with self._lock:
                    self._flush_locked()
                continue
            except (EOFError, OSError):
                break
            self._pending -= len(records) if records else 0
            for rec in records:
                self.produced += 1
                if self.out is not None:
                    try:
                        self.out.put_nowait(rec)
                    except queue.Full:
                        self.dropped_out += 1
                if self._log_fh:
                    self._log_fh.write(json.dumps(rec) + "\n")

    def stop(self, timeout: float = 5.0) -> None:
        with self._lock:
            self._flush_locked()
        try:
            self._in.put(None, timeout=1)
        except queue.Full:
            pass
        self._proc.join(timeout)
        if self._proc.is_alive():
            self._proc.terminate()
        self.stop_event.set()
        self._pending = 0 if not self._proc.is_alive() and self._results.empty() else self._pending
        self._relay.join(timeout)
        if self._log_fh:
            self._log_fh.close()
            self._log_fh = None


# =========================================================================== #
# DNS forwarder (lets clients use 10.8.0.1 as DNS -> no DNS leaks)
# =========================================================================== #
RESOLV_CONF = Path("/etc/resolv.conf")


def system_resolver(default: str = "1.1.1.1", path: Path = RESOLV_CONF) -> str:
    """First nameserver from /etc/resolv.conf (the Pi's own resolver)."""
    try:
        for line in path.read_text().splitlines():
            parts = line.split()
            if len(parts) >= 2 and parts[0] == "nameserver" and ":" not in parts[1]:
                return parts[1]
    except OSError:
        pass
    return default


class DNSForwarder(threading.Thread):
    """
    Minimal UDP DNS relay bound to the tunnel address (10.8.0.1:53).

    The client's kill switch points the OS resolver at 10.8.0.1 and blocks
    port 53 everywhere else. DNS queries therefore travel inside the
    encrypted tunnel and are resolved by the Pi, not by whatever DNS server
    the client's local network hands out. Without this, a "full tunnel" VPN
    still leaks every hostname a user visits to the local network (a DNS leak).

    It binds to the tunnel address and, with `allow` set (always, in main()),
    answers only sources inside the tunnel subnet: Linux accepts packets for
    10.8.0.1 on eth0/wlan0 too, so the bind alone would make it an open
    resolver for the LAN. Transaction IDs are rewritten to random
    values so two clients' queries can't collide, and so upstream replies
    can't be matched by guessing IDs.

    With `follow` set (the default when no --dns-upstream is given), the
    upstream is re-read from that resolv.conf whenever it changes. NetworkManager
    rewrites it when the uplink changes (cable -> Wi-Fi -> hotspot), and the old
    resolver is usually unreachable from the new network.
    """

    TIMEOUT = 5.0
    MAX_PENDING = 1024
    FOLLOW_INTERVAL = 2.0

    def __init__(self, listen_ip: str, upstream: str, port: int = 53, upstream_port: int = 53,
                 follow: Path | None = None, allow: ipaddress.IPv4Network | None = None):
        super().__init__(name="dns", daemon=True)
        self.follow = follow
        self.allow = allow
        self._follow_mtime = self._mtime()
        self._follow_checked = time.monotonic()
        self.listen = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.listen.bind((listen_ip, port))
        self.upstream = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.upstream_addr = (upstream, upstream_port)
        self.pending: dict[int, tuple[tuple[str, int], bytes, float]] = {}
        self.stop_event = threading.Event()
        self.queries = 0
        self.answers = 0
        self.dropped = 0
        self.refused = 0

    def _mtime(self) -> float | None:
        try:
            return self.follow.stat().st_mtime if self.follow else None
        except OSError:
            return None

    def _follow_resolver(self) -> None:
        """Pick up a new upstream after NetworkManager rewrites resolv.conf."""
        now = time.monotonic()
        if self.follow is None or now - self._follow_checked < self.FOLLOW_INTERVAL:
            return
        self._follow_checked = now
        mtime = self._mtime()
        if mtime == self._follow_mtime:
            return
        self._follow_mtime = mtime
        new = (system_resolver(self.upstream_addr[0], self.follow), self.upstream_addr[1])
        if new != self.upstream_addr:
            log.info("DNS forwarder upstream %s -> %s (uplink changed)", self.upstream_addr[0], new[0])
            self.upstream_addr = new
            self.pending.clear()          # answers from the old resolver are no longer accepted

    def _expire(self) -> None:
        now = time.monotonic()
        for qid in [q for q, (_, _, t) in self.pending.items() if now - t > self.TIMEOUT]:
            del self.pending[qid]

    def run(self) -> None:
        sel = selectors.DefaultSelector()
        sel.register(self.listen, selectors.EVENT_READ, "client")
        sel.register(self.upstream, selectors.EVENT_READ, "upstream")
        try:
            while not self.stop_event.is_set():
                for key, _ in sel.select(timeout=0.5):
                    sock = key.fileobj
                    try:
                        data, addr = sock.recvfrom(4096)
                    except OSError:
                        continue
                    if len(data) < 12:
                        continue
                    if key.data == "client":
                        if self.allow is not None and ipaddress.IPv4Address(addr[0]) not in self.allow:
                            self.refused += 1             # not a VPN client: not our resolver
                            continue
                        if len(self.pending) >= self.MAX_PENDING:
                            self.dropped += 1
                            continue
                        new_id = secrets.randbits(16)
                        while new_id in self.pending:
                            new_id = secrets.randbits(16)
                        self.pending[new_id] = (addr, data[:2], time.monotonic())
                        self.upstream.sendto(struct.pack("!H", new_id) + data[2:], self.upstream_addr)
                        self.queries += 1
                    else:
                        if addr != self.upstream_addr:
                            continue                      # only accept answers from our resolver
                        entry = self.pending.pop(struct.unpack_from("!H", data)[0], None)
                        if entry is None:
                            continue
                        client, orig_id, _ = entry
                        self.listen.sendto(orig_id + data[2:], client)
                        self.answers += 1
                self._expire()
                self._follow_resolver()
        finally:
            sel.close()
            self.listen.close()
            self.upstream.close()

    def stop(self) -> None:
        self.stop_event.set()
        if self.is_alive():
            self.join(2)


# =========================================================================== #
# DoS helpers
# =========================================================================== #
class TokenBucket:
    """Classic token bucket: `rate` tokens/s, holding at most `burst`."""

    def __init__(self, rate: float, burst: float):
        self.rate, self.burst = rate, burst
        self.tokens = burst
        self.stamp = time.monotonic()

    def take(self) -> bool:
        now = time.monotonic()
        self.tokens = min(self.burst, self.tokens + (now - self.stamp) * self.rate)
        self.stamp = now
        if self.tokens >= 1:
            self.tokens -= 1
            return True
        return False


# Short reason codes for the security log, by ENROLL RESPONSE status.
ENROLL_REASON = {
    hs.ENROLL_BAD_CREDENTIALS: "bad_credentials", hs.ENROLL_LOCKED_OUT: "locked_out",
    hs.ENROLL_DEVICE_LIMIT: "device_limit", hs.ENROLL_POOL_FULL: "pool_full",
    hs.ENROLL_KEY_REVOKED: "key_revoked", hs.ENROLL_KEY_TAKEN: "key_taken",
    hs.ENROLL_STALE: "stale", hs.ENROLL_ERROR: "error", ENROLL_REPLAYED: "replayed",
}


class EnrollWorker(threading.Thread):
    """
    The slow part of device self-enrollment, off the packet loop: X25519 +
    AEAD (consume_enroll_request) and the scrypt password check (~0.1 s on
    the Pi). The data path never waits for it.

    Results go back to the loop through `results` plus one byte on a
    socketpair the loop watches. The LOOP then reloads peers.json and sends
    the reply, so all peer state is still changed on one thread, and the new
    device is known before its first handshake arrives.
    """

    QUEUE = 8                                   # pending requests; more are dropped (busy)

    def __init__(self, static_key, enroller: Enroller):
        super().__init__(name="enroll", daemon=True)
        self.static = static_key
        self.enroller = enroller
        self._in: queue.Queue = queue.Queue(maxsize=self.QUEUE)
        self.results: queue.Queue = queue.Queue()
        self.wake_r, self.wake_w = socket.socketpair()
        self.wake_r.setblocking(False)
        self.wake_w.setblocking(False)
        self.halt = threading.Event()

    def submit(self, data: bytes, addr: tuple[str, int]) -> bool:
        try:
            self._in.put_nowait((data, addr))
            return True
        except queue.Full:
            return False

    def run(self) -> None:
        while not self.halt.is_set():
            try:
                data, addr = self._in.get(timeout=0.5)
            except queue.Empty:
                continue
            try:
                req = hs.consume_enroll_request(self.static, data)
            except hs.HandshakeError as exc:
                self._done((addr, None, None, None, exc.reason, None))
                continue
            try:
                status, ip, detail = self.enroller.handle(req, addr[0])
            except Exception as exc:                # never kill the worker over one request
                log.exception("Enrollment failed")
                status, ip, detail = hs.ENROLL_ERROR, None, f"{type(exc).__name__}: {exc}"
            # An exact replay gets no answer: a second reply would reuse the
            # reply's AEAD key and nonce (both fixed by the request bytes).
            reply = None if status == ENROLL_REPLAYED else hs.create_enroll_response(req, status, ip)
            self._done((addr, req, status, ip, detail, reply))

    def _done(self, result) -> None:
        self.results.put(result)
        try:
            self.wake_w.send(b"x")
        except OSError:                             # buffer full: the loop is already awake
            pass

    def stop(self, timeout: float = 2.0) -> None:
        self.halt.set()
        self.join(timeout)
        self.wake_r.close()
        self.wake_w.close()


# =========================================================================== #
# VPN server core (protocol v2)
# =========================================================================== #
class VPNServer:
    """
    Event loop and packet processing for protocol v2 (see handshake.py).

    It doesn't care how the UDP socket and TUN fd were created, so the
    self-tests run it with a fake TUN and without root.

    Per-packet decision order for an incoming datagram (cheapest checks first,
    so that junk is discarded before any expensive work):

      HANDSHAKE INITIATION
        1. exact length                         (free)
        2. mac1 keyed with our public key       (~84 us)  -> drops random noise
        3. under load: valid mac2 cookie, else  -> reply with a cookie (no DH)
        4. per-source-IP token bucket           -> rate_limited
        5. X25519 + AEAD (consume_initiation)   (~7 ms)   -> decrypt_failed
        6. public key in peers.json?            -> unknown_peer       (access control)
        7. timestamp newer than last?           -> replayed_initiation
        8. per-peer initiation interval         -> initiation_flood
        -> send RESPONSE; the new session stays *pending* until the client's
           first data packet proves it holds the keys (key confirmation)

      ENROLL REQUEST (device self-enrollment)
        1-4. same length / mac1 / cookie / per-source rate checks as above
        5. queued for EnrollWorker (full queue  -> rate_limited enroll_busy)
        6. X25519 + AEAD, then peers.Enroller: freshness, lockout, password,
           revocation, device limit          -> enroll_rejected <reason>
        -> peers.json reloaded on the loop, then the ENROLL RESPONSE is sent

      DATA
        1. receiver_index -> session            -> unknown_session
        2. session not expired (180 s max)
        3. ChaCha20-Poly1305 tag                -> auth_failed
        4. per-session anti-replay window       -> replay_dropped
        5. inner source IP == this peer's IP    -> spoofed_source     (access control)
        -> write to tun0
    """

    def __init__(self, sock: socket.socket, tun_fd: int, static_key, peers: PeerRegistry,
                 tunnel_iface: ipaddress.IPv4Interface,
                 telemetry: TelemetryWorker | None = None,
                 flows: "ml_flows.FlowExporter | None" = None,
                 status_path: Path | None = None,
                 security_log: SecurityLog | None = None,
                 client_timeout: float = 60.0,
                 under_load_threshold: int = 50,
                 source_rate: float = 5.0, source_burst: float = 10.0,
                 meta: dict | None = None,
                 state_path: Path | None = None,
                 enroller: Enroller | None = None):
        self.sock = sock
        self.sock.setblocking(False)
        self.tun_fd = tun_fd
        os.set_blocking(tun_fd, False)
        self.static = static_key
        self.static_pub = hs.public_bytes(static_key)
        self.cookies = hs.CookieChecker(self.static_pub)
        self.peers = peers
        self.tunnel_iface = tunnel_iface
        self.telemetry = telemetry
        self.flows = flows
        self.status_path = status_path
        self.seclog = security_log or SecurityLog(None)
        self.client_timeout = client_timeout
        self.under_load_threshold = under_load_threshold
        self.source_rate, self.source_burst = source_rate, source_burst
        self.meta = meta or {}
        # Newest accepted handshake timestamp per peer, saved to disk so that a
        # captured INITIATION can't be replayed even right after a server
        # restart (in memory only, a restart would forget it).
        self.state_path = state_path
        self._load_peer_state()

        self.sessions: dict[int, tuple[Peer, hs.Session]] = {}    # our index -> (peer, session)
        self.buckets: dict[str, TokenBucket] = {}
        self._init_window = (time.monotonic(), 0)                 # (window start, initiations seen)
        self.counters: collections.Counter[str] = collections.Counter()
        self.stop_event = threading.Event()
        self.started = time.time()
        self._last_status = (time.monotonic(), 0, 0, 0, 0)
        self._status_lock = threading.Lock()
        # Self-enrollment (None = disabled: requests are dropped and logged)
        self.enroll_worker: EnrollWorker | None = None
        if enroller is not None:
            self.enroll_worker = EnrollWorker(static_key, enroller)
            self.enroll_worker.start()

    # -- helpers ------------------------------------------------------------ #
    @staticmethod
    def _fmt(addr: tuple[str, int]) -> str:
        return f"{addr[0]}:{addr[1]}"

    def _free_index(self) -> int:
        idx = hs.new_index()
        while idx in self.sessions:
            idx = hs.new_index()
        return idx

    def _load_peer_state(self) -> None:
        if self.state_path is None or not self.state_path.exists():
            return
        try:
            saved = json.loads(self.state_path.read_text())["last_timestamp"]
        except (OSError, ValueError, KeyError) as exc:
            log.warning("Ignoring unreadable peer state %s: %s", self.state_path, exc)
            return
        for p in self.peers.all():
            ts = saved.get(hs.encode_key(p.public_key))
            if ts:
                p.last_timestamp = max(p.last_timestamp, bytes.fromhex(ts))

    def _save_peer_state(self) -> None:
        if self.state_path is None:
            return
        data = {"last_timestamp": {hs.encode_key(p.public_key): p.last_timestamp.hex()
                                   for p in self.peers.all() if any(p.last_timestamp)}}
        tmp = self.state_path.with_suffix(".tmp")
        try:
            tmp.write_text(json.dumps(data))
            os.replace(tmp, self.state_path)       # atomic, like status.json
        except OSError as exc:
            log.warning("Could not save peer state: %s", exc)

    def _drop_session(self, sess: hs.Session | None) -> None:
        if sess is not None:
            self.sessions.pop(sess.local_index, None)

    def _under_load(self) -> bool:
        start, n = self._init_window
        now = time.monotonic()
        if now - start >= 1.0:
            start, n = now, 0
        n += 1
        self._init_window = (start, n)
        return n > self.under_load_threshold

    # -- dispatch ----------------------------------------------------------- #
    def handle_datagram(self, data: bytes, addr: tuple[str, int]) -> None:
        if not data:
            self.counters["malformed"] += 1
            return
        kind = data[0]
        if kind == hs.MSG_DATA:
            self._handle_data(data, addr)
        elif kind == hs.MSG_INITIATION:
            self._handle_initiation(data, addr)
        elif kind == hs.MSG_ENROLL_REQUEST:
            self._handle_enroll(data, addr)
        else:
            # Includes v1 (PSK-format) packets and anything the server never
            # expects to receive (responses and cookie replies).
            self.counters["malformed"] += 1
            self.seclog.event("malformed", "unexpected_type", src=self._fmt(addr))

    # -- handshake ---------------------------------------------------------- #
    def _handle_initiation(self, data: bytes, addr: tuple[str, int]) -> None:
        src = self._fmt(addr)
        if len(data) != hs.INITIATION_LEN:
            self.counters["malformed"] += 1
            self.seclog.event("malformed", "bad_initiation_length", src=src)
            return
        if not hs.verify_mac1(self.static_pub, data):
            self.counters["handshake_bad_mac1"] += 1
            self.seclog.event("handshake_rejected", "bad_mac1", src=src)
            return
        if self._under_load() and not self.cookies.verify_mac2(data, addr):
            # Under load we spend no DH on a source until it proves it can
            # receive at its claimed address by echoing this cookie.
            self.sock.sendto(self.cookies.make_reply(data, addr), addr)
            self.counters["cookie_sent"] += 1
            self.seclog.event("cookie_challenge", "under_load", src=src)
            return
        bucket = self.buckets.get(addr[0])
        if bucket is None:
            bucket = self.buckets[addr[0]] = TokenBucket(self.source_rate, self.source_burst)
        if not bucket.take():
            self.counters["handshake_rate_limited"] += 1
            self.seclog.event("rate_limited", "handshake", src=src)
            return

        try:
            res = hs.consume_initiation(self.static, data)
        except hs.HandshakeError as exc:
            self.counters[f"handshake_{exc.reason}"] += 1
            self.seclog.event("handshake_rejected", exc.reason, src=src)
            return

        peer = self.peers.get_by_key(res.peer_public)
        if peer is None:
            self.counters["handshake_unknown_peer"] += 1
            self.seclog.event("handshake_rejected", "unknown_peer", src=src,
                              key=hs.fingerprint(res.peer_public))
            return
        if res.timestamp <= peer.last_timestamp:
            self.counters["handshake_replayed_initiation"] += 1
            self.seclog.event("handshake_rejected", "replayed_initiation", src=src, peer=peer.name)
            return
        now = time.monotonic()
        if now - peer.last_initiation < hs.MIN_INITIATION_INTERVAL:
            self.counters["handshake_initiation_flood"] += 1
            self.seclog.event("handshake_rejected", "initiation_flood", src=src, peer=peer.name)
            return
        peer.last_timestamp = res.timestamp
        peer.last_initiation = now
        self._save_peer_state()

        resp, idx, send_key, recv_key = hs.create_response(res, self.static_pub,
                                                            sender_index=self._free_index())
        sess = hs.Session(local_index=idx, remote_index=res.peer_index,
                          send_key=send_key, recv_key=recv_key, is_initiator=False)
        self._drop_session(peer.pending)          # a newer initiation supersedes an unconfirmed one
        peer.pending = sess
        self.sessions[idx] = (peer, sess)
        try:
            self.sock.sendto(resp, addr)
        except OSError as exc:
            log.debug("sendto %s failed: %s", src, exc)
        self.counters["handshake_responses"] += 1

    # -- device self-enrollment (types 5/6) --------------------------------- #
    def _handle_enroll(self, data: bytes, addr: tuple[str, int]) -> None:
        """The cheap checks, then hand the request to EnrollWorker."""
        src = self._fmt(addr)
        if len(data) != hs.ENROLL_REQUEST_LEN:
            self.counters["malformed"] += 1
            self.seclog.event("malformed", "bad_enroll_length", src=src)
            return
        if not hs.verify_mac1(self.static_pub, data):
            self.counters["enroll_bad_mac1"] += 1
            self.seclog.event("enroll_rejected", "bad_mac1", src=src)
            return
        if self._under_load() and not self.cookies.verify_mac2(data, addr):
            self.sock.sendto(self.cookies.make_reply(data, addr), addr)
            self.counters["cookie_sent"] += 1
            self.seclog.event("cookie_challenge", "under_load", src=src)
            return
        bucket = self.buckets.get(addr[0])
        if bucket is None:
            bucket = self.buckets[addr[0]] = TokenBucket(self.source_rate, self.source_burst)
        if not bucket.take():
            self.counters["enroll_rate_limited"] += 1
            self.seclog.event("rate_limited", "enroll", src=src)
            return
        if self.enroll_worker is None:
            self.counters["enroll_disabled"] += 1
            self.seclog.event("enroll_rejected", "disabled", src=src)
            return
        if not self.enroll_worker.submit(data, addr):
            self.counters["enroll_busy"] += 1
            self.seclog.event("rate_limited", "enroll_busy", src=src)

    def _on_enroll_results(self) -> None:
        """EnrollWorker finished some requests: make new devices known, then answer."""
        w = self.enroll_worker
        try:
            while w.wake_r.recv(256):
                pass
        except OSError:                              # BlockingIOError: drained
            pass
        results = []
        while True:
            try:
                results.append(w.results.get_nowait())
            except queue.Empty:
                break
        if any(r[2] == hs.ENROLL_OK for r in results):
            self._reload_peers(force=True)          # before the device's first handshake
        for addr, req, status, ip, detail, reply in results:
            src = self._fmt(addr)
            if req is None:                          # undecryptable request
                self.counters[f"enroll_{detail}"] += 1
                self.seclog.event("enroll_rejected", detail, src=src)
                continue
            who = {"src": src, "user": req.username, "device": req.device_name,
                   "key": hs.fingerprint(req.device_public)}
            if status == hs.ENROLL_OK:
                self.counters["enrolled"] += 1
                self.seclog.event("peer_enrolled", tunnel_ip=ip, detail=detail, **who)
                log.info("Enrollment: %s", detail)
            else:
                reason = ENROLL_REASON.get(status, "error")
                self.counters[f"enroll_{reason}"] += 1
                self.seclog.event("enroll_rejected", reason, detail=detail, **who)
                log.warning("Enrollment refused: %s", detail)
            if reply is None:
                continue
            try:
                self.sock.sendto(reply, addr)
            except OSError as exc:
                log.debug("sendto %s failed: %s", src, exc)

    # -- inbound data: UDP -> TUN ------------------------------------------- #
    def _handle_data(self, data: bytes, addr: tuple[str, int]) -> None:
        if len(data) < hs.DATA_MIN_LEN:
            self.counters["malformed"] += 1
            self.seclog.event("malformed", "short_data", src=self._fmt(addr))
            return
        entry = self.sessions.get(hs.data_receiver_index(data))
        if entry is None:
            self.counters["unknown_session"] += 1
            self.seclog.event("unknown_session", src=self._fmt(addr))
            return
        peer, sess = entry
        if sess.expired:
            self.counters["expired_session"] += 1
            self.seclog.event("expired_session", src=self._fmt(addr), peer=peer.name)
            return
        try:
            payload = sess.open(data)                 # AEAD first, THEN the replay window
        except cu.MalformedPacketError:
            self.counters["malformed"] += 1
            return
        except cu.DecryptionError:
            self.counters["auth_failed"] += 1
            self.seclog.event("auth_failed", src=self._fmt(addr), peer=peer.name)
            return
        if payload is None:
            self.counters["replay_dropped"] += 1
            self.seclog.event("replay_dropped", src=self._fmt(addr), peer=peer.name)
            return

        if sess is peer.pending:
            # Key confirmation: the client has proven it derived these keys.
            # Promote the session; keep the old one briefly for in-flight packets.
            self._drop_session(peer.previous)
            peer.previous, peer.current, peer.pending = peer.current, sess, None
            peer.handshakes += 1
            peer.last_handshake = time.time()
            self.seclog.event("session_established", peer=peer.name, src=self._fmt(addr),
                              rekey=peer.previous is not None, index=sess.local_index)
            log.info("Session established with %s (%s) at %s", peer.name, peer.tunnel_ip,
                     self._fmt(addr))

        if peer.endpoint != addr:
            # Roaming: authentic + fresh data from a new address -> reply there.
            if peer.endpoint is not None:
                self.seclog.event("peer_roamed", peer=peer.name,
                                  old=self._fmt(peer.endpoint), new=self._fmt(addr))
            peer.endpoint = addr
        now = time.time()
        peer.last_seen = now
        if peer.first_seen is None:
            peer.first_seen = now

        if not payload:                               # keepalive
            self.counters["keepalives"] += 1
            return
        if len(payload) < 20 or payload[0] >> 4 != 4:
            # Authentic but not IPv4 (e.g. IPv6 chatter from a client OS). Logged
            # at warning level: harmless on its own, but a stream of it from one
            # peer is worth seeing.
            self.counters["inner_not_ipv4"] += 1
            self.seclog.event("malformed", "inner_not_ipv4", peer=peer.name)
            return
        # Access control: each peer may only use its own tunnel address.
        if socket.inet_ntoa(payload[12:16]) != peer.tunnel_ip:
            self.counters["spoofed_source"] += 1
            self.seclog.event("spoofed_source", peer=peer.name,
                              claimed=socket.inet_ntoa(payload[12:16]))
            return
        try:
            os.write(self.tun_fd, payload)
        except BlockingIOError:
            self.counters["tun_write_dropped"] += 1
            return
        except OSError as exc:
            self.counters["tun_write_error"] += 1
            log.debug("tun write failed: %s", exc)
            return
        peer.rx_packets += 1
        peer.rx_bytes += len(payload)
        if self.telemetry:
            self.telemetry.submit(now, "in", payload)

    # -- outbound: TUN -> UDP ----------------------------------------------- #
    def handle_tun_packet(self, pkt: bytes) -> None:
        if len(pkt) < 20 or pkt[0] >> 4 != 4:
            self.counters["tun_not_ipv4"] += 1
            return
        peer = self.peers.get_by_ip(socket.inet_ntoa(pkt[16:20]))
        if peer is None:
            self.counters["no_route_to_client"] += 1
            return
        sess = peer.current
        if sess is None or sess.expired or peer.endpoint is None:
            self.counters["no_session"] += 1
            return
        try:
            self.sock.sendto(sess.seal(pkt), peer.endpoint)
        except BlockingIOError:
            self.counters["udp_send_dropped"] += 1
            return
        except OSError as exc:
            self.counters["udp_send_error"] += 1
            log.debug("sendto %s failed: %s", peer.endpoint, exc)
            return
        peer.tx_packets += 1
        peer.tx_bytes += len(pkt)
        if self.telemetry:
            self.telemetry.submit(time.time(), "out", pkt)

    # -- periodic maintenance ----------------------------------------------- #
    def _reload_peers(self, force: bool = False) -> None:
        """Apply peers.json changes: drop revoked peers' sessions, log additions."""
        try:
            changed = self.peers.reload() if force else self.peers.reload_if_changed()
        except (OSError, ValueError) as exc:
            log.error("peers file invalid, keeping previous list: %s", exc)
            changed = None
        if changed:
            added, removed = changed
            for p in removed:
                for s in p.sessions():
                    self._drop_session(s)
                self.seclog.event("peer_revoked", peer=p.name, key=p.fingerprint)
                log.warning("Peer %s revoked: sessions dropped", p.name)
            for p in added:
                self.seclog.event("peer_added", peer=p.name, key=p.fingerprint, tunnel_ip=p.tunnel_ip)

    def maintenance(self) -> None:
        """Runs about once per second: revocation, session expiry, housekeeping."""
        self._reload_peers()
        for idx, (peer, sess) in list(self.sessions.items()):
            if sess.expired:
                del self.sessions[idx]
                for slot in ("current", "previous", "pending"):
                    if getattr(peer, slot) is sess:
                        setattr(peer, slot, None)
                self.seclog.event("session_expired", peer=peer.name, index=idx)

        now = time.monotonic()
        for ip in [ip for ip, b in self.buckets.items() if now - b.stamp > 60]:
            del self.buckets[ip]
        self.seclog.flush_suppressed()

    # -- readiness callbacks + loop ----------------------------------------- #
    def _on_udp_readable(self) -> None:
        for _ in range(RX_BATCH):
            try:
                data, addr = self.sock.recvfrom(MAX_READ)
            except BlockingIOError:
                return
            except OSError as exc:
                self.counters["udp_recv_error"] += 1
                log.debug("recvfrom failed: %s", exc)
                continue
            self.handle_datagram(data, addr)

    def _on_tun_readable(self) -> None:
        for _ in range(RX_BATCH):
            try:
                pkt = os.read(self.tun_fd, MAX_READ)
            except BlockingIOError:
                return
            self.handle_tun_packet(pkt)

    def run(self) -> None:
        """Single-threaded epoll loop (see v1 notes: no CPU while idle, never blocks on one fd)."""
        sel = selectors.DefaultSelector()
        sel.register(self.sock, selectors.EVENT_READ, self._on_udp_readable)
        sel.register(self.tun_fd, selectors.EVENT_READ, self._on_tun_readable)
        if self.enroll_worker is not None:
            sel.register(self.enroll_worker.wake_r, selectors.EVENT_READ, self._on_enroll_results)
        next_tick = time.monotonic()
        try:
            while not self.stop_event.is_set():
                for key, _ in sel.select(timeout=0.5):
                    key.data()
                if time.monotonic() >= next_tick:
                    self.maintenance()
                    self.write_status()
                    next_tick = time.monotonic() + STATUS_INTERVAL
        finally:
            sel.close()

    def stop(self) -> None:
        self.stop_event.set()
        if self.enroll_worker is not None:
            self.enroll_worker.halt.set()

    # -- status for the dashboard ------------------------------------------- #
    def status(self, up: bool = True) -> dict:
        now = time.time()
        mono = time.monotonic()
        peers = self.peers.all()
        rx_p = sum(p.rx_packets for p in peers)
        rx_b = sum(p.rx_bytes for p in peers)
        tx_p = sum(p.tx_packets for p in peers)
        tx_b = sum(p.tx_bytes for p in peers)
        t0, rp0, rb0, tp0, tb0 = self._last_status
        dt = max(mono - t0, 1e-6)
        self._last_status = (mono, rx_p, rx_b, tx_p, tx_b)

        tel = {}
        if self.telemetry:
            tel = {
                "records_produced": self.telemetry.produced,
                "raw_queue_depth": self.telemetry.raw.qsize(),
                "raw_dropped": self.telemetry.dropped_raw,
                "ml_queue_depth": self.telemetry.out.qsize() if self.telemetry.out else 0,
                "ml_queue_dropped": self.telemetry.dropped_out,
            }
            if self.flows is not None:
                tel.update(self.flows.stats())

        def session_info(s: hs.Session | None) -> dict | None:
            if s is None:
                return None
            return {"age_s": round(s.age, 1), "rx_packets": s.rx_packets, "tx_packets": s.tx_packets,
                    "replay": s.replay.stats()}

        return {
            "timestamp": now,
            "uptime_s": round(now - self.started, 1),
            "protocol": "v2-handshake",
            "tunnel": {"up": up, "server_public_key": hs.encode_key(self.static_pub), **self.meta},
            "throughput": {
                "rx_pps": round((rx_p - rp0) / dt, 1),
                "tx_pps": round((tx_p - tp0) / dt, 1),
                "rx_kBps": round((rx_b - rb0) / dt / 1024, 2),
                "tx_kBps": round((tx_b - tb0) / dt / 1024, 2),
            },
            "totals": {"rx_packets": rx_p, "rx_bytes": rx_b, "tx_packets": tx_p, "tx_bytes": tx_b},
            "drops": dict(self.counters),
            "security": {"event_counts": dict(self.seclog.counts),
                         "recent": list(self.seclog.recent)[-10:]},
            "telemetry": tel,
            "clients": [
                {
                    "name": p.name,
                    "user": p.user,
                    "device": p.device,
                    "tunnel_ip": p.tunnel_ip,
                    "key": p.fingerprint,
                    "endpoint": self._fmt(p.endpoint) if p.endpoint else None,
                    "active": bool(p.last_seen and now - p.last_seen < self.client_timeout
                                   and p.current is not None),
                    "first_seen": p.first_seen,
                    "last_seen": p.last_seen,
                    "handshakes": p.handshakes,
                    "last_handshake": p.last_handshake,
                    "session": session_info(p.current),
                    "rx_packets": p.rx_packets, "rx_bytes": p.rx_bytes,
                    "tx_packets": p.tx_packets, "tx_bytes": p.tx_bytes,
                }
                for p in peers
            ],
        }

    def write_status(self, up: bool = True) -> None:
        if self.status_path is None:
            return
        with self._status_lock:
            data = self.status(up)
            tmp = self.status_path.with_suffix(".tmp")
            try:
                tmp.write_text(json.dumps(data, indent=2))
                os.replace(tmp, self.status_path)     # atomic: the dashboard never sees half a file
            except OSError as exc:
                log.warning("Could not write %s: %s", self.status_path, exc)


# =========================================================================== #
# Entry point
# =========================================================================== #
def _check_key_file_permissions(path: Path) -> None:
    mode = path.stat().st_mode
    if mode & (stat.S_IRWXG | stat.S_IRWXO):
        log.warning("Key file %s is readable by group/others; run: chmod 600 %s", path, path)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Custom Layer-3 VPN server (protocol v2)")
    p.add_argument("--listen", default="0.0.0.0", help="UDP bind address")
    p.add_argument("--port", type=int, default=5555, help="UDP port")
    p.add_argument("--tun", default="tun0", help="TUN interface name")
    p.add_argument("--tun-ip", default="10.8.0.1/24", help="server tunnel address/prefix")
    p.add_argument("--mtu", type=int, default=DEFAULT_MTU)
    p.add_argument("--server-key", type=Path, default=SCRIPT_DIR / "server.key",
                   help="server X25519 private key (create: python3 handshake.py genkey > server.key)")
    p.add_argument("--peers", type=Path, default=SCRIPT_DIR / "peers.json",
                   help="authorised clients (manage with peers.py)")
    p.add_argument("--users", type=Path, default=SCRIPT_DIR / "users.json",
                   help="accounts for device self-enrollment (manage with: peers.py user add NAME)")
    p.add_argument("--no-enroll", action="store_true",
                   help="refuse device self-enrollment (only peers added with peers.py can connect)")
    p.add_argument("--wan", default=None, help="WAN interface for NAT (default: auto-detect)")
    p.add_argument("--no-firewall", action="store_true",
                   help="don't touch ip_forward or NAT rules")
    p.add_argument("--no-dns", action="store_true", help="don't run the DNS forwarder on the tunnel IP")
    p.add_argument("--dns-upstream", default=None, help="resolver to forward to (default: from /etc/resolv.conf)")
    p.add_argument("--status-file", type=Path, default=SCRIPT_DIR / "runtime" / "status.json")
    p.add_argument("--security-log", type=Path, default=SCRIPT_DIR / "runtime" / "security.jsonl")
    p.add_argument("--telemetry-log", type=Path, default=None,
                   help="also append telemetry records as JSON lines (training data capture)")
    p.add_argument("--client-timeout", type=float, default=60.0,
                   help="seconds without traffic before a client is shown as inactive")
    p.add_argument("--telemetry-mode", choices=["thread", "process"], default="process",
                   help="run packet parsing/entropy in a separate process (default; measured "
                        "+41%% sustained throughput at 1420 B on a Pi 3) or in a thread (fallback)")
    p.add_argument("--ml-port", type=int, default=ml_flows.DEFAULT_PORT,
                   help="send flow features to ml_worker.py on 127.0.0.1:PORT (0 = off)")
    p.add_argument("-v", "--verbose", action="store_true")
    p.add_argument("--selftest", action="store_true", help="run unit tests and exit")
    return p.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(asctime)s %(levelname)-7s %(message)s")

    if os.geteuid() != 0:
        log.error("Root is required for tun0, ip_forward and NAT. Run: sudo python3 %s ...",
                  sys.argv[0])
        return 1
    if not args.server_key.exists():
        log.error("No server key at %s. Create one (and keep it private):\n"
                  "  (umask 077; python3 handshake.py genkey > %s)", args.server_key, args.server_key)
        return 1
    _check_key_file_permissions(args.server_key)
    static = hs.load_private_key(args.server_key)
    tunnel_iface = ipaddress.IPv4Interface(args.tun_ip)
    try:
        peers = PeerRegistry(args.peers, tunnel_iface.network, str(tunnel_iface.ip))
    except (OSError, ValueError, KeyError) as exc:
        log.error("Cannot load peers file %s: %s\n  Add a client with: python3 peers.py add "
                  "--name NAME --pubkey KEY --ip 10.8.0.2", args.peers, exc)
        return 1
    log.info("Server public key: %s  (give this to clients)", hs.encode_key(hs.public_bytes(static)))
    log.info("%d authorised peer(s): %s", len(peers.all()),
             ", ".join(f"{p.name}={p.tunnel_ip}" for p in peers.all()) or "none")

    tun = TunDevice(args.tun, tunnel_iface, args.mtu)
    firewall: Firewall | None = None
    sock: socket.socket | None = None
    telemetry: TelemetryWorker | None = None
    dns: DNSForwarder | None = None
    flows: ml_flows.FlowExporter | None = None
    server: VPNServer | None = None
    seclog = SecurityLog(args.security_log)

    # Teardown runs in `finally`: on SIGINT/SIGTERM, on startup errors and on normal exit.
    try:
        tun.open()

        if not args.no_firewall:
            wan = args.wan or detect_wan_interface()
            firewall = Firewall(tunnel_iface.network, tun.name, wan, args.mtu)
            firewall.setup()

        if not args.no_dns:
            upstream = args.dns_upstream or system_resolver()
            dns = DNSForwarder(str(tunnel_iface.ip), upstream,
                               follow=None if args.dns_upstream else RESOLV_CONF,
                               allow=tunnel_iface.network)
            dns.start()
            log.info("DNS forwarder on %s:53 -> %s", tunnel_iface.ip, upstream)

        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4 * 1024 * 1024)
        sock.bind((args.listen, args.port))
        log.info("Listening on udp://%s:%d", args.listen, args.port)

        args.status_file.parent.mkdir(parents=True, exist_ok=True)
        # ML ingestion: FlowExporter drains this queue, builds UNSW-style flow
        # features (ml_flows.py) and sends them to ml_worker.py over local UDP.
        telemetry_queue: queue.Queue = queue.Queue(maxsize=TELEMETRY_QUEUE_SIZE)
        worker_cls = ProcessTelemetryWorker if args.telemetry_mode == "process" else TelemetryWorker
        telemetry = worker_cls(telemetry_queue, args.telemetry_log)
        telemetry.start()
        log.info("Telemetry worker: %s", args.telemetry_mode)
        if args.telemetry_log:
            log.info("Telemetry log: %s", args.telemetry_log)
        if args.ml_port:
            flows = ml_flows.FlowExporter(telemetry_queue, port=args.ml_port)
            flows.start()
            log.info("ML flow export: udp://127.0.0.1:%d (ml_worker.py)", args.ml_port)

        server = VPNServer(
            sock, tun.fd, static, peers, tunnel_iface,
            telemetry=telemetry, flows=flows, status_path=args.status_file, security_log=seclog,
            state_path=args.status_file.parent / "peer_state.json",
            client_timeout=args.client_timeout,
            enroller=None if args.no_enroll else Enroller(args.peers, args.users),
            meta={"interface": tun.name, "address": tunnel_iface.with_prefixlen,
                  "listen": f"{args.listen}:{args.port}", "mtu": args.mtu,
                  "firewall": firewall.backend if firewall else None,
                  "dns_forwarder": dns is not None},
        )
        seclog.event("server_started", peers=len(peers.all()))
        if args.no_enroll:
            log.info("Device self-enrollment: off (--no-enroll)")
        else:
            try:
                n_users = len(json.loads(hs.read_text_file(args.users))["users"]) if args.users.exists() else 0
            except (OSError, ValueError, KeyError):
                n_users = "?"
            log.info("Device self-enrollment: on, %s user(s) in %s%s", n_users, args.users,
                     "" if n_users else "  (add one: python3 peers.py user add NAME)")

        def _on_signal(signum, _frame):
            log.info("Received %s, shutting down", signal.Signals(signum).name)
            server.stop()

        signal.signal(signal.SIGINT, _on_signal)
        signal.signal(signal.SIGTERM, _on_signal)

        server.run()
    except Exception:
        log.exception("Fatal error")
        return 1
    finally:
        if server is not None:
            server.write_status(up=False)
            if server.enroll_worker is not None:
                server.enroll_worker.stop()
        seclog.event("server_stopped")
        seclog.close()
        if dns is not None:
            dns.stop()
        if flows is not None:
            flows.stop()
        if telemetry is not None:
            telemetry.stop()
        if sock is not None:
            sock.close()
        if firewall is not None:
            firewall.teardown()
        tun.close()
        log.info("Shutdown complete")
    return 0


# =========================================================================== #
# Self-tests:  python3 vpn_server.py --selftest   (no root required)
# =========================================================================== #
def _make_ipv4(src: str, dst: str, proto: int, l4: bytes) -> bytes:
    """Build a minimal IPv4 packet (checksum left at 0; fine for a fake TUN)."""
    total = 20 + len(l4)
    hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total, 0, 0x4000, 64, proto, 0,
                      socket.inet_aton(src), socket.inet_aton(dst))
    return hdr + l4


class _TestClient:
    """Minimal protocol-v2 client used by the self-tests (and attack_tests.py)."""

    def __init__(self, server_addr, server_pub: bytes, static=None):
        self.server_addr = server_addr
        self.server_pub = server_pub
        self.static = static or hs.generate_private_key()
        self.pub = hs.public_bytes(self.static)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.settimeout(5)            # generous: a busy Pi can stall a test thread for a while
        self.sock.bind(("127.0.0.1", 0))
        self.session: hs.Session | None = None
        self.cookie: bytes | None = None
        self.last_init: bytes | None = None

    def initiate(self) -> bytes:
        msg, self.state = hs.create_initiation(self.static, self.server_pub, cookie=self.cookie)
        self.last_init = msg
        self.sock.sendto(msg, self.server_addr)
        return msg

    def handshake(self, confirm: bool = True) -> hs.Session:
        self.initiate()
        reply = self.sock.recv(MAX_READ)
        if reply[0] == hs.MSG_COOKIE_REPLY:
            _, self.cookie = hs.open_cookie_reply(self.server_pub, reply, self.state.mac1)
            self.initiate()
            reply = self.sock.recv(MAX_READ)
        remote, send_key, recv_key = hs.consume_response(self.state, self.static, reply)
        self.session = hs.Session(self.state.sender_index, remote, send_key, recv_key, is_initiator=True)
        if confirm:
            self.send(b"")                  # keepalive = key confirmation
        return self.session

    def send(self, payload: bytes) -> bytes:
        wire = self.session.seal(payload)
        self.sock.sendto(wire, self.server_addr)
        return wire

    def recv(self) -> bytes | None:
        return self.session.open(self.sock.recv(MAX_READ))

    def enroll(self, user: str, password: str, device: str = "test-device") -> hs.EnrollResult:
        """Self-enrollment (types 5/6), answering a cookie challenge if the server sends one."""
        msg, pending = hs.create_enroll_request(self.static, self.server_pub, user, password, device,
                                                cookie=self.cookie)
        self.sock.sendto(msg, self.server_addr)
        reply = self.sock.recv(MAX_READ)
        if reply[0] == hs.MSG_COOKIE_REPLY:
            _, self.cookie = hs.open_cookie_reply(self.server_pub, reply, pending.mac1)
            return self.enroll(user, password, device)
        return hs.consume_enroll_response(pending, reply)

    def close(self):
        self.sock.close()


def _run_selftests() -> int:
    import tempfile
    import unittest

    class TestParsing(unittest.TestCase):
        def test_entropy_numpy_matches_pure_python(self):
            import random
            rng = random.Random(1234)
            samples = [b"", b"\x00", b"\xff" * 1500, bytes(range(256)) * 5, os.urandom(1),
                       os.urandom(64), os.urandom(1380)]
            samples += [bytes(rng.choice(b"abcd") for _ in range(rng.randint(1, 1500))) for _ in range(50)]
            samples += [os.urandom(rng.randint(1, 1500)) for _ in range(50)]
            for data in samples:
                ref = _shannon_entropy_py(data) if data else 0.0
                self.assertAlmostEqual(shannon_entropy(data), ref, places=9, msg=f"len {len(data)}")
            if _np is None:
                self.skipTest("numpy not installed: only the pure-Python path exists here")

        def test_telemetry_submit_never_blocks_and_counts_drops(self):
            tw = TelemetryWorker(None, raw_maxsize=3)           # thread NOT started: nothing drains
            t0 = time.perf_counter()
            for _ in range(10):
                tw.submit(1.0, "in", _make_ipv4("10.8.0.2", "1.1.1.1", 1, bytes(8)))
            self.assertLess(time.perf_counter() - t0, 0.5)       # never waited on the full queue
            self.assertEqual(tw.raw.qsize(), 3)
            self.assertEqual(tw.dropped_raw, 7)

        def test_telemetry_skips_parsing_when_nobody_listens(self):
            out = queue.Queue(maxsize=1)
            out.put("occupied")                                 # ML queue already full, no log file
            tw = TelemetryWorker(out)
            calls = {"n": 0}
            real = globals()["parse_packet"]

            def counting_parse(*a):
                calls["n"] += 1
                return real(*a)

            globals()["parse_packet"] = counting_parse
            try:
                tw.start()
                for _ in range(5):
                    tw.submit(1.0, "in", _make_ipv4("10.8.0.2", "1.1.1.1", 1, bytes(8)))
                tw.stop()
            finally:
                globals()["parse_packet"] = real
            self.assertEqual(calls["n"], 0)                     # parsing skipped entirely
            self.assertEqual(tw.dropped_out, 5)

        def test_process_worker_matches_thread_worker(self):
            pkts = [_make_ipv4("10.8.0.2", "1.1.1.1", 17, struct.pack("!HHHH", 5000 + i, 53, 8 + i, 0)
                               + os.urandom(i)) for i in range(150)]          # > 2 batches of 64
            pkts.append(b"\x60" + bytes(39))                                    # IPv6: no record
            out: queue.Queue = queue.Queue()
            pw = ProcessTelemetryWorker(out)
            pw.start()
            try:
                for i, pkt in enumerate(pkts):
                    pw.submit(float(i), "in", pkt)
                got = [out.get(timeout=10) for _ in range(150)]
            finally:
                pw.stop()
            self.assertFalse(pw.is_alive())
            expected = [parse_packet(float(i), "in", pkt) for i, pkt in enumerate(pkts[:150])]
            self.assertEqual(got, expected)                                     # contract #2, identical
            self.assertEqual(pw.produced, 150)

        def test_process_worker_never_blocks_when_child_is_slow(self):
            pw = ProcessTelemetryWorker(queue.Queue(), raw_maxsize=64)          # room for 1 batch
            # Child NOT started: nothing drains the inter-process queue.
            t0 = time.perf_counter()
            for _ in range(64 * 5):
                pw.submit(1.0, "in", _make_ipv4("10.8.0.2", "1.1.1.1", 1, bytes(8)))
            self.assertLess(time.perf_counter() - t0, 1.0)
            self.assertEqual(pw.dropped_raw, 64 * 4)                            # 1 batch queued, 4 dropped

        def test_telemetry_child_exits_when_parent_is_killed(self):
            # Realistic: a parent that started the worker is SIGKILLed (as an
            # OOM kill would), so it never sends the stop sentinel.
            import subprocess
            script = """
import os, queue, sys, time
sys.path.insert(0, os.getcwd())
import vpn_server
w = vpn_server.ProcessTelemetryWorker(queue.Queue())
w.start()
print(w._proc.pid, flush=True)
time.sleep(60)
"""
            parent = subprocess.Popen([sys.executable, "-c", script], cwd=str(SCRIPT_DIR),
                                      stdout=subprocess.PIPE, text=True)
            try:
                child_pid = int(parent.stdout.readline())
                time.sleep(0.5)
                parent.kill()                                         # SIGKILL: no cleanup runs
                parent.wait(5)

                def child_alive():
                    try:
                        status = Path(f"/proc/{child_pid}/status").read_text()
                    except OSError:
                        return False
                    return "\nState:\tZ" not in status and "State:\tZ" not in status

                deadline = time.time() + 5
                while child_alive() and time.time() < deadline:
                    time.sleep(0.1)
                self.assertFalse(child_alive(), "telemetry child outlived its killed parent")
            finally:
                if parent.poll() is None:
                    parent.kill()

        def test_telemetry_child_polling_fallback(self):
            # The portable check on its own: give the child a parent PID that has
            # already exited; it must notice and return promptly.
            import multiprocessing as mp
            import subprocess
            dead = subprocess.Popen([sys.executable, "-c", "pass"])
            dead.wait()
            ctx = mp.get_context("spawn")
            q_in, q_out = ctx.Queue(), ctx.Queue()
            p = ctx.Process(target=_telemetry_process_main, args=(q_in, q_out, dead.pid), daemon=True)
            t0 = time.time()
            p.start()
            p.join(10)
            self.assertFalse(p.is_alive())
            self.assertLess(time.time() - t0, 10)

        def test_entropy_bounds(self):
            self.assertEqual(shannon_entropy(b""), 0.0)
            self.assertEqual(shannon_entropy(b"\x00" * 100), 0.0)
            self.assertAlmostEqual(shannon_entropy(bytes(range(256))), 8.0)

        def test_tcp_record(self):
            tcp = struct.pack("!HHIIBBHHH", 40000, 443, 1, 0, 5 << 4, 0x02, 65535, 0, 0)
            rec = parse_packet(1.0, "in", _make_ipv4("10.8.0.2", "1.1.1.1", 6, tcp + b"AAAA"))
            self.assertEqual((rec["proto"], rec["sport"], rec["dport"], rec["tcp_flags"]),
                             (6, 40000, 443, 0x02))
            self.assertEqual(rec["entropy"], 0.0)        # payload "AAAA"
            self.assertEqual(rec["length"], 20 + 20 + 4)
            self.assertEqual(set(rec), {"ts", "src", "dst", "proto", "length", "sport",
                                        "dport", "tcp_flags", "ttl", "entropy", "direction"})

        def test_udp_and_icmp_records(self):
            udp = struct.pack("!HHHH", 5353, 53, 12, 0) + b"abcd"
            rec = parse_packet(1.0, "out", _make_ipv4("8.8.8.8", "10.8.0.2", 17, udp))
            self.assertEqual((rec["sport"], rec["dport"], rec["tcp_flags"]), (5353, 53, None))
            self.assertAlmostEqual(rec["entropy"], 2.0)
            rec = parse_packet(1.0, "in", _make_ipv4("10.8.0.2", "8.8.8.8", 1, b"\x08\x00" + bytes(6)))
            self.assertEqual((rec["proto"], rec["sport"], rec["dport"]), (1, None, None))

        def test_telemetry_log_creates_missing_dir(self):
            # Regression: the log used to be opened inside the thread, so a
            # missing runtime/ directory killed telemetry silently.
            with tempfile.TemporaryDirectory() as d:
                path = Path(d) / "runtime" / "nested" / "telemetry.jsonl"
                tw = TelemetryWorker(None, path)
                tw.start()
                tw.submit(1.0, "in", _make_ipv4("10.8.0.2", "1.1.1.1", 1, bytes(8)))
                tw.stop()
                self.assertFalse(tw.is_alive())
                rec = json.loads(path.read_text().splitlines()[0])
                self.assertEqual((rec["src"], rec["proto"]), ("10.8.0.2", 1))

        def test_rejects_non_ipv4(self):
            self.assertIsNone(parse_packet(1.0, "in", b"\x60" + bytes(39)))   # IPv6
            self.assertIsNone(parse_packet(1.0, "in", b"\x45" + bytes(5)))    # truncated

    class _ServerHarness(unittest.TestCase):
        """The real VPNServer event loop with a datagram socketpair as a fake TUN."""

        under_load_threshold = 50
        source_burst = 10.0
        enroll_enabled = True

        def setUp(self):
            self.tmp = tempfile.TemporaryDirectory()
            tmp = Path(self.tmp.name)
            self.static = hs.generate_private_key()
            self.spub = hs.public_bytes(self.static)
            self.alice_key, self.bob_key = hs.generate_private_key(), hs.generate_private_key()
            self.peers_path = tmp / "peers.json"
            self.write_peers([("alice", self.alice_key, "10.8.0.2"), ("bob", self.bob_key, "10.8.0.3")])
            self.tun_kernel, self.tun_user = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
            self.tun_kernel.settimeout(2)
            self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self.udp.bind(("127.0.0.1", 0))
            self.ml_q: queue.Queue = queue.Queue()
            self.tel = TelemetryWorker(self.ml_q)
            self.tel.start()
            self.seclog = SecurityLog(tmp / "security.jsonl", burst=1000)
            self.users_path = tmp / "users.json"
            from peers import hash_password, save_users
            save_users(self.users_path, {"users": [{"name": "alok", **hash_password("correct horse"),
                                                    "max_devices": 3}]})
            iface = ipaddress.IPv4Interface("10.8.0.1/24")
            self.server = VPNServer(self.udp, self.tun_user.fileno(), self.static,
                                    PeerRegistry(self.peers_path, iface.network, "10.8.0.1"), iface,
                                    telemetry=self.tel, status_path=tmp / "status.json",
                                    security_log=self.seclog,
                                    under_load_threshold=self.under_load_threshold,
                                    source_burst=self.source_burst,
                                    enroller=Enroller(self.peers_path, self.users_path)
                                    if self.enroll_enabled else None)
            self.thread = threading.Thread(target=self.server.run, daemon=True)
            self.thread.start()
            self.clients: list[_TestClient] = []

        def tearDown(self):
            self.server.stop()
            self.thread.join(2)
            if self.server.enroll_worker is not None:
                self.server.enroll_worker.stop()
            self.tel.stop()
            for c in self.clients:
                c.close()
            for s in (self.tun_kernel, self.tun_user, self.udp):
                s.close()
            self.seclog.close()
            self.tmp.cleanup()

        def write_peers(self, entries):
            data = {"peers": [{"name": n, "public_key": hs.encode_key(hs.public_bytes(k)), "tunnel_ip": ip}
                              for n, k, ip in entries]}
            self.peers_path.write_text(json.dumps(data))
            t = time.time() + len(entries) + 1             # make sure the mtime visibly changes
            os.utime(self.peers_path, (t, t))

        def client(self, key=None) -> _TestClient:
            c = _TestClient(self.udp.getsockname(), self.spub, key or self.alice_key)
            self.clients.append(c)
            return c

        def wait_for(self, cond, timeout=3.0):
            end = time.time() + timeout
            while time.time() < end:
                if cond():
                    return True
                time.sleep(0.01)
            return False

        def events(self, name):
            return [e for e in self.seclog.recent if e["event"] == name]

    class TestHandshakeAndData(_ServerHarness):
        def test_roundtrip_and_return_path(self):
            c = self.client()
            c.handshake()
            self.assertTrue(self.wait_for(lambda: self.events("session_established")))
            ping = _make_ipv4("10.8.0.2", "1.1.1.1", 1, b"\x08\x00" + bytes(6))
            c.send(ping)
            self.assertEqual(self.tun_kernel.recv(MAX_READ), ping)
            reply = _make_ipv4("1.1.1.1", "10.8.0.2", 1, b"\x00\x00" + bytes(6))
            self.tun_kernel.send(reply)
            self.assertEqual(c.recv(), reply)
            recs = [self.ml_q.get(timeout=2), self.ml_q.get(timeout=2)]
            self.assertEqual(sorted(r["direction"] for r in recs), ["in", "out"])

        def test_server_waits_for_key_confirmation(self):
            c = self.client()
            c.handshake(confirm=False)
            self.tun_kernel.send(_make_ipv4("1.1.1.1", "10.8.0.2", 1, bytes(8)))
            self.assertTrue(self.wait_for(lambda: self.server.counters["no_session"] == 1))
            c.send(b"")                                       # confirm
            self.assertTrue(self.wait_for(lambda: self.events("session_established")))

        def test_rekey_keeps_previous_session_working(self):
            c = self.client()
            old = c.handshake()
            time.sleep(0.06)                                  # > MIN_INITIATION_INTERVAL
            c2 = _TestClient(self.udp.getsockname(), self.spub, self.alice_key)
            self.clients.append(c2)
            c2.handshake()
            self.assertTrue(self.wait_for(lambda: len(self.events("session_established")) == 2))
            pkt = _make_ipv4("10.8.0.2", "1.1.1.1", 17, struct.pack("!HHHH", 1, 2, 8, 0))
            c.send(pkt)                                       # in-flight packet on the OLD session
            self.assertEqual(self.tun_kernel.recv(MAX_READ), pkt)
            self.assertTrue(self.events("session_established")[-1]["rekey"])

        def test_status_file(self):
            c = self.client()
            c.handshake()
            c.send(_make_ipv4("10.8.0.2", "1.1.1.1", 1, bytes(8)))
            self.tun_kernel.recv(MAX_READ)
            self.server.write_status()
            st = json.loads(self.server.status_path.read_text())
            alice = next(x for x in st["clients"] if x["name"] == "alice")
            self.assertTrue(alice["active"])
            self.assertEqual(alice["handshakes"], 1)
            self.assertEqual(st["totals"]["rx_packets"], 1)
            self.assertIn("session_established", st["security"]["event_counts"])

    class TestSelfEnrollment(_ServerHarness):
        def test_new_device_enrolls_then_tunnels(self):
            c = self.client(hs.generate_private_key())
            with self.assertRaises(socket.timeout):              # unknown key: no response at all
                c.sock.settimeout(0.5)
                c.handshake()
            c.sock.settimeout(5)
            res = c.enroll("alok", "correct horse", "Pixel 8")
            self.assertTrue(res.ok, res.message)
            self.assertEqual(res.tunnel_ip, "10.8.0.4/24")       # alice .2, bob .3
            c.handshake()                                        # known at once: no reload wait
            c.send(_make_ipv4("10.8.0.4", "10.8.0.1", 17, b"\x00" * 8))
            self.assertEqual(self.tun_kernel.recv(MAX_READ)[12:16], socket.inet_aton("10.8.0.4"))
            self.assertTrue(self.events("peer_enrolled"))
            e = self.events("peer_enrolled")[-1]
            self.assertEqual((e["user"], e["device"], e["tunnel_ip"]), ("alok", "Pixel 8", "10.8.0.4/24"))
            self.assertNotIn("correct horse", (Path(self.tmp.name) / "security.jsonl").read_text())
            st = self.server.status()
            me = next(x for x in st["clients"] if x["tunnel_ip"] == "10.8.0.4")
            self.assertEqual((me["user"], me["device"]), ("alok", "Pixel 8"))

        def test_same_device_again_same_address(self):
            c = self.client(hs.generate_private_key())
            first = c.enroll("alok", "correct horse").tunnel_ip
            self.assertEqual(c.enroll("alok", "correct horse").tunnel_ip, first)

        def test_wrong_password_refused_and_logged(self):
            c = self.client(hs.generate_private_key())
            res = c.enroll("alok", "guess guess")
            self.assertFalse(res.ok)
            self.assertEqual(res.status, hs.ENROLL_BAD_CREDENTIALS)
            self.assertEqual(self.events("enroll_rejected")[-1]["reason"], "bad_credentials")
            self.assertEqual(len(json.loads(self.peers_path.read_text())["peers"]), 2)

        def test_replayed_enroll_gets_no_reply(self):
            # A second, different reply to the same request bytes would reuse the
            # reply's AEAD key + nonce, so a replay is logged and never answered.
            c = self.client(hs.generate_private_key())
            msg, _ = hs.create_enroll_request(c.static, self.spub, "alok", "correct horse", "d")
            c.sock.sendto(msg, c.server_addr)
            c.sock.recvfrom(2048)                                # first answer (OK)
            c.sock.sendto(msg, c.server_addr)                    # the same bytes again
            self.assertTrue(self.wait_for(lambda: self.server.counters["enroll_replayed"] == 1))
            c.sock.settimeout(0.5)
            with self.assertRaises(socket.timeout):
                c.sock.recvfrom(2048)
            self.assertEqual(self.events("enroll_rejected")[-1]["reason"], "replayed")

        def test_forged_enroll_dropped_cheaply(self):
            c = self.client(hs.generate_private_key())
            msg, _ = hs.create_enroll_request(c.static, hs.public_bytes(hs.generate_private_key()),
                                              "alok", "correct horse", "x")       # wrong server key
            c.sock.sendto(msg, c.server_addr)
            self.assertTrue(self.wait_for(lambda: self.server.counters["enroll_bad_mac1"] == 1))

        def test_data_path_keeps_flowing_during_enrollment(self):
            a = self.client()
            a.handshake()
            newcomer = self.client(hs.generate_private_key())
            msg, _ = hs.create_enroll_request(newcomer.static, self.spub, "alok", "correct horse", "d")
            newcomer.sock.sendto(msg, newcomer.server_addr)    # scrypt runs on EnrollWorker...
            t0 = time.monotonic()
            a.send(_make_ipv4("10.8.0.2", "10.8.0.1", 17, b"\x00" * 8))
            self.tun_kernel.recv(MAX_READ)                     # ...while alice's packet goes straight through
            self.assertLess(time.monotonic() - t0, 0.5)

    class TestEnrollmentDisabled(_ServerHarness):
        enroll_enabled = False

        def test_refused_without_reply(self):
            c = self.client(hs.generate_private_key())
            c.sock.settimeout(0.5)
            with self.assertRaises(socket.timeout):
                c.enroll("alok", "correct horse")
            self.assertEqual(self.server.counters["enroll_disabled"], 1)

    class TestAccessControl(_ServerHarness):
        def test_unknown_key_rejected(self):
            c = self.client(hs.generate_private_key())
            c.initiate()
            self.assertTrue(self.wait_for(lambda: self.server.counters["handshake_unknown_peer"] == 1))
            ev = self.events("handshake_rejected")[-1]
            self.assertEqual((ev["reason"], ev["severity"]), ("unknown_peer", "alert"))

        def test_wrong_server_key_rejected_by_mac1(self):
            c = _TestClient(self.udp.getsockname(), hs.public_bytes(hs.generate_private_key()), self.alice_key)
            self.clients.append(c)
            c.initiate()
            self.assertTrue(self.wait_for(lambda: self.server.counters["handshake_bad_mac1"] == 1))

        def test_peer_cannot_use_another_peers_ip(self):
            c = self.client(self.bob_key)                      # bob owns 10.8.0.3
            c.handshake()
            for src in ("10.8.0.2", "192.168.1.50", "10.8.0.1"):
                c.send(_make_ipv4(src, "1.1.1.1", 1, bytes(8)))
            self.assertTrue(self.wait_for(lambda: self.server.counters["spoofed_source"] == 3))

        def test_revocation(self):
            c = self.client()
            c.handshake()
            self.assertTrue(self.wait_for(lambda: self.events("session_established")))
            self.write_peers([("bob", self.bob_key, "10.8.0.3")])          # alice removed
            self.assertTrue(self.wait_for(lambda: self.events("peer_revoked"), timeout=4))
            c.send(_make_ipv4("10.8.0.2", "1.1.1.1", 1, bytes(8)))
            self.assertTrue(self.wait_for(lambda: self.server.counters["unknown_session"] >= 1))
            time.sleep(0.06)
            c.initiate()                                          # can't reconnect either
            self.assertTrue(self.wait_for(lambda: self.server.counters["handshake_unknown_peer"] == 1))

    class TestReplayAndForgery(_ServerHarness):
        def test_data_replay_dropped_even_from_new_port(self):
            c = self.client()
            c.handshake()
            wire = c.send(_make_ipv4("10.8.0.2", "1.1.1.1", 1, bytes(8)))
            self.tun_kernel.recv(MAX_READ)
            c.sock.sendto(wire, self.udp.getsockname())
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as attacker:
                attacker.sendto(wire, self.udp.getsockname())
            self.assertTrue(self.wait_for(lambda: self.server.counters["replay_dropped"] == 2))

        def test_replayed_initiation_rejected(self):
            c = self.client()
            init = c.initiate()
            c.sock.recv(MAX_READ)
            time.sleep(0.06)
            c.sock.sendto(init, self.udp.getsockname())           # attacker replays a captured initiation
            self.assertTrue(self.wait_for(
                lambda: self.server.counters["handshake_replayed_initiation"] == 1))

        def test_replayed_initiation_rejected_after_server_restart(self):
            state = Path(self.tmp.name) / "peer_state.json"
            self.server.state_path = state
            c = self.client()
            init = c.initiate()
            c.sock.recv(MAX_READ)                                    # accepted; timestamp saved
            self.assertTrue(state.exists())
            # "Restart": a brand-new server process with fresh in-memory state.
            iface = ipaddress.IPv4Interface("10.8.0.1/24")
            sock2 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock2.bind(("127.0.0.1", 0))
            k2, u2 = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
            srv2 = VPNServer(sock2, u2.fileno(), self.static,
                             PeerRegistry(self.peers_path, iface.network, "10.8.0.1"), iface,
                             state_path=state)
            try:
                srv2.handle_datagram(init, c.sock.getsockname())     # attacker replays the capture
                self.assertEqual(srv2.counters["handshake_replayed_initiation"], 1)
                self.assertEqual(srv2.counters["handshake_responses"], 0)
            finally:
                for s_ in (sock2, k2, u2):
                    s_.close()

        def test_forged_and_garbage(self):
            c = self.client()
            c.handshake()
            wire = bytearray(c.send(_make_ipv4("10.8.0.2", "1.1.1.1", 1, bytes(8))))
            self.tun_kernel.recv(MAX_READ)
            wire[-1] ^= 1
            wire[8:16] = struct.pack("!Q", 999)                   # fresh seq, broken tag
            c.sock.sendto(bytes(wire), self.udp.getsockname())
            c.sock.sendto(b"\x04\x00\x00\x00" + os.urandom(60), self.udp.getsockname())  # unknown index
            c.sock.sendto(b"\x01" + os.urandom(147), self.udp.getsockname())             # bad mac1
            c.sock.sendto(os.urandom(30), self.udp.getsockname())
            self.assertTrue(self.wait_for(
                lambda: self.server.counters["auth_failed"] + self.server.counters["malformed"] >= 1
                and self.server.counters["unknown_session"] == 1
                and self.server.counters["handshake_bad_mac1"] == 1))

    class TestSecurityLogCoverage(_ServerHarness):
        def test_inner_not_ipv4_and_expired_session_are_logged(self):
            c = self.client()
            c.handshake()
            self.assertTrue(self.wait_for(lambda: self.events("session_established")))
            c.send(b"\x60" + bytes(39))                             # authentic IPv6 payload
            self.assertTrue(self.wait_for(lambda: any(
                e.get("reason") == "inner_not_ipv4" for e in self.events("malformed"))))
            for _, sess in list(self.server.sessions.values()):
                sess.created -= hs.REJECT_AFTER_TIME + 1               # expired, but not yet swept
            c.send(_make_ipv4("10.8.0.2", "1.1.1.1", 1, bytes(8)))
            self.assertTrue(self.wait_for(
                lambda: self.events("expired_session") or self.events("session_expired")))

    class TestDoSProtection(_ServerHarness):
        under_load_threshold = 0                                  # always "under load"

        def test_cookie_challenge_then_success(self):
            c = self.client()
            c.handshake()                                         # transparently handles the cookie
            self.assertIsNotNone(c.cookie)
            self.assertEqual(self.server.counters["cookie_sent"], 1)
            self.assertTrue(self.wait_for(lambda: self.events("session_established")))

        def test_spoofed_flood_costs_no_dh(self):
            # Initiations with valid mac1 but no cookie: each gets a cheap cookie
            # reply and the server does zero X25519 operations.
            for _ in range(200):
                msg, _ = hs.create_initiation(hs.generate_private_key(), self.spub)
                self.udp_send(msg)
            self.assertTrue(self.wait_for(lambda: self.server.counters["cookie_sent"] == 200))
            self.assertEqual(self.server.counters["handshake_responses"], 0)
            self.assertEqual(self.server.counters["handshake_unknown_peer"], 0)

        def udp_send(self, msg):
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.sendto(msg, self.udp.getsockname())

    class TestInitiationInterval(unittest.TestCase):
        def test_second_initiation_within_50ms_refused(self):
            tmp = tempfile.TemporaryDirectory()
            static, client = hs.generate_private_key(), hs.generate_private_key()
            peers_path = Path(tmp.name) / "peers.json"
            peers_path.write_text(json.dumps({"peers": [{
                "name": "p", "tunnel_ip": "10.8.0.2",
                "public_key": hs.encode_key(hs.public_bytes(client))}]}))
            iface = ipaddress.IPv4Interface("10.8.0.1/24")
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.bind(("127.0.0.1", 0))
            k, u = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
            srv = VPNServer(sock, u.fileno(), static,
                            PeerRegistry(peers_path, iface.network, "10.8.0.1"), iface)
            try:
                addr = ("127.0.0.1", 9)
                spub = hs.public_bytes(static)
                first, _ = hs.create_initiation(client, spub)
                second, _ = hs.create_initiation(client, spub)      # newer timestamp, fully valid
                srv.handle_datagram(first, addr)
                srv.handle_datagram(second, addr)                   # well inside 50 ms
                self.assertEqual(srv.counters["handshake_responses"], 1)
                self.assertEqual(srv.counters["handshake_initiation_flood"], 1)
                time.sleep(hs.MIN_INITIATION_INTERVAL + 0.02)
                third, _ = hs.create_initiation(client, spub)
                srv.handle_datagram(third, addr)                    # after the interval: accepted
                self.assertEqual(srv.counters["handshake_responses"], 2)
            finally:
                for s_ in (sock, k, u):
                    s_.close()
                tmp.cleanup()

    class TestRateLimit(_ServerHarness):
        source_burst = 3.0

        def test_per_source_rate_limit(self):
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                for _ in range(20):
                    msg, _ = hs.create_initiation(hs.generate_private_key(), self.spub)
                    s.sendto(msg, self.udp.getsockname())
            self.assertTrue(self.wait_for(lambda: self.server.counters["handshake_rate_limited"] >= 15))
            self.assertLessEqual(self.server.counters["handshake_unknown_peer"], 5)

    class TestExpiry(_ServerHarness):
        def test_expired_session_dropped(self):
            c = self.client()
            c.handshake()
            self.assertTrue(self.wait_for(lambda: self.events("session_established")))
            for _, sess in list(self.server.sessions.values()):
                sess.created -= hs.REJECT_AFTER_TIME + 1
            self.assertTrue(self.wait_for(lambda: self.events("session_expired"), timeout=3))
            c.send(_make_ipv4("10.8.0.2", "1.1.1.1", 1, bytes(8)))
            self.assertTrue(self.wait_for(lambda: self.server.counters["unknown_session"] >= 1))

    class TestDNSForwarder(unittest.TestCase):
        def test_relays_and_rewrites_ids(self):
            upstream = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            upstream.bind(("127.0.0.1", 0))
            upstream.settimeout(2)
            fwd = DNSForwarder("127.0.0.1", "127.0.0.1", port=0,
                               upstream_port=upstream.getsockname()[1])
            fwd.start()
            try:
                client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                client.settimeout(2)
                query = b"\x12\x34" + b"\x01\x00\x00\x01" + bytes(6) + b"\x07example\x03com\x00\x00\x01\x00\x01"
                client.sendto(query, fwd.listen.getsockname())
                data, addr = upstream.recvfrom(4096)
                self.assertEqual(data[2:], query[2:])
                upstream.sendto(data[:2] + b"\x81\x80" + data[4:], addr)        # answer
                answer = client.recv(4096)
                self.assertEqual(answer[:2], b"\x12\x34")                       # original ID restored
                self.assertEqual(answer[2:4], b"\x81\x80")
                client.close()
            finally:
                fwd.stop()
                upstream.close()

        def test_refuses_sources_outside_the_tunnel(self):
            upstream = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            upstream.bind(("127.0.0.1", 0))
            upstream.settimeout(0.5)
            fwd = DNSForwarder("127.0.0.1", "127.0.0.1", port=0, upstream_port=upstream.getsockname()[1],
                               allow=ipaddress.IPv4Network("10.8.0.0/24"))
            fwd.start()
            try:
                client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                client.sendto(b"\x12\x34" + bytes(10) + b"\x00", fwd.listen.getsockname())  # from 127.0.0.1
                with self.assertRaises(socket.timeout):
                    upstream.recvfrom(4096)                 # never forwarded
                self.assertEqual((fwd.refused, fwd.queries), (1, 0))
                client.close()
            finally:
                fwd.stop()
                upstream.close()

        def test_follows_resolv_conf_when_uplink_changes(self):
            import tempfile
            new_up = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            new_up.bind(("127.0.0.2", 0))                # the resolver after the uplink change
            new_up.settimeout(3)
            with tempfile.TemporaryDirectory() as d:
                conf = Path(d) / "resolv.conf"
                conf.write_text("nameserver 127.0.0.1\n")
                fwd = DNSForwarder("127.0.0.1", "127.0.0.1", port=0,
                                   upstream_port=new_up.getsockname()[1], follow=conf)
                fwd.FOLLOW_INTERVAL = 0.1
                fwd.start()
                try:
                    conf.write_text("# Generated by NetworkManager\nnameserver 127.0.0.2\n")
                    os.utime(conf, (time.time() + 5, time.time() + 5))      # mtime surely differs
                    deadline = time.monotonic() + 3
                    while fwd.upstream_addr[0] != "127.0.0.2" and time.monotonic() < deadline:
                        time.sleep(0.05)
                    self.assertEqual(fwd.upstream_addr[0], "127.0.0.2")
                    client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                    client.sendto(b"\xab\xcd" + bytes(10) + b"\x00", fwd.listen.getsockname())
                    data, _ = new_up.recvfrom(4096)                          # reached the new resolver
                    self.assertEqual(data[2:], bytes(10) + b"\x00")
                    client.close()
                finally:
                    fwd.stop()
                    new_up.close()

    class TestFirewallRules(unittest.TestCase):
        def test_nft_ruleset_text(self):
            fw = Firewall(ipaddress.IPv4Network("10.8.0.0/24"), "tun0", "eth0")
            rs = fw._nft_ruleset()
            # Uplink-agnostic: nothing may be pinned to the interface seen at start-up,
            # so a switch from Ethernet to Wi-Fi keeps NAT working.
            self.assertIn('ip saddr 10.8.0.0/24 oifname != "tun0" masquerade', rs)
            self.assertIn('iifname != "tun0" oifname "tun0" drop', rs)
            self.assertNotIn('"eth0"', rs)
            self.assertIn('iifname "tun0" tcp flags syn tcp option maxseg size > 1380 '
                          'tcp option maxseg size set 1380', rs)

        def test_nft_ruleset_syntax(self):
            fw = Firewall(ipaddress.IPv4Network("10.8.0.0/24"), "tun0", "eth0")
            if not fw.nft:
                self.skipTest("nft not installed")
            # --check parses without applying. It may need root to open a netlink
            # socket, so a permission error counts as a skip, not a failure.
            r = subprocess.run([fw.nft, "--check", "-f", "-"], input=fw._nft_ruleset(),
                               text=True, capture_output=True)
            if r.returncode != 0 and "Operation not permitted" in r.stderr:
                self.skipTest("nft --check needs root here")
            self.assertEqual(r.returncode, 0, r.stderr)

    logging.basicConfig(level=logging.WARNING)
    suite = unittest.TestSuite()
    loader = unittest.defaultTestLoader
    for case in (TestParsing, TestHandshakeAndData, TestAccessControl, TestSelfEnrollment,
                 TestEnrollmentDisabled, TestReplayAndForgery, TestDoSProtection, TestRateLimit,
                 TestExpiry, TestDNSForwarder, TestFirewallRules, TestInitiationInterval,
                 TestSecurityLogCoverage):
        suite.addTests(loader.loadTestsFromTestCase(case))
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    if "--selftest" in sys.argv:
        sys.exit(_run_selftests())
    sys.exit(main())
