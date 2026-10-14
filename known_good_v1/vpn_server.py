#!/usr/bin/env python3
"""
vpn_server.py - Custom Layer-3 VPN server for the Raspberry Pi edge gateway.

Run as root (creating tun0, enabling forwarding and installing NAT rules all
need CAP_NET_ADMIN):

    sudo python3 vpn_server.py --key-file psk.key

Self-tests (no root needed; uses a fake TUN device):

    python3 vpn_server.py --selftest

Packet flow
-----------

  INBOUND (client -> Internet)

    VPN client ──UDP:5555──> [eth0] ──kernel UDP stack──> socket.recvfrom()      (kernel -> user copy #1)
        │  decrypt with client->server key (ChaCha20-Poly1305, AAD = seq)
        │  anti-spoof: inner source IP must be a client address in 10.8.0.0/24
        │  AntiReplayFilter.accept(seq)   (only AFTER authentication)
        ▼
    os.write(tun_fd, ip_packet) ─────────────────────────────────────────────── (user -> kernel copy #2)
        │  kernel treats the packet as if it had arrived on interface tun0
        ▼
    routing decision -> nftables forward chain -> masquerade (SNAT to eth0 IP) -> eth0 -> Internet

  OUTBOUND (Internet -> client)

    reply arrives on eth0 -> conntrack reverses the NAT (dst becomes 10.8.0.x)
        │  route lookup: 10.8.0.0/24 is a connected route on tun0
        ▼
    kernel queues the packet on tun0; the fd becomes readable
    os.read(tun_fd) ─────────────────────────────────────────────────────────── (kernel -> user copy #3)
        │  look up which client owns the destination 10.8.0.x
        │  encrypt with server->client key and the next server sequence number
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

Security notes
--------------
  * Keys: two per-direction keys derived from the PSK with HKDF.
  * Replay state is kept per client tunnel IP for the lifetime of the server.
    Clients start their sequence numbers from the clock (crypto_utils.initial_seq),
    so a restarted client is not locked out.
  * Known limitation: there is no handshake. If the server restarts, its replay
    state is lost, and a previously captured datagram could be accepted once
    more. A Diffie-Hellman handshake with session keys would fix this
    (future work).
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

# Outer overhead: IPv4 (20) + UDP (8) + VPN header (20) + Poly1305 tag (16) = 64 bytes.
# Inner MTU 1420 -> 1484-byte outer packets, which fit a 1500-byte Ethernet MTU
# with 16 bytes to spare. Must match the client's tunnel MTU (vpn_client.py).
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

    Rules (S = tunnel subnet, T = tun0, W = WAN interface):
      * forward:     TCP SYN MSS clamping (both rules only ever lower the MSS):
                       - SYNs entering from T are clamped to tunnel MTU - 40. The SYN
                         carries the MSS the *remote* host will use when sending back,
                         and the remote's replies must fit through T. Clamping to
                         eth0's route MTU (1460) would not help here.
                       - all SYNs are clamped to the route MTU of their egress interface.
      * forward:     T -> W accept                          (clients reach the LAN/Internet)
      * forward:     W -> T accept if ESTABLISHED,RELATED   (only replies come back)
      * forward:     W -> T drop                            (no unsolicited inbound into the tunnel)
      * postrouting: from S out W -> masquerade             (SNAT to the Pi's eth0 address)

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
        iifname "{self.tun}" oifname "{self.wan}" accept
        iifname "{self.wan}" oifname "{self.tun}" ct state established,related accept
        iifname "{self.wan}" oifname "{self.tun}" drop
    }}
    chain postrouting {{
        type nat hook postrouting priority srcnat; policy accept;
        ip saddr {self.subnet} oifname "{self.wan}" masquerade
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
            ("filter", "FORWARD", ["-i", self.tun, "-o", self.wan, "-j", "ACCEPT"]),
            ("filter", "FORWARD", ["-i", self.wan, "-o", self.tun, "-m", "conntrack",
                                   "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"]),
            ("filter", "FORWARD", ["-i", self.wan, "-o", self.tun, "-j", "DROP"]),
            ("nat", "POSTROUTING", ["-s", self.subnet, "-o", self.wan, "-j", "MASQUERADE"]),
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
        log.info("Firewall (%s): NAT %s -> %s, forwarding %s <-> %s",
                 self.backend, self.subnet, self.wan, self.tun, self.wan)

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
def shannon_entropy(data: bytes) -> float:
    """Shannon entropy in bits per byte (0 = constant, 8 = uniformly random/encrypted)."""
    n = len(data)
    if n == 0:
        return 0.0
    return -sum((c / n) * math.log2(c / n) for c in collections.Counter(data).values())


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


# =========================================================================== #
# VPN server core
# =========================================================================== #
@dataclass
class ClientSession:
    tunnel_ip: str
    endpoint: tuple[str, int]
    replay: cu.AntiReplayFilter = field(default_factory=cu.AntiReplayFilter)
    first_seen: float = field(default_factory=time.time)
    last_seen: float = field(default_factory=time.time)
    rx_packets: int = 0
    rx_bytes: int = 0
    tx_packets: int = 0
    tx_bytes: int = 0


class VPNServer:
    """
    Event loop and packet processing. It is independent of how the UDP socket
    and TUN fd were created, so the self-tests can run it with a fake TUN and
    without root.
    """

    def __init__(self, sock: socket.socket, tun_fd: int, psk: bytes,
                 tunnel_iface: ipaddress.IPv4Interface,
                 telemetry: TelemetryWorker | None = None,
                 status_path: Path | None = None,
                 client_timeout: float = 60.0,
                 meta: dict | None = None):
        self.sock = sock
        self.sock.setblocking(False)
        self.tun_fd = tun_fd
        os.set_blocking(tun_fd, False)
        self.rx_key, self.tx_key = cu.derive_direction_keys(psk)   # rx = client->server
        self.tunnel_iface = tunnel_iface
        net = tunnel_iface.network
        self._net_int = int(net.network_address)
        self._mask_int = int(net.netmask)
        # Addresses a client may never use as its inner source address.
        self._reserved = {int(net.network_address), int(net.broadcast_address),
                          int(tunnel_iface.ip)}
        self.telemetry = telemetry
        self.status_path = status_path
        self.client_timeout = client_timeout
        self.meta = meta or {}

        # Replay state is never expired; see the module docstring.
        self.sessions: dict[str, ClientSession] = {}
        self.tx_seq = cu.initial_seq()
        self.counters: collections.Counter[str] = collections.Counter()
        self.stop_event = threading.Event()
        self.started = time.time()
        self._last_status = (time.monotonic(), 0, 0, 0, 0)
        self._status_lock = threading.Lock()

    # -- inbound: UDP -> TUN ------------------------------------------------ #
    def handle_datagram(self, data: bytes, addr: tuple[str, int]) -> None:
        # 1. Authenticate and decrypt. Replay checking comes AFTER this on
        #    purpose: a forged header must never be able to move a client's
        #    replay window. Checking the window first wouldn't save CPU either,
        #    since random garbage still costs one tag verification.
        try:
            seq, pkt = cu.decrypt(data, self.rx_key)
        except cu.MalformedPacketError:
            self.counters["malformed"] += 1
            return
        except cu.DecryptionError:
            self.counters["auth_failed"] += 1
            return

        # 2. Anti-spoofing: the inner packet must be IPv4 and come from a
        #    client address inside the tunnel subnet. This stops a key holder
        #    from injecting traffic with arbitrary source addresses through NAT.
        if len(pkt) < 20 or pkt[0] >> 4 != 4:
            self.counters["inner_not_ipv4"] += 1
            return
        src_int = int.from_bytes(pkt[12:16], "big")
        if (src_int & self._mask_int) != self._net_int or src_int in self._reserved:
            self.counters["spoofed_source"] += 1
            return
        src = socket.inet_ntoa(pkt[12:16])

        # 3. Replay protection, per client (keyed by inner tunnel IP, not by
        #    UDP endpoint, so a replay from a new source port is still caught).
        sess = self.sessions.get(src)
        if sess is None:
            sess = ClientSession(tunnel_ip=src, endpoint=addr)
            self.sessions[src] = sess
            log.info("New client %s at %s:%d", src, *addr)
        if sess.replay.accept(seq) is not cu.ReplayVerdict.ACCEPT:
            self.counters["replay_dropped"] += 1
            return

        # 4. Roaming: once a packet is authentic AND fresh, its source becomes
        #    the return endpoint (handles client NAT rebinding / IP changes).
        if sess.endpoint != addr:
            log.info("Client %s moved %s:%d -> %s:%d", src, *sess.endpoint, *addr)
            sess.endpoint = addr

        # 5. Hand the cleartext IP packet to the kernel via tun0.
        try:
            os.write(self.tun_fd, pkt)
        except BlockingIOError:
            self.counters["tun_write_dropped"] += 1
            return
        except OSError as exc:              # e.g. EINVAL for a malformed inner packet
            self.counters["tun_write_error"] += 1
            log.debug("tun write failed: %s", exc)
            return

        now = time.time()
        sess.last_seen = now
        sess.rx_packets += 1
        sess.rx_bytes += len(pkt)
        if self.telemetry:
            self.telemetry.submit(now, "in", pkt)

    # -- outbound: TUN -> UDP ----------------------------------------------- #
    def handle_tun_packet(self, pkt: bytes) -> None:
        # The kernel also emits non-IPv4 packets on tun0 (e.g. IPv6 router
        # solicitations when the link comes up); those are ignored.
        if len(pkt) < 20 or pkt[0] >> 4 != 4:
            self.counters["tun_not_ipv4"] += 1
            return
        dst = socket.inet_ntoa(pkt[16:20])
        sess = self.sessions.get(dst)
        if sess is None:
            self.counters["no_route_to_client"] += 1
            return

        wire = cu.encrypt(pkt, self.tx_seq, self.tx_key)
        self.tx_seq += 1
        try:
            self.sock.sendto(wire, sess.endpoint)
        except BlockingIOError:             # socket send buffer full: drop like a router would
            self.counters["udp_send_dropped"] += 1
            return
        except OSError as exc:
            self.counters["udp_send_error"] += 1
            log.debug("sendto %s failed: %s", sess.endpoint, exc)
            return

        sess.tx_packets += 1
        sess.tx_bytes += len(pkt)
        if self.telemetry:
            self.telemetry.submit(time.time(), "out", pkt)

    # -- readiness callbacks ------------------------------------------------ #
    def _on_udp_readable(self) -> None:
        # Drain up to RX_BATCH datagrams per wake-up. This amortises the epoll
        # syscall but still yields so the TUN direction isn't starved.
        for _ in range(RX_BATCH):
            try:
                data, addr = self.sock.recvfrom(MAX_READ)
            except BlockingIOError:
                return
            except OSError as exc:          # e.g. ICMP port-unreachable surfaced as ECONNREFUSED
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

    # -- main loop ---------------------------------------------------------- #
    def run(self) -> None:
        """
        Single-threaded epoll loop. selectors.DefaultSelector is epoll on Linux:
        one syscall sleeps until either fd has data, so the server uses no CPU
        while idle and never blocks on one fd while the other has work.
        """
        sel = selectors.DefaultSelector()
        sel.register(self.sock, selectors.EVENT_READ, self._on_udp_readable)
        sel.register(self.tun_fd, selectors.EVENT_READ, self._on_tun_readable)
        next_status = time.monotonic()
        try:
            while not self.stop_event.is_set():
                # The timeout bounds how long a SIGINT/SIGTERM takes to be noticed.
                for key, _ in sel.select(timeout=0.5):
                    key.data()
                if time.monotonic() >= next_status:
                    self.write_status()
                    next_status = time.monotonic() + STATUS_INTERVAL
        finally:
            sel.close()

    def stop(self) -> None:
        self.stop_event.set()

    # -- status for the dashboard ------------------------------------------- #
    def status(self, up: bool = True) -> dict:
        now = time.time()
        mono = time.monotonic()
        rx_p = sum(s.rx_packets for s in self.sessions.values())
        rx_b = sum(s.rx_bytes for s in self.sessions.values())
        tx_p = sum(s.tx_packets for s in self.sessions.values())
        tx_b = sum(s.tx_bytes for s in self.sessions.values())
        t0, rp0, rb0, tp0, tb0 = self._last_status
        dt = max(mono - t0, 1e-6)
        self._last_status = (mono, rx_p, rx_b, tx_p, tx_b)

        drops = dict(self.counters)
        tel = {}
        if self.telemetry:
            tel = {
                "records_produced": self.telemetry.produced,
                "raw_queue_depth": self.telemetry.raw.qsize(),
                "raw_dropped": self.telemetry.dropped_raw,
                "ml_queue_depth": self.telemetry.out.qsize() if self.telemetry.out else 0,
                "ml_queue_dropped": self.telemetry.dropped_out,
            }

        return {
            "timestamp": now,
            "uptime_s": round(now - self.started, 1),
            "tunnel": {"up": up, **self.meta},
            "throughput": {
                "rx_pps": round((rx_p - rp0) / dt, 1),
                "tx_pps": round((tx_p - tp0) / dt, 1),
                "rx_kBps": round((rx_b - rb0) / dt / 1024, 2),
                "tx_kBps": round((tx_b - tb0) / dt / 1024, 2),
            },
            "totals": {"rx_packets": rx_p, "rx_bytes": rx_b,
                       "tx_packets": tx_p, "tx_bytes": tx_b},
            "drops": drops,
            "telemetry": tel,
            "clients": [
                {
                    "tunnel_ip": s.tunnel_ip,
                    "endpoint": f"{s.endpoint[0]}:{s.endpoint[1]}",
                    "active": now - s.last_seen < self.client_timeout,
                    "first_seen": s.first_seen,
                    "last_seen": s.last_seen,
                    "rx_packets": s.rx_packets, "rx_bytes": s.rx_bytes,
                    "tx_packets": s.tx_packets, "tx_bytes": s.tx_bytes,
                    "replay": s.replay.stats(),
                }
                for s in self.sessions.values()
            ],
        }

    def write_status(self, up: bool = True) -> None:
        if self.status_path is None:
            return
        # Serialised: the loop thread and shutdown/tests may both call this.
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
    p = argparse.ArgumentParser(description="Custom ChaCha20-Poly1305 Layer-3 VPN server")
    p.add_argument("--listen", default="0.0.0.0", help="UDP bind address")
    p.add_argument("--port", type=int, default=5555, help="UDP port")
    p.add_argument("--tun", default="tun0", help="TUN interface name")
    p.add_argument("--tun-ip", default="10.8.0.1/24", help="server tunnel address/prefix")
    p.add_argument("--mtu", type=int, default=DEFAULT_MTU)
    p.add_argument("--key-file", type=Path, default=SCRIPT_DIR / "psk.key",
                   help="pre-shared key file (hex/base64/raw); $VPN_PSK takes precedence")
    p.add_argument("--wan", default=None, help="WAN interface for NAT (default: auto-detect)")
    p.add_argument("--no-firewall", action="store_true",
                   help="don't touch ip_forward or NAT rules")
    p.add_argument("--status-file", type=Path, default=SCRIPT_DIR / "runtime" / "status.json")
    p.add_argument("--telemetry-log", type=Path, default=None,
                   help="also append telemetry records as JSON lines (training data capture)")
    p.add_argument("--client-timeout", type=float, default=60.0,
                   help="seconds without traffic before a client is shown as inactive")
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

    try:
        psk = cu.load_key(args.key_file if args.key_file.exists() else None)
    except cu.CryptoError as exc:
        log.error("%s", exc)
        log.error("Create one: python3 -c \"import crypto_utils as c; print(c.generate_key().hex())\""
                  " > psk.key && chmod 600 psk.key")
        return 1
    if args.key_file.exists() and "VPN_PSK" not in os.environ:
        _check_key_file_permissions(args.key_file)

    tunnel_iface = ipaddress.IPv4Interface(args.tun_ip)
    tun = TunDevice(args.tun, tunnel_iface, args.mtu)
    firewall: Firewall | None = None
    sock: socket.socket | None = None
    telemetry: TelemetryWorker | None = None
    server: VPNServer | None = None

    # Teardown runs in `finally`, so it happens on SIGINT/SIGTERM, on errors
    # during startup, and on normal exit alike.
    try:
        tun.open()

        if not args.no_firewall:
            wan = args.wan or detect_wan_interface()
            firewall = Firewall(tunnel_iface.network, tun.name, wan, args.mtu)
            firewall.setup()

        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4 * 1024 * 1024)
        sock.bind((args.listen, args.port))
        log.info("Listening on udp://%s:%d", args.listen, args.port)

        # Integration point for ML ingestion: the inference thread
        # (feature_extractor.processflow + model_pipeline) will consume this queue.
        args.status_file.parent.mkdir(parents=True, exist_ok=True)
        telemetry_queue: queue.Queue = queue.Queue(maxsize=TELEMETRY_QUEUE_SIZE)
        telemetry = TelemetryWorker(telemetry_queue, args.telemetry_log)
        telemetry.start()
        if args.telemetry_log:
            log.info("Telemetry log: %s", args.telemetry_log)
        server = VPNServer(
            sock, tun.fd, psk, tunnel_iface,
            telemetry=telemetry, status_path=args.status_file,
            client_timeout=args.client_timeout,
            meta={"interface": tun.name, "address": tunnel_iface.with_prefixlen,
                  "listen": f"{args.listen}:{args.port}", "mtu": args.mtu,
                  "firewall": firewall.backend if firewall else None},
        )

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


def _run_selftests() -> int:
    import tempfile
    import unittest

    class TestParsing(unittest.TestCase):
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
                                        "dport", "tcp_flags", "entropy", "direction"})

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

    class TestServerFlow(unittest.TestCase):
        """End-to-end through the real event loop, with a datagram socketpair as a fake TUN."""

        def setUp(self):
            self.psk = cu.generate_key()
            self.c2s, self.s2c = cu.derive_direction_keys(self.psk)
            self.tun_kernel, self.tun_user = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
            self.tun_kernel.settimeout(2)
            self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self.udp.bind(("127.0.0.1", 0))
            self.client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self.client.settimeout(2)
            self.tmp = tempfile.TemporaryDirectory()
            self.ml_q: queue.Queue = queue.Queue()
            self.tel = TelemetryWorker(self.ml_q)
            self.tel.start()
            self.server = VPNServer(self.udp, self.tun_user.fileno(), self.psk,
                                    ipaddress.IPv4Interface("10.8.0.1/24"),
                                    telemetry=self.tel,
                                    status_path=Path(self.tmp.name) / "status.json")
            self.thread = threading.Thread(target=self.server.run, daemon=True)
            self.thread.start()
            self.seq = cu.initial_seq()

        def tearDown(self):
            self.server.stop()
            self.thread.join(2)
            self.tel.stop()
            for s in (self.tun_kernel, self.tun_user, self.udp, self.client):
                s.close()
            self.tmp.cleanup()

        def send(self, pkt: bytes, seq: int | None = None, key: bytes | None = None) -> bytes:
            if seq is None:
                seq, self.seq = self.seq, self.seq + 1
            wire = cu.encrypt(pkt, seq, key or self.c2s)
            self.client.sendto(wire, self.udp.getsockname())
            return wire

        def wait_for(self, cond, timeout=2.0):
            end = time.time() + timeout
            while time.time() < end:
                if cond():
                    return True
                time.sleep(0.01)
            return False

        def test_roundtrip_and_return_path(self):
            ping = _make_ipv4("10.8.0.2", "1.1.1.1", 1, b"\x08\x00" + bytes(6))
            self.send(ping)
            self.assertEqual(self.tun_kernel.recv(MAX_READ), ping)          # delivered to "kernel"
            self.assertIn("10.8.0.2", self.server.sessions)

            reply = _make_ipv4("1.1.1.1", "10.8.0.2", 1, b"\x00\x00" + bytes(6))
            self.tun_kernel.send(reply)                                     # kernel routes reply to tun0
            seq, plain = cu.decrypt(self.client.recv(MAX_READ), self.s2c)
            self.assertEqual(plain, reply)

            # Telemetry produced for both directions.
            recs = [self.ml_q.get(timeout=2), self.ml_q.get(timeout=2)]
            self.assertEqual(sorted(r["direction"] for r in recs), ["in", "out"])

        def test_replay_dropped(self):
            pkt = _make_ipv4("10.8.0.2", "1.1.1.1", 17, struct.pack("!HHHH", 1, 2, 8, 0))
            wire = self.send(pkt)
            self.tun_kernel.recv(MAX_READ)
            self.client.sendto(wire, self.udp.getsockname())                # attacker replays
            self.client.sendto(wire, self.udp.getsockname())
            self.assertTrue(self.wait_for(lambda: self.server.counters["replay_dropped"] == 2))
            self.tun_kernel.settimeout(0.2)
            with self.assertRaises(socket.timeout):
                self.tun_kernel.recv(MAX_READ)

        def test_replay_from_new_endpoint_dropped(self):
            pkt = _make_ipv4("10.8.0.2", "1.1.1.1", 1, bytes(8))
            wire = self.send(pkt)
            self.tun_kernel.recv(MAX_READ)
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as attacker:
                attacker.sendto(wire, self.udp.getsockname())
            self.assertTrue(self.wait_for(lambda: self.server.counters["replay_dropped"] == 1))

        def test_wrong_key_and_garbage(self):
            pkt = _make_ipv4("10.8.0.2", "1.1.1.1", 1, bytes(8))
            self.send(pkt, key=cu.generate_key())
            self.send(pkt, key=self.s2c)                                    # wrong direction key
            self.client.sendto(b"\x00" * 10, self.udp.getsockname())
            self.assertTrue(self.wait_for(lambda: self.server.counters["auth_failed"] == 2
                                          and self.server.counters["malformed"] == 1))
            self.assertEqual(self.server.sessions, {})

        def test_spoofed_inner_source_dropped(self):
            for src in ("192.168.1.50", "10.8.0.1", "10.8.0.255", "10.8.0.0"):
                self.send(_make_ipv4(src, "1.1.1.1", 1, bytes(8)))
            self.assertTrue(self.wait_for(lambda: self.server.counters["spoofed_source"] == 4))
            self.assertEqual(self.server.sessions, {})

        def test_roaming_updates_endpoint(self):
            pkt = _make_ipv4("10.8.0.2", "1.1.1.1", 1, bytes(8))
            self.send(pkt)
            self.tun_kernel.recv(MAX_READ)
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as moved:
                moved.settimeout(2)
                moved.sendto(cu.encrypt(pkt, self.seq, self.c2s), self.udp.getsockname())
                self.tun_kernel.recv(MAX_READ)
                self.tun_kernel.send(_make_ipv4("1.1.1.1", "10.8.0.2", 1, bytes(8)))
                cu.decrypt(moved.recv(MAX_READ), self.s2c)                  # reply goes to new port

        def test_unknown_destination_and_ipv6_from_tun(self):
            self.tun_kernel.send(_make_ipv4("1.1.1.1", "10.8.0.99", 1, bytes(8)))
            self.tun_kernel.send(b"\x60" + bytes(39))
            self.assertTrue(self.wait_for(
                lambda: self.server.counters["no_route_to_client"] == 1
                and self.server.counters["tun_not_ipv4"] == 1))

        def test_status_file(self):
            self.send(_make_ipv4("10.8.0.2", "1.1.1.1", 1, bytes(8)))
            self.tun_kernel.recv(MAX_READ)
            self.server.write_status()
            st = json.loads(self.server.status_path.read_text())
            self.assertTrue(st["tunnel"]["up"])
            self.assertEqual(st["totals"]["rx_packets"], 1)
            self.assertEqual(st["clients"][0]["tunnel_ip"], "10.8.0.2")
            self.assertTrue(st["clients"][0]["active"])

    class TestFirewallRules(unittest.TestCase):
        def test_nft_ruleset_text(self):
            fw = Firewall(ipaddress.IPv4Network("10.8.0.0/24"), "tun0", "eth0")
            rs = fw._nft_ruleset()
            self.assertIn('ip saddr 10.8.0.0/24 oifname "eth0" masquerade', rs)
            self.assertIn('iifname "eth0" oifname "tun0" drop', rs)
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
    for case in (TestParsing, TestServerFlow, TestFirewallRules):
        suite.addTests(loader.loadTestsFromTestCase(case))
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    if "--selftest" in sys.argv:
        sys.exit(_run_selftests())
    sys.exit(main())
