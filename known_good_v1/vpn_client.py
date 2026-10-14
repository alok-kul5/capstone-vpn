#!/usr/bin/env python3
"""
vpn_client.py - Client for the custom ChaCha20-Poly1305 Layer-3 VPN.

Runs on Linux (native /dev/net/tun) and on Windows (Wintun driver).

    Linux:    sudo python3 vpn_client.py --server-ip 192.168.137.42 --key psk.key
    Windows:  (Administrator PowerShell)
              python vpn_client.py --server-ip 192.168.137.42 --key psk.key
    Tests:    python vpn_client.py --selftest          (no root/admin needed)

What the client does
--------------------
    applications ──> OS routing table ──> tun0 (10.8.0.2) ──read──> [this program]
                                                                        │ drop non-IPv4 / multicast / broadcast
                                                                        │ seq = next counter (starts at initial_seq())
                                                                        │ encrypt with client->server key
                                                                        ▼
                                                   UDP datagram to 192.168.137.42:5555 (the Pi)

    [this program] <── UDP datagram from the Pi
        │ decrypt with server->client key, then AntiReplayFilter.accept(seq)
        ▼
    write into tun0 ──> OS network stack delivers it to the application

Routing: split tunnel vs full tunnel
------------------------------------
Assigning 10.8.0.2/24 to tun0 makes the OS install a connected route for
10.8.0.0/24. So by default, *only* traffic to the VPN subnet enters the
tunnel (split tunnel). That is enough to reach the Pi as 10.8.0.1.

--full-tunnel sends ALL IPv4 traffic through the VPN:
  1. A /32 host route to the VPN server is pinned via the ORIGINAL gateway.
     Without it, the encrypted UDP packets themselves would be routed into
     tun0, which is a routing loop.
  2. Two routes, 0.0.0.0/1 and 128.0.0.0/1, are added via tun0. Together
     they cover every address. Because a /1 is more specific than the
     existing default route (0.0.0.0/0), they win without the original
     default route having to be deleted. Teardown is then trivial: when the
     interface disappears, its routes go with it. (OpenVPN and WireGuard
     use the same trick.)
  Directly connected LAN subnets (e.g. your router, used as DNS server) are
  more specific than /1 and keep working outside the tunnel.

  !! Do not use --full-tunnel on the Windows laptop that provides Internet
     Connection Sharing to the Pi. The Pi reaches the Internet THROUGH that
     laptop, so its NAT-ed packets would be routed straight back into the
     tunnel: a forwarding loop. The client refuses this combination.

MTU considerations
------------------
Every tunnelled packet grows by 64 bytes:
    outer IPv4 (20) + UDP (8) + VPN header: seq + nonce (20) + Poly1305 tag (16)
tun0 MTU 1420 -> largest outer packet 1484 <= 1500 (Ethernet), so tunnel
packets are never fragmented on the path to the Pi. If the inner MTU were
1500, every full-size packet would produce a 1564-byte UDP datagram that must
be IP-fragmented: slower, and fragile through NAT and firewalls. The server
uses the same 1420 MTU and also clamps the TCP MSS to 1380 for forwarded
connections.

Threads
-------
  tx thread: tun0 -> encrypt -> UDP (also sends ICMP keepalives)
  rx thread: UDP -> decrypt -> replay check -> tun0
Each thread waits with a short timeout (select() on Linux, the Wintun read
event on Windows), so neither blocks indefinitely and shutdown is prompt.
"""

from __future__ import annotations

import argparse
import collections
import ipaddress
import logging
import os
import platform
import select
import signal
import socket
import struct
import subprocess
import sys
import threading
import time
import uuid
from pathlib import Path

import crypto_utils as cu

log = logging.getLogger("vpn_client")

IS_WINDOWS = sys.platform == "win32"
SCRIPT_DIR = Path(__file__).resolve().parent

DEFAULT_SERVER = "192.168.137.42"
DEFAULT_PORT = 5555
DEFAULT_TUN_IP = "10.8.0.2/24"
DEFAULT_SERVER_TUN_IP = "10.8.0.1"
DEFAULT_MTU = 1420              # 1420 + 64 bytes overhead = 1484 <= 1500
MAX_READ = 65535
READ_BATCH = 64
KEEPALIVE_ICMP_ID = 0x5650      # "VP": identifies our keepalive pings
ICS_SUBNET = ipaddress.IPv4Network("192.168.137.0/24")   # Windows ICS default


# =========================================================================== #
# Packet helpers
# =========================================================================== #
def inet_checksum(data: bytes) -> int:
    """RFC 1071 Internet checksum (used by IPv4 headers and ICMP)."""
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    total = (total >> 16) + (total & 0xFFFF)
    total += total >> 16
    return ~total & 0xFFFF


def build_icmp_echo(src: str, dst: str, ident: int, seq: int, payload: bytes = b"") -> bytes:
    """
    Build an IPv4 ICMP Echo Request with valid checksums. The receiving kernel
    verifies both checksums and silently drops the packet if either is wrong.
    """
    icmp = struct.pack("!BBHHH", 8, 0, 0, ident, seq & 0xFFFF) + payload
    icmp = icmp[:2] + struct.pack("!H", inet_checksum(icmp)) + icmp[4:]
    hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(icmp), 0, 0x4000, 64, 1, 0,
                      socket.inet_aton(src), socket.inet_aton(dst))
    hdr = hdr[:10] + struct.pack("!H", inet_checksum(hdr)) + hdr[12:]
    return hdr + icmp


def match_keepalive_reply(pkt: bytes, server_ip: bytes, client_ip: bytes) -> int | None:
    """Return the echo sequence number if `pkt` is the reply to one of our keepalives."""
    if len(pkt) < 28 or pkt[0] != 0x45 or pkt[9] != 1:
        return None
    if pkt[12:16] != server_ip or pkt[16:20] != client_ip:
        return None
    icmp_type, _code, _csum, ident, seq = struct.unpack_from("!BBHHH", pkt, 20)
    if icmp_type != 0 or ident != KEEPALIVE_ICMP_ID:
        return None
    return seq


def outbound_drop_reason(pkt: bytes, client_ip: bytes, subnet_broadcast: bytes) -> str | None:
    """
    Decide whether a packet the OS wrote into tun0 should be tunnelled.

    Operating systems (Windows especially) emit a steady stream of IPv6,
    mDNS, LLMNR and SSDP chatter on any new interface. The server can only
    forward unicast IPv4 from our tunnel address, so we drop the rest locally.
    That saves bandwidth and keeps that noise out of the ML telemetry.
    """
    if len(pkt) < 20 or pkt[0] >> 4 != 4:
        return "not_ipv4"
    if pkt[12:16] != client_ip:
        return "wrong_source"
    dst0 = pkt[16]
    if 224 <= dst0 <= 239 or pkt[16:20] in (b"\xff\xff\xff\xff", subnet_broadcast):
        return "multicast_broadcast"
    return None


# =========================================================================== #
# TUN backends
# =========================================================================== #
class LinuxTun:
    """
    Native Linux TUN. It reuses vpn_server.TunDevice: the same
    /dev/net/tun + TUNSETIFF(IFF_TUN | IFF_NO_PI) + ioctl address setup that
    the server uses, so there's one implementation to explain and maintain.
    """

    def __init__(self, name: str, iface: ipaddress.IPv4Interface, mtu: int):
        from vpn_server import TunDevice          # Linux-only import (needs fcntl)
        self._dev = TunDevice(name, iface, mtu)
        self.name = name
        self.fd = -1

    def open(self) -> None:
        self.fd = self._dev.open()
        self.name = self._dev.name

    def read_packets(self, timeout: float) -> list[bytes]:
        # select() sleeps in the kernel until the TUN queue has a packet or
        # the timeout expires. The fd is non-blocking, so draining stops
        # cleanly with EAGAIN.
        ready, _, _ = select.select([self.fd], [], [], timeout)
        if not ready:
            return []
        packets = []
        for _ in range(READ_BATCH):
            try:
                packets.append(os.read(self.fd, MAX_READ))
            except BlockingIOError:
                break
        return packets

    def write(self, pkt: bytes) -> bool:
        try:
            os.write(self.fd, pkt)
            return True
        except OSError:                 # EAGAIN (queue full) or EINVAL (bad packet)
            return False

    def close(self) -> None:
        self._dev.close()


class WintunTun:
    """
    Windows TUN via Wintun (https://www.wintun.net), the Layer-3 driver used by
    WireGuard for Windows. Windows has no built-in /dev/net/tun equivalent.
    TAP-Windows (OpenVPN's driver) emulates Ethernet; Wintun is a true L3
    device, matching IFF_TUN on Linux.

    Wintun exchanges packets with the driver through two shared-memory ring
    buffers (one per direction) mapped into this process:
      * WintunReceivePacket   - next packet the OS sent to the adapter (no syscall
                                if one is already queued)
      * WintunAllocateSendPacket / WintunSendPacket - hand a packet to the OS
      * WintunGetReadWaitEvent - a Win32 event signalled when the receive ring
                                 has data. We wait on it with a timeout; this is
                                 the Windows counterpart of select() on the fd.
    ctypes releases the GIL during these calls, so the tx and rx threads run
    concurrently.

    Requirements: an Administrator shell, and wintun.dll matching the Python
    architecture (amd64 for 64-bit Python), from the official wintun.zip.
    """

    ERROR_HANDLE_EOF = 38
    ERROR_BUFFER_OVERFLOW = 111
    ERROR_NO_MORE_ITEMS = 259
    WAIT_FAILED = 0xFFFFFFFF
    RING_CAPACITY = 0x400000            # 4 MiB per ring (must be a power of two)

    def __init__(self, name: str, iface: ipaddress.IPv4Interface, mtu: int, dll_path: Path):
        self.name = name
        self.iface = iface
        self.mtu = mtu
        self.dll_path = dll_path
        self._adapter = None
        self._session = None
        self._event = None

    def _load(self) -> None:
        import ctypes
        from ctypes import wintypes
        self._ct = ctypes
        dll = ctypes.WinDLL(str(self.dll_path), use_last_error=True)
        HANDLE, DWORD = wintypes.HANDLE, wintypes.DWORD
        vp = ctypes.c_void_p
        sig = {
            "WintunCreateAdapter": ([wintypes.LPCWSTR, wintypes.LPCWSTR, vp], vp),
            "WintunCloseAdapter": ([vp], None),
            "WintunStartSession": ([vp, DWORD], vp),
            "WintunEndSession": ([vp], None),
            "WintunGetReadWaitEvent": ([vp], HANDLE),
            "WintunReceivePacket": ([vp, ctypes.POINTER(DWORD)], vp),
            "WintunReleaseReceivePacket": ([vp, vp], None),
            "WintunAllocateSendPacket": ([vp, DWORD], vp),
            "WintunSendPacket": ([vp, vp], None),
            "WintunGetRunningDriverVersion": ([], DWORD),
        }
        for fn, (argtypes, restype) in sig.items():
            getattr(dll, fn).argtypes = argtypes
            getattr(dll, fn).restype = restype
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.WaitForSingleObject.argtypes = [HANDLE, DWORD]
        k32.WaitForSingleObject.restype = DWORD
        self._dll, self._k32, self._DWORD = dll, k32, DWORD

    def open(self) -> None:
        if not self.dll_path.exists():
            raise FileNotFoundError(
                f"wintun.dll not found at {self.dll_path}. Download wintun.zip from "
                "https://www.wintun.net and extract bin/<arch>/wintun.dll next to this script.")
        self._load()
        ct = self._ct
        # A deterministic GUID per adapter name: Windows then reuses the same
        # network profile on every run instead of creating "Network 2, 3, ...".
        guid = ct.create_string_buffer(
            uuid.uuid5(uuid.NAMESPACE_DNS, f"capstone-vpn.{self.name}").bytes_le, 16)
        self._adapter = self._dll.WintunCreateAdapter(self.name, "CapstoneVPN", guid)
        if not self._adapter:
            raise ct.WinError(ct.get_last_error())
        ver = self._dll.WintunGetRunningDriverVersion()
        log.info("Wintun adapter %s created (driver %d.%d)", self.name, ver >> 16, ver & 0xFFFF)

        self._session = self._dll.WintunStartSession(self._adapter, self.RING_CAPACITY)
        if not self._session:
            err = ct.get_last_error()
            self.close()
            raise ct.WinError(err)
        self._event = self._dll.WintunGetReadWaitEvent(self._session)
        try:
            self._configure()
        except Exception:
            self.close()
            raise

    def _netsh(self, *args: str, retries: int = 1) -> None:
        cmd = ["netsh", *args]
        for attempt in range(retries):
            r = subprocess.run(cmd, capture_output=True, text=True)
            if r.returncode == 0:
                return
            time.sleep(0.5)
        # netsh reports errors on stdout.
        raise RuntimeError(f"{' '.join(cmd)} failed: {(r.stdout + r.stderr).strip()}")

    def _configure(self) -> None:
        # A freshly created adapter can take a moment to register with the IP
        # stack, so the first netsh call is retried.
        self._netsh("interface", "ipv4", "set", "address", f"name={self.name}",
                    "source=static", f"address={self.iface.ip}",
                    f"mask={self.iface.netmask}", "gateway=none", retries=10)
        self._netsh("interface", "ipv4", "set", "subinterface", self.name,
                    f"mtu={self.mtu}", "store=active")
        # Windows runs Duplicate Address Detection before an address becomes
        # usable. Binding to it fails until then, which makes a simple readiness probe.
        deadline = time.time() + 10
        while True:
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
                    probe.bind((str(self.iface.ip), 0))
                break
            except OSError:
                if time.time() > deadline:
                    raise RuntimeError(f"{self.iface.ip} did not become usable on {self.name}")
                time.sleep(0.2)
        log.info("Adapter %s configured: %s mtu %d", self.name, self.iface.with_prefixlen, self.mtu)

    def read_packets(self, timeout: float) -> list[bytes]:
        ct = self._ct
        if self._k32.WaitForSingleObject(self._event, int(timeout * 1000)) == self.WAIT_FAILED:
            raise ct.WinError(ct.get_last_error())
        packets = []
        size = self._DWORD()
        for _ in range(READ_BATCH):
            ptr = self._dll.WintunReceivePacket(self._session, ct.byref(size))
            if not ptr:
                err = ct.get_last_error()
                if err == self.ERROR_NO_MORE_ITEMS:
                    break
                if err == self.ERROR_HANDLE_EOF:
                    raise OSError("Wintun adapter is shutting down")
                raise ct.WinError(err)
            packets.append(ct.string_at(ptr, size.value))     # copy out of the ring
            self._dll.WintunReleaseReceivePacket(self._session, ptr)
        return packets

    def write(self, pkt: bytes) -> bool:
        ct = self._ct
        ptr = self._dll.WintunAllocateSendPacket(self._session, len(pkt))
        if not ptr:
            if ct.get_last_error() == self.ERROR_BUFFER_OVERFLOW:
                return False                                   # ring full: drop
            raise ct.WinError(ct.get_last_error())
        ct.memmove(ptr, pkt, len(pkt))
        self._dll.WintunSendPacket(self._session, ptr)
        return True

    def close(self) -> None:
        if self._session:
            self._dll.WintunEndSession(self._session)
            self._session = None
        if self._adapter:
            # Closing an adapter we created also removes it, along with its routes.
            self._dll.WintunCloseAdapter(self._adapter)
            self._adapter = None
            log.info("Wintun adapter %s removed", self.name)


def default_wintun_path() -> Path:
    arch = {"amd64": "amd64", "x86_64": "amd64", "arm64": "arm64",
            "x86": "x86", "i386": "x86"}.get(platform.machine().lower(), "amd64")
    for candidate in (SCRIPT_DIR / "wintun.dll", SCRIPT_DIR / "wintun" / "bin" / arch / "wintun.dll"):
        if candidate.exists():
            return candidate
    return SCRIPT_DIR / "wintun.dll"


# =========================================================================== #
# Full-tunnel routing
# =========================================================================== #
class FullTunnelRoutes:
    """Adds and removes the full-tunnel routes described in the module docstring."""

    def __init__(self, server_ip: str, tun_name: str, server_tun_ip: str):
        self.server_ip = server_ip
        self.tun = tun_name
        self.server_tun_ip = server_tun_ip
        self._pinned: list[str] | None = None     # command that removes the host route

    @staticmethod
    def _run(cmd: list[str]) -> subprocess.CompletedProcess:
        r = subprocess.run(cmd, capture_output=True, text=True)
        if r.returncode != 0:
            raise RuntimeError(f"{' '.join(cmd)} failed: {(r.stdout + r.stderr).strip()}")
        return r

    def _original_route(self) -> tuple[str | None, str]:
        """(gateway or None if on-link, interface) currently used to reach the server."""
        if IS_WINDOWS:
            import ctypes
            # MIB_IPFORWARDROW is 14 DWORDs; addresses are in network byte order.
            row = (ctypes.c_uint32 * 14)()
            dest = struct.unpack("<I", socket.inet_aton(self.server_ip))[0]
            err = ctypes.windll.iphlpapi.GetBestRoute(dest, 0, ctypes.byref(row))
            if err:
                raise ctypes.WinError(err)
            gw = socket.inet_ntoa(struct.pack("<I", row[3]))
            ifindex = str(row[4])
            return (None if gw in ("0.0.0.0", self.server_ip) else gw), ifindex
        out = self._run(["ip", "-4", "route", "get", self.server_ip]).stdout.split()
        gw = out[out.index("via") + 1] if "via" in out else None
        return gw, out[out.index("dev") + 1]

    def setup(self) -> None:
        gw, iface = self._original_route()
        if gw:
            if IS_WINDOWS:
                self._run(["netsh", "interface", "ipv4", "add", "route",
                           f"prefix={self.server_ip}/32", f"interface={iface}",
                           f"nexthop={gw}", "store=active"])
                self._pinned = ["netsh", "interface", "ipv4", "delete", "route",
                                f"prefix={self.server_ip}/32", f"interface={iface}", f"nexthop={gw}"]
            else:
                self._run(["ip", "route", "replace", f"{self.server_ip}/32", "via", gw, "dev", iface])
                self._pinned = ["ip", "route", "del", f"{self.server_ip}/32", "via", gw, "dev", iface]
            log.info("Pinned server route %s via %s (%s)", self.server_ip, gw, iface)

        for prefix in ("0.0.0.0/1", "128.0.0.0/1"):
            if IS_WINDOWS:
                self._run(["netsh", "interface", "ipv4", "add", "route", f"prefix={prefix}",
                           f"interface={self.tun}", f"nexthop={self.server_tun_ip}",
                           "metric=1", "store=active"])
            else:
                self._run(["ip", "route", "replace", prefix, "dev", self.tun])
        log.info("Full tunnel: all IPv4 traffic now routed via %s", self.tun)

    def teardown(self) -> None:
        # The /1 routes vanish with the interface; only the pinned host route
        # lives on another interface and must be removed explicitly.
        if self._pinned:
            subprocess.run(self._pinned, capture_output=True)
            self._pinned = None
            log.info("Removed pinned server route")


# =========================================================================== #
# Client core
# =========================================================================== #
class VPNClient:
    """
    Packet pump between a TUN backend and a *connected* UDP socket.

    connect() on a UDP socket makes the kernel discard datagrams from any
    address other than the server. Off-path packet injection is therefore
    filtered before Python ever sees it; AEAD and anti-replay then cover the rest.
    """

    def __init__(self, sock: socket.socket, tun, psk: bytes,
                 tunnel_iface: ipaddress.IPv4Interface, server_tun_ip: str,
                 keepalive: float = 10.0):
        self.sock = sock
        self.sock.settimeout(0.5)
        self.tun = tun
        self.tx_key, self.rx_key = cu.derive_direction_keys(psk)   # tx = client->server
        self.client_ip = socket.inet_aton(str(tunnel_iface.ip))
        self.server_tun_ip = server_tun_ip
        self._server_tun_ip_b = socket.inet_aton(server_tun_ip)
        self._broadcast = socket.inet_aton(str(tunnel_iface.network.broadcast_address))
        self.keepalive = keepalive

        self.replay = cu.AntiReplayFilter()
        self.tx_seq = cu.initial_seq()
        self.stop_event = threading.Event()
        self.counters: collections.Counter[str] = collections.Counter()
        self._threads: list[threading.Thread] = []

        self._ka_seq = 0
        self._ka_sent: dict[int, float] = {}
        self.rtt_ms: float | None = None
        self.last_reply: float | None = None    # monotonic time of last keepalive reply
        self.fatal: BaseException | None = None

    # -- tx: tun -> UDP ----------------------------------------------------- #
    def _send(self, pkt: bytes) -> None:
        wire = cu.encrypt(pkt, self.tx_seq, self.tx_key)
        self.tx_seq += 1                        # only the tx thread touches tx_seq
        try:
            self.sock.send(wire)
        except (BlockingIOError, socket.timeout):
            self.counters["udp_send_dropped"] += 1
            return
        except OSError as exc:                  # e.g. network unreachable
            self.counters["udp_send_error"] += 1
            log.debug("send failed: %s", exc)
            return
        self.counters["tx_packets"] += 1
        self.counters["tx_bytes"] += len(pkt)

    def _send_keepalive(self) -> None:
        """
        An ICMP echo to the server's tunnel IP. It keeps the session (and any
        NAT mapping) alive, makes the client appear on the dashboard immediately,
        and measures tunnel round-trip time. The Pi's kernel answers it.
        """
        self._ka_seq = (self._ka_seq + 1) & 0xFFFF
        # perf_counter, not monotonic: on Windows with Python < 3.13, monotonic()
        # only ticks every ~15.6 ms, which would round a 2 ms RTT down to 0.
        self._ka_sent[self._ka_seq] = time.perf_counter()
        if len(self._ka_sent) > 16:                       # forget unanswered pings
            self._ka_sent.pop(next(iter(self._ka_sent)))
        self._send(build_icmp_echo(socket.inet_ntoa(self.client_ip), self.server_tun_ip,
                                   KEEPALIVE_ICMP_ID, self._ka_seq, b"capstone-vpn-ka"))

    def _tx_loop(self) -> None:
        next_ka = time.monotonic() if self.keepalive > 0 else float("inf")
        try:
            while not self.stop_event.is_set():
                if time.monotonic() >= next_ka:
                    self._send_keepalive()
                    next_ka = time.monotonic() + self.keepalive
                for pkt in self.tun.read_packets(timeout=0.25):
                    reason = outbound_drop_reason(pkt, self.client_ip, self._broadcast)
                    if reason:
                        self.counters[f"local_drop_{reason}"] += 1
                        continue
                    self._send(pkt)
        except Exception as exc:                # adapter vanished etc.: stop the client
            self.fatal = exc
            self.stop_event.set()

    # -- rx: UDP -> tun ----------------------------------------------------- #
    def handle_datagram(self, data: bytes) -> None:
        try:
            seq, pkt = cu.decrypt(data, self.rx_key)
        except cu.MalformedPacketError:
            self.counters["malformed"] += 1
            return
        except cu.DecryptionError:
            self.counters["auth_failed"] += 1
            return
        if self.replay.accept(seq) is not cu.ReplayVerdict.ACCEPT:      # only after auth
            self.counters["replay_dropped"] += 1
            return

        ka = match_keepalive_reply(pkt, self._server_tun_ip_b, self.client_ip)
        if ka is not None:                      # our own keepalive: consume it
            sent = self._ka_sent.pop(ka, None)
            if sent is not None:
                first = self.last_reply is None
                self.rtt_ms = (time.perf_counter() - sent) * 1000
                self.last_reply = time.monotonic()
                if first:
                    log.info("Tunnel UP: server %s answered (rtt %.1f ms)",
                             self.server_tun_ip, self.rtt_ms)
            return

        if self.tun.write(pkt):
            self.counters["rx_packets"] += 1
            self.counters["rx_bytes"] += len(pkt)
        else:
            self.counters["tun_write_dropped"] += 1

    def _rx_loop(self) -> None:
        while not self.stop_event.is_set():
            try:
                data = self.sock.recv(MAX_READ)
            except socket.timeout:
                continue
            except ConnectionResetError:
                # Windows reports an ICMP "port unreachable" (server not
                # running) as a reset on the next recv() of a UDP socket.
                self.counters["server_unreachable"] += 1
                time.sleep(0.2)
                continue
            except OSError as exc:
                if self.stop_event.is_set():
                    break
                self.counters["udp_recv_error"] += 1
                log.debug("recv failed: %s", exc)
                time.sleep(0.2)
                continue
            self.handle_datagram(data)

    # -- lifecycle ---------------------------------------------------------- #
    @property
    def tunnel_up(self) -> bool:
        if self.last_reply is None:
            return False
        return time.monotonic() - self.last_reply < max(3 * self.keepalive, 5)

    def start(self) -> None:
        self._threads = [threading.Thread(target=self._tx_loop, name="tx", daemon=True),
                         threading.Thread(target=self._rx_loop, name="rx", daemon=True)]
        for t in self._threads:
            t.start()

    def stop(self) -> None:
        self.stop_event.set()
        for t in self._threads:
            t.join(2)


# =========================================================================== #
# Entry point
# =========================================================================== #
def is_admin() -> bool:
    if IS_WINDOWS:
        import ctypes
        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except OSError:
            return False
    return os.geteuid() == 0


def load_psk(key_arg: str) -> bytes:
    """--key may be a key file path or the key itself (hex/base64). $VPN_PSK wins."""
    if os.environ.get("VPN_PSK"):
        return cu.load_key()
    if Path(key_arg).exists():
        return cu.load_key(key_arg)
    log.warning("--key given inline; it is visible in the process list. Prefer a key file.")
    return cu.parse_key(key_arg)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Custom ChaCha20-Poly1305 Layer-3 VPN client")
    p.add_argument("--server-ip", default=DEFAULT_SERVER,
                   help="VPN server IP or hostname (default %(default)s)")
    p.add_argument("--server-port", type=int, default=DEFAULT_PORT)
    p.add_argument("--key", default=str(SCRIPT_DIR / "psk.key"),
                   help="pre-shared key file, or the key as hex/base64 text")
    p.add_argument("--tun", default="tun0", help="interface/adapter name")
    p.add_argument("--tun-ip", default=DEFAULT_TUN_IP, help="client tunnel address/prefix")
    p.add_argument("--server-tun-ip", default=DEFAULT_SERVER_TUN_IP)
    p.add_argument("--mtu", type=int, default=DEFAULT_MTU)
    p.add_argument("--full-tunnel", action="store_true",
                   help="route ALL IPv4 traffic through the VPN (default: only the VPN subnet)")
    p.add_argument("--keepalive", type=float, default=10.0,
                   help="seconds between keepalive pings; 0 disables")
    p.add_argument("--stats-interval", type=float, default=5.0)
    p.add_argument("--wintun-dll", type=Path, default=None, help="path to wintun.dll (Windows)")
    p.add_argument("-v", "--verbose", action="store_true")
    p.add_argument("--selftest", action="store_true", help="run unit tests and exit")
    return p.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(asctime)s %(levelname)-7s %(message)s")

    if not is_admin():
        log.error("Creating a TUN adapter needs %s.",
                  "an Administrator terminal" if IS_WINDOWS else "root (sudo)")
        return 1
    try:
        psk = load_psk(args.key)
    except (cu.CryptoError, OSError) as exc:
        log.error("Could not load key: %s", exc)
        return 1

    try:
        server_ip = socket.getaddrinfo(args.server_ip, args.server_port, socket.AF_INET,
                                       socket.SOCK_DGRAM)[0][4][0]
    except socket.gaierror as exc:
        log.error("Cannot resolve %s: %s", args.server_ip, exc)
        return 1

    if args.full_tunnel and IS_WINDOWS and ipaddress.IPv4Address(server_ip) in ICS_SUBNET:
        log.error("Refusing --full-tunnel: %s is on the Windows ICS subnet %s, so this PC is "
                  "the server's Internet gateway. Full tunnel would loop the server's own "
                  "traffic back into the VPN. Use split tunnel here, or full tunnel from "
                  "another machine (e.g. the Kali VM).", server_ip, ICS_SUBNET)
        return 1

    tunnel_iface = ipaddress.IPv4Interface(args.tun_ip)
    if IS_WINDOWS:
        tun = WintunTun(args.tun, tunnel_iface, args.mtu, args.wintun_dll or default_wintun_path())
    else:
        tun = LinuxTun(args.tun, tunnel_iface, args.mtu)

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    routes: FullTunnelRoutes | None = None
    client: VPNClient | None = None
    try:
        sock.connect((server_ip, args.server_port))    # no packets sent; sets the peer filter
        tun.open()
        if args.full_tunnel:
            routes = FullTunnelRoutes(server_ip, tun.name, args.server_tun_ip)
            routes.setup()

        client = VPNClient(sock, tun, psk, tunnel_iface, args.server_tun_ip, args.keepalive)
        stop = client.stop_event

        def _on_signal(signum, _frame):
            log.info("Received %s, disconnecting", signal.Signals(signum).name)
            stop.set()

        signal.signal(signal.SIGINT, _on_signal)
        if hasattr(signal, "SIGTERM"):
            signal.signal(signal.SIGTERM, _on_signal)

        log.info("Tunnel %s -> udp://%s:%d (%s tunnel, mtu %d)", tunnel_iface, server_ip,
                 args.server_port, "full" if args.full_tunnel else "split", args.mtu)
        client.start()

        # Main thread: periodic status line until Ctrl+C.
        prev, prev_t = collections.Counter(client.counters), time.monotonic()
        while not stop.wait(args.stats_interval):
            now, cur = time.monotonic(), collections.Counter(client.counters)
            dt = now - prev_t
            # Local filtering of OS chatter is expected; real errors are listed separately.
            filtered = sum(v for k, v in cur.items() if k.startswith("local_drop_"))
            errors = {k: v for k, v in cur.items() if not k.startswith("local_drop_")
                      and k not in ("tx_packets", "tx_bytes", "rx_packets", "rx_bytes")}
            log.info("%s | tx %.1f pkt/s %.1f kB/s | rx %.1f pkt/s %.1f kB/s | rtt %s "
                     "| filtered %d | errors %s",
                     "UP" if client.tunnel_up else "DOWN (no keepalive reply)",
                     (cur["tx_packets"] - prev["tx_packets"]) / dt,
                     (cur["tx_bytes"] - prev["tx_bytes"]) / dt / 1024,
                     (cur["rx_packets"] - prev["rx_packets"]) / dt,
                     (cur["rx_bytes"] - prev["rx_bytes"]) / dt / 1024,
                     f"{client.rtt_ms:.1f} ms" if client.rtt_ms is not None else "-",
                     filtered, errors or "none")
            prev, prev_t = cur, now
        if client.fatal:
            log.error("Tunnel stopped: %s", client.fatal)
            return 1
    except Exception:
        log.exception("Fatal error")
        return 1
    finally:
        if client is not None:
            client.stop()
        if routes is not None:
            routes.teardown()
        tun.close()
        sock.close()
        log.info("Disconnected")
    return 0


# =========================================================================== #
# Self-tests:  python vpn_client.py --selftest   (no root/admin required)
# =========================================================================== #
def _run_selftests() -> int:
    import queue
    import unittest

    class FakeTun:
        """Stands in for tun0: `inject` = OS sends a packet, `written` = we delivered one."""

        def __init__(self):
            self.inject: queue.Queue = queue.Queue()
            self.written: queue.Queue = queue.Queue()
            self.name = "fake0"

        def read_packets(self, timeout: float) -> list[bytes]:
            try:
                pkts = [self.inject.get(timeout=timeout)]
            except queue.Empty:
                return []
            while not self.inject.empty():
                pkts.append(self.inject.get_nowait())
            return pkts

        def write(self, pkt: bytes) -> bool:
            self.written.put(pkt)
            return True

        def close(self) -> None:
            pass

    def udp_pkt(src: str, dst: str, payload: bytes = b"hello") -> bytes:
        udp = struct.pack("!HHHH", 40000, 53, 8 + len(payload), 0) + payload
        hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 0, 0x4000, 64, 17, 0,
                          socket.inet_aton(src), socket.inet_aton(dst))
        return hdr + udp

    def wait_for(cond, timeout=2.0) -> bool:
        end = time.time() + timeout
        while time.time() < end:
            if cond():
                return True
            time.sleep(0.01)
        return False

    class TestPacketHelpers(unittest.TestCase):
        def test_icmp_checksums_valid(self):
            pkt = build_icmp_echo("10.8.0.2", "10.8.0.1", KEEPALIVE_ICMP_ID, 7, b"abc")
            self.assertEqual(inet_checksum(pkt[:20]), 0)        # valid header sums to 0
            self.assertEqual(inet_checksum(pkt[20:]), 0)
            self.assertEqual(len(pkt), 20 + 8 + 3)

        def test_match_keepalive_reply(self):
            srv, cli = socket.inet_aton("10.8.0.1"), socket.inet_aton("10.8.0.2")
            req = build_icmp_echo("10.8.0.1", "10.8.0.2", KEEPALIVE_ICMP_ID, 9)
            reply = req[:20] + b"\x00" + req[21:]                # type 8 -> 0
            self.assertEqual(match_keepalive_reply(reply, srv, cli), 9)
            self.assertIsNone(match_keepalive_reply(req, srv, cli))   # still a request
            other = build_icmp_echo("10.8.0.1", "10.8.0.2", 1234, 9)
            self.assertIsNone(match_keepalive_reply(other[:20] + b"\x00" + other[21:], srv, cli))

        def test_outbound_filter(self):
            me, bc = socket.inet_aton("10.8.0.2"), socket.inet_aton("10.8.0.255")
            self.assertIsNone(outbound_drop_reason(udp_pkt("10.8.0.2", "10.8.0.1"), me, bc))
            self.assertIsNone(outbound_drop_reason(udp_pkt("10.8.0.2", "1.1.1.1"), me, bc))
            self.assertEqual(outbound_drop_reason(b"\x60" + bytes(39), me, bc), "not_ipv4")
            self.assertEqual(outbound_drop_reason(udp_pkt("10.8.0.2", "224.0.0.251"), me, bc),
                             "multicast_broadcast")
            self.assertEqual(outbound_drop_reason(udp_pkt("10.8.0.2", "10.8.0.255"), me, bc),
                             "multicast_broadcast")
            self.assertEqual(outbound_drop_reason(udp_pkt("192.168.1.5", "1.1.1.1"), me, bc),
                             "wrong_source")

    class _ClientHarness(unittest.TestCase):
        """The real client threads against a fake TUN and a fake server socket."""

        keepalive = 0.0

        def setUp(self):
            self.psk = cu.generate_key()
            self.c2s, self.s2c = cu.derive_direction_keys(self.psk)
            self.server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self.server.bind(("127.0.0.1", 0))
            self.server.settimeout(2)
            self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self.sock.connect(self.server.getsockname())
            self.tun = FakeTun()
            self.client = VPNClient(self.sock, self.tun, self.psk,
                                    ipaddress.IPv4Interface("10.8.0.2/24"), "10.8.0.1",
                                    keepalive=self.keepalive)
            self.client.start()
            self.server_seq = cu.initial_seq()

        def tearDown(self):
            self.client.stop()
            self.sock.close()
            self.server.close()

        def server_send(self, pkt: bytes, seq: int | None = None, key: bytes | None = None) -> bytes:
            if seq is None:
                seq, self.server_seq = self.server_seq, self.server_seq + 1
            wire = cu.encrypt(pkt, seq, key or self.s2c)
            self.server.sendto(wire, self.sock.getsockname())
            return wire

    class TestClientFlow(_ClientHarness):
        def test_tx_encrypts_with_increasing_seq(self):
            pkts = [udp_pkt("10.8.0.2", "1.1.1.1", bytes([i]) * 10) for i in range(3)]
            for p in pkts:
                self.tun.inject.put(p)
            got = [cu.decrypt(self.server.recv(MAX_READ), self.c2s) for _ in pkts]
            self.assertEqual([p for _, p in got], pkts)
            seqs = [s for s, _ in got]
            self.assertEqual(seqs, sorted(seqs))
            self.assertEqual(len(set(seqs)), 3)
            self.assertLess(abs(seqs[0] - cu.initial_seq()), 10_000_000)   # clock-based start

        def test_tx_local_filter(self):
            self.tun.inject.put(b"\x60" + bytes(39))
            self.tun.inject.put(udp_pkt("10.8.0.2", "224.0.0.251"))
            self.assertTrue(wait_for(lambda: self.client.counters["local_drop_not_ipv4"] == 1
                                     and self.client.counters["local_drop_multicast_broadcast"] == 1))
            self.server.settimeout(0.3)
            with self.assertRaises(socket.timeout):
                self.server.recv(MAX_READ)

        def test_rx_decrypts_into_tun(self):
            reply = udp_pkt("1.1.1.1", "10.8.0.2", b"answer")
            self.server_send(reply)
            self.assertEqual(self.tun.written.get(timeout=2), reply)

        def test_rx_replay_and_bad_key_dropped(self):
            wire = self.server_send(udp_pkt("1.1.1.1", "10.8.0.2"))
            self.tun.written.get(timeout=2)
            self.server.sendto(wire, self.sock.getsockname())                  # replay
            self.server_send(udp_pkt("1.1.1.1", "10.8.0.2"), key=self.c2s)     # wrong direction
            self.server.sendto(b"junk", self.sock.getsockname())
            self.assertTrue(wait_for(lambda: self.client.counters["replay_dropped"] == 1
                                     and self.client.counters["auth_failed"] == 1
                                     and self.client.counters["malformed"] == 1))
            self.assertTrue(self.tun.written.empty())

        def test_connected_socket_ignores_other_senders(self):
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as stranger:
                stranger.sendto(cu.encrypt(udp_pkt("1.1.1.1", "10.8.0.2"), 1, self.s2c),
                                self.sock.getsockname())
            time.sleep(0.3)
            self.assertTrue(self.tun.written.empty())

    class TestKeepalive(_ClientHarness):
        keepalive = 30.0

        def test_keepalive_roundtrip(self):
            seq, ping = cu.decrypt(self.server.recv(MAX_READ), self.c2s)     # sent at start
            self.assertEqual(ping[20], 8)                                     # echo request
            # Swap src/dst and turn the request into a reply (type 8 -> 0).
            reply = ping[:12] + ping[16:20] + ping[12:16] + b"\x00" + ping[21:]
            self.server_send(reply)
            self.assertTrue(wait_for(lambda: self.client.tunnel_up))
            self.assertIsNotNone(self.client.rtt_ms)
            self.assertTrue(self.tun.written.empty())                         # consumed, not delivered

    cases = [TestPacketHelpers, TestClientFlow, TestKeepalive]

    # Integration against the real server core (Linux only: vpn_server needs fcntl).
    try:
        import vpn_server
    except ImportError:
        vpn_server = None

    if vpn_server is not None:
        class TestAgainstRealServer(unittest.TestCase):
            def test_end_to_end(self):
                psk = cu.generate_key()
                kern, user = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
                kern.settimeout(2)
                srv_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                srv_sock.bind(("127.0.0.1", 0))
                server = vpn_server.VPNServer(srv_sock, user.fileno(), psk,
                                              ipaddress.IPv4Interface("10.8.0.1/24"))
                st = threading.Thread(target=server.run, daemon=True)
                st.start()
                csock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                csock.connect(srv_sock.getsockname())
                tun = FakeTun()
                client = VPNClient(csock, tun, psk, ipaddress.IPv4Interface("10.8.0.2/24"),
                                   "10.8.0.1", keepalive=30.0)
                client.start()
                try:
                    # Keepalive reaches the server's TUN; play the Pi kernel and answer it.
                    ping = kern.recv(MAX_READ)
                    self.assertEqual(inet_checksum(ping[:20]), 0)
                    kern.send(ping[:12] + ping[16:20] + ping[12:16] + b"\x00" + ping[21:])
                    self.assertTrue(wait_for(lambda: client.tunnel_up))
                    self.assertIn("10.8.0.2", server.sessions)
                    # Application traffic both ways.
                    out = udp_pkt("10.8.0.2", "1.1.1.1", b"q")
                    tun.inject.put(out)
                    self.assertEqual(kern.recv(MAX_READ), out)
                    back = udp_pkt("1.1.1.1", "10.8.0.2", b"a")
                    kern.send(back)
                    self.assertEqual(tun.written.get(timeout=2), back)
                finally:
                    client.stop()
                    server.stop()
                    st.join(2)
                    for s in (kern, user, srv_sock, csock):
                        s.close()

        cases.append(TestAgainstRealServer)

    logging.basicConfig(level=logging.WARNING)
    suite = unittest.TestSuite()
    for case in cases:
        suite.addTests(unittest.defaultTestLoader.loadTestsFromTestCase(case))
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    if vpn_server is None:
        print("(server integration test skipped: vpn_server needs Linux)")
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    if "--selftest" in sys.argv:
        sys.exit(_run_selftests())
    sys.exit(main())
