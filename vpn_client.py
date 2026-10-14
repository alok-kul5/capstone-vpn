#!/usr/bin/env python3
"""
vpn_client.py - Client for the custom ChaCha20-Poly1305 Layer-3 VPN.

Runs on Linux (native /dev/net/tun) and on Windows (Wintun driver).

    One-time setup (protocol v2: per-client keys):
      python handshake.py genkey > client.key          # keep private
      python handshake.py pubkey client.key            # register this on the server:
      (Pi) python3 peers.py add --name <name> --pubkey <key> --ip 10.8.0.2
      copy the server public key (printed when the server starts) into server.pub
    Or let the Pi do all of that: `python3 peers.py enroll --name <name>` writes
    client.key + server.pub + client.conf for a new device (copy them next to the app).

    client.conf (optional JSON next to this script) sets this device's defaults:
      {"server": "alok.local", "port": 5555, "tunnel_ip": "10.8.0.3/24"}
    Command-line flags still win over it.

    Linux:    sudo python3 vpn_client.py --server-ip 192.168.137.42
    Windows:  (Administrator PowerShell)
              python vpn_client.py --server-ip 192.168.137.42
    Tests:    python vpn_client.py --selftest          (no root/admin needed)

What the client does
--------------------
    applications ──> OS routing table ──> tun0 (10.8.0.2) ──read──> [this program]
                                                                        │ drop non-IPv4 / multicast / broadcast
                                                                        │ (first: 1-RTT handshake -> fresh session keys)
                                                                        │ encrypt with the session's client->server key
                                                                        ▼
                                                   UDP datagram to 192.168.137.42:5555 (the Pi)

    [this program] <── UDP datagram from the Pi
        │ find the session by index, decrypt, then AntiReplayFilter.accept(seq)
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
Every tunnelled packet grows by 72 bytes:
    outer IPv4 (20) + UDP (8) + v2 header: type + index (8) + seq + nonce (20)
    + Poly1305 tag (16)
tun0 MTU 1420 -> largest outer packet 1492 <= 1500 (Ethernet), so tunnel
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
import json
import atexit
import logging
import logging.handlers
import queue
import os
import platform
import secrets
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
import handshake as hs

log = logging.getLogger("vpn_client")

IS_WINDOWS = sys.platform == "win32"
SCRIPT_DIR = Path(__file__).resolve().parent

# The Pi's mDNS name: it resolves on any network the Pi joins (Ethernet/ICS,
# home Wi-Fi, a phone hotspot), so the client doesn't depend on one IP address.
# A network that blocks mDNS needs the IP in client.conf or --server-ip.
DEFAULT_SERVER = "alok.local"
DEFAULT_PORT = 5555
DEFAULT_TUN_IP = "10.8.0.2/24"
DEFAULT_SERVER_TUN_IP = "10.8.0.1"
DEFAULT_MTU = 1420              # 1420 + 64 bytes overhead = 1484 <= 1500
MAX_READ = 65535
CLIENT_CONF = SCRIPT_DIR / "client.conf"
READ_BATCH = 64
KEEPALIVE_ICMP_ID = 0x5650      # "VP": identifies our keepalive pings
# The ICS rule lives in killswitch.py (stdlib only) so the client and the
# standalone kill switch apply exactly the same check.
from killswitch import ICS_SUBNET, ics_gateway_conflict  # noqa: E402


# =========================================================================== #
# Server address resolution (DNS, then our own mDNS query for *.local)
# =========================================================================== #
MDNS_GROUP = ("224.0.0.251", 5353)


def _mdns_query(name: str, txid: int) -> bytes:
    """One A question with the QU bit (RFC 6762 5.4): 'reply to me by unicast'."""
    qname = b"".join(bytes([len(label)]) + label.encode("ascii") for label in name.rstrip(".").split("."))
    return struct.pack("!HHHHHH", txid, 0, 1, 0, 0, 0) + qname + b"\x00" + struct.pack("!HH", 1, 0x8001)


def _skip_dns_name(msg: bytes, off: int) -> int:
    while True:
        n = msg[off]
        if n == 0:
            return off + 1
        if n & 0xC0 == 0xC0:                    # compression pointer: 2 bytes, name ends here
            return off + 2
        off += 1 + n


def _read_dns_name(msg: bytes, off: int) -> str:
    labels, hops = [], 0
    while hops < 32:
        n = msg[off]
        if n == 0:
            break
        if n & 0xC0 == 0xC0:
            off, hops = ((n & 0x3F) << 8) | msg[off + 1], hops + 1
            continue
        labels.append(msg[off + 1:off + 1 + n].decode("ascii", "replace"))
        off += 1 + n
    return ".".join(labels).lower()


def parse_mdns_answer(msg: bytes, name: str) -> str | None:
    """IPv4 address of `name` from an mDNS/DNS response, or None (malformed input -> None)."""
    try:
        _, flags, qd, an, ns, ar = struct.unpack_from("!HHHHHH", msg)
        if not flags & 0x8000:                  # a query, not a response
            return None
        off = 12
        for _ in range(qd):
            off = _skip_dns_name(msg, off) + 4
        for _ in range(an + ns + ar):
            rname = _read_dns_name(msg, off)
            off = _skip_dns_name(msg, off)
            rtype, _, _, rdlen = struct.unpack_from("!HHIH", msg, off)
            off += 10
            if rtype == 1 and rdlen == 4 and rname == name.rstrip(".").lower():
                return socket.inet_ntoa(msg[off:off + 4])
            off += rdlen
    except (struct.error, IndexError, UnicodeError):
        pass
    return None


def local_ipv4_addresses() -> list[str]:
    try:
        infos = socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET)
    except OSError:
        return []
    return sorted({i[4][0] for i in infos if not i[4][0].startswith("127.")})


def mdns_resolve(name: str, timeout: float = 2.0) -> str | None:
    """
    Resolve `name` (e.g. alok.local) by asking the LAN directly.

    Windows resolves .local itself, but its firewall drops the multicast
    replies on networks marked "Public" (most hotspots and new Wi-Fi), so
    the lookup fails although the Pi answers. A QU query sent from our own
    socket gets a unicast reply to that socket, which the firewall allows.
    It goes out on every local IPv4 address because the default multicast
    interface may be the wrong adapter (ICS Ethernet, VMware, ...).
    """
    socks = []
    txid = secrets.randbits(16)
    for addr in local_ipv4_addresses() or ["0.0.0.0"]:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 255)
            if addr != "0.0.0.0":
                s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(addr))
            s.bind((addr, 0))
            s.setblocking(False)
            s.sendto(_mdns_query(name, txid), MDNS_GROUP)
            socks.append(s)
        except OSError:
            s.close()
    deadline = time.monotonic() + timeout
    try:
        while socks and (left := deadline - time.monotonic()) > 0:
            ready, _, _ = select.select(socks, [], [], left)
            for s in ready:
                try:
                    data, _ = s.recvfrom(2048)
                except OSError:
                    continue
                ip = parse_mdns_answer(data, name)
                if ip:
                    return ip
    finally:
        for s in socks:
            s.close()
    return None


def resolve_server(host: str, port: int) -> str | None:
    """
    IPv4 address for the server, or None.

    *.local: our own mDNS query first (~0.1 s), because a failing Windows
    lookup takes ~9 s on a "Public" network; the OS resolver is the fallback.
    Anything else (IP literal, DNS name): the OS resolver only.
    """
    if host.lower().rstrip(".").endswith(".local"):
        ip = mdns_resolve(host, timeout=1.5)
        if ip:
            log.debug("Resolved %s -> %s with our own mDNS query", host, ip)
            return ip
    try:
        return socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_DGRAM)[0][4][0]
    except (socket.gaierror, UnicodeError, OSError):
        return None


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
        # Wintun signals the read event only when its ring goes from EMPTY to
        # non-empty. So the correct pattern is: drain first, and wait only when
        # the ring is empty. Waiting before every read stalls for the full
        # timeout whenever packets are left over from the previous batch, which
        # capped throughput at ~3.8 Mbit/s in the first live benchmark.
        packets = self._drain()
        if packets:
            return packets
        ct = self._ct
        if self._k32.WaitForSingleObject(self._event, int(timeout * 1000)) == self.WAIT_FAILED:
            raise ct.WinError(ct.get_last_error())
        return self._drain()

    def _drain(self) -> list[bytes]:
        ct = self._ct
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
def _run_command(cmd: list[str], check: bool = True) -> subprocess.CompletedProcess:
    r = subprocess.run(cmd, capture_output=True, text=True)
    if check and r.returncode != 0:
        raise RuntimeError(f"{' '.join(cmd)} failed: {(r.stdout + r.stderr).strip()}")
    return r


def _windows_best_route(server_ip: str) -> tuple[str, str]:
    """(next hop, interface index) Windows would use for server_ip (iphlpapi GetBestRoute)."""
    import ctypes
    # MIB_IPFORWARDROW is 14 DWORDs; addresses are in network byte order.
    row = (ctypes.c_uint32 * 14)()
    dest = struct.unpack("<I", socket.inet_aton(server_ip))[0]
    err = ctypes.windll.iphlpapi.GetBestRoute(dest, 0, ctypes.byref(row))
    if err:
        raise ctypes.WinError(err)
    return socket.inet_ntoa(struct.pack("<I", row[3])), str(row[4])


class FullTunnelRoutes:
    """
    Adds and removes the full-tunnel routes described in the module docstring.

    `windows`, `runner` and `best_route` can be injected so the self-tests can
    check the exact commands without changing any real routes.
    """

    def __init__(self, server_ip: str, tun_name: str, server_tun_ip: str,
                 windows: bool | None = None, runner=None, best_route=None):
        self.server_ip = server_ip
        self.tun = tun_name
        self.server_tun_ip = server_tun_ip
        self.windows = IS_WINDOWS if windows is None else windows
        self.runner = runner or _run_command
        self.best_route = best_route or _windows_best_route
        self._pinned: list[str] | None = None     # command that removes the host route

    def _original_route(self) -> tuple[str | None, str]:
        """(gateway or None if on-link, interface) currently used to reach the server."""
        if self.windows:
            gw, ifindex = self.best_route(self.server_ip)
            return (None if gw in ("0.0.0.0", self.server_ip) else gw), ifindex
        out = self.runner(["ip", "-4", "route", "get", self.server_ip]).stdout.split()
        gw = out[out.index("via") + 1] if "via" in out else None
        return gw, out[out.index("dev") + 1]

    def setup(self) -> None:
        gw, iface = self._original_route()
        if gw:
            if self.windows:
                self.runner(["netsh", "interface", "ipv4", "add", "route",
                             f"prefix={self.server_ip}/32", f"interface={iface}",
                             f"nexthop={gw}", "store=active"])
                self._pinned = ["netsh", "interface", "ipv4", "delete", "route",
                                f"prefix={self.server_ip}/32", f"interface={iface}", f"nexthop={gw}"]
            else:
                self.runner(["ip", "route", "replace", f"{self.server_ip}/32", "via", gw, "dev", iface])
                self._pinned = ["ip", "route", "del", f"{self.server_ip}/32", "via", gw, "dev", iface]
            log.info("Pinned server route %s via %s (%s)", self.server_ip, gw, iface)

        for prefix in ("0.0.0.0/1", "128.0.0.0/1"):
            if self.windows:
                self.runner(["netsh", "interface", "ipv4", "add", "route", f"prefix={prefix}",
                             f"interface={self.tun}", f"nexthop={self.server_tun_ip}",
                             "metric=1", "store=active"])
            else:
                self.runner(["ip", "route", "replace", prefix, "dev", self.tun])
        log.info("Full tunnel: all IPv4 traffic now routed via %s", self.tun)

    def teardown(self) -> None:
        # The /1 routes vanish with the interface; only the pinned host route
        # lives on another interface and must be removed explicitly.
        if self._pinned:
            self.runner(self._pinned, check=False)
            self._pinned = None
            log.info("Removed pinned server route")


# =========================================================================== #
# Client core (protocol v2)
# =========================================================================== #
class VPNClient:
    """
    Packet pump between a TUN backend and a *connected* UDP socket, plus the
    initiator side of the v2 handshake (handshake.py).

    Session lifecycle (driven by the tx thread, checked every <= 0.25 s):
      * no session, or the session is older than 120 s -> send an INITIATION
      * no RESPONSE within 5 s                          -> resend (new ephemeral key)
      * COOKIE REPLY (server under load)                -> resend at once with mac2
      * RESPONSE                                        -> new session becomes `current`;
            the old one stays as `previous` so in-flight packets still decrypt;
            an empty DATA packet is sent at once (key confirmation)
      * sessions are never used after 180 s
      * nothing received for 15 s despite keepalives   -> handshake again
            (the server probably restarted and no longer knows the session)
    Packets the OS sends before the first handshake completes are held in a
    small queue and flushed when it completes, so the first ping isn't lost.

    connect() on the UDP socket makes the kernel discard datagrams from any
    address other than the server; AEAD and anti-replay cover the rest.
    """

    PENDING_QUEUE = 32
    # If nothing authentic has arrived for this long although keepalives are
    # being sent every `keepalive` seconds, assume the server lost the session
    # (e.g. it restarted) and handshake again instead of waiting for the
    # 2-minute rekey. Same idea as WireGuard's "no reply -> rehandshake" timer.
    DEAD_SESSION_TIMEOUT = 15.0

    def __init__(self, sock: socket.socket, tun, static_key, server_pub: bytes,
                 tunnel_iface: ipaddress.IPv4Interface, server_tun_ip: str,
                 keepalive: float = 10.0):
        self.sock = sock
        self.sock.settimeout(0.5)
        self.tun = tun
        self.static = static_key
        self.static_pub = hs.public_bytes(static_key)
        self.server_pub = server_pub
        self.client_ip = socket.inet_aton(str(tunnel_iface.ip))
        self.server_tun_ip = server_tun_ip
        self._server_tun_ip_b = socket.inet_aton(server_tun_ip)
        self._broadcast = socket.inet_aton(str(tunnel_iface.network.broadcast_address))
        self.keepalive = keepalive

        self._lock = threading.Lock()              # guards the session slots below
        self.current: hs.Session | None = None
        self.previous: hs.Session | None = None
        self.pending: hs.InitiatorState | None = None
        self._last_init = 0.0                      # monotonic time the last initiation was sent
        self.cookie: bytes | None = None
        self._cookie_time = 0.0
        self.handshakes = 0
        self._last_rx = 0.0                        # monotonic time of last authentic packet
        self._queue: collections.deque[bytes] = collections.deque(maxlen=self.PENDING_QUEUE)

        self.stop_event = threading.Event()
        self.counters: collections.Counter[str] = collections.Counter()
        self._threads: list[threading.Thread] = []
        self._ka_seq = 0
        self._ka_sent: dict[int, float] = {}
        self._ka_now = threading.Event()           # send a keepalive ping right after a handshake
        self.rtt_ms: float | None = None
        self.last_reply: float | None = None       # monotonic time of last keepalive reply
        self.fatal: BaseException | None = None

    # -- handshake (initiator) ---------------------------------------------- #
    def _maybe_handshake(self) -> None:
        now = time.monotonic()
        with self._lock:
            cur = self.current
            dead = (cur is not None and self.keepalive > 0
                    and now - self._last_rx > max(self.DEAD_SESSION_TIMEOUT, 1.5 * self.keepalive))
            if cur is not None and not cur.needs_rekey and not cur.expired and not dead:
                return
            if dead and self.pending is None:
                log.warning("No reply from the server for %.0f s: re-establishing the session "
                            "(did the server restart?)", now - self._last_rx)
            if self.pending is not None and now - self._last_init < hs.REKEY_TIMEOUT:
                return                              # still waiting for the response
            cookie = self.cookie if now - self._cookie_time < hs.COOKIE_SECRET_LIFETIME - 10 else None
            msg, self.pending = hs.create_initiation(self.static, self.server_pub, cookie=cookie)
            retry = self._last_init and cur is None
            self._last_init = now
        try:
            self.sock.send(msg)
        except OSError as exc:
            self.counters["udp_send_error"] += 1
            log.debug("initiation send failed: %s", exc)
            return
        self.counters["handshake_initiations"] += 1
        if retry:
            log.info("No handshake response yet; retrying (is the server running and is this "
                     "client's public key in its peers.json?)")

    def _complete_handshake(self, data: bytes) -> None:
        with self._lock:
            st = self.pending
        if st is None:
            self.counters["unexpected_response"] += 1
            return
        if not hs.verify_mac1(self.static_pub, data):      # responses are keyed to OUR public key
            self.counters["handshake_bad_mac1"] += 1
            return
        try:
            remote, send_key, recv_key = hs.consume_response(st, self.static, data)
        except hs.HandshakeError as exc:
            self.counters[f"handshake_{exc.reason}"] += 1
            return
        sess = hs.Session(st.sender_index, remote, send_key, recv_key, is_initiator=True)
        with self._lock:
            if self.pending is not st:                     # superseded meanwhile
                return
            self.previous, self.current, self.pending = self.current, sess, None
            self._last_rx = time.monotonic()
            self.handshakes += 1
            n = self.handshakes
        log.info("Handshake %s with server (session #%d, %.0f ms)",
                 "complete" if n == 1 else "renewed (rekey)", n,
                 (time.monotonic() - st.created) * 1000)
        self._send_wire(sess.seal(b""), 0)                 # key confirmation
        self._ka_now.set()

    def _handle_cookie(self, data: bytes) -> None:
        with self._lock:
            st = self.pending
        if st is None:
            return
        try:
            idx, cookie = hs.open_cookie_reply(self.server_pub, data, st.mac1)
        except hs.HandshakeError:
            self.counters["bad_cookie_reply"] += 1
            return
        if idx != st.sender_index:
            return
        with self._lock:
            self.cookie, self._cookie_time = cookie, time.monotonic()
            self._last_init = 0.0                          # retry right away, now with mac2
        self.counters["cookie_received"] += 1
        log.info("Server is under load: received a cookie, retrying the handshake")

    # -- tx: tun -> UDP ----------------------------------------------------- #
    def _session_for_send(self) -> hs.Session | None:
        with self._lock:
            s = self.current
        return s if s is not None and not s.expired else None

    def _send_wire(self, wire: bytes, plain_len: int) -> None:
        try:
            self.sock.send(wire)
        except (BlockingIOError, socket.timeout):
            self.counters["udp_send_dropped"] += 1
            return
        except OSError as exc:
            self.counters["udp_send_error"] += 1
            log.debug("send failed: %s", exc)
            return
        if plain_len:
            self.counters["tx_packets"] += 1
            self.counters["tx_bytes"] += plain_len

    def _send(self, pkt: bytes) -> None:
        sess = self._session_for_send()
        if sess is None:
            self._queue.append(pkt)                        # hold until the handshake completes
            self.counters["queued_no_session"] += 1
            return
        self._send_wire(sess.seal(pkt), len(pkt))

    def _send_keepalive(self) -> None:
        """
        ICMP echo to the server's tunnel IP: keeps the session (and any NAT
        mapping) alive, makes the client show as active on the dashboard, and
        measures tunnel round-trip time. The Pi's kernel answers it.
        """
        if self._session_for_send() is None:
            return
        self._ka_seq = (self._ka_seq + 1) & 0xFFFF
        # perf_counter, not monotonic: on Windows with Python < 3.13, monotonic()
        # only ticks every ~15.6 ms, which would round a 2 ms RTT down to 0.
        self._ka_sent[self._ka_seq] = time.perf_counter()
        if len(self._ka_sent) > 16:                       # forget unanswered pings
            self._ka_sent.pop(next(iter(self._ka_sent)))
        self._send(build_icmp_echo(socket.inet_ntoa(self.client_ip), self.server_tun_ip,
                                   KEEPALIVE_ICMP_ID, self._ka_seq, b"capstone-vpn-ka"))

    def _tx_loop(self) -> None:
        next_ka = time.monotonic() + self.keepalive if self.keepalive > 0 else float("inf")
        try:
            while not self.stop_event.is_set():
                self._maybe_handshake()
                if self._queue and self._session_for_send() is not None:
                    while self._queue:
                        self._send(self._queue.popleft())
                if self.keepalive > 0 and (self._ka_now.is_set() or time.monotonic() >= next_ka):
                    self._ka_now.clear()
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
        if not data:
            return
        kind = data[0]
        if kind == hs.MSG_RESPONSE:
            if len(data) == hs.RESPONSE_LEN:
                self._complete_handshake(data)
            return
        if kind == hs.MSG_COOKIE_REPLY:
            self._handle_cookie(data)
            return
        if kind != hs.MSG_DATA or len(data) < hs.DATA_MIN_LEN:
            self.counters["malformed"] += 1
            return

        idx = hs.data_receiver_index(data)
        with self._lock:
            sess = next((s for s in (self.current, self.previous)
                         if s is not None and s.local_index == idx), None)
        if sess is None:
            self.counters["unknown_session"] += 1
            return
        if sess.expired:
            self.counters["expired_session"] += 1
            return
        try:
            pkt = sess.open(data)                  # AEAD first, then the replay window
        except cu.MalformedPacketError:
            self.counters["malformed"] += 1
            return
        except cu.DecryptionError:
            self.counters["auth_failed"] += 1
            return
        if pkt is None:
            self.counters["replay_dropped"] += 1
            return
        self._last_rx = time.monotonic()
        if not pkt:                                # server keepalive
            return

        ka = match_keepalive_reply(pkt, self._server_tun_ip_b, self.client_ip)
        if ka is not None:                         # our own keepalive: consume it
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
            try:
                self.handle_datagram(data)
            except Exception:
                # One bad packet (or a transient adapter error) must never kill
                # the receive thread: that leaves a half-working tunnel where we
                # can send but never process replies. Count it, show the full
                # traceback the first time, and keep going.
                self.counters["rx_handler_error"] += 1
                n = self.counters["rx_handler_error"]
                if n == 1 or n % 100 == 0:
                    log.exception("Error while handling a received packet (#%d); continuing", n)

    # -- lifecycle ---------------------------------------------------------- #
    @property
    def tunnel_up(self) -> bool:
        if self.last_reply is None or self._session_for_send() is None:
            return False
        return time.monotonic() - self.last_reply < max(3 * self.keepalive, 5)

    @property
    def session_age(self) -> float | None:
        s = self._session_for_send()
        return s.age if s else None

    def check_threads(self) -> None:
        """
        Watchdog, called periodically by the main thread. Each worker thread is
        essential: without rx we can't complete handshakes or deliver replies;
        without tx nothing is sent. If either has died, stop the whole client
        loudly rather than keep running half-broken.
        """
        if self.stop_event.is_set():
            return
        dead = [t.name for t in self._threads if not t.is_alive()]
        if dead:
            self.fatal = self.fatal or RuntimeError(f"worker thread(s) died: {', '.join(dead)}")
            self.stop_event.set()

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
# --------------------------------------------------------------------------- #
# Console robustness (Windows)
# --------------------------------------------------------------------------- #
STD_INPUT_HANDLE = -10
ENABLE_QUICK_EDIT_MODE = 0x0040
ENABLE_EXTENDED_FLAGS = 0x0080


def quick_edit_mode_off(mode: int) -> int:
    """Console mode with QuickEdit cleared (ENABLE_EXTENDED_FLAGS must be set for that to stick)."""
    return (mode | ENABLE_EXTENDED_FLAGS) & ~ENABLE_QUICK_EDIT_MODE


def disable_console_quick_edit(kernel32=None):
    """
    Windows QuickEdit mode freezes a console program when the user clicks in its
    window: the console stops accepting output, and every thread that writes to
    it blocks until Esc is pressed. For a VPN that means a "frozen" tunnel.
    Turn it off for our console and return a callable that restores the
    original mode. Best-effort: returns None when there's no console (pythonw,
    a GUI, redirected stdin) or on any error. Never raises.
    """
    if kernel32 is None:
        if not IS_WINDOWS:
            return None
        try:
            import ctypes
            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        except OSError:
            return None
    try:
        import ctypes
        from ctypes import wintypes
        handle = kernel32.GetStdHandle(STD_INPUT_HANDLE)
        mode = wintypes.DWORD()
        if not handle or not kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            return None                                   # not a console
        original = mode.value
        if not kernel32.SetConsoleMode(handle, quick_edit_mode_off(original)):
            return None
    except Exception:                                     # never fatal
        return None

    def restore() -> None:
        try:
            kernel32.SetConsoleMode(handle, original)
        except Exception:
            pass
    return restore


class DroppingQueueHandler(logging.handlers.QueueHandler):
    """
    QueueHandler that never blocks: if the queue is full (because the console
    is stuck and the listener can't write), the record is dropped and counted.
    Logging must never be able to stall the tx/rx threads.
    """

    def __init__(self, q):
        super().__init__(q)
        self.dropped = 0

    def enqueue(self, record: logging.LogRecord) -> None:
        try:
            self.queue.put_nowait(record)
        except queue.Full:
            self.dropped += 1


class SafeQueueListener(logging.handlers.QueueListener):
    """
    QueueListener whose stop() can't hang or raise. The stock stop() puts its
    sentinel with put_nowait (it raises queue.Full when the console is stuck and
    the queue has filled up), then joins the thread with no timeout (it hangs
    forever if the console never unblocks). Either would block a clean exit.
    """

    def stop(self, timeout: float = 2.0) -> None:
        if self._thread is None:
            return
        try:
            self.queue.put(self._sentinel, timeout=timeout)
        except queue.Full:
            pass
        self._thread.join(timeout)        # daemon thread: if still stuck, exit anyway
        self._thread = None


def setup_nonblocking_logging(level: int, stream=None, maxsize: int = 10_000):
    """
    Route all logging through a bounded queue. One background listener thread
    does the actual (possibly blocking) console write. Returns the listener;
    it's stopped (and flushed) at interpreter exit.
    """
    q: queue.Queue = queue.Queue(maxsize=maxsize)
    console = logging.StreamHandler(stream)
    console.setFormatter(logging.Formatter("%(asctime)s %(levelname)-7s %(message)s"))
    listener = SafeQueueListener(q, console, respect_handler_level=False)
    root = logging.getLogger()
    root.handlers[:] = [DroppingQueueHandler(q)]
    root.setLevel(level)
    listener.start()
    atexit.register(listener.stop)          # flush pending messages on any exit path
    return listener


def is_admin() -> bool:
    if IS_WINDOWS:
        import ctypes
        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except OSError:
            return False
    return os.geteuid() == 0


def routing_mode_problem(server_ip: str | None, full_tunnel: bool, kill_switch: bool,
                         windows: bool) -> str | None:
    """
    Return an error message if the requested routing mode is unsafe, else None.
    `server_ip` may be None for the checks that don't depend on it.
    """
    if kill_switch and not full_tunnel:
        return ("--kill-switch only makes sense with --full-tunnel: in split-tunnel mode your "
                "normal Internet traffic never enters the VPN, so a kill switch would just "
                "cut it off.")
    if server_ip is not None and full_tunnel \
            and ics_gateway_conflict(server_ip, "win32" if windows else "linux"):
        return (f"Refusing --full-tunnel{' / --kill-switch' if kill_switch else ''}: {server_ip} "
                f"is on the Windows ICS subnet {ICS_SUBNET}, so this PC is the server's Internet "
                "gateway. Full tunnel would loop the server's own traffic back into the VPN. "
                "Use split tunnel here, or full tunnel from another machine (e.g. the Kali VM).")
    return None


def load_client_conf(path: Path = CLIENT_CONF) -> dict:
    """
    Per-device settings from client.conf, as argparse defaults.

    Every client has its own tunnel IP (peers.json binds key -> IP, and the
    server drops packets whose inner source is not that IP), so a second
    laptop can't run on the built-in 10.8.0.2. `peers.py enroll` writes this
    file together with the device's keys. Missing file -> {} (built-in
    defaults); a broken file raises ValueError with the reason.
    """
    if not path.exists():
        return {}
    try:
        conf = json.loads(hs.read_text_file(path))      # tolerates Notepad's BOM / UTF-16
    except (OSError, ValueError) as exc:
        raise ValueError(f"{path.name}: not valid JSON ({exc})") from exc
    if not isinstance(conf, dict):
        raise ValueError(f"{path.name}: expected a JSON object")
    out: dict = {}
    if conf.get("server"):
        out["server_ip"] = str(conf["server"]).strip()
    if conf.get("port") is not None:
        out["server_port"] = int(conf["port"])
    if conf.get("tunnel_ip"):
        ip = str(conf["tunnel_ip"]).strip()
        try:
            out["tun_ip"] = str(ipaddress.IPv4Interface(ip if "/" in ip else ip + "/24"))
        except ValueError as exc:
            raise ValueError(f"{path.name}: bad tunnel_ip {ip!r}") from exc
    return out


# =========================================================================== #
# Device self-enrollment (handshake.py types 5/6, checked by peers.Enroller)
# =========================================================================== #
def read_conf_raw(path: Path = CLIENT_CONF) -> dict:
    """client.conf as a plain dict ({} if missing or unreadable)."""
    try:
        conf = json.loads(hs.read_text_file(path)) if path.exists() else {}
    except (OSError, ValueError):
        return {}
    return conf if isinstance(conf, dict) else {}


def save_client_conf(path: Path, **updates) -> None:
    """Merge `updates` into client.conf (atomic write; other keys are kept)."""
    conf = read_conf_raw(path)
    conf.update(updates)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(conf, indent=2) + "\n")
    os.replace(tmp, path)


def needs_enrollment(conf_path: Path = CLIENT_CONF, key_path: Path | None = None) -> bool:
    """
    True if this device must sign in before it can connect: it has no key yet,
    or it made its own key but the server hasn't given it an address yet.
    A device set up by hand (peers.py add/enroll) never needs it.
    """
    if key_path is not None and not Path(key_path).exists():
        return True
    return read_conf_raw(conf_path).get("enrolled") is False


def ensure_client_key(path: Path, conf_path: Path = CLIENT_CONF):
    """
    This device's private key, created on first use (mode 600). It is made
    HERE and never leaves the device; the server only ever sees the public key.
    A new key is marked "enrolled": false in client.conf until the server
    accepts it.
    """
    path = Path(path)
    if path.exists():
        return hs.load_private_key(path)
    key = hs.generate_private_key()
    path.parent.mkdir(parents=True, exist_ok=True)
    # Crash-safe order: mark "not enrolled" first, then write the key to a
    # private temp file and rename it into place. A crash at any point leaves
    # either no key (made again next time) or a complete key that still needs
    # sign-in, never an empty key or one that looks enrolled.
    save_client_conf(conf_path, enrolled=False)
    tmp = path.with_name(path.name + ".tmp")
    tmp.unlink(missing_ok=True)                  # left over from a crash: may have other perms
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(hs.encode_key(hs.private_bytes(key)) + "\n")
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)
    log.info("Created this device's key %s (fingerprint %s)", path, hs.fingerprint(hs.public_bytes(key)))
    return key


def default_device_name() -> str:
    name = (platform.node() or "device").strip()
    return name[:hs.MAX_DEVICE_NAME] or "device"


def enroll_device(server_ip: str, port: int, static, server_pub: bytes, user: str, password: str,
                  device_name: str, timeout: float = 3.0, attempts: int = 3) -> hs.EnrollResult:
    """
    Sign this device up with the server (one round trip; a cookie challenge
    under load adds one more). Raises TimeoutError if the server never
    answers, ValueError for bad field lengths.
    """
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    cookie: bytes | None = None
    try:
        sock.connect((server_ip, port))
        sock.settimeout(timeout)
        tries = 0
        while tries < attempts:
            msg, pending = hs.create_enroll_request(static, server_pub, user, password, device_name,
                                                    cookie=cookie)
            sock.send(msg)
            try:
                reply = sock.recv(MAX_READ)
            except (socket.timeout, ConnectionResetError):   # no answer / port unreachable (Windows)
                tries += 1
                continue
            if reply and reply[0] == hs.MSG_COOKIE_REPLY:
                _, cookie = hs.open_cookie_reply(server_pub, reply, pending.mac1)
                continue                                     # resend at once, with mac2
            try:
                return hs.consume_enroll_response(pending, reply)
            except hs.HandshakeError as exc:                 # not from the server: ignore, retry
                log.warning("Ignoring an invalid enrollment reply: %s", exc)
                tries += 1
    finally:
        sock.close()
    raise TimeoutError(f"no answer from {server_ip}:{port} (is the VPN server running?)")


def complete_enrollment(result: hs.EnrollResult, conf_path: Path, server: str, port: int,
                        user: str) -> str:
    """Save the address the server assigned. Returns it (e.g. 10.8.0.5/24)."""
    save_client_conf(conf_path, server=server, port=port, tunnel_ip=result.tunnel_ip,
                     user=user, enrolled=True)
    return result.tunnel_ip


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Custom Layer-3 VPN client (protocol v2)")
    p.add_argument("--server-ip", default=DEFAULT_SERVER,
                   help="VPN server IP or hostname (default %(default)s)")
    p.add_argument("--server-port", type=int, default=DEFAULT_PORT)
    p.add_argument("--client-key", type=Path, default=SCRIPT_DIR / "client.key",
                   help="this client's X25519 private key (create: python handshake.py genkey > client.key)")
    p.add_argument("--server-pubkey", default=str(SCRIPT_DIR / "server.pub"),
                   help="server public key (base64) or a file containing it")
    p.add_argument("--tun", default="tun0", help="interface/adapter name")
    p.add_argument("--tun-ip", default=DEFAULT_TUN_IP,
                   help="client tunnel address/prefix (must match this client's entry in peers.json)")
    p.add_argument("--server-tun-ip", default=DEFAULT_SERVER_TUN_IP)
    p.add_argument("--mtu", type=int, default=DEFAULT_MTU)
    p.add_argument("--full-tunnel", action="store_true",
                   help="route ALL IPv4 traffic through the VPN (default: only the VPN subnet)")
    p.add_argument("--kill-switch", action="store_true",
                   help="with --full-tunnel: block all traffic outside the tunnel and force DNS "
                        "through the VPN (see killswitch.py; recover with killswitch.py --disable)")
    p.add_argument("--keepalive", type=float, default=10.0,
                   help="seconds between keepalive pings; 0 disables")
    p.add_argument("--stats-interval", type=float, default=5.0)
    p.add_argument("--wintun-dll", type=Path, default=None, help="path to wintun.dll (Windows)")
    p.add_argument("--enroll", metavar="USER", default=None,
                   help="sign this device up with the server first (asks for USER's password; "
                        "creates client.key if needed and saves the assigned address in client.conf)")
    p.add_argument("--device-name", default=None, help="name shown on the server (default: hostname)")
    p.add_argument("-v", "--verbose", action="store_true")
    p.add_argument("--selftest", action="store_true", help="run unit tests and exit")
    try:
        p.set_defaults(**load_client_conf())
    except ValueError as exc:
        p.error(str(exc))
    return p.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    # Never let the console stall the tunnel: logging goes through a bounded,
    # non-blocking queue, and Windows QuickEdit (click-to-select freezes the
    # program) is switched off for this console until we exit.
    setup_nonblocking_logging(logging.DEBUG if args.verbose else logging.INFO)
    restore_console = disable_console_quick_edit()
    if restore_console:
        atexit.register(restore_console)
        log.info("Console QuickEdit disabled while the VPN runs (clicking the window won't freeze it)")

    if args.enroll:
        rc = _enroll_cli(args)
        if rc:
            return rc
    elif needs_enrollment(CLIENT_CONF, args.client_key):
        log.error("This device isn't signed up yet. Run:  python vpn_client.py --enroll <username>\n"
                  "  (or, by hand on the Pi: python3 peers.py enroll --name <name>)")
        return 1
    try:
        static = hs.load_private_key(args.client_key)
        server_pub = hs.load_public_key(args.server_pubkey)
    except (OSError, ValueError) as exc:
        log.error("Could not load keys: %s (server public key: copy it from the server's startup "
                  "log into server.pub)", exc)
        return 1
    problem = routing_mode_problem(None, args.full_tunnel, args.kill_switch, IS_WINDOWS)
    if problem:
        log.error("%s", problem)
        return 1
    if not is_admin():
        log.error("Creating a TUN adapter needs %s.",
                  "an Administrator terminal" if IS_WINDOWS else "root (sudo)")
        return 1

    server_ip = resolve_server(args.server_ip, args.server_port)
    if server_ip is None:
        log.error("Cannot resolve %s (if this network blocks mDNS, put the Pi's IP in client.conf)",
                  args.server_ip)
        return 1

    problem = routing_mode_problem(server_ip, args.full_tunnel, args.kill_switch, IS_WINDOWS)
    if problem:
        log.error("%s", problem)
        return 1

    log.info("Client public key %s (fingerprint %s); server key %s",
             hs.encode_key(hs.public_bytes(static)), hs.fingerprint(hs.public_bytes(static)),
             hs.fingerprint(server_pub))

    tunnel_iface = ipaddress.IPv4Interface(args.tun_ip)
    if IS_WINDOWS:
        tun = WintunTun(args.tun, tunnel_iface, args.mtu, args.wintun_dll or default_wintun_path())
    else:
        tun = LinuxTun(args.tun, tunnel_iface, args.mtu)

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    routes: FullTunnelRoutes | None = None
    killswitch = None
    client: VPNClient | None = None
    try:
        sock.connect((server_ip, args.server_port))    # no packets sent; sets the peer filter
        tun.open()
        if args.full_tunnel:
            routes = FullTunnelRoutes(server_ip, tun.name, args.server_tun_ip)
            routes.setup()
        if args.kill_switch:
            from killswitch import KillSwitch
            killswitch = KillSwitch(tun.name, server_ip, args.server_port,
                                    tunnel_subnet=str(tunnel_iface.network),
                                    dns_server=args.server_tun_ip,
                                    manage_resolv_conf=not IS_WINDOWS)
            killswitch.enable()
            log.info("Kill switch ON: traffic outside the tunnel is blocked; DNS goes to %s",
                     args.server_tun_ip)

        client = VPNClient(sock, tun, static, server_pub, tunnel_iface, args.server_tun_ip,
                           args.keepalive)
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
        next_stats = time.monotonic() + args.stats_interval
        while not stop.wait(1.0):
            client.check_threads()                 # watchdog: never run half-broken
            if time.monotonic() < next_stats:
                continue
            next_stats = time.monotonic() + args.stats_interval
            now, cur = time.monotonic(), collections.Counter(client.counters)
            dt = now - prev_t
            # Local filtering of OS chatter and handshake bookkeeping are expected;
            # real errors are listed separately.
            filtered = sum(v for k, v in cur.items() if k.startswith("local_drop_"))
            errors = {k: v for k, v in cur.items() if not k.startswith("local_drop_")
                      and k not in ("tx_packets", "tx_bytes", "rx_packets", "rx_bytes",
                                    "handshake_initiations", "queued_no_session", "cookie_received")}
            age = client.session_age
            log.info("%s | tx %.1f pkt/s %.1f kB/s | rx %.1f pkt/s %.1f kB/s | rtt %s | session %s "
                     "| filtered %d | errors %s",
                     "UP" if client.tunnel_up else "DOWN",
                     (cur["tx_packets"] - prev["tx_packets"]) / dt,
                     (cur["tx_bytes"] - prev["tx_bytes"]) / dt / 1024,
                     (cur["rx_packets"] - prev["rx_packets"]) / dt,
                     (cur["rx_bytes"] - prev["rx_bytes"]) / dt / 1024,
                     f"{client.rtt_ms:.1f} ms" if client.rtt_ms is not None else "-",
                     f"#{client.handshakes} {age:.0f}s" if age is not None else "none",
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
        if killswitch is not None:
            # A clean disconnect lifts the kill switch. A crash deliberately
            # leaves it on (no leak); recover with: killswitch.py --disable
            killswitch.disable()
            log.info("Kill switch OFF")
        if routes is not None:
            routes.teardown()
        tun.close()
        sock.close()
        log.info("Disconnected")
    return 0


def _enroll_cli(args: argparse.Namespace) -> int:
    """--enroll USER: make the key if needed, ask for the password, sign up."""
    import getpass
    try:
        server_pub = hs.load_public_key(args.server_pubkey)
    except (OSError, ValueError) as exc:
        log.error("Need the server's public key (server.pub) to sign up: %s", exc)
        return 1
    static = ensure_client_key(args.client_key, CLIENT_CONF)
    server_ip = resolve_server(args.server_ip, args.server_port)
    if server_ip is None:
        log.error("Cannot resolve %s (put the Pi's IP in client.conf or use --server-ip)", args.server_ip)
        return 1
    password = getpass.getpass(f"Password for {args.enroll}: ")
    try:
        res = enroll_device(server_ip, args.server_port, static, server_pub, args.enroll, password,
                            args.device_name or default_device_name())
    except (TimeoutError, ValueError) as exc:
        log.error("Sign-up failed: %s", exc)
        return 1
    if not res.ok:
        log.error("Sign-up refused: %s", res.message)
        return 1
    args.tun_ip = complete_enrollment(res, CLIENT_CONF, args.server_ip, args.server_port, args.enroll)
    log.info("Signed up as %s: this device's tunnel address is %s (saved in client.conf)",
             args.enroll, args.tun_ip)
    return 0


# =========================================================================== #
# Self-tests:  python vpn_client.py --selftest   (no root/admin required)
# =========================================================================== #
def _run_selftests() -> int:
    import codecs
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

    def icmp_reply_for(ping: bytes) -> bytes:
        # Swap src/dst and turn the echo request into a reply (type 8 -> 0).
        return ping[:12] + ping[16:20] + ping[12:16] + b"\x00" + ping[21:]

    def wait_for(cond, timeout=3.0) -> bool:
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

    class _Harness(unittest.TestCase):
        """The real client threads against a fake TUN and a minimal fake v2 server."""

        keepalive = 0.0

        def setUp(self):
            self.server_static = hs.generate_private_key()
            self.spub = hs.public_bytes(self.server_static)
            self.client_static = hs.generate_private_key()
            self.server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self.server.bind(("127.0.0.1", 0))
            self.server.settimeout(3)
            self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self.sock.connect(self.server.getsockname())
            self.tun = FakeTun()
            self.client = VPNClient(self.sock, self.tun, self.client_static, self.spub,
                                    ipaddress.IPv4Interface("10.8.0.2/24"), "10.8.0.1",
                                    keepalive=self.keepalive)
            self.client.start()
            self.sess: hs.Session | None = None

        def tearDown(self):
            self.client.stop()
            self.sock.close()
            self.server.close()

        def recv(self) -> bytes:
            return self.server.recv(MAX_READ)

        def answer_handshake(self, cookie_first: bool = False) -> hs.Session:
            """Play the server: answer the client's initiation, return the server-side session."""
            init = self.recv()
            self.assertEqual(init[0], hs.MSG_INITIATION)
            self.assertTrue(hs.verify_mac1(self.spub, init))
            if cookie_first:
                cc = hs.CookieChecker(self.spub)
                self.server.sendto(cc.make_reply(init, self.sock.getsockname()), self.sock.getsockname())
                init = self.recv()
                self.assertTrue(cc.verify_mac2(init, self.sock.getsockname()))
            res = hs.consume_initiation(self.server_static, init)
            self.assertEqual(res.peer_public, hs.public_bytes(self.client_static))
            resp, idx, send_key, recv_key = hs.create_response(res, self.spub)
            self.server.sendto(resp, self.sock.getsockname())
            self.sess = hs.Session(idx, res.peer_index, send_key, recv_key, is_initiator=False)
            confirm = self.recv()                                   # client's key confirmation
            self.assertEqual(self.sess.open(confirm), b"")
            return self.sess

        def server_send(self, payload: bytes) -> bytes:
            wire = self.sess.seal(payload)
            self.server.sendto(wire, self.sock.getsockname())
            return wire

    class TestClientFlow(_Harness):
        def test_handshake_then_queued_packet_delivered(self):
            early = udp_pkt("10.8.0.2", "1.1.1.1", b"first")
            self.tun.inject.put(early)                              # before any session exists
            self.answer_handshake()
            self.assertEqual(self.sess.open(self.recv()), early)    # flushed after the handshake
            self.assertEqual(self.client.handshakes, 1)

        def test_tx_and_rx_with_session_keys(self):
            self.answer_handshake()
            out = udp_pkt("10.8.0.2", "1.1.1.1", b"q")
            self.tun.inject.put(out)
            self.assertEqual(self.sess.open(self.recv()), out)
            back = udp_pkt("1.1.1.1", "10.8.0.2", b"a")
            self.server_send(back)
            self.assertEqual(self.tun.written.get(timeout=2), back)

        def test_tx_local_filter(self):
            self.answer_handshake()
            self.tun.inject.put(b"\x60" + bytes(39))
            self.tun.inject.put(udp_pkt("10.8.0.2", "224.0.0.251"))
            self.assertTrue(wait_for(lambda: self.client.counters["local_drop_not_ipv4"] == 1
                                     and self.client.counters["local_drop_multicast_broadcast"] == 1))
            self.server.settimeout(0.3)
            with self.assertRaises(socket.timeout):
                self.recv()

        def test_rx_replay_forgery_and_unknown_index_dropped(self):
            self.answer_handshake()
            wire = self.server_send(udp_pkt("1.1.1.1", "10.8.0.2"))
            self.tun.written.get(timeout=2)
            self.server.sendto(wire, self.sock.getsockname())                    # replay
            bad = bytearray(self.sess.seal(udp_pkt("1.1.1.1", "10.8.0.2")))
            bad[-1] ^= 1
            self.server.sendto(bytes(bad), self.sock.getsockname())               # forged tag
            self.server.sendto(b"\x04\x00\x00\x00" + os.urandom(60), self.sock.getsockname())
            self.assertTrue(wait_for(lambda: self.client.counters["replay_dropped"] == 1
                                     and self.client.counters["auth_failed"] == 1
                                     and self.client.counters["unknown_session"] == 1))
            self.assertTrue(self.tun.written.empty())

        def test_forged_response_rejected(self):
            init = self.recv()
            impostor = hs.generate_private_key()
            res = hs.consume_initiation(self.server_static, init)
            res.sym.mix_key(os.urandom(32))                         # attacker can't match the transcript
            resp, *_ = hs.create_response(res, hs.public_bytes(impostor))
            self.server.sendto(resp, self.sock.getsockname())
            self.assertTrue(wait_for(lambda: self.client.counters["handshake_decrypt_failed"] == 1))
            self.assertIsNone(self.client.current)

        def test_cookie_challenge(self):
            self.answer_handshake(cookie_first=True)
            self.assertEqual(self.client.counters["cookie_received"], 1)
            self.assertEqual(self.client.handshakes, 1)

        def test_retry_when_no_response(self):
            first = self.recv()
            self.client._last_init -= hs.REKEY_TIMEOUT                # pretend 5 s passed
            second = self.recv()
            self.assertEqual(second[0], hs.MSG_INITIATION)
            self.assertNotEqual(first[8:40], second[8:40])            # fresh ephemeral key

        def test_rekey_keeps_old_session_for_inflight(self):
            old = self.answer_handshake()
            self.client.current.created -= hs.REKEY_AFTER_TIME + 1     # session is now "old"
            self.answer_handshake()
            self.assertEqual(self.client.handshakes, 2)
            back = udp_pkt("1.1.1.1", "10.8.0.2", b"late")
            self.server.sendto(old.seal(back), self.sock.getsockname())   # in flight on old keys
            self.assertEqual(self.tun.written.get(timeout=2), back)

        def test_connected_socket_ignores_other_senders(self):
            self.answer_handshake()
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as stranger:
                stranger.sendto(self.sess.seal(udp_pkt("1.1.1.1", "10.8.0.2")), self.sock.getsockname())
            time.sleep(0.3)
            self.assertTrue(self.tun.written.empty())

    class TestDeadSession(_Harness):
        keepalive = 30.0

        def test_rehandshake_when_server_goes_silent(self):
            self.answer_handshake()
            self.recv()                                             # the post-handshake ping (unanswered)
            self.client._last_rx -= 60                              # pretend 60 s of silence
            msg = self.recv()
            self.assertEqual(msg[0], hs.MSG_INITIATION)             # client re-handshakes by itself
            self.assertEqual(self.client.handshakes, 1)

    class TestRobustness(_Harness):
        def test_handler_error_does_not_kill_rx_thread(self):
            self.answer_handshake()
            real_write = self.tun.write
            calls = {"n": 0}

            def flaky_write(pkt):
                calls["n"] += 1
                if calls["n"] == 1:
                    raise OSError("simulated adapter error")
                return real_write(pkt)

            self.tun.write = flaky_write
            first, second = udp_pkt("1.1.1.1", "10.8.0.2", b"1"), udp_pkt("1.1.1.1", "10.8.0.2", b"2")
            self.server_send(first)                                    # this one triggers the error
            self.assertTrue(wait_for(lambda: self.client.counters["rx_handler_error"] == 1))
            self.server_send(second)                                   # the rx thread must still be alive
            self.assertEqual(self.tun.written.get(timeout=2), second)
            self.assertTrue(all(t.is_alive() for t in self.client._threads))

        def test_rekey_still_completes_after_handler_error(self):
            # The live failure mode: rx dies, so the client keeps initiating but
            # never processes the responses. With the guard, rekey completes.
            self.answer_handshake()
            self.client.handle_datagram = self._raise_once(self.client.handle_datagram)
            self.server.sendto(b"\x04" + bytes(60), self.sock.getsockname())    # trips the error
            self.assertTrue(wait_for(lambda: self.client.counters["rx_handler_error"] == 1))
            self.client.current.created -= hs.REKEY_AFTER_TIME + 1
            self.answer_handshake()
            self.assertEqual(self.client.handshakes, 2)

        @staticmethod
        def _raise_once(fn):
            state = {"raised": False}

            def wrapper(data):
                if not state["raised"]:
                    state["raised"] = True
                    raise RuntimeError("simulated bug in packet handling")
                return fn(data)
            return wrapper

        def test_watchdog_stops_client_when_a_thread_dies(self):
            self.answer_handshake()
            self.client.stop_event.set()                               # stop the real threads...
            for t in self.client._threads:
                t.join(2)
            self.client.stop_event.clear()                             # ...then pretend we're still "running"
            self.client.check_threads()
            self.assertTrue(self.client.stop_event.is_set())
            self.assertIn("died", str(self.client.fatal))

    class TestClientConf(unittest.TestCase):
        def setUp(self):
            import tempfile
            self.tmp = tempfile.TemporaryDirectory()
            self.path = Path(self.tmp.name) / "client.conf"

        def tearDown(self):
            self.tmp.cleanup()

        def test_missing_file_keeps_builtin_defaults(self):
            self.assertEqual(load_client_conf(self.path), {})

        def test_values_map_to_args(self):
            # Notepad saves UTF-8 with a BOM; a bare IP gets the tunnel's /24.
            self.path.write_bytes(codecs.BOM_UTF8 + json.dumps(
                {"server": "192.168.43.120", "port": 5555, "tunnel_ip": "10.8.0.3"}).encode())
            self.assertEqual(load_client_conf(self.path),
                             {"server_ip": "192.168.43.120", "server_port": 5555, "tun_ip": "10.8.0.3/24"})

        def test_broken_file_is_an_error(self):
            for bad in ("{not json", "[1, 2]", '{"tunnel_ip": "10.8.0.300"}'):
                self.path.write_text(bad)
                with self.assertRaises(ValueError):
                    load_client_conf(self.path)

    class TestSelfEnrollment(unittest.TestCase):
        """enroll_device() against peers.Enroller behind a tiny UDP responder (runs on Windows too)."""

        def setUp(self):
            import tempfile
            from peers import Enroller, _save, hash_password, save_users
            self.tmp = tempfile.TemporaryDirectory()
            d = Path(self.tmp.name)
            self.conf, self.key = d / "client.conf", d / "client.key"
            self.peers_path, users = d / "peers.json", d / "users.json"
            _save(self.peers_path, {"peers": []})
            save_users(users, {"users": [{"name": "alok", **hash_password("correct horse")}]})
            self.enroller = Enroller(self.peers_path, users)
            self.server = hs.generate_private_key()
            self.spub = hs.public_bytes(self.server)
            self.cookie_first = False
            self.srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self.srv.bind(("127.0.0.1", 0))
            self.srv.settimeout(0.2)
            self.stop = threading.Event()
            self.t = threading.Thread(target=self.serve, daemon=True)
            self.t.start()

        def serve(self):
            cookies = hs.CookieChecker(self.spub)
            while not self.stop.is_set():
                try:
                    data, addr = self.srv.recvfrom(4096)
                except (socket.timeout, OSError):
                    continue
                if self.cookie_first and not cookies.verify_mac2(data, addr):
                    self.srv.sendto(cookies.make_reply(data, addr), addr)
                    continue
                req = hs.consume_enroll_request(self.server, data)
                status, ip, _ = self.enroller.handle(req, addr[0])
                self.srv.sendto(hs.create_enroll_response(req, status, ip), addr)

        def tearDown(self):
            self.stop.set()
            self.t.join(2)
            self.srv.close()
            self.tmp.cleanup()

        def enroll(self, pw="correct horse", **kw):
            key = ensure_client_key(self.key, self.conf)
            return enroll_device("127.0.0.1", self.srv.getsockname()[1], key, self.spub,
                                 "alok", pw, "test-laptop", **kw)

        def test_first_run_makes_key_and_needs_sign_in(self):
            self.assertTrue(needs_enrollment(self.conf, self.key))
            ensure_client_key(self.key, self.conf)
            self.assertTrue(self.key.exists())
            self.assertTrue(needs_enrollment(self.conf, self.key))      # key, but no address yet
            self.assertEqual(read_conf_raw(self.conf), {"enrolled": False})

        def test_enroll_saves_address_and_server_has_the_key(self):
            res = self.enroll()
            self.assertTrue(res.ok, res.message)
            ip = complete_enrollment(res, self.conf, "alok.local", 5555, "alok")
            self.assertEqual(ip, "10.8.0.2/24")
            self.assertFalse(needs_enrollment(self.conf, self.key))
            self.assertEqual(load_client_conf(self.conf),
                             {"server_ip": "alok.local", "server_port": 5555, "tun_ip": "10.8.0.2/24"})
            peers = json.loads(self.peers_path.read_text())["peers"]
            self.assertEqual(peers[0]["public_key"],
                             hs.encode_key(hs.public_bytes(hs.load_private_key(self.key))))

        def test_wrong_password(self):
            res = self.enroll(pw="nope nope")
            self.assertFalse(res.ok)
            self.assertIn("password", res.message)
            self.assertTrue(needs_enrollment(self.conf, self.key))

        def test_cookie_challenge_is_answered(self):
            self.cookie_first = True
            self.assertTrue(self.enroll().ok)

        def test_no_server_times_out(self):
            key = ensure_client_key(self.key, self.conf)
            dead = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            dead.bind(("127.0.0.1", 0))
            port = dead.getsockname()[1]
            with self.assertRaises(TimeoutError):
                enroll_device("127.0.0.1", port, key, self.spub, "alok", "x", "d", timeout=0.2, attempts=2)
            dead.close()

        def test_manual_device_never_needs_sign_in(self):
            self.key.write_text(hs.encode_key(hs.private_bytes(hs.generate_private_key())))
            self.assertFalse(needs_enrollment(self.conf, self.key))      # e.g. the laptop's own key

    class TestMdns(unittest.TestCase):
        @staticmethod
        def answer(name_bytes: bytes, ip: str, extra_q: bool = False) -> bytes:
            q = _mdns_query("alok.local", 0)[12:] if extra_q else b""
            head = struct.pack("!HHHHHH", 0, 0x8400, 1 if extra_q else 0, 1, 0, 0)
            rr = name_bytes + struct.pack("!HHIH", 1, 0x8001, 120, 4) + socket.inet_aton(ip)
            return head + q + rr

        def test_query_has_qu_bit(self):
            q = _mdns_query("alok.local", 0x1234)
            self.assertEqual(q[:2], b"\x12\x34")
            self.assertTrue(q.endswith(b"\x04alok\x05local\x00\x00\x01\x80\x01"))

        def test_parse_plain_and_compressed_answers(self):
            plain = self.answer(b"\x04alok\x05local\x00", "192.168.1.19")
            self.assertEqual(parse_mdns_answer(plain, "alok.local"), "192.168.1.19")
            # Name as a pointer back to the question (offset 12), as many responders send it.
            comp = self.answer(b"\xc0\x0c", "10.42.0.1", extra_q=True)
            self.assertEqual(parse_mdns_answer(comp, "Alok.Local."), "10.42.0.1")

        def test_rejects_other_names_queries_and_garbage(self):
            self.assertIsNone(parse_mdns_answer(self.answer(b"\x05other\x05local\x00", "1.2.3.4"),
                                                "alok.local"))
            self.assertIsNone(parse_mdns_answer(_mdns_query("alok.local", 1), "alok.local"))
            for junk in (b"", b"\x00" * 5, b"\x00\x00\x84\x00\x00\x00\x00\x05" + b"\xff" * 20):
                self.assertIsNone(parse_mdns_answer(junk, "alok.local"))

        def test_ip_literal_skips_mdns(self):
            self.assertEqual(resolve_server("127.0.0.1", 5555), "127.0.0.1")

    class TestRoutingAndPlatform(unittest.TestCase):
        """No admin, no real routes or adapters: everything goes through fakes."""

        def test_ics_refusal(self):
            self.assertIsNotNone(routing_mode_problem("192.168.137.42", True, False, windows=True))
            self.assertIn("--kill-switch",
                          routing_mode_problem("192.168.137.42", True, True, windows=True))
            self.assertIsNone(routing_mode_problem("192.168.137.42", False, False, windows=True))
            self.assertIsNone(routing_mode_problem("192.168.137.42", True, False, windows=False))
            self.assertIsNone(routing_mode_problem("203.0.113.7", True, True, windows=True))
            self.assertIn("only makes sense",
                          routing_mode_problem(None, False, True, windows=False))

        def _fake_runner(self, route_get_output):
            calls = []

            class R:
                def __init__(self, out):
                    self.stdout = out

            def runner(cmd, check=True):
                calls.append(list(cmd))
                return R(route_get_output if cmd[:3] == ["ip", "-4", "route"] else "")
            return runner, calls

        def test_full_tunnel_routes_linux(self):
            runner, calls = self._fake_runner("203.0.113.7 via 192.168.1.1 dev eth0 src 192.168.1.5")
            r = FullTunnelRoutes("203.0.113.7", "tun0", "10.8.0.1", windows=False, runner=runner)
            r.setup()
            self.assertIn(["ip", "route", "replace", "203.0.113.7/32", "via", "192.168.1.1",
                           "dev", "eth0"], calls)                       # the /32 pin, via the OLD gateway
            self.assertIn(["ip", "route", "replace", "0.0.0.0/1", "dev", "tun0"], calls)
            self.assertIn(["ip", "route", "replace", "128.0.0.0/1", "dev", "tun0"], calls)
            r.teardown()
            self.assertEqual(calls[-1], ["ip", "route", "del", "203.0.113.7/32", "via",
                                         "192.168.1.1", "dev", "eth0"])
            n = len(calls)
            r.teardown()                                                 # idempotent
            self.assertEqual(len(calls), n)

        def test_full_tunnel_routes_onlink_server_needs_no_pin(self):
            runner, calls = self._fake_runner("192.168.137.42 dev eth0 src 192.168.137.1")
            r = FullTunnelRoutes("192.168.137.42", "tun0", "10.8.0.1", windows=False, runner=runner)
            r.setup()
            self.assertFalse(any("/32" in " ".join(c) for c in calls))
            self.assertEqual(sum(1 for c in calls if c[-1] == "tun0"), 2)

        def test_full_tunnel_routes_windows(self):
            runner, calls = self._fake_runner("")
            r = FullTunnelRoutes("203.0.113.7", "tun0", "10.8.0.1", windows=True, runner=runner,
                                 best_route=lambda ip: ("192.168.1.1", "12"))
            r.setup()
            self.assertIn(["netsh", "interface", "ipv4", "add", "route", "prefix=203.0.113.7/32",
                           "interface=12", "nexthop=192.168.1.1", "store=active"], calls)
            self.assertEqual(sum(1 for c in calls if "interface=tun0" in c), 2)   # 0/1 and 128/1
            r.teardown()
            self.assertEqual(calls[-1][:5], ["netsh", "interface", "ipv4", "delete", "route"])

        def test_wintun_read_drains_before_waiting(self):
            """
            Wintun's read event fires only when its ring goes from EMPTY to
            non-empty. read_packets must therefore drain first and wait only when
            the ring is empty; waiting first stalls whenever packets are left over.
            """
            ring = [bytes([0x45, i]) + bytes(18) for i in range(100)]
            waits = []

            class Size:
                value = 0

            class FakeCt:
                last_error = 0

                @staticmethod
                def byref(x):
                    return x

                @classmethod
                def get_last_error(cls):
                    return cls.last_error

                @staticmethod
                def string_at(ptr, n):
                    return ptr[:n]

                @staticmethod
                def WinError(code):
                    return OSError(code)

            class FakeDll:
                def WintunReceivePacket(self, session, size):
                    if not ring:
                        FakeCt.last_error = WintunTun.ERROR_NO_MORE_ITEMS
                        return None
                    pkt = ring.pop(0)
                    size.value = len(pkt)
                    return pkt

                def WintunReleaseReceivePacket(self, session, ptr):
                    pass

            class FakeK32:
                def WaitForSingleObject(self, event, ms):
                    waits.append(ms)
                    return 0x102                                        # WAIT_TIMEOUT

            t = WintunTun("t", ipaddress.IPv4Interface("10.8.0.2/24"), 1420, Path("unused.dll"))
            t._ct, t._dll, t._k32, t._DWORD = FakeCt, FakeDll(), FakeK32(), Size
            t._session, t._event = object(), object()
            self.assertEqual(len(t.read_packets(0.25)), READ_BATCH)     # 64 queued: no wait
            self.assertEqual(len(t.read_packets(0.25)), 100 - READ_BATCH)  # leftovers: still no wait
            self.assertEqual(waits, [])
            self.assertEqual(t.read_packets(0.25), [])                  # empty ring: wait exactly once
            self.assertEqual(waits, [250])

    class TestConsoleRobustness(unittest.TestCase):
        class FakeKernel32:
            def __init__(self, mode: int | None):
                self.mode = mode                 # None = "not a console"
                self.set_calls: list[int] = []

            def GetStdHandle(self, which):
                return 7

            def GetConsoleMode(self, handle, mode_ref):
                if self.mode is None:
                    return 0
                mode_ref._obj.value = self.mode  # ctypes.byref() keeps the target in ._obj
                return 1

            def SetConsoleMode(self, handle, mode):
                self.set_calls.append(mode)
                return 1

        def test_mode_flags(self):
            self.assertEqual(quick_edit_mode_off(0x01F7), 0x01B7)  # typical default: QE off, EXT kept
            self.assertEqual(quick_edit_mode_off(0x0047), 0x0087)  # EXT added, QE cleared
            self.assertEqual(quick_edit_mode_off(0x0000), 0x0080)

        def test_disable_and_restore(self):
            k = self.FakeKernel32(0x01F7)
            restore = disable_console_quick_edit(k)
            self.assertEqual(k.set_calls, [0x01B7])
            restore()
            self.assertEqual(k.set_calls, [0x01B7, 0x01F7])         # original mode back

        def test_no_console_is_a_noop(self):
            k = self.FakeKernel32(None)
            self.assertIsNone(disable_console_quick_edit(k))
            self.assertEqual(k.set_calls, [])

        def test_logging_never_blocks_the_caller(self):
            gate = threading.Event()

            class StuckHandler(logging.Handler):          # a console that has stopped accepting output
                def emit(self, record):
                    gate.wait(10)

            q: queue.Queue = queue.Queue(maxsize=5)
            handler = DroppingQueueHandler(q)
            listener = SafeQueueListener(q, StuckHandler())
            listener.start()
            lg = logging.getLogger("vpn_client.test_nonblocking")
            lg.handlers[:] = [handler]
            lg.propagate = False
            try:
                t0 = time.perf_counter()
                for i in range(200):
                    lg.warning("message %d", i)
                self.assertLess(time.perf_counter() - t0, 1.0)      # caller never waited
                self.assertGreater(handler.dropped, 150)            # excess dropped and counted
                t1 = time.perf_counter()
                listener.stop(timeout=0.5)                          # console STILL stuck
                self.assertLess(time.perf_counter() - t1, 3.0)      # exit is never held hostage
            finally:
                gate.set()
                listener.stop()

    class TestKeepalive(_Harness):
        keepalive = 30.0

        def test_keepalive_after_handshake(self):
            self.answer_handshake()
            ping = self.sess.open(self.recv())                         # sent right after handshake
            self.assertEqual(ping[20], 8)                               # ICMP echo request
            self.server_send(icmp_reply_for(ping))
            self.assertTrue(wait_for(lambda: self.client.tunnel_up))
            self.assertIsNotNone(self.client.rtt_ms)
            self.assertTrue(self.tun.written.empty())                   # consumed, not delivered

    cases = [TestClientConf, TestSelfEnrollment, TestMdns, TestPacketHelpers, TestClientFlow, TestKeepalive, TestDeadSession, TestRobustness,
             TestRoutingAndPlatform, TestConsoleRobustness]

    # Integration against the real server core (Linux only: vpn_server needs fcntl).
    try:
        import vpn_server
    except ImportError:
        vpn_server = None

    if vpn_server is not None:
        class TestAgainstRealServer(unittest.TestCase):
            def test_end_to_end(self):
                import json
                import tempfile
                from peers import PeerRegistry
                tmp = tempfile.TemporaryDirectory()
                server_static, client_static = hs.generate_private_key(), hs.generate_private_key()
                peers_path = Path(tmp.name) / "peers.json"
                peers_path.write_text(json.dumps({"peers": [{
                    "name": "test-client", "tunnel_ip": "10.8.0.2",
                    "public_key": hs.encode_key(hs.public_bytes(client_static))}]}))
                iface = ipaddress.IPv4Interface("10.8.0.1/24")
                kern, user = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
                kern.settimeout(3)
                srv_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                srv_sock.bind(("127.0.0.1", 0))
                server = vpn_server.VPNServer(srv_sock, user.fileno(), server_static,
                                              PeerRegistry(peers_path, iface.network, "10.8.0.1"), iface)
                st = threading.Thread(target=server.run, daemon=True)
                st.start()
                csock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                csock.connect(srv_sock.getsockname())
                tun = FakeTun()
                client = VPNClient(csock, tun, client_static, hs.public_bytes(server_static),
                                   ipaddress.IPv4Interface("10.8.0.2/24"), "10.8.0.1", keepalive=30.0)
                client.start()
                try:
                    # Handshake completes, then the keepalive ping reaches the server's
                    # TUN; play the Pi kernel and answer it.
                    ping = kern.recv(MAX_READ)
                    self.assertEqual(inet_checksum(ping[:20]), 0)
                    kern.send(icmp_reply_for(ping))
                    self.assertTrue(wait_for(lambda: client.tunnel_up))
                    peer = server.peers.get_by_ip("10.8.0.2")
                    self.assertEqual(peer.handshakes, 1)
                    out = udp_pkt("10.8.0.2", "1.1.1.1", b"q")
                    tun.inject.put(out)
                    self.assertEqual(kern.recv(MAX_READ), out)
                    back = udp_pkt("1.1.1.1", "10.8.0.2", b"a")
                    kern.send(back)
                    self.assertEqual(tun.written.get(timeout=3), back)
                finally:
                    client.stop()
                    server.stop()
                    st.join(2)
                    for s in (kern, user, srv_sock, csock):
                        s.close()
                    tmp.cleanup()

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
