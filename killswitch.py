#!/usr/bin/env python3
"""
killswitch.py - Client-side VPN kill switch and DNS-leak protection.

Works on Linux (nftables) and Windows (Windows Defender Firewall).

    Review:   python killswitch.py --plan [--platform linux|win32]   (no admin)
    Enable:   python killswitch.py --enable   (Administrator / sudo; rules stay until --disable)
    RECOVER:  python killswitch.py --disable  (Administrator / sudo; works after a crash)
    Tests:    python killswitch.py --selftest  (no admin needed; changes nothing)

Library use (from vpn_client.py, after tun.open() and the full-tunnel routes):

    ks = KillSwitch("tun0", server_ip, 5555, dns_server="10.8.0.1")
    ks.enable()
    try: ... run the tunnel ...
    finally: ks.disable()

What "kill switch" means here
-----------------------------
While enabled, the machine may send packets ONLY:
  * to loopback,
  * through the tunnel interface (tun0),
  * as UDP to server_ip:server_port (the encrypted tunnel itself),
  * as DHCP (v4: udp 68 -> 67, v6: udp 546 -> 547), so the physical NIC
    keeps its address lease,
  * to the local LAN (RFC1918, link-local, local multicast) if allow_lan=True.
Everything else, IPv4 AND IPv6, is blocked. In full-tunnel mode the normal
routes send Internet traffic into tun0, so nothing changes for the user. The
switch matters when the tunnel breaks: the /1 routes disappear with tun0 and
the OS would silently fall back to the real default route, leaking traffic
in cleartext. With the kill switch, that traffic is blocked instead.

!! Crash behaviour (this is deliberate) !!
The rules live in the kernel / the Windows firewall store, NOT in this
process. If the VPN client crashes or is killed, the rules stay and the
machine stays offline (except LAN + the VPN server) until disable() runs.
That is the whole point: a crash must not leak. To get back online without
the VPN, run the emergency recovery:

    Linux:    sudo python3 killswitch.py --disable
    Windows:  python killswitch.py --disable      (Administrator PowerShell)

--disable needs no state from the crashed process: every rule is found by a
fixed name (Linux: the nft table `inet vpn_killswitch`; Windows: every
firewall rule whose name starts with "CapstoneVPN-KillSwitch").
  * Linux: the nft table is not persistent, so a reboot also clears it.
  * Windows: firewall rules and profile policy ARE persistent; a reboot does
    NOT clear them. Always use --disable.

DNS-leak protection
-------------------
In full-tunnel mode DNS must go to the VPN's resolver (10.8.0.1, served by the
Pi) through the tunnel. Otherwise every lookup reveals the visited sites to
the local network / ISP even though the traffic itself is tunnelled.
  * Both platforms: port 53 (UDP and TCP) is blocked to every address except
    dns_server, and on Linux only allowed to dns_server *via tun0*. This also
    blocks the LAN router's DNS, which allow_lan would otherwise permit.
  * Windows additionally sets tun0's adapter DNS server to dns_server. Windows
    sends queries to the DNS servers of ALL adapters ("smart multi-homed
    name resolution"); the block rules make the non-tunnel ones fail at once,
    so the answer comes from the tunnel.
  * Linux: the firewall alone guarantees no leak. If the system resolver
    points at the LAN router, lookups then fail instead of leaking; pass
    manage_resolv_conf=True (CLI --resolv-conf) to also point
    /etc/resolv.conf at dns_server. The original file (or symlink) is saved
    as /etc/resolv.conf.vpn-killswitch.bak and moved back on disable.
  * Limits: DNS-over-HTTPS (port 443) looks like any other HTTPS and is not
    caught by a port rule. It still goes through the tunnel when the kill
    switch is on, so it doesn't leak to the LAN; it is just not our resolver.

Use with split tunnel? Pass dns_server=None. Note that with split tunnel the
switch blocks the Internet entirely (only LAN + VPN subnet work); it is meant
for full tunnel, but that combination is a handy live test of the switch.

Linux design: one private nftables table
----------------------------------------
    table inet vpn_killswitch { chain output { type filter hook output ...; policy drop; ... } }
`inet` covers IPv4 and IPv6 in one table. In nftables a packet must be
accepted by EVERY base chain on a hook, so our `policy drop` cannot be
overridden by another table's accept. Loading is one atomic `nft -f -`
transaction, and the whole switch is undone with `nft delete table inet
vpn_killswitch`; no other firewall rules on the machine are touched.

Windows design: default-block policy + allow rules + block rules
---------------------------------------------------------------------
Windows Defender Firewall evaluates rules in this order: BLOCK rules win over
ALLOW rules, and the profile's default action only applies when no rule
matches. So the Linux recipe of "block everything, then allow exceptions"
fails: a "block all outbound" rule would also beat our allow rules. We
combine three mechanisms instead:

  1. Default outbound action = Block for the Domain, Private and Public
     profiles (Set-NetFirewallProfile). The original values are saved to
     %ProgramData%\\CapstoneVPN\\killswitch-state.json first (never
     overwritten while it exists, so a re-enable after a crash keeps the TRUE
     original) and restored by disable.
  2. ALLOW rules for the exceptions: tunnel, VPN server UDP port, DHCP,
     loopback, LAN. The tunnel is matched by LOCAL address: anything sent
     with source 10.8.0.0/24 left through tun0. Windows uses the strong host
     model for sending, so a packet can only go out of the interface that
     owns its source address. Unlike an interface condition, this keeps
     working when vpn_client recreates the Wintun adapter.
  3. BLOCK rules for leaks that step 1 alone does not stop. Windows ships
     enabled outbound ALLOW rules (e.g. "Core Networking - DNS (UDP-Out)",
     Teredo, IPv6 transition, IP-HTTPS) and applications add their own; those
     would still punch through a default-block policy. Because block rules
     beat allow rules, we add:
       * IPv4 "Internet" block: local address NOT in the tunnel subnet AND
         remote address NOT in {LAN, loopback, multicast, broadcast, server}.
         Both conditions are written as explicit ranges (the complement of
         the allowed set, computed in Python), because a firewall rule can
         only list addresses, not "everything except".
       * IPv6 block: every IPv6 destination except loopback, link-local,
         ULA and link-local multicast (the tunnel is IPv4-only).
       * DNS: UDP/TCP 53 to every address except dns_server.
     These never match tunnel traffic, the VPN server or the LAN, so they do
     not fight the allow rules.
  With allow_lan=False the LAN is blocked by the default policy (there is no
  LAN allow rule). Pre-existing allow rules could still reach the LAN, but
  never the Internet.

Rules are created with `netsh advfirewall firewall add rule` and all share the
name prefix "CapstoneVPN-KillSwitch". The policy change and the clean-up use
PowerShell (NetSecurity module): Set-NetFirewallProfile can change only the
outbound action (netsh's `firewallpolicy` would also overwrite the inbound
one), and `Get-NetFirewallRule -DisplayName 'CapstoneVPN-KillSwitch*'` finds
every rule by name for recovery.

Everything is built as an explicit command list first (plan()); enable() just
runs that list. So reviewers and the self-tests see exactly what would run.
"""

from __future__ import annotations

import argparse
import ipaddress
import logging
import os
import re
import shlex
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterable

log = logging.getLogger("killswitch")

# --------------------------------------------------------------------------- #
# Fixed identifiers: --disable finds everything by these, not by memory.
# --------------------------------------------------------------------------- #
NFT_FAMILY = "inet"
NFT_TABLE = "vpn_killswitch"
WIN_RULE_PREFIX = "CapstoneVPN-KillSwitch"
RESOLV_CONF = "/etc/resolv.conf"
RESOLV_BACKUP = "/etc/resolv.conf.vpn-killswitch.bak"
WIN_STATE_FILE = Path(os.environ.get("ProgramData", r"C:\ProgramData")) / "CapstoneVPN" / "killswitch-state.json"

DEFAULT_SERVER = "192.168.137.42"
DEFAULT_PORT = 5555
DEFAULT_TUN = "tun0"
DEFAULT_TUNNEL_SUBNET = "10.8.0.0/24"
DEFAULT_DNS = "10.8.0.1"

# Windows Internet Connection Sharing hands out 192.168.137.0/24. If the VPN
# server lives there, THIS Windows machine is the server's Internet gateway: a
# kill switch (or a full tunnel) here would cut off this PC and possibly the
# Pi's own upstream. vpn_client.py uses the same helper, so the two can't drift.
ICS_SUBNET = ipaddress.IPv4Network("192.168.137.0/24")


def ics_gateway_conflict(server_ip: str, platform: str | None = None) -> bool:
    """True if this is (very likely) the Windows ICS host for the VPN server."""
    return (normalize_platform(platform) == "win32"
            and ipaddress.IPv4Address(server_ip) in ICS_SUBNET)

IPNet = ipaddress.IPv4Network | ipaddress.IPv6Network

# "LAN" destinations. Private ranges, link-local, and local multicast/broadcast
# (needed for ARP-adjacent services such as mDNS/SSDP and for DHCP discover).
LAN_V4 = [ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",     # RFC 1918
    "169.254.0.0/16",                                    # IPv4 link-local
    "224.0.0.0/4",                                       # multicast
    "255.255.255.255/32",                                # limited broadcast
)]
LAN_V6 = [ipaddress.ip_network(n) for n in (
    "fe80::/10",                                         # link-local (also NDP)
    "fc00::/7",                                          # unique local addresses
    "ff02::/16",                                         # link-local multicast
)]
LOOPBACK_V4 = ipaddress.ip_network("127.0.0.0/8")
LOOPBACK_V6 = ipaddress.ip_network("::1/128")
ALL_V6 = ipaddress.ip_network("::/0")

# Interface names end up inside an nft script, netsh and PowerShell, so keep
# them to a safe character set (Linux allows at most 15 characters).
_IFNAME_RE = re.compile(r"^[A-Za-z0-9_.\-]{1,15}$")


# =========================================================================== #
# Helpers
# =========================================================================== #
def normalize_platform(plat: str | None) -> str:
    """Map sys.platform-style names onto "linux" or "win32"."""
    plat = sys.platform if plat is None else plat
    if plat.startswith("linux"):
        return "linux"
    if plat in ("win32", "windows", "cygwin"):
        return "win32"
    raise ValueError(f"unsupported platform {plat!r} (only Linux and Windows are supported)")


def is_admin() -> bool:
    """True when running as root (Linux) or elevated Administrator (Windows)."""
    if sys.platform == "win32":
        import ctypes
        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except (OSError, AttributeError):
            return False
    return os.geteuid() == 0


def complement_ranges(exclude: Iterable[IPNet], version: int) -> list[str]:
    """
    The whole IPv4 (version=4) or IPv6 (version=6) address space MINUS the
    given networks, as a list of "first-last" ranges ("addr" for one address).

    Windows firewall rules can only list the addresses they match, so "block
    everything except X" is written as "block the complement of X".
    """
    top = (1 << 32) - 1 if version == 4 else (1 << 128) - 1
    spans = sorted((int(n.network_address), int(n.broadcast_address))
                   for n in exclude if n.version == version)
    # Merge overlapping/adjacent spans, then emit the gaps between them.
    merged: list[list[int]] = []
    for lo, hi in spans:
        if merged and lo <= merged[-1][1] + 1:
            merged[-1][1] = max(merged[-1][1], hi)
        else:
            merged.append([lo, hi])
    gaps, cursor = [], 0
    for lo, hi in merged:
        if lo > cursor:
            gaps.append((cursor, lo - 1))
        cursor = hi + 1
    if cursor <= top:
        gaps.append((cursor, top))

    def fmt(a: int, b: int) -> str:
        first, last = ipaddress.ip_address(a), ipaddress.ip_address(b)
        if version == 6:   # ip_address(int) picks IPv4 for small ints
            first, last = ipaddress.IPv6Address(a), ipaddress.IPv6Address(b)
        return str(first) if a == b else f"{first}-{last}"

    return [fmt(a, b) for a, b in gaps]


def lan_v4_without(tunnel: ipaddress.IPv4Network) -> list[ipaddress.IPv4Network]:
    """LAN_V4 with the tunnel subnet cut out: 10.8.0.0/24 must only ever be
    reached through tun0, never via a physical NIC (it sits inside 10/8)."""
    out: list[ipaddress.IPv4Network] = []
    for net in LAN_V4:
        if tunnel.subnet_of(net):
            out.extend(net.address_exclude(tunnel))
        else:
            out.append(net)
    return sorted(ipaddress.collapse_addresses(out))


@dataclass(frozen=True)
class Step:
    """One external command. `stdin` is fed to it (used for `nft -f -`).
    `required=False` steps may fail without aborting enable()."""
    cmd: list[str]
    stdin: str | None = None
    required: bool = True


def _ps(script: str) -> list[str]:
    """argv for running a PowerShell snippet non-interactively."""
    return ["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
            "-Command", script]


def _ps_quote(s: str) -> str:
    """PowerShell single-quoted literal ('' escapes a quote)."""
    return "'" + s.replace("'", "''") + "'"


def _default_runner(cmd: list[str], stdin: str | None) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, input=stdin, capture_output=True, text=True)


Runner = Callable[[list[str], "str | None"], subprocess.CompletedProcess]


# =========================================================================== #
# Kill switch
# =========================================================================== #
class KillSwitch:
    """
    Firewall-based kill switch + DNS-leak protection (see module docstring).

    plan()     -> the exact commands enable() runs (nothing is executed)
    enable()   -> apply them (admin/root); rolls back on failure
    disable()  -> remove everything; idempotent; safe to call after a crash
    """

    def __init__(self, tun_name: str, server_ip: str, server_port: int,
                 tunnel_subnet: str = DEFAULT_TUNNEL_SUBNET, dns_server: str | None = DEFAULT_DNS,
                 allow_lan: bool = True, *, platform: str | None = None,
                 manage_resolv_conf: bool = False, state_file: str | Path | None = None,
                 runner: Runner | None = None):
        # ---- validation: everything below is interpolated into commands ----
        if not isinstance(tun_name, str) or not _IFNAME_RE.match(tun_name):
            raise ValueError(f"invalid interface name {tun_name!r} "
                             "(1-15 chars of letters, digits, '_', '.', '-')")
        try:
            self.server_ip = ipaddress.IPv4Address(server_ip)
        except (ipaddress.AddressValueError, ValueError, TypeError):
            raise ValueError(f"server_ip must be an IPv4 address, got {server_ip!r}") from None
        if isinstance(server_port, bool) or not isinstance(server_port, int) \
                or not 1 <= server_port <= 65535:
            raise ValueError(f"server_port must be an int in 1..65535, got {server_port!r}")
        try:
            self.tunnel_subnet = ipaddress.IPv4Network(tunnel_subnet, strict=True)
        except (ValueError, TypeError):
            raise ValueError(f"tunnel_subnet must be an IPv4 network like 10.8.0.0/24, "
                             f"got {tunnel_subnet!r}") from None
        if self.server_ip in self.tunnel_subnet:
            raise ValueError("server_ip is inside the tunnel subnet; the outer (real) "
                             "server address is required")
        if self.server_ip.is_loopback or self.server_ip.is_unspecified or self.server_ip.is_multicast:
            raise ValueError(f"server_ip {self.server_ip} is not a usable unicast address")
        self.dns_server: ipaddress.IPv4Address | None = None
        if dns_server is not None:
            try:
                self.dns_server = ipaddress.IPv4Address(dns_server)
            except (ipaddress.AddressValueError, ValueError, TypeError):
                raise ValueError(f"dns_server must be an IPv4 address or None, "
                                 f"got {dns_server!r}") from None
        self.tun_name = tun_name
        self.server_port = server_port
        self.allow_lan = bool(allow_lan)
        self.platform = normalize_platform(platform)
        self.manage_resolv_conf = bool(manage_resolv_conf)
        self.state_file = Path(state_file) if state_file else WIN_STATE_FILE
        self._run: Runner = runner or _default_runner

    # ------------------------------------------------------------------ plans
    def plan(self) -> list[list[str]]:
        """Exact commands enable() would run, in order. For `nft -f -` the
        ruleset fed on stdin is nft_ruleset()."""
        return [s.cmd for s in self._enable_steps()]

    def disable_plan(self) -> list[list[str]]:
        """Exact commands disable() would run, in order."""
        return [s.cmd for s in self._disable_steps()]

    def _enable_steps(self) -> list[Step]:
        return self._linux_enable() if self.platform == "linux" else self._windows_enable()

    def _disable_steps(self) -> list[Step]:
        return self._linux_disable() if self.platform == "linux" else self._windows_disable()

    # ------------------------------------------------------------------ Linux
    def nft_ruleset(self) -> str:
        """The nftables script loaded by `nft -f -` (one atomic transaction)."""
        tun, srv, port = self.tun_name, self.server_ip, self.server_port
        rules: list[str] = [
            "# loopback (local services, e.g. a 127.0.0.53 stub resolver)",
            'oifname "lo" accept',
            "# the encrypted tunnel itself: UDP to the VPN server",
            f"ip daddr {srv} udp dport {port} accept",
        ]
        if self.dns_server is not None:
            rules += [
                "# DNS-leak protection: port 53 only to the VPN resolver, only via the tunnel.",
                "# Must come before the tunnel/LAN accepts, which would otherwise allow it.",
                f'meta l4proto {{ tcp, udp }} th dport 53 oifname "{tun}" ip daddr {self.dns_server} accept',
                "meta l4proto { tcp, udp } th dport 53 counter reject",
            ]
        rules += [
            "# everything routed into the tunnel",
            f'oifname "{tun}" accept',
            "# DHCP (v4 and v6) so the physical NIC keeps its lease",
            "udp sport 68 udp dport 67 accept",
            "udp sport 546 udp dport 547 accept",
            "# the tunnel subnet must never be reached outside tun0",
            f"ip daddr {self.tunnel_subnet} counter reject",
        ]
        if self.allow_lan:
            # Plain RFC 1918 list: the tunnel subnet inside 10/8 is already
            # rejected by the rule above (nft rules are evaluated in order).
            v4 = ", ".join(str(n) for n in LAN_V4)
            v6 = ", ".join(str(n) for n in LAN_V6)
            rules += [
                "# local network (allow_lan)",
                f"ip daddr {{ {v4} }} accept",
                f"ip6 daddr {{ {v6} }} accept",
            ]
        rules += [
            "# anything else (all other IPv4 and ALL IPv6): refuse with an ICMP error so",
            "# applications fail fast instead of hanging. The chain policy drops too.",
            "counter reject",
        ]
        body = "\n".join(("\t\t" + r) for r in rules)
        # "table X" + "delete table X" first makes a re-enable replace the table
        # atomically instead of failing because it already exists.
        return (f"table {NFT_FAMILY} {NFT_TABLE}\n"
                f"delete table {NFT_FAMILY} {NFT_TABLE}\n"
                f"table {NFT_FAMILY} {NFT_TABLE} {{\n"
                f"\tchain output {{\n"
                f"\t\ttype filter hook output priority 0; policy drop;\n"
                f"{body}\n"
                f"\t}}\n"
                f"}}\n")

    def _linux_enable(self) -> list[Step]:
        steps = [Step(["nft", "-f", "-"], stdin=self.nft_ruleset())]
        if self.manage_resolv_conf and self.dns_server is not None:
            # Back up once: if a backup already exists (re-enable after a crash),
            # it holds the TRUE original, so it must not be overwritten.
            # cp -a copies a symlink as a symlink (NetworkManager/systemd setups).
            steps.append(Step(["sh", "-c",
                               f"if [ ! -e {RESOLV_BACKUP} ] && [ ! -L {RESOLV_BACKUP} ]; "
                               f"then cp -a {RESOLV_CONF} {RESOLV_BACKUP}; fi"]))
            # rm first so we never write THROUGH a symlink into a file owned by
            # another service.
            steps.append(Step(["sh", "-c",
                               f"rm -f {RESOLV_CONF} && printf '%s\\n' "
                               f"'# written by killswitch.py; original saved as {RESOLV_BACKUP}' "
                               f"'nameserver {self.dns_server}' > {RESOLV_CONF}"]))
        return steps

    @staticmethod
    def _linux_disable() -> list[Step]:
        # Independent of constructor arguments, so --disable works after a crash.
        return [
            Step(["nft", "delete", "table", NFT_FAMILY, NFT_TABLE]),
            Step(["sh", "-c",
                  f"if [ -e {RESOLV_BACKUP} ] || [ -L {RESOLV_BACKUP} ]; "
                  f"then mv -f {RESOLV_BACKUP} {RESOLV_CONF}; fi"]),
        ]

    # ---------------------------------------------------------------- Windows
    def windows_rules(self) -> list[tuple[str, str, dict[str, str]]]:
        """(name, action, netsh conditions) for every firewall rule enable() adds."""
        p = WIN_RULE_PREFIX
        tunnel = str(self.tunnel_subnet)
        rules: list[tuple[str, str, dict[str, str]]] = [
            # ---- ALLOW rules: only matter because the default outbound action becomes Block
            (f"{p}-Allow-Tunnel", "allow", {"protocol": "any", "localip": tunnel}),
            (f"{p}-Allow-Server", "allow", {"protocol": "udp", "remoteip": str(self.server_ip),
                                            "remoteport": str(self.server_port)}),
            (f"{p}-Allow-DHCP", "allow", {"protocol": "udp", "localport": "68", "remoteport": "67"}),
            (f"{p}-Allow-DHCPv6", "allow", {"protocol": "udp", "localport": "546",
                                            "remoteport": "547"}),
            (f"{p}-Allow-Loopback", "allow", {"protocol": "any",
                                              "remoteip": f"{LOOPBACK_V4},{LOOPBACK_V6}"}),
        ]
        if self.allow_lan:
            lan = [str(n) for n in lan_v4_without(self.tunnel_subnet)] + [str(n) for n in LAN_V6]
            rules.append((f"{p}-Allow-LAN", "allow", {"protocol": "any", "remoteip": ",".join(lan)}))

        # ---- BLOCK rules: beat any allow rule (ours, Windows' built-ins, apps').
        # IPv4 "Internet": not sent through the tunnel AND not to LAN/server/loopback.
        exempt_v4 = [*lan_v4_without(self.tunnel_subnet), LOOPBACK_V4,
                     ipaddress.ip_network(f"{self.server_ip}/32")]
        rules.append((f"{p}-Block-IPv4", "block", {
            "protocol": "any",
            "localip": ",".join(complement_ranges([self.tunnel_subnet], 4)),
            "remoteip": ",".join(complement_ranges(exempt_v4, 4)),
        }))
        # IPv6: the tunnel is IPv4-only, so everything except loopback/link-local/ULA.
        rules.append((f"{p}-Block-IPv6", "block", {
            "protocol": "any",
            "remoteip": ",".join(complement_ranges([LOOPBACK_V6, *LAN_V6], 6)),
        }))
        if self.dns_server is not None:
            dns_v4 = ",".join(complement_ranges([ipaddress.ip_network(f"{self.dns_server}/32")], 4))
            any_v6 = ",".join(complement_ranges([], 6))
            for proto in ("udp", "tcp"):
                rules.append((f"{p}-Block-DNS-{proto.upper()}4", "block",
                              {"protocol": proto, "remoteport": "53", "remoteip": dns_v4}))
                rules.append((f"{p}-Block-DNS-{proto.upper()}6", "block",
                              {"protocol": proto, "remoteport": "53", "remoteip": any_v6}))
        return rules

    def _ps_save_policy(self) -> str:
        return (f"$p = {_ps_quote(str(self.state_file))}; "
                "if (-not (Test-Path -LiteralPath $p)) { "
                "New-Item -ItemType Directory -Force -Path (Split-Path -Parent $p) | Out-Null; "
                "@(Get-NetFirewallProfile | ForEach-Object { [pscustomobject]@{ "
                "Name = [string]$_.Name; DefaultOutboundAction = [string]$_.DefaultOutboundAction } }) "
                "| ConvertTo-Json | Set-Content -LiteralPath $p -Encoding UTF8 }")

    def _ps_restore_policy(self, force_allow: bool = False) -> str:
        fallback = ("Set-NetFirewallProfile -All -DefaultOutboundAction Allow; "
                    "Write-Output 'no saved policy: outbound reset to Allow'" if force_allow else
                    "Write-Output 'no saved policy: outbound action left unchanged'")
        return (f"$p = {_ps_quote(str(self.state_file))}; "
                "if (Test-Path -LiteralPath $p) { "
                "Get-Content -LiteralPath $p -Raw | ConvertFrom-Json | ForEach-Object { "
                "Set-NetFirewallProfile -Name $_.Name -DefaultOutboundAction $_.DefaultOutboundAction }; "
                "Remove-Item -LiteralPath $p -Force } "
                f"else {{ {fallback} }}")

    def _windows_enable(self) -> list[Step]:
        steps: list[Step] = []
        # 1. Rules first (allow, then block), so the moment the policy flips
        #    to Block the tunnel/server exceptions already exist.
        for name, action, cond in self.windows_rules():
            steps.append(Step(["netsh", "advfirewall", "firewall", "add", "rule", f"name={name}",
                               "dir=out", f"action={action}", "profile=any", "enable=yes",
                               *(f"{k}={v}" for k, v in cond.items())]))
        # 2. tun0's DNS server. Not required: if the adapter does not exist yet
        #    (e.g. --enable before the VPN starts), the firewall still prevents leaks.
        if self.dns_server is not None:
            steps.append(Step(["netsh", "interface", "ipv4", "set", "dnsservers",
                               f"name={self.tun_name}", "source=static",
                               f"address={self.dns_server}", "register=none", "validate=no"],
                              required=False))
        # 3. Save the original outbound action (only if not saved already), then block.
        steps.append(Step(_ps(self._ps_save_policy())))
        steps.append(Step(_ps("Set-NetFirewallProfile -All -DefaultOutboundAction Block")))
        return steps

    def _windows_disable(self, force_allow: bool = False) -> list[Step]:
        steps = [
            # Policy first: the moment it is restored the machine is online again.
            Step(_ps(self._ps_restore_policy(force_allow))),
            # Every rule with our prefix, whatever parameters created it.
            Step(_ps(f"Get-NetFirewallRule -DisplayName {_ps_quote(WIN_RULE_PREFIX + '*')} "
                     "-ErrorAction SilentlyContinue | Remove-NetFirewallRule")),
            # Back to DHCP-provided DNS (no-op error if the adapter is gone).
            Step(["netsh", "interface", "ipv4", "set", "dnsservers",
                  f"name={self.tun_name}", "source=dhcp"], required=False),
        ]
        return steps

    # -------------------------------------------------------------- execution
    def _check_can_apply(self) -> None:
        host = normalize_platform(sys.platform)
        if host != self.platform:
            raise RuntimeError(f"this KillSwitch was built for {self.platform!r} "
                               f"but the host is {host!r}")
        if not is_admin():
            raise PermissionError("the kill switch changes firewall rules and needs "
                                  + ("an Administrator terminal" if host == "win32"
                                     else "root (run with sudo)"))

    def _preflight(self) -> None:
        """Read-only checks that the firewall we rely on is actually usable."""
        if self.platform == "linux":
            if shutil.which("nft") is None:
                raise RuntimeError("nft (nftables) not found; install the 'nftables' package")
            return
        # A disabled profile ignores every rule, so the switch would silently do
        # nothing. Refuse instead of pretending to protect.
        r = self._run(_ps("@(Get-NetFirewallProfile | Where-Object { $_.Enabled -eq 'False' } "
                          "| ForEach-Object { $_.Name }) -join ','"), None)
        off = (r.stdout or "").strip()
        if r.returncode != 0:
            raise RuntimeError(f"could not query Windows Firewall: {(r.stdout + r.stderr).strip()}")
        if off:
            raise RuntimeError(f"Windows Firewall is OFF for profile(s) {off}; the kill switch "
                               "would have no effect. Turn it on first: "
                               "Set-NetFirewallProfile -All -Enabled True")

    def enable(self) -> None:
        """Apply the kill switch. On any failure everything is rolled back."""
        self._check_can_apply()
        self._preflight()
        for step in self._enable_steps():
            r = self._run(step.cmd, step.stdin)
            if r.returncode == 0:
                continue
            msg = f"{' '.join(step.cmd[:6])} ... failed: {((r.stdout or '') + (r.stderr or '')).strip()}"
            if not step.required:
                log.warning("Optional kill-switch step skipped: %s", msg)
                continue
            log.error("Kill switch enable failed, rolling back: %s", msg)
            self._disable_unchecked()
            raise RuntimeError(msg)
        log.info("Kill switch ON: only %s, UDP %s:%d, DHCP%s are allowed out%s",
                 self.tun_name, self.server_ip, self.server_port,
                 ", LAN" if self.allow_lan else "",
                 f"; DNS forced to {self.dns_server}" if self.dns_server else "")

    def disable(self, force_allow: bool = False) -> None:
        """Remove everything enable() added. Idempotent and best-effort: every
        step runs even if an earlier one fails (e.g. nothing to remove).
        force_allow (Windows): if no saved policy exists, reset outbound to Allow."""
        self._check_can_apply()
        self._disable_unchecked(force_allow)

    def _disable_unchecked(self, force_allow: bool = False) -> None:
        steps = (self._windows_disable(force_allow) if self.platform == "win32"
                 else self._disable_steps())
        for step in steps:
            r = self._run(step.cmd, step.stdin)
            out = ((r.stdout or "") + (r.stderr or "")).strip()
            if r.returncode != 0:
                # "Not there" is the normal case for an idempotent disable.
                level = logging.DEBUG if re.search(r"No such file|not find|cannot find|"
                                                   r"No rules match|not found", out, re.I) \
                    else logging.WARNING
                log.log(level, "disable step %s returned %d: %s", step.cmd[0], r.returncode, out)
            elif out:
                log.info("%s", out)
        log.info("Kill switch OFF")

    def status_command(self) -> list[str]:
        """Read-only command listing what is currently installed."""
        if self.platform == "linux":
            return ["nft", "list", "table", NFT_FAMILY, NFT_TABLE]
        return _ps(f"Get-NetFirewallRule -DisplayName {_ps_quote(WIN_RULE_PREFIX + '*')} "
                   "-ErrorAction SilentlyContinue | Select-Object DisplayName,Action,Enabled "
                   "| Format-Table -AutoSize; Get-NetFirewallProfile | "
                   "Select-Object Name,Enabled,DefaultOutboundAction | Format-Table -AutoSize")


# =========================================================================== #
# CLI
# =========================================================================== #
def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description="VPN kill switch + DNS-leak protection")
    mode = p.add_mutually_exclusive_group(required=True)
    mode.add_argument("--plan", action="store_true", help="print the commands (no admin)")
    mode.add_argument("--enable", action="store_true", help="apply the kill switch (admin)")
    mode.add_argument("--disable", action="store_true",
                      help="EMERGENCY RECOVERY: remove all kill-switch rules (admin)")
    mode.add_argument("--status", action="store_true", help="show installed rules (admin on Linux)")
    mode.add_argument("--selftest", action="store_true", help="run unit tests (no admin)")
    p.add_argument("--server-ip", default=DEFAULT_SERVER)
    p.add_argument("--server-port", type=int, default=DEFAULT_PORT)
    p.add_argument("--tun", default=DEFAULT_TUN)
    p.add_argument("--tunnel-subnet", default=DEFAULT_TUNNEL_SUBNET)
    p.add_argument("--dns", default=DEFAULT_DNS, help="VPN DNS server, or 'none' to skip DNS handling")
    p.add_argument("--no-lan", action="store_true", help="also block the local LAN")
    p.add_argument("--resolv-conf", action="store_true",
                   help="Linux: also point /etc/resolv.conf at --dns (backed up, restored on disable)")
    p.add_argument("--reset-policy", action="store_true",
                   help="Windows --disable: if no saved policy exists, set outbound back to Allow")
    p.add_argument("--platform", choices=["linux", "win32"], default=None,
                   help="build the plan for another OS (only with --plan)")
    p.add_argument("-v", "--verbose", action="store_true")
    return p.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(asctime)s %(levelname)-7s %(message)s")
    if args.platform and not args.plan:
        log.error("--platform is only allowed with --plan")
        return 2
    try:
        ks = KillSwitch(args.tun, args.server_ip, args.server_port, args.tunnel_subnet,
                        None if args.dns.lower() == "none" else args.dns, not args.no_lan,
                        platform=args.platform, manage_resolv_conf=args.resolv_conf)
    except ValueError as exc:
        log.error("%s", exc)
        return 2

    if args.plan:
        show = subprocess.list2cmdline if ks.platform == "win32" else shlex.join
        print(f"# enable ({ks.platform}):")
        for cmd in ks.plan():
            print(show(cmd))
        if ks.platform == "linux":
            print("\n# ruleset fed to `nft -f -`:\n" + ks.nft_ruleset())
        print(f"# disable ({ks.platform}):")
        for cmd in ks.disable_plan():
            print(show(cmd))
        return 0
    if args.status:
        r = subprocess.run(ks.status_command(), capture_output=True, text=True)
        print((r.stdout + r.stderr).strip() or "(no kill-switch rules installed)")
        return 0
    if args.enable and ics_gateway_conflict(str(ks.server_ip), ks.platform):
        # --plan, --status and --disable stay available everywhere (--disable
        # is the recovery path); only switching the block ON is refused here.
        log.error("Refusing --enable: the VPN server %s is on the Windows ICS subnet %s, so this "
                  "PC is its Internet gateway. A kill switch here would cut this PC off and may "
                  "take the Pi offline too. Demo the kill switch from another client instead "
                  "(e.g. the Kali VM with vpn_client.py --full-tunnel --kill-switch).",
                  ks.server_ip, ICS_SUBNET)
        return 2
    try:
        if args.enable:
            ks.enable()
            log.warning("Rules stay active after this program exits. To remove them run: "
                        "%s killswitch.py --disable",
                        "python" if ks.platform == "win32" else "sudo python3")
        else:
            ks.disable(force_allow=args.reset_policy)
    except (PermissionError, RuntimeError) as exc:
        log.error("%s", exc)
        return 1
    return 0


# =========================================================================== #
# Self-tests:  python killswitch.py --selftest   (no root/admin; changes nothing)
# =========================================================================== #
def _run_selftests() -> int:
    import random
    import unittest
    from unittest import mock

    def ks(**kw) -> KillSwitch:
        args = dict(tun_name="tun0", server_ip="203.0.113.7", server_port=5555)
        args.update(kw)
        return KillSwitch(**args)

    def in_ranges(addr: str, ranges: list[str]) -> bool:
        a = ipaddress.ip_address(addr)
        for r in ranges:
            lo, _, hi = r.partition("-")
            lo_a = ipaddress.ip_address(lo)
            hi_a = ipaddress.ip_address(hi or lo)
            if lo_a.version == a.version and lo_a <= a <= hi_a:
                return True
        return False

    def win_rules_by_name(k: KillSwitch) -> dict[str, dict[str, str]]:
        out = {}
        for cmd in k.plan():
            if cmd[:5] == ["netsh", "advfirewall", "firewall", "add", "rule"]:
                kv = dict(a.split("=", 1) for a in cmd[5:])
                out[kv["name"]] = kv
        return out

    class TestValidation(unittest.TestCase):
        def test_good_defaults(self):
            for plat in ("linux", "win32"):
                k = KillSwitch("tun0", DEFAULT_SERVER, DEFAULT_PORT, platform=plat)
                self.assertTrue(k.plan())

        def test_bad_values(self):
            bad = [
                dict(server_ip="300.1.1.1"), dict(server_ip="not-an-ip"), dict(server_ip="::1"),
                dict(server_ip=""), dict(server_ip="10.8.0.1"), dict(server_ip="127.0.0.1"),
                dict(server_port=0), dict(server_port=65536), dict(server_port="5555"),
                dict(server_port=True), dict(server_port=-1),
                dict(tun_name=""), dict(tun_name="tun0; rm -rf /"), dict(tun_name='tun"0'),
                dict(tun_name="a" * 16), dict(tun_name="tun 0"),
                dict(tunnel_subnet="10.8.0.1/24"), dict(tunnel_subnet="garbage"),
                dict(tunnel_subnet="fd00::/64"),
                dict(dns_server="1.2.3"), dict(dns_server="10.8.0.1; ls"),
                dict(platform="darwin"),
            ]
            for kw in bad:
                with self.subTest(kw=kw), self.assertRaises(ValueError):
                    ks(**{"platform": "linux", **kw})

    class TestComplement(unittest.TestCase):
        def test_simple(self):
            self.assertEqual(complement_ranges([ipaddress.ip_network("10.0.0.0/8")], 4),
                             ["0.0.0.0-9.255.255.255", "11.0.0.0-255.255.255.255"])
            self.assertEqual(complement_ranges([], 4), ["0.0.0.0-255.255.255.255"])
            self.assertEqual(complement_ranges([ipaddress.ip_network("0.0.0.0/0")], 4), [])
            self.assertEqual(complement_ranges([], 6), ["::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"])
            self.assertEqual(complement_ranges([ipaddress.ip_network("0.0.0.0/1")], 4),
                             ["128.0.0.0-255.255.255.255"])

        def test_random_membership(self):
            rng = random.Random(1234)
            for version, bits in ((4, 32), (6, 128)):
                for _ in range(20):
                    nets = [ipaddress.ip_network((rng.getrandbits(bits), rng.randint(1, bits)),
                                                 strict=False) for _ in range(rng.randint(0, 6))]
                    nets = [n for n in nets if n.version == version]
                    rng_list = complement_ranges(nets, version)
                    probes = [ipaddress.ip_address(rng.getrandbits(bits)) if version == 4
                              else ipaddress.IPv6Address(rng.getrandbits(bits)) for _ in range(200)]
                    probes += [n.network_address for n in nets] + [n.broadcast_address for n in nets]
                    for a in probes:
                        self.assertEqual(in_ranges(str(a), rng_list),
                                         not any(a in n for n in nets), (a, nets))

        def test_lan_without_tunnel(self):
            lan = lan_v4_without(ipaddress.ip_network("10.8.0.0/24"))
            self.assertFalse(any(ipaddress.ip_address("10.8.0.1") in n for n in lan))
            for a in ("10.8.1.1", "10.7.255.255", "192.168.1.1", "172.20.0.1", "224.0.0.251"):
                self.assertTrue(any(ipaddress.ip_address(a) in n for n in lan), a)

    class TestLinuxPlan(unittest.TestCase):
        def test_enable_disable_symmetry(self):
            k = ks(platform="linux")
            plan = k.plan()
            self.assertEqual(plan[0], ["nft", "-f", "-"])
            self.assertEqual(len(plan), 1)          # no resolv.conf handling by default
            rs = k.nft_ruleset()
            self.assertIn(f"table {NFT_FAMILY} {NFT_TABLE} {{", rs)
            self.assertEqual(k.disable_plan()[0], ["nft", "delete", "table", NFT_FAMILY, NFT_TABLE])
            # The only table the ruleset creates is the one disable deletes.
            tables = set(re.findall(r"^(?:delete )?table (\w+) (\w+)", rs, re.M))
            self.assertEqual(tables, {(NFT_FAMILY, NFT_TABLE)})

        def test_resolv_conf_backup_and_restore(self):
            k = ks(platform="linux", manage_resolv_conf=True)
            plan = k.plan()
            self.assertEqual(len(plan), 3)
            self.assertIn(f"cp -a {RESOLV_CONF} {RESOLV_BACKUP}", plan[1][2])
            self.assertIn(f"[ ! -e {RESOLV_BACKUP} ]", plan[1][2])     # never overwrite backup
            self.assertIn("'nameserver 10.8.0.1'", plan[2][2])
            self.assertTrue(plan[2][2].startswith(f"rm -f {RESOLV_CONF} &&"))
            restore = k.disable_plan()[1][2]
            self.assertIn(f"mv -f {RESOLV_BACKUP} {RESOLV_CONF}", restore)
            # disable always restores, even when built without manage_resolv_conf
            # (that is what makes --disable work after a crash).
            self.assertEqual(ks(platform="linux").disable_plan(), k.disable_plan())
            # no DNS server -> no resolv.conf changes
            self.assertEqual(len(ks(platform="linux", manage_resolv_conf=True,
                                    dns_server=None).plan()), 1)

        def test_ruleset_structure(self):
            for kw in (dict(), dict(allow_lan=False), dict(dns_server=None),
                       dict(allow_lan=False, dns_server=None), dict(tun_name="wg-x.1")):
                with self.subTest(kw=kw):
                    k = ks(platform="linux", **kw)
                    rs = k.nft_ruleset()
                    self.assertEqual(rs.count("{"), rs.count("}"))
                    depth = 0
                    for ch in rs:
                        depth += ch == "{"
                        depth -= ch == "}"
                        self.assertGreaterEqual(depth, 0)
                    lines = [ln.strip() for ln in rs.splitlines()
                             if ln.strip() and not ln.strip().startswith("#")]
                    self.assertIn("type filter hook output priority 0; policy drop;", lines)
                    body = lines[lines.index("type filter hook output priority 0; policy drop;") + 1:]
                    body = body[:body.index("}")]
                    self.assertEqual(body[0], 'oifname "lo" accept')
                    self.assertEqual(body[-1], "counter reject")
                    self.assertIn("ip daddr 203.0.113.7 udp dport 5555 accept", body)
                    tun_rule = f'oifname "{k.tun_name}" accept'
                    self.assertIn(tun_rule, body)
                    self.assertIn("udp sport 68 udp dport 67 accept", body)
                    self.assertIn("ip daddr 10.8.0.0/24 counter reject", body)
                    has_lan = any(r.startswith("ip daddr { ") for r in body)
                    self.assertEqual(has_lan, k.allow_lan)
                    if has_lan:
                        lan = next(r for r in body if r.startswith("ip daddr { "))
                        self.assertIn("192.168.0.0/16", lan)
                        # 10/8 contains the tunnel subnet, so its reject must come first.
                        self.assertIn("10.0.0.0/8", lan)
                        self.assertLess(body.index("ip daddr 10.8.0.0/24 counter reject"),
                                        body.index(lan))
                    dns = [r for r in body if "dport 53" in r]
                    if k.dns_server is None:
                        self.assertEqual(dns, [])
                    else:
                        self.assertEqual(len(dns), 2)
                        self.assertIn(f'oifname "{k.tun_name}" ip daddr 10.8.0.1 accept', dns[0])
                        self.assertTrue(dns[1].endswith("reject"))
                        # DNS rules must precede the generic tun / LAN accepts.
                        self.assertLess(body.index(dns[1]), body.index(tun_rule))
                    # Nothing that accepts may follow the final reject.
                    self.assertEqual(body.count("counter reject"), 1)

        def test_nft_check_if_possible(self):
            """Let the real nft parser check the ruleset, only if it works
            without root (`nft -c` never commits anything)."""
            nft = shutil.which("nft") or ("/usr/sbin/nft" if os.path.exists("/usr/sbin/nft") else None)
            if sys.platform == "win32" or nft is None:
                self.skipTest("nft not available")
            for kw in (dict(), dict(allow_lan=False, dns_server=None)):
                r = subprocess.run([nft, "-c", "-f", "-"], input=ks(platform="linux", **kw).nft_ruleset(),
                                   capture_output=True, text=True)
                if r.returncode != 0 and re.search(r"Operation not permitted|Permission denied",
                                                   r.stderr):
                    self.skipTest("nft --check needs root here")
                self.assertEqual(r.returncode, 0, r.stderr)

    class TestWindowsPlan(unittest.TestCase):
        def test_names_and_symmetry(self):
            k = ks(platform="win32")
            rules = win_rules_by_name(k)
            self.assertTrue(rules)
            for name, kv in rules.items():
                self.assertTrue(name.startswith(WIN_RULE_PREFIX + "-"), name)
                self.assertEqual(kv["dir"], "out")
                self.assertNotIn(" ", "".join(kv.values()))
            self.assertEqual(len(rules), len(k.windows_rules()))       # names are unique
            dis = k.disable_plan()
            sweep = next(c for c in dis if "Remove-NetFirewallRule" in c[-1])
            self.assertIn(f"'{WIN_RULE_PREFIX}*'", sweep[-1])
            restore = next(c for c in dis if "ConvertFrom-Json" in c[-1])
            save = next(c for c in k.plan() if "ConvertTo-Json" in c[-1])
            self.assertIn(_ps_quote(str(k.state_file)), restore[-1])
            self.assertIn(_ps_quote(str(k.state_file)), save[-1])
            self.assertIn("-not (Test-Path", save[-1])                  # never overwrites
            # DNS: static on enable, back to dhcp on disable
            self.assertIn("source=static", " ".join(next(c for c in k.plan() if "dnsservers" in c)))
            self.assertIn("source=dhcp", " ".join(next(c for c in dis if "dnsservers" in c)))

        def test_order(self):
            plan = ks(platform="win32").plan()
            self.assertIn("-DefaultOutboundAction Block", plan[-1][-1])  # policy flips last
            self.assertIn("ConvertTo-Json", plan[-2][-1])                 # right after saving
            names = [c[5] for c in plan if c[:3] == ["netsh", "advfirewall", "firewall"]]
            self.assertTrue(names[0].endswith("Allow-Tunnel"))
            first_block = next(i for i, n in enumerate(names) if "-Block-" in n)
            self.assertTrue(all("-Allow-" in n for n in names[:first_block]))
            self.assertIn("ConvertFrom-Json", ks(platform="win32").disable_plan()[0][-1])

        def test_block_rule_scopes(self):
            k = ks(platform="win32", server_ip="198.51.100.9")
            r = win_rules_by_name(k)
            b4 = r[f"{WIN_RULE_PREFIX}-Block-IPv4"]
            remote, local = b4["remoteip"].split(","), b4["localip"].split(",")
            for leak in ("8.8.8.8", "1.1.1.1", "198.51.100.10", "100.64.0.1"):
                self.assertTrue(in_ranges(leak, remote), leak)
            for ok in ("198.51.100.9", "192.168.1.1", "10.0.0.5", "127.0.0.1",
                       "255.255.255.255", "224.0.0.251"):
                self.assertFalse(in_ranges(ok, remote), ok)
            self.assertTrue(in_ranges("10.8.0.9", remote))   # tunnel subnet outside tun0 = leak
            self.assertFalse(in_ranges("10.8.0.2", local))   # tunnel traffic is never blocked
            self.assertTrue(in_ranges("192.168.1.50", local))
            b6 = r[f"{WIN_RULE_PREFIX}-Block-IPv6"]["remoteip"].split(",")
            self.assertTrue(in_ranges("2001:4860:4860::8888", b6))
            for ok in ("::1", "fe80::1", "fd00::1", "ff02::1:2"):
                self.assertFalse(in_ranges(ok, b6), ok)
            d4 = r[f"{WIN_RULE_PREFIX}-Block-DNS-UDP4"]
            self.assertEqual((d4["protocol"], d4["remoteport"]), ("udp", "53"))
            self.assertFalse(in_ranges("10.8.0.1", d4["remoteip"].split(",")))
            for leak in ("192.168.1.1", "8.8.8.8"):
                self.assertTrue(in_ranges(leak, d4["remoteip"].split(",")))
            self.assertTrue(in_ranges("fd00::1", r[f"{WIN_RULE_PREFIX}-Block-DNS-TCP6"]["remoteip"]
                                      .split(",")))
            srv = r[f"{WIN_RULE_PREFIX}-Allow-Server"]
            self.assertEqual((srv["protocol"], srv["remoteip"], srv["remoteport"]),
                             ("udp", "198.51.100.9", "5555"))
            self.assertEqual(r[f"{WIN_RULE_PREFIX}-Allow-Tunnel"]["localip"], "10.8.0.0/24")

        def test_options(self):
            r = win_rules_by_name(ks(platform="win32", allow_lan=False, dns_server=None))
            self.assertNotIn(f"{WIN_RULE_PREFIX}-Allow-LAN", r)
            self.assertFalse(any("DNS" in n for n in r))
            self.assertFalse(any("dnsservers" in c for c in
                                 ks(platform="win32", dns_server=None).plan()))
            lan = win_rules_by_name(ks(platform="win32"))[f"{WIN_RULE_PREFIX}-Allow-LAN"]["remoteip"]
            self.assertNotIn("10.8.0.0", lan.split(",")[0])
            self.assertIn("192.168.0.0/16", lan)

        def test_powershell_scripts_parse(self):
            """Parse (never run) every PowerShell snippet with the real parser."""
            ps = shutil.which("powershell")
            if ps is None:
                self.skipTest("PowerShell not available")
            k = ks(platform="win32", state_file=r"C:\Temp\it's\state.json")
            scripts = [c[-1] for c in k.plan() + k.disable_plan() if c[0] == "powershell"]
            scripts += [k._ps_restore_policy(force_allow=True), k.status_command()[-1]]
            for s in scripts:
                check = ("$e = $null; [void][System.Management.Automation.Language.Parser]::ParseInput("
                         + _ps_quote(s) + ", [ref]$null, [ref]$e); "
                         "if ($e) { $e | ForEach-Object { $_.Message }; exit 1 }")
                r = subprocess.run([ps, "-NoProfile", "-NonInteractive", "-Command", check],
                                   capture_output=True, text=True)
                self.assertEqual(r.returncode, 0, f"{s}\n{r.stdout}{r.stderr}")

    class TestExecution(unittest.TestCase):
        """enable()/disable() logic with a fake runner: nothing real is executed."""

        class Recorder:
            def __init__(self, fail_on: str | None = None):
                self.calls: list[tuple[list[str], str | None]] = []
                self.fail_on = fail_on

            def __call__(self, cmd, stdin):
                self.calls.append((cmd, stdin))
                bad = self.fail_on is not None and self.fail_on in " ".join(cmd)
                return subprocess.CompletedProcess(cmd, 1 if bad else 0,
                                                   stdout="", stderr="boom" if bad else "")

        def _with(self, plat: str, admin: bool = True) -> None:
            """Pretend to be `plat` with/without admin rights for this test."""
            for patch in (mock.patch(f"{__name__}.is_admin", return_value=admin),
                          mock.patch(f"{__name__}.sys.platform", plat),
                          mock.patch(f"{__name__}.shutil.which", return_value="/usr/sbin/nft")):
                patch.start()
                self.addCleanup(patch.stop)

        def test_refuses_without_admin(self):
            self._with("linux", admin=False)
            rec = self.Recorder()
            k = ks(platform="linux", runner=rec)
            with self.assertRaises(PermissionError):
                k.enable()
            with self.assertRaises(PermissionError):
                k.disable()
            self.assertEqual(rec.calls, [])

        def test_refuses_wrong_platform(self):
            self._with("linux")
            rec = self.Recorder()
            with self.assertRaises(RuntimeError):
                ks(platform="win32", runner=rec).enable()
            self.assertEqual(rec.calls, [])

        def test_linux_enable_feeds_ruleset(self):
            self._with("linux")
            rec = self.Recorder()
            k = ks(platform="linux", runner=rec)
            k.enable()
            self.assertEqual(rec.calls, [(["nft", "-f", "-"], k.nft_ruleset())])
            rec.calls.clear()
            k.disable()
            k.disable()                                       # idempotent: no exception
            self.assertEqual([c for c, _ in rec.calls], k.disable_plan() * 2)

        def test_windows_enable_rolls_back(self):
            self._with("win32")
            rec = self.Recorder(fail_on="Block-IPv6")
            k = ks(platform="win32", runner=rec)
            with self.assertRaises(RuntimeError):
                k.enable()
            cmds = [c for c, _ in rec.calls]
            self.assertIn("Get-NetFirewallProfile", cmds[0][-1])             # preflight
            self.assertFalse(any("-DefaultOutboundAction Block" in c[-1] for c in cmds))
            self.assertEqual(cmds[-3:], k.disable_plan())                    # rolled back

        def test_windows_optional_step_and_firewall_off(self):
            self._with("win32")
            rec = self.Recorder(fail_on="dnsservers")         # tun0 not present yet
            k = ks(platform="win32", runner=rec)
            k.enable()                                        # still succeeds
            self.assertEqual([c for c, _ in rec.calls][1:], k.plan())

            def fw_off(cmd, stdin):
                return subprocess.CompletedProcess(cmd, 0, stdout="Public\n", stderr="")
            with self.assertRaises(RuntimeError):
                ks(platform="win32", runner=fw_off).enable()

    logging.basicConfig(level=logging.CRITICAL)
    suite = unittest.TestSuite()
    class TestICSGuard(unittest.TestCase):
        """`--enable` is refused on the Windows ICS host; recovery paths are never blocked."""

        def run_main(self, plat: str, argv: list[str]):
            with mock.patch(f"{__name__}.sys.platform", plat), \
                    mock.patch.object(KillSwitch, "enable") as en, \
                    mock.patch.object(KillSwitch, "disable") as dis, \
                    mock.patch("builtins.print"):
                rc = main(argv)
            return rc, en.call_count, dis.call_count

        def test_helper(self):
            self.assertTrue(ics_gateway_conflict("192.168.137.42", "win32"))
            self.assertFalse(ics_gateway_conflict("192.168.137.42", "linux"))
            self.assertFalse(ics_gateway_conflict("203.0.113.7", "win32"))

        def test_enable_refused_on_windows_ics(self):
            rc, enabled, _ = self.run_main("win32", ["--enable", "--server-ip", "192.168.137.42"])
            self.assertEqual((rc, enabled), (2, 0))                 # never touched the firewall

        def test_enable_allowed_elsewhere(self):
            for plat, ip in (("linux", "192.168.137.42"), ("win32", "203.0.113.7")):
                rc, enabled, _ = self.run_main(plat, ["--enable", "--server-ip", ip])
                self.assertEqual((rc, enabled), (0, 1), (plat, ip))

        def test_plan_and_disable_unaffected(self):
            rc, enabled, _ = self.run_main("win32", ["--plan", "--server-ip", "192.168.137.42"])
            self.assertEqual((rc, enabled), (0, 0))
            rc, _, disabled = self.run_main("win32", ["--disable", "--server-ip", "192.168.137.42"])
            self.assertEqual((rc, disabled), (0, 1))                # recovery always works

        def test_client_uses_the_same_rule(self):
            try:
                import vpn_client
            except ImportError as exc:                              # e.g. cryptography missing
                self.skipTest(f"vpn_client not importable here: {exc}")
            import killswitch as ks_module          # (this file may be running as __main__)
            self.assertIs(vpn_client.ics_gateway_conflict, ks_module.ics_gateway_conflict)
            self.assertIsNotNone(vpn_client.routing_mode_problem("192.168.137.42", True, True, True))

    for case in (TestValidation, TestComplement, TestLinuxPlan, TestWindowsPlan, TestExecution,
                 TestICSGuard):
        suite.addTests(unittest.defaultTestLoader.loadTestsFromTestCase(case))
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    if "--selftest" in sys.argv:
        sys.exit(_run_selftests())
    sys.exit(main())
