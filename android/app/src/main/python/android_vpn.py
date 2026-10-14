#!/usr/bin/env python3
"""
android_vpn.py - Android glue for the CapstoneVPN phone app (runs under Chaquopy).

The phone app IS the desktop app:
  * the UI is the same ui/client files (Sunrise design, motion, charts),
    shown in an Android WebView instead of a pywebview window;
  * the controller is the same vpn_gui.GuiController, driving the same
    vpn_client.VPNClient (v2 handshake, ChaCha20-Poly1305, anti-replay).
The build copies those .py files into the APK unchanged (app/build.gradle.kts).

This module only replaces what is different on Android:

  TUN        Android's VpnService creates the interface (no root needed). The
             Kotlin side (CapstoneVpnService) hands us its file descriptor and
             we read/write it with LinuxTun's code: it is an ordinary TUN fd.
  Routes     Chosen when the interface is created (VpnService.Builder), so the
             `ip route` based vpn_client.FullTunnelRoutes becomes a no-op here.
             Full tunnel routes 0.0.0.0/0 AND ::/0 into the tunnel (IPv6 is then
             dropped by vpn_client's outbound filter, so it can't leak) and sets
             the phone's DNS to the server's forwarder 10.8.0.1 (no DNS leak).
  UDP socket The app excludes itself from its own VPN (addDisallowedApplication),
             so the encrypted UDP to the server never loops into the tunnel.
  Kill sw.   Android has one built in (Always-on VPN + "Block connections
             without VPN"); killswitch.py's nft/netsh rules don't apply here.
  Admin      Replaced by Android's VPN consent dialog (asked by MainActivity).

Kotlin calls the functions at the bottom (init/status/connect/...). Each
returns the same JSON that vpn_gui.GuiApi returns to pywebview, so
ui/client/client.js runs unchanged.

Self-tests (laptop, no Android needed):  py -3.11 android_vpn.py
(with the project root on sys.path; see _run_selftests).
"""
from __future__ import annotations

import ipaddress
import json
import logging
import os
import sys
from pathlib import Path

import vpn_client as vc
import vpn_gui

# A child of "vpn_gui", so these lines appear in the app's Activity feed too.
log = logging.getLogger("vpn_gui.android")

KILL_SWITCH_SHORT = "Use Android's Always-on VPN."
KILL_SWITCH_REASON = ("On Android the kill switch is built into the system: Settings > Network & "
                      "internet > VPN > CapstoneVPN > turn on \"Always-on VPN\" and \"Block "
                      "connections without VPN\". Android then blocks all traffic whenever the "
                      "tunnel is down.")
ANDROID_TUN_NAME = "android-vpn"


# =========================================================================== #
# TUN: the VpnService interface
# =========================================================================== #
class AndroidTun(vc.LinuxTun):
    """
    The VpnService TUN. read_packets() and write() are inherited from LinuxTun
    unchanged (select + os.read / os.write on a non-blocking TUN fd); only
    creating and closing the interface differ.

    `host` is the Kotlin VpnHost: establish(...) -> fd (we own it from then on)
    and release() (stops the VpnService once the fd is closed).
    """

    def __init__(self, name: str, iface: ipaddress.IPv4Interface, mtu: int, host,
                 full_tunnel: bool, dns_server: str):
        # Not calling LinuxTun.__init__: it opens /dev/net/tun, which needs root.
        self.name = name
        self.iface = iface
        self.mtu = mtu
        self.fd = -1
        self._host = host
        self._full = bool(full_tunnel)
        self._dns = dns_server

    def open(self) -> None:
        # Builder.establish() fds are non-blocking by default, which is what
        # LinuxTun.read_packets() expects (it drains until EAGAIN).
        fd = self._host.establish(str(self.iface.ip), self.iface.network.prefixlen,
                                  str(self.iface.network.network_address), self.mtu,
                                  self._full, self._dns)
        self.fd = int(fd)
        log.info("Android VPN interface up: %s, mtu %d, %s", self.iface, self.mtu,
                 "all traffic (IPv4 + IPv6) routed in" if self._full
                 else f"only {self.iface.network} routed in")

    def close(self) -> None:
        fd, self.fd = self.fd, -1
        try:
            if fd >= 0:
                os.close(fd)                      # closing the fd removes the interface
        finally:
            self._host.release()                  # and the service can stop


class BuilderRoutes:
    """
    Stands in for vpn_client.FullTunnelRoutes. On Android the full-tunnel
    routes and DNS were already set by VpnService.Builder when the interface
    was created, and they disappear with it, so there is nothing to add or
    remove here. The server's own UDP traffic is kept out of the tunnel by
    the app's addDisallowedApplication() exclusion instead of a /32 route.
    """

    def __init__(self, server_ip: str, tun_name: str, server_tun_ip: str, *_a, **_kw):
        self.server_ip = server_ip
        self.dns = server_tun_ip

    def setup(self) -> None:
        log.info("Full tunnel: all traffic goes through the VPN; DNS via %s", self.dns)

    def teardown(self) -> None:
        pass


# =========================================================================== #
# Controller: vpn_gui.GuiController with Android's TUN and policies
# =========================================================================== #
class AndroidController(vpn_gui.GuiController):
    """
    The desktop controller, unchanged except for:
      * tun_factory -> AndroidTun (VpnService), admin_check -> True (Android's
        VPN consent dialog is shown by MainActivity before connect() is called);
      * windows=False: the Windows ICS rule doesn't apply, so full tunnel is
        offered (a phone is never the Pi's ICS gateway);
      * the kill switch toggle is locked with a pointer to Android's own one.
    """

    def __init__(self, args, host, events: vpn_gui.EventLog | None = None, resolver=None):
        self._host = host
        super().__init__(args, tun_factory=self._make_tun, admin_check=lambda: True,
                         windows=False, resolver=resolver or vpn_gui.resolve_ipv4, events=events)

    def _make_tun(self, name, iface, mtu, _wintun_dll=None):
        return AndroidTun(ANDROID_TUN_NAME, iface, mtu, self._host,
                          self.full_tunnel, self.args.server_tun_ip)

    def set_routing(self, full: bool, kill: bool) -> dict:
        if kill:
            return {"ok": False, "error": KILL_SWITCH_REASON}
        return super().set_routing(full, False)

    def report_error(self, message: str) -> dict:
        """A failure that happened before connect() reached Python (e.g. the
        user declined Android's VPN dialog). Shown like any connect error."""
        with self._lock:
            if self._phase not in ("idle", "error"):
                return {"ok": False, "error": "busy"}
            self._phase, self._error = "error", message
        log.error("Could not connect: %s", message)
        return {"ok": True}

    def snapshot(self) -> dict:
        snap = super().snapshot()
        snap["platform"] = "android"
        snap["routing"].update(kill_switch=False, kill_switch_allowed=False,
                               kill_switch_short=KILL_SWITCH_SHORT,
                               kill_switch_reason=KILL_SWITCH_REASON)
        return snap


def make_args(device_dir: Path, device_name: str | None = None):
    """
    vpn_gui's own argument defaults, pointed at the app's private folder:
    server.pub and the client.conf template come from the APK; client.key is
    made on the phone when it first signs in (vpn_gui sign_in).
    """
    if not sys.argv or not sys.argv[0]:
        sys.argv = ["capstonevpn"]                # argparse needs a program name
    args = vpn_gui.parse_args(["--client-key", str(device_dir / "client.key"),
                               "--server-pubkey", str(device_dir / "server.pub")])
    try:
        conf, conf_error = vc.load_client_conf(device_dir / "client.conf"), None
    except ValueError as exc:
        conf, conf_error = {}, str(exc)
    for key, value in conf.items():
        setattr(args, key, value)
    args.conf_error = conf_error
    args.conf_path = device_dir / "client.conf"
    args.device_name = device_name
    return args


# =========================================================================== #
# Entry points called from Kotlin (VpnBridge). All return JSON strings.
# =========================================================================== #
_controller: AndroidController | None = None
_api: vpn_gui.GuiApi | None = None


def _json(obj) -> str:
    return json.dumps(obj, separators=(",", ":"))


def init(device_dir: str, host, device_name: str | None = None) -> str:
    """Build the controller once per process. `host` is the Kotlin VpnHost."""
    global _controller, _api
    if _api is not None:
        return _json({"ok": True})
    # Same non-blocking logging as the CLI client; Chaquopy routes stderr to logcat.
    vc.setup_nonblocking_logging(logging.INFO, stream=sys.stderr)
    vc.FullTunnelRoutes = BuilderRoutes           # routes come from VpnService.Builder
    args = make_args(Path(device_dir), device_name)
    events = vpn_gui.EventLog().attach("vpn_client", "vpn_gui", "killswitch")
    _controller = AndroidController(args, host, events)
    _api = vpn_gui.GuiApi(_controller)
    log.info("CapstoneVPN for Android ready: server %s:%d, %s (Python %d.%d)",
             args.server_ip, args.server_port,
             "not signed in yet" if _controller.needs_sign_in else f"tunnel {args.tun_ip}",
             *sys.version_info[:2])
    return _json({"ok": True})


def status() -> str:
    return _json(_api.status())


def connect() -> str:
    return _json(_api.connect())


def disconnect() -> str:
    return _json(_api.disconnect())


def set_routing(full: bool, kill: bool) -> str:
    return _json(_api.set_routing(bool(full), bool(kill)))


def ack_fatal() -> str:
    return _json(_api.ack_fatal())


def sign_in(user: str, password: str, device: str) -> str:
    return _json(_api.sign_in(str(user), str(password), str(device)))


def report_error(message: str) -> str:
    return _json(_controller.report_error(str(message)))


def on_revoked() -> str:
    """Android took the VPN away (another VPN app started, or it was switched off in Settings)."""
    log.warning("Android revoked the VPN (turned off in Settings or another VPN app started)")
    return disconnect()


def shutdown() -> None:
    if _controller is not None:
        _controller.shutdown()


# =========================================================================== #
# Self-tests (laptop): no Android, no network, no admin
# =========================================================================== #
def _run_selftests() -> int:
    import tempfile
    import unittest

    class FakeHost:
        """Stands in for Kotlin's VpnHost: establish() returns a real (file) fd."""

        def __init__(self, tmp: Path):
            self.tmp, self.calls, self.released = tmp, [], 0

        def establish(self, address, prefix, network, mtu, full, dns):
            self.calls.append((address, prefix, network, mtu, full, dns))
            return os.open(self.tmp / "tun.bin", os.O_RDWR | os.O_CREAT)

        def release(self):
            self.released += 1

    def device_bundle(tmp: Path, conf: str | None = None) -> Path:
        """What `peers.py enroll` writes: client.key, server.pub [, client.conf]."""
        import handshake as hs
        d = tmp / "device"
        d.mkdir()
        client, server = hs.generate_private_key(), hs.generate_private_key()
        (d / "client.key").write_text(hs.encode_key(hs.private_bytes(client)) + "\n")
        (d / "server.pub").write_text(hs.encode_key(hs.public_bytes(server)) + "\n")
        if conf is not None:
            (d / "client.conf").write_text(conf)
        return d

    class T(unittest.TestCase):
        def setUp(self):
            self._td = tempfile.TemporaryDirectory()
            self.tmp = Path(self._td.name)
            self.host = FakeHost(self.tmp)

        def tearDown(self):
            self._td.cleanup()

        def controller(self, conf=None):
            d = device_bundle(self.tmp, conf)
            c = AndroidController(make_args(d), self.host, resolver=lambda h, p: "192.168.1.50")
            self.addCleanup(c.shutdown)
            return c

        def test_conf_from_device_dir(self):
            c = self.controller('{"server": "10.42.0.1", "tunnel_ip": "10.8.0.3"}')
            self.assertEqual(c.args.server_ip, "10.42.0.1")
            self.assertEqual(str(c.iface), "10.8.0.3/24")
            self.assertIsNotNone(c.client_fp)
            self.assertIsNotNone(c.server_fp)

        def test_broken_conf_is_shown_not_hidden(self):
            c = self.controller("{not json")
            r = c.connect()
            self.assertTrue(r["ok"])
            c._worker.join(5)
            snap = c.snapshot()
            self.assertEqual(snap["state"], "error")
            self.assertIn("client.conf", snap["error"])

        def test_first_launch_asks_to_sign_in(self):
            # What the APK installs: the Pi's public key + the address template, no client.key.
            import handshake as hs
            d = self.tmp / "fresh"
            d.mkdir()
            (d / "server.pub").write_text(hs.encode_key(hs.public_bytes(hs.generate_private_key())))
            (d / "client.conf").write_text('{"server": "alok.local", "port": 5555}')
            c = AndroidController(make_args(d, "Google Pixel 8"), self.host, resolver=lambda h, p: "192.168.1.50")
            self.addCleanup(c.shutdown)
            acc = c.snapshot()["account"]
            self.assertTrue(acc["needs_sign_in"])
            self.assertEqual(acc["device_name"], "Google Pixel 8")
            self.assertIsNotNone(c.snapshot()["server"]["fingerprint"])
            self.assertFalse(c.connect()["ok"])                      # sign in first
            self.assertEqual(c.args.conf_path, d / "client.conf")

        def test_full_tunnel_offered_kill_switch_locked(self):
            snap = self.controller().snapshot()
            r = snap["routing"]
            self.assertTrue(r["full_tunnel_allowed"])          # no ICS rule on a phone
            self.assertFalse(r["kill_switch_allowed"])
            self.assertIn("Always-on", r["kill_switch_reason"])
            self.assertEqual(snap["platform"], "android")
            self.assertTrue(snap["admin"])

        def test_set_routing(self):
            c = self.controller()
            self.assertTrue(c.set_routing(True, False)["ok"])
            self.assertTrue(c.full_tunnel)
            r = c.set_routing(True, True)
            self.assertFalse(r["ok"])
            self.assertIn("Always-on", r["error"])
            self.assertFalse(c.kill_switch)

        def test_report_error(self):
            c = self.controller()
            c.report_error("VPN permission was declined.")
            snap = c.snapshot()
            self.assertEqual(snap["state"], "error")
            self.assertEqual(snap["error"], "VPN permission was declined.")
            c.disconnect()                                     # error -> idle, like desktop
            self.assertEqual(c.snapshot()["state"], "disconnected")

        def test_android_tun_establish_and_close(self):
            c = self.controller()
            c.full_tunnel = True
            tun = c._make_tun("tun0", c.iface, 1420)
            tun.open()
            self.assertEqual(self.host.calls,
                             [("10.8.0.2", 24, "10.8.0.0", 1420, True, "10.8.0.1")])
            self.assertTrue(tun.write(b"\x45" + b"\x00" * 19))
            tun.close()
            self.assertEqual(tun.fd, -1)
            self.assertEqual(self.host.released, 1)
            tun.close()                                        # idempotent fd close
            self.assertEqual(self.host.released, 2)

        def test_builder_routes_is_noop(self):
            r = BuilderRoutes("192.168.1.50", ANDROID_TUN_NAME, "10.8.0.1")
            r.setup()
            r.teardown()

        def test_snapshot_is_json(self):
            json.loads(_json(self.controller().snapshot()))

    suite = unittest.TestLoader().loadTestsFromTestCase(T)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    sys.exit(_run_selftests())
