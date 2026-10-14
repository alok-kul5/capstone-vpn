#!/usr/bin/env python3
"""
vpn_gui.py - desktop client app for the CapstoneVPN v2 protocol (Windows laptop).

A native window (pywebview + Edge WebView2) whose UI lives in ui/client/, driving
the existing vpn_client.VPNClient IN-PROCESS. This file adds no protocol or
crypto code; it only orchestrates what vpn_client.main() does, so the GUI and
the CLI behave the same:

    keys -> routing_mode_problem() -> admin check -> resolve -> TUN adapter
         -> [full-tunnel routes] -> [kill switch] -> VPNClient.start()
    ...and tears down in the reverse order on Disconnect, window close or a
    dead worker thread (VPNClient.check_threads() watchdog).

Design rules (from GUI_SESSION_PROMPT.md / AGENTS.md):
  * Honest data only: every number in a snapshot comes from the live VPNClient.
    Unknown values are None (rendered as an em dash). Rates exist only while a
    session is up; totals are per connection.
  * Full tunnel and kill switch are offered only when
    vpn_client.routing_mode_problem() returns None for the resolved server.
    On the ICS laptop it never does, so they are locked with the reason shown.
  * A worker-thread death is surfaced loudly (state "error" + fatal overlay),
    never as "connected".
  * The UI is static files served on 127.0.0.1 only; all control goes through
    six functions exposed with window.expose() (no network-reachable control
    surface, and no object graph reachable from page JS: see expose_api).
  * Sign-in: a device without its own key (or whose new key the server hasn't
    accepted yet) shows a sign-in sheet. sign_in() makes the key, signs the
    device up with the Pi (vpn_client.enroll_device) and saves the address.
    The password is only passed through to the encrypted request; it is never
    stored or logged.

Run (Administrator is required for Wintun; the app offers a UAC relaunch):
    .\\.venv\\Scripts\\python.exe vpn_gui.py
    .\\.venv\\Scripts\\python.exe vpn_gui.py --demo        # design review, no VPN
    .\\.venv\\Scripts\\python.exe vpn_gui.py --selftest    # no admin, no window
"""
from __future__ import annotations

import argparse
import collections
import ctypes
import functools
import http.server
import ipaddress
import logging
import logging.handlers
import queue
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any, Callable

import handshake as hs
import vpn_client as vc
from killswitch import ICS_SUBNET, ics_gateway_conflict

SCRIPT_DIR = Path(__file__).resolve().parent
UI_DIR = SCRIPT_DIR / "ui"
IS_WINDOWS = sys.platform == "win32"
REKEY_AFTER_TIME = hs.REKEY_AFTER_TIME

log = logging.getLogger("vpn_gui")


# =========================================================================== #
# Events: the "Recent events" feed is the real log of vpn_client / vpn_gui
# =========================================================================== #
class EventLog(logging.Handler):
    """Keeps the last N log records as UI events: {ts, level, text}."""

    OK_PREFIXES = ("Handshake complete", "Tunnel UP", "Connected", "Kill switch ON")

    def __init__(self, maxlen: int = 200):
        super().__init__(level=logging.INFO)
        self._events: collections.deque[dict] = collections.deque(maxlen=maxlen)
        self._lock_ev = threading.Lock()

    @classmethod
    def level_for(cls, record: logging.LogRecord) -> str:
        if record.levelno >= logging.ERROR:
            return "critical"
        if record.levelno >= logging.WARNING:
            return "warn"
        if record.getMessage().startswith(cls.OK_PREFIXES):
            return "ok"
        return "info"

    def emit(self, record: logging.LogRecord) -> None:
        try:
            text = record.getMessage().splitlines()[0][:180]
            ev = {"ts": record.created, "level": self.level_for(record), "text": text}
        except Exception:                                  # never let logging break the app
            return
        with self._lock_ev:
            self._events.append(ev)

    def snapshot(self) -> list[dict]:
        with self._lock_ev:
            return list(self._events)

    def attach(self, *names: str) -> "EventLog":
        """Listen to these loggers. They must pass INFO to us whatever the console
        verbosity is (the console handler keeps its own level)."""
        for n in names:
            lg = logging.getLogger(n)
            lg.addHandler(self)
            if lg.getEffectiveLevel() > logging.INFO:
                lg.setLevel(logging.INFO)
        return self

    def detach(self, *names: str) -> None:
        for n in names:
            logging.getLogger(n).removeHandler(self)


# =========================================================================== #
# Routing policy: never bypass vpn_client.routing_mode_problem()
# =========================================================================== #
def routing_info(server_ip: str | None, windows: bool, full: bool, kill: bool) -> dict:
    """
    What the Routing panel may offer, decided ONLY by vpn_client.routing_mode_problem().
    `server_ip` is the resolved IPv4 address (None if it could not be resolved).
    """
    full_problem = (vc.routing_mode_problem(server_ip, True, False, windows)
                    if server_ip else "Server address could not be resolved.")
    kill_problem = (vc.routing_mode_problem(server_ip, True, True, windows)
                    if not full_problem else
                    vc.routing_mode_problem(None, False, True, windows))
    ics = bool(server_ip) and ics_gateway_conflict(server_ip, "win32" if windows else "linux")
    if full_problem is None:
        full_short = None
    elif ics:
        full_short = "blocked, this PC is the Pi's ICS gateway."
    else:
        full_short = full_problem.split(". ")[0].rstrip(".") + "."
    kill_short = None if kill_problem is None else (
        "Requires full tunnel." if full_problem else kill_problem.split(". ")[0].rstrip(".") + ".")
    return {
        "mode": "full" if (full and full_problem is None) else "split",
        "full_tunnel_allowed": full_problem is None,
        "full_tunnel_short": full_short,
        "full_tunnel_reason": full_problem,
        "kill_switch": bool(kill and kill_problem is None and full),
        "kill_switch_allowed": kill_problem is None,
        "kill_switch_short": kill_short,
        "kill_switch_reason": kill_problem,
        "ics_subnet": str(ICS_SUBNET),
    }


def resolve_ipv4(host: str, port: int) -> str | None:
    # DNS first, then the client's own mDNS query for *.local (Windows drops
    # mDNS replies on "Public" networks such as phone hotspots).
    return vc.resolve_server(host, port)


def default_tun_factory(name: str, iface: ipaddress.IPv4Interface, mtu: int, wintun_dll: Path | None):
    if IS_WINDOWS:
        return vc.WintunTun(name, iface, mtu, wintun_dll or vc.default_wintun_path())
    return vc.LinuxTun(name, iface, mtu)


class GuiError(Exception):
    """A user-facing reason why connecting is not possible (shown in the UI)."""


# =========================================================================== #
# Controller: the VPNClient lifecycle + an honest status snapshot
# =========================================================================== #
class GuiController:
    """
    Phases: idle -> starting -> running -> stopping -> idle, or -> error.
    All blocking work (adapter creation, netsh, teardown) runs on a worker
    thread so the UI never freezes; a monitor thread runs the watchdog and
    samples counters once per second for the rates.
    """

    def __init__(self, args: argparse.Namespace, *,
                 tun_factory: Callable = default_tun_factory,
                 admin_check: Callable[[], bool] = vc.is_admin,
                 windows: bool = IS_WINDOWS,
                 resolver: Callable[[str, int], str | None] = resolve_ipv4,
                 events: EventLog | None = None):
        self.args = args
        self._tun_factory = tun_factory
        self._admin_check = admin_check
        self._windows = windows
        self._resolver = resolver
        self.events = events or EventLog()
        self._lock = threading.RLock()
        self._phase = "idle"
        self._error: str | None = None
        self._fatal: str | None = None
        self._cancel = threading.Event()
        self._worker: threading.Thread | None = None
        self._client: vc.VPNClient | None = None
        self._tun = None
        self._sock: socket.socket | None = None
        self._routes = None
        self._killswitch = None
        self.full_tunnel = bool(getattr(args, "full_tunnel", False))
        self.kill_switch = bool(getattr(args, "kill_switch", False))
        self.iface = ipaddress.IPv4Interface(args.tun_ip)
        self.conf_path = Path(getattr(args, "conf_path", None) or vc.CLIENT_CONF)
        self.needs_sign_in = vc.needs_enrollment(self.conf_path, args.client_key)
        self._signin_busy = False
        self._signin_error: str | None = None
        self._load_keys()

        self.server_ip = self._resolver(args.server_ip, args.server_port)
        self._admin = bool(self._admin_check())

        # rate sampling (monitor thread)
        self._rates: dict[str, float | None] = {"rx_Bps": None, "tx_Bps": None, "rx_pps": None, "tx_pps": None}
        # recent (time, counters) samples; rates are computed over ~4 s, not 1 s,
        # so bursty traffic doesn't zig-zag between two values every other second
        self._hist: collections.deque[tuple[float, dict]] = collections.deque(maxlen=5)
        self._rtt_seq = 0
        self._last_reply_seen: float | None = None
        self._up_since: float | None = None               # monotonic time the tunnel first came up
        self._monitor_stop = threading.Event()
        self._monitor = threading.Thread(target=self._monitor_loop, name="gui-monitor", daemon=True)
        self._monitor.start()

    def _load_keys(self) -> None:
        """Keys for the fingerprints and the tunnel; errors are shown, not hidden."""
        args = self.args
        self._static = self._server_pub = None
        self.client_fp = self.server_fp = None
        self._key_error: str | None = getattr(args, "conf_error", None)
        if not self.needs_sign_in:                  # a device that must sign in has no key yet
            try:
                self._static = hs.load_private_key(args.client_key)
                self.client_fp = hs.fingerprint(hs.public_bytes(self._static))
            except (OSError, ValueError) as exc:
                self._key_error = f"Client key {args.client_key}: {exc}"
        try:
            self._server_pub = hs.load_public_key(args.server_pubkey)
            self.server_fp = hs.fingerprint(self._server_pub)
        except (OSError, ValueError) as exc:
            self._key_error = self._key_error or f"Server public key {args.server_pubkey}: {exc}"

    # ------------------------------------------------------------------ actions
    def sign_in(self, user: str, password: str, device: str) -> dict:
        user, device = (user or "").strip(), (device or "").strip() or self.device_name
        if not user or not password:
            return {"ok": False, "error": "Enter your username and password."}
        with self._lock:
            if self._signin_busy:
                return {"ok": True}
            if self._phase not in ("idle", "error"):
                return {"ok": False, "error": "Disconnect first."}
            self._signin_busy, self._signin_error = True, None
        threading.Thread(target=self._sign_in_worker, args=(user, password, device),
                         name="gui-signin", daemon=True).start()
        return {"ok": True}

    def _sign_in_worker(self, user: str, password: str, device: str) -> None:
        a = self.args
        error = None
        try:
            if self._server_pub is None:
                raise GuiError(self._key_error or "The server's public key (server.pub) is missing.")
            static = vc.ensure_client_key(a.client_key, self.conf_path)
            server_ip = self._resolver(a.server_ip, a.server_port)
            if server_ip is None:
                raise GuiError(f"Cannot reach {a.server_ip}. Is this device on the Pi's network?")
            log.info("Signing in as %s from %r", user, device)
            res = vc.enroll_device(server_ip, a.server_port, static, self._server_pub, user, password, device)
            if not res.ok:
                raise GuiError(res.message[:1].upper() + res.message[1:] + ".")
            tun_ip = vc.complete_enrollment(res, self.conf_path, a.server_ip, a.server_port, user)
            with self._lock:
                a.tun_ip = tun_ip
                self.iface = ipaddress.IPv4Interface(tun_ip)
                self.server_ip = server_ip
                self.needs_sign_in = False
                self._load_keys()
            log.info("Signed in as %s: this device is %s", user, self.iface.ip)
        except GuiError as exc:
            error = str(exc)
        except (TimeoutError, OSError, ValueError) as exc:
            error = str(exc)
        except Exception as exc:                            # never leave the sheet spinning
            log.exception("Sign-in failed")
            error = f"{type(exc).__name__}: {exc}"
        with self._lock:
            self._signin_busy, self._signin_error = False, error
        if error:
            log.warning("Sign-in failed: %s", error)

    @property
    def device_name(self) -> str:
        return (getattr(self.args, "device_name", None) or vc.default_device_name())[:hs.MAX_DEVICE_NAME]

    def connect(self) -> dict:
        with self._lock:
            if self.needs_sign_in:
                return {"ok": False, "error": "Sign in first."}
            if self._phase in ("starting", "running"):
                return {"ok": True}
            if self._phase == "stopping":
                return {"ok": False, "error": "Still disconnecting; try again in a moment."}
            self._phase, self._error, self._fatal = "starting", None, None
            self._cancel.clear()
            self._worker = threading.Thread(target=self._start_worker, name="gui-start", daemon=True)
            self._worker.start()
        log.info("Connecting to %s:%d (%s tunnel)", self.args.server_ip, self.args.server_port,
                 "full" if self.full_tunnel else "split")
        return {"ok": True}

    def disconnect(self) -> dict:
        with self._lock:
            if self._phase == "starting":
                self._cancel.set()                       # the start worker tears down itself
                return {"ok": True}
            if self._phase != "running":
                if self._phase == "error":
                    self._phase, self._error = "idle", None
                return {"ok": True}
            self._phase = "stopping"
            self._worker = threading.Thread(target=self._stop_worker, name="gui-stop", daemon=True)
            self._worker.start()
        return {"ok": True}

    def set_routing(self, full: bool, kill: bool) -> dict:
        with self._lock:
            if self._phase not in ("idle", "error"):
                return {"ok": False, "error": "Disconnect before changing the routing mode."}
            info = routing_info(self.server_ip, self._windows, True, True)
            if full and not info["full_tunnel_allowed"]:
                return {"ok": False, "error": info["full_tunnel_reason"]}
            if kill and not (full and info["kill_switch_allowed"]):
                return {"ok": False, "error": info["kill_switch_reason"]
                        or vc.routing_mode_problem(None, bool(full), True, self._windows)}
            self.full_tunnel, self.kill_switch = bool(full), bool(kill)
        log.info("Routing mode set to %s tunnel%s", "full" if full else "split",
                 " + kill switch" if kill else "")
        return {"ok": True}

    def ack_fatal(self) -> dict:
        with self._lock:
            self._fatal = None
        return {"ok": True}

    def shutdown(self, timeout: float = 15.0) -> None:
        """Synchronous clean stop for window close / exit."""
        self._cancel.set()
        w = self._worker
        if w is not None and w.is_alive():
            w.join(timeout)
        with self._lock:
            running = self._phase == "running"
            if running:
                self._phase = "stopping"
        if running:
            self._stop_worker()
        self._monitor_stop.set()

    # ------------------------------------------------------------------ workers
    def _start_worker(self) -> None:
        a = self.args
        tun = sock = routes = killsw = client = None
        try:
            if self._key_error:
                raise GuiError(self._key_error)
            problem = vc.routing_mode_problem(None, self.full_tunnel, self.kill_switch, self._windows)
            if problem:
                raise GuiError(problem)
            if not self._admin:
                raise GuiError("Creating the tunnel adapter needs Administrator rights. "
                               "Close the app and start it again (accept the UAC prompt).")
            server_ip = self._resolver(a.server_ip, a.server_port)
            if server_ip is None:
                raise GuiError(f"Cannot resolve {a.server_ip}.")
            self.server_ip = server_ip
            problem = vc.routing_mode_problem(server_ip, self.full_tunnel, self.kill_switch, self._windows)
            if problem:
                raise GuiError(problem)

            tun = self._tun_factory(a.tun, self.iface, a.mtu, getattr(a, "wintun_dll", None))
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.connect((server_ip, a.server_port))          # no packet sent; sets the peer filter
            tun.open()
            if self._cancel.is_set():
                raise _Cancelled()
            if self.full_tunnel:
                routes = vc.FullTunnelRoutes(server_ip, tun.name, a.server_tun_ip)
                routes.setup()
            if self.kill_switch:
                from killswitch import KillSwitch
                killsw = KillSwitch(tun.name, server_ip, a.server_port,
                                    tunnel_subnet=str(self.iface.network),
                                    dns_server=a.server_tun_ip,
                                    manage_resolv_conf=not self._windows)
                killsw.enable()
                log.info("Kill switch ON: traffic outside the tunnel is blocked")
            client = vc.VPNClient(sock, tun, self._static, self._server_pub, self.iface,
                                  a.server_tun_ip, a.keepalive)
            client.start()
            with self._lock:
                if self._cancel.is_set():
                    raise _Cancelled()
                self._client, self._tun, self._sock = client, tun, sock
                self._routes, self._killswitch = routes, killsw
                self._last_reply_seen, self._up_since = None, None
                self._hist.clear()
                self._phase = "running"
            log.info("Tunnel %s -> udp://%s:%d (%s tunnel, mtu %d)", self.iface, server_ip,
                     a.server_port, "full" if self.full_tunnel else "split", a.mtu)
        except _Cancelled:
            self._teardown(client, killsw, routes, tun, sock)
            with self._lock:
                self._phase = "idle"
            log.info("Connection cancelled; adapter and routes removed")
        except Exception as exc:
            self._teardown(client, killsw, routes, tun, sock)
            msg = str(exc) if isinstance(exc, GuiError) else f"{type(exc).__name__}: {exc}"
            with self._lock:
                self._phase, self._error = "error", msg
            log.error("Could not connect: %s", msg)

    def _stop_worker(self) -> None:
        with self._lock:
            parts = (self._client, self._killswitch, self._routes, self._tun, self._sock)
            self._client = self._killswitch = self._routes = self._tun = self._sock = None
        self._teardown(*parts)
        with self._lock:
            if self._phase == "stopping":
                self._phase = "idle"
        self._reset_rates()
        log.info("Disconnected; adapter%s removed", " and routes" if parts[2] else "")

    @staticmethod
    def _teardown(client, killsw, routes, tun, sock) -> None:
        """Same order as vpn_client.main(); every step runs even if one fails."""
        for what, fn in (("client", client and client.stop),
                         ("kill switch", killsw and killsw.disable),
                         ("routes", routes and routes.teardown),
                         ("adapter", tun and tun.close),
                         ("socket", sock and sock.close)):
            if not fn:
                continue
            try:
                fn()
            except Exception as exc:                       # keep cleaning up
                log.warning("Cleanup of %s failed: %s", what, exc)

    # ------------------------------------------------------------------ monitor
    def _monitor_loop(self) -> None:
        while not self._monitor_stop.wait(1.0):
            try:
                self._monitor_tick()
            except Exception:
                log.exception("monitor tick failed")

    def _monitor_tick(self) -> None:
        with self._lock:
            client = self._client if self._phase == "running" else None
        if client is None:
            return
        client.check_threads()                              # watchdog: never run half-broken
        if client.fatal is not None or client.stop_event.is_set():
            reason = str(client.fatal or "client stopped unexpectedly")
            log.error("Tunnel stopped: %s", reason)
            with self._lock:
                if self._client is not client:
                    return
                parts = (self._client, self._killswitch, self._routes, self._tun, self._sock)
                self._client = self._killswitch = self._routes = self._tun = self._sock = None
                self._phase, self._error, self._fatal = "error", f"Tunnel stopped: {reason}", reason
            self._teardown(*parts)
            self._reset_rates()
            return
        self._sample(client)

    def _sample(self, client: vc.VPNClient) -> None:
        now = time.monotonic()
        c = client.counters
        cur = {k: c.get(k, 0) for k in ("rx_bytes", "tx_bytes", "rx_packets", "tx_packets")}
        self._hist.append((now, cur))
        if len(self._hist) >= 2:
            t0, prev = self._hist[0]                       # oldest sample: up to 4 s back
            dt = max(1e-3, now - t0)
            self._rates = {
                "rx_Bps": (cur["rx_bytes"] - prev["rx_bytes"]) / dt,
                "tx_Bps": (cur["tx_bytes"] - prev["tx_bytes"]) / dt,
                "rx_pps": (cur["rx_packets"] - prev["rx_packets"]) / dt,
                "tx_pps": (cur["tx_packets"] - prev["tx_packets"]) / dt,
            }
        if self._up_since is None and client.tunnel_up:
            self._up_since = now
        if client.last_reply is not None and client.last_reply != self._last_reply_seen:
            self._last_reply_seen = client.last_reply
            self._rtt_seq += 1

    def _reset_rates(self) -> None:
        self._rates = {"rx_Bps": None, "tx_Bps": None, "rx_pps": None, "tx_pps": None}
        self._hist.clear()
        self._up_since = None

    # ------------------------------------------------------------------ snapshot
    def state(self) -> str:
        with self._lock:
            phase, client = self._phase, self._client
        if phase == "idle":
            return "disconnected"
        if phase == "starting":
            return "handshaking"
        if phase in ("stopping", "error"):
            return phase
        if client.tunnel_up:
            return "connected"
        if client.handshakes == 0 or client.last_reply is None:
            return "handshaking"            # keys being agreed, or agreed and awaiting the first reply
        return "reconnecting"               # had a working session, now no authentic replies

    def snapshot(self) -> dict[str, Any]:
        st = self.state()
        with self._lock:
            client, error, fatal = self._client, self._error, self._fatal
        up = st == "connected"
        counters = None
        if client is not None:
            c = client.counters
            counters = {k: int(c.get(k, 0)) for k in
                        ("auth_failed", "replay_dropped", "unknown_session", "malformed",
                         "expired_session", "rx_handler_error", "udp_send_error", "server_unreachable")}
        rates = dict(self._rates) if up else {k: None for k in self._rates}
        return {
            "demo": False,
            "ts": time.time(),
            "state": st,
            "admin": self._admin,
            "error": error if st == "error" else None,
            "fatal": fatal,
            # no address until the Pi assigns one (the built-in default isn't this device's)
            "tunnel_ip": None if self.needs_sign_in else str(self.iface.ip),
            "mtu": self.args.mtu,
            "server": {"host": self.server_ip or self.args.server_ip, "port": self.args.server_port,
                       "fingerprint": self.server_fp},
            "client_fingerprint": self.client_fp,
            "session_age_s": client.session_age if (client is not None and up) else None,
            # how long this connection has been up (the Home timer); None unless connected
            "connected_s": (time.monotonic() - self._up_since) if (up and self._up_since is not None) else None,
            "rekey_after_s": REKEY_AFTER_TIME,
            "handshakes": client.handshakes if client is not None else None,
            "rtt_ms": client.rtt_ms if (client is not None and up) else None,
            "rtt_seq": self._rtt_seq,
            "rates": rates,
            "totals": ({"rx_bytes": int(client.counters.get("rx_bytes", 0)),
                        "tx_bytes": int(client.counters.get("tx_bytes", 0)),
                        "rx_packets": int(client.counters.get("rx_packets", 0)),
                        "tx_packets": int(client.counters.get("tx_packets", 0))}
                       if client is not None and client.handshakes > 0 else None),
            "counters": counters,
            "routing": routing_info(self.server_ip, self._windows, self.full_tunnel, self.kill_switch),
            "account": {
                "needs_sign_in": self.needs_sign_in,
                "busy": self._signin_busy,
                "error": self._signin_error,
                "user": vc.read_conf_raw(self.conf_path).get("user"),
                "device_name": self.device_name,
            },
            "events": self.events.snapshot(),
        }


class _Cancelled(Exception):
    pass


# pywebview bridge. Page JS gets six exposed closures (expose_api), never the object.
# pywebview bridge. Only public methods are exposed to JS; state stays private.
# =========================================================================== #
def _safe(fn):
    @functools.wraps(fn)
    def wrapper(self, *a):
        try:
            return fn(self, *a)
        except Exception as exc:
            log.exception("GUI call %s failed", fn.__name__)
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
    return wrapper


class GuiApi:
    def __init__(self, controller: GuiController):
        self._c = controller

    @_safe
    def status(self):
        return self._c.snapshot()

    @_safe
    def connect(self):
        return self._c.connect()

    @_safe
    def disconnect(self):
        return self._c.disconnect()

    @_safe
    def set_routing(self, full=False, kill=False):
        return self._c.set_routing(bool(full), bool(kill))

    @_safe
    def ack_fatal(self):
        return self._c.ack_fatal()

    @_safe
    def sign_in(self, user="", password="", device=""):
        return self._c.sign_in(str(user), str(password), str(device))


def expose_api(window, api: GuiApi) -> None:
    """Give page JS exactly these six calls, and nothing reachable from them.

    Never pass the GuiApi object as js_api: pywebview resolves a call name like
    "_c.args.client_key.read_text" with a plain getattr walk (no underscore
    filter), which would hand any script in the window the private key, file
    writes and ctypes as Administrator. Exposed functions are looked up by exact
    name only, and these closures hold `api` in a cell that JS cannot reach.
    """
    def status():
        return api.status()

    def connect():
        return api.connect()

    def disconnect():
        return api.disconnect()

    def set_routing(full=False, kill=False):
        return api.set_routing(full, kill)

    def ack_fatal():
        return api.ack_fatal()

    def sign_in(user="", password="", device=""):
        return api.sign_in(user, password, device)

    window.expose(status, connect, disconnect, set_routing, ack_fatal, sign_in)


# =========================================================================== #
# Static UI server (127.0.0.1 only, read-only files from ui/)
# =========================================================================== #
class _QuietHandler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *_a):
        pass

    def end_headers(self):
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        super().end_headers()

    def do_POST(self):                                     # nothing to post to
        self.send_error(405)

    def list_directory(self, path):                        # no directory listings
        self.send_error(404)
        return None


def start_ui_server(root: Path = UI_DIR) -> http.server.ThreadingHTTPServer:
    handler = functools.partial(_QuietHandler, directory=str(root))
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, name="gui-http", daemon=True).start()
    return srv


# =========================================================================== #
# Elevation (UAC) on Windows
# =========================================================================== #
def gui_python() -> str:
    """pythonw.exe next to the current interpreter if present: no console window,
    so a stray click can never freeze the app (Windows QuickEdit "Select" mode)."""
    w = Path(sys.executable).with_name("pythonw.exe")
    return str(w) if w.exists() else sys.executable


def relaunch_elevated(argv: list[str]) -> bool:
    """Start this script again via the UAC 'runas' verb. True if the prompt was accepted."""
    params = subprocess.list2cmdline([str(Path(__file__).resolve()), *argv, "--elevated"])
    try:
        rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", gui_python(), params, str(SCRIPT_DIR), 1)
    except (AttributeError, OSError):
        return False
    return int(rc) > 32                                    # <= 32 = error / user said No


# =========================================================================== #
# Logging that can never block the VPN threads
# =========================================================================== #
class _DropQueueHandler(logging.handlers.QueueHandler):
    """Hands records to a background listener; if it falls behind, drop rather than wait."""

    def enqueue(self, record: logging.LogRecord) -> None:
        try:
            self.queue.put_nowait(record)
        except queue.Full:
            pass


def setup_logging(debug: bool) -> logging.handlers.QueueListener:
    """
    Every record goes through a bounded queue to ONE listener thread that writes
    runtime/vpn_gui.log (rotating) and, only if a real console exists, the console.
    A console blocked by QuickEdit can then stall only that listener, never tx/rx.
    """
    log_dir = SCRIPT_DIR / "runtime"
    log_dir.mkdir(exist_ok=True)
    formatter = logging.Formatter("%(asctime)s %(levelname)-7s %(name)s: %(message)s")
    fh = logging.handlers.RotatingFileHandler(log_dir / "vpn_gui.log", maxBytes=1_000_000,
                                              backupCount=2, encoding="utf-8")
    fh.setFormatter(formatter)
    targets: list[logging.Handler] = [fh]
    if sys.stderr is not None and getattr(sys.stderr, "isatty", lambda: False)():
        ch = logging.StreamHandler()
        ch.setFormatter(formatter)
        targets.append(ch)
    q: queue.Queue = queue.Queue(maxsize=2000)
    listener = logging.handlers.QueueListener(q, *targets)
    root = logging.getLogger()
    root.handlers[:] = [_DropQueueHandler(q)]
    root.setLevel(logging.DEBUG if debug else logging.INFO)
    listener.start()
    return listener


def initial_window_size() -> tuple[int, int]:
    """460 x min(900, 90 % of the work-area height), in logical pixels."""
    w, h = 460, 900
    if IS_WINDOWS:
        try:
            class RECT(ctypes.Structure):
                _fields_ = [("l", ctypes.c_long), ("t", ctypes.c_long),
                            ("r", ctypes.c_long), ("b", ctypes.c_long)]
            rc = RECT()
            u = ctypes.windll.user32
            if u.SystemParametersInfoW(0x0030, 0, ctypes.byref(rc), 0):    # SPI_GETWORKAREA
                work_h = rc.b - rc.t
                if u.IsProcessDPIAware():                                # physical px -> logical
                    work_h = work_h * 96 / max(96, u.GetDpiForSystem())
                h = int(min(900, work_h * 0.9))
        except (AttributeError, OSError):
            pass
    return w, max(560, h)


def message_box(text: str, title: str = "CapstoneVPN") -> None:
    """A visible message even without a console (pythonw)."""
    if IS_WINDOWS:
        try:
            ctypes.windll.user32.MessageBoxW(None, text, title, 0x40)
            return
        except (AttributeError, OSError):
            pass
    print(text)


# =========================================================================== #
# Entry point
# =========================================================================== #
def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description="CapstoneVPN desktop client (GUI for vpn_client.py, protocol v2)")
    p.add_argument("--server-ip", default=vc.DEFAULT_SERVER)
    p.add_argument("--server-port", type=int, default=vc.DEFAULT_PORT)
    p.add_argument("--client-key", type=Path, default=SCRIPT_DIR / "client.key")
    p.add_argument("--server-pubkey", default=str(SCRIPT_DIR / "server.pub"))
    p.add_argument("--tun", default="tun0")
    p.add_argument("--tun-ip", default=vc.DEFAULT_TUN_IP)
    p.add_argument("--server-tun-ip", default=vc.DEFAULT_SERVER_TUN_IP)
    p.add_argument("--mtu", type=int, default=vc.DEFAULT_MTU)
    p.add_argument("--keepalive", type=float, default=10.0)
    p.add_argument("--wintun-dll", type=Path, default=None)
    p.add_argument("--full-tunnel", action="store_true", help="start in full-tunnel mode (if allowed)")
    p.add_argument("--kill-switch", action="store_true", help="with --full-tunnel (if allowed)")
    p.add_argument("--demo", action="store_true", help="open the UI with simulated data (no VPN)")
    p.add_argument("--no-elevate", action="store_true", help="don't offer the UAC relaunch")
    p.add_argument("--elevated", action="store_true", help=argparse.SUPPRESS)
    p.add_argument("--debug", action="store_true", help="WebView devtools + debug logging")
    p.add_argument("--selftest", action="store_true", help="run unit tests and exit")
    # client.conf (per-device server address + tunnel IP, see vpn_client.py).
    # pythonw has no console for argparse errors, so a broken file is shown in the UI.
    try:
        p.set_defaults(**vc.load_client_conf(), conf_error=None)
    except ValueError as exc:
        p.set_defaults(conf_error=str(exc))
    return p.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    args = parse_args(raw_argv)
    listener = setup_logging(args.debug)

    if IS_WINDOWS and not args.demo and not vc.is_admin() and not args.elevated and not args.no_elevate:
        log.info("Not elevated: asking Windows for Administrator rights (UAC)")
        if relaunch_elevated(raw_argv):
            listener.stop()
            return 0
        log.warning("UAC was declined: opening without Administrator rights; Connect stays disabled")

    try:
        import webview
    except ImportError:
        message_box("pywebview is missing. Run:\n.\\.venv\\Scripts\\python.exe -m pip install -r requirements-gui.txt")
        listener.stop()
        return 1

    events = EventLog().attach("vpn_client", "vpn_gui", "killswitch")
    controller = GuiController(args, events=events)
    srv = start_ui_server()
    url = f"http://127.0.0.1:{srv.server_address[1]}/client/index.html" + ("?demo=1" if args.demo else "")
    log.info("CapstoneVPN GUI ready (%s mode, UI on %s)", "demo" if args.demo else "live", url)

    width, height = initial_window_size()
    window = webview.create_window("CapstoneVPN", url,
                                   width=width, height=height, min_size=(400, 560),
                                   background_color="#FF9A33")
    expose_api(window, GuiApi(controller))
    origin = f"http://127.0.0.1:{srv.server_address[1]}/"

    def on_loaded():
        # The bridge is re-injected on every navigation, so never let the window
        # leave our own UI (e.g. a link dropped onto it): go straight back home.
        current = window.get_current_url() or ""
        if not current.startswith(origin):
            log.warning("Blocked navigation away from the app UI")
            window.load_url(url)

    window.events.loaded += on_loaded

    def on_closing():
        # Disconnect cleanly (routes, kill switch, adapter) before the window goes.
        controller.shutdown()

    window.events.closing += on_closing
    try:
        webview.start(debug=args.debug)
    finally:
        controller.shutdown()
        srv.shutdown()
        listener.stop()
    return 0


# =========================================================================== #
# Self-tests:  python vpn_gui.py --selftest   (no admin, no window, no network)
# =========================================================================== #
def _run_selftests() -> int:
    import json
    import queue
    import struct
    import tempfile
    import unittest
    import urllib.error
    import urllib.request

    class FakeTun:
        """Stands in for Wintun: records open/close; `fail` makes the tx thread die."""

        def __init__(self, name, iface, mtu, dll=None):
            self.name, self.iface, self.mtu = name, iface, mtu
            self.inject: queue.Queue = queue.Queue()
            self.written: queue.Queue = queue.Queue()
            self.opened = self.closed = False
            self.fail = False

        def open(self):
            self.opened = True

        def read_packets(self, timeout):
            if self.fail:
                raise OSError("adapter vanished (simulated)")
            try:
                pkts = [self.inject.get(timeout=timeout)]
            except queue.Empty:
                return []
            while not self.inject.empty():
                pkts.append(self.inject.get_nowait())
            return pkts

        def write(self, pkt):
            self.written.put(pkt)
            return True

        def close(self):
            self.closed = True

    class FakeServer:
        """Minimal v2 responder: answers initiations, opens DATA, echoes keepalive pings."""

        def __init__(self):
            self.static = hs.generate_private_key()
            self.pub = hs.public_bytes(self.static)
            self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self.sock.bind(("127.0.0.1", 0))
            self.sock.settimeout(0.2)
            self.port = self.sock.getsockname()[1]
            self.sessions: dict[int, hs.Session] = {}
            self.data_packets = 0
            self.stop = threading.Event()
            self.answer_pings = True
            self.enroller = None                 # peers.Enroller, set by sign-in tests
            threading.Thread(target=self._loop, daemon=True).start()

        def _loop(self):
            while not self.stop.is_set():
                try:
                    data, addr = self.sock.recvfrom(65535)
                except (socket.timeout, OSError):
                    continue
                try:
                    if data[0] == hs.MSG_ENROLL_REQUEST and self.enroller is not None:
                        req = hs.consume_enroll_request(self.static, data)
                        status, ip, _ = self.enroller.handle(req, addr[0])
                        self.sock.sendto(hs.create_enroll_response(req, status, ip), addr)
                    elif data[0] == hs.MSG_INITIATION:
                        res = hs.consume_initiation(self.static, data)
                        resp, idx, sk, rk = hs.create_response(res, self.pub)
                        self.sessions[idx] = hs.Session(idx, res.peer_index, sk, rk, is_initiator=False)
                        self.sock.sendto(resp, addr)
                    elif data[0] == hs.MSG_DATA:
                        sess = self.sessions.get(hs.data_receiver_index(data))
                        pkt = sess.open(data) if sess else None
                        if pkt:
                            self.data_packets += 1
                            if self.answer_pings and len(pkt) >= 28 and pkt[9] == 1 and pkt[20] == 8:
                                reply = pkt[:12] + pkt[16:20] + pkt[12:16] + b"\x00" + pkt[21:]
                                self.sock.sendto(sess.seal(reply), addr)
                except Exception:
                    pass

        def close(self):
            self.stop.set()
            self.sock.close()

    def wait_for(cond, timeout=6.0) -> bool:
        end = time.time() + timeout
        while time.time() < end:
            if cond():
                return True
            time.sleep(0.02)
        return False

    class _Base(unittest.TestCase):
        def setUp(self):
            self.tmp = tempfile.TemporaryDirectory()
            d = Path(self.tmp.name)
            self.server = FakeServer()
            self.cstatic = hs.generate_private_key()
            (d / "client.key").write_text(hs.encode_key(hs.private_bytes(self.cstatic)))
            (d / "server.pub").write_text(hs.encode_key(self.server.pub))
            self.tuns: list[FakeTun] = []
            self.events = EventLog()
            self.args = parse_args(["--server-ip", "127.0.0.1", "--server-port", str(self.server.port),
                                    "--client-key", str(d / "client.key"),
                                    "--server-pubkey", str(d / "server.pub"),
                                    "--keepalive", "0.3"])
            self.args.conf_path = d / "client.conf"
            self.ctl = None

        def make(self, admin=True, windows=True, **kw):
            def factory(*a):
                t = FakeTun(*a)
                self.tuns.append(t)
                return t
            self.ctl = GuiController(self.args, tun_factory=factory, admin_check=lambda: admin,
                                     windows=windows, events=self.events, **kw)
            self.events.attach("vpn_client", "vpn_gui")
            return self.ctl

        def tearDown(self):
            self.events.detach("vpn_client", "vpn_gui")
            if self.ctl:
                self.ctl.shutdown(5)
            self.server.close()
            self.tmp.cleanup()

    class TestSignIn(_Base):
        def setUp(self):
            super().setUp()
            from peers import Enroller, _save, hash_password, save_users
            d = Path(self.tmp.name)
            _save(d / "peers.json", {"peers": []})
            save_users(d / "users.json", {"users": [{"name": "alok", **hash_password("correct horse")}]})
            self.server.enroller = Enroller(d / "peers.json", d / "users.json")
            (d / "client.key").unlink()                   # a brand-new device
            self.args.device_name = "Test Phone"

        def test_sign_in_then_connect(self):
            ctl = self.make()
            self.assertTrue(ctl.snapshot()["account"]["needs_sign_in"])
            self.assertTrue(ctl.sign_in("alok", "correct horse", "")["ok"])
            self.assertTrue(wait_for(lambda: not ctl.snapshot()["account"]["busy"]))
            snap = ctl.snapshot()
            self.assertIsNone(snap["account"]["error"])
            self.assertFalse(snap["account"]["needs_sign_in"])
            self.assertEqual(snap["account"]["user"], "alok")
            self.assertEqual(snap["tunnel_ip"], "10.8.0.2")
            self.assertIsNotNone(snap["client_fingerprint"])
            peers = json.loads((Path(self.tmp.name) / "peers.json").read_text())["peers"]
            self.assertEqual(peers[0]["device"], "Test Phone")
            ctl.connect()
            self.assertTrue(wait_for(lambda: ctl.state() == "connected"))
            self.assertEqual(str(self.tuns[0].iface), "10.8.0.2/24")

        def test_wrong_password_is_shown(self):
            ctl = self.make()
            ctl.sign_in("alok", "wrong password", "x")
            self.assertTrue(wait_for(lambda: not ctl.snapshot()["account"]["busy"]))
            acc = ctl.snapshot()["account"]
            self.assertIsNone(ctl.snapshot()["tunnel_ip"])          # never the built-in default
            self.assertIn("password", acc["error"])
            self.assertTrue(acc["needs_sign_in"])

        def test_password_never_logged(self):
            ctl = self.make()
            ctl.sign_in("alok", "correct horse", "x")
            self.assertTrue(wait_for(lambda: not ctl.snapshot()["account"]["busy"]))
            self.assertNotIn("correct horse", json.dumps(ctl.snapshot()))

        def test_empty_fields_refused(self):
            self.assertFalse(self.make().sign_in("", "", "")["ok"])

    class TestIdle(_Base):
        def test_idle_snapshot_is_honest(self):
            s = self.make().snapshot()
            self.assertEqual(s["state"], "disconnected")
            self.assertFalse(s["demo"])
            for k in ("session_age_s", "connected_s", "rtt_ms", "totals", "counters", "handshakes"):
                self.assertIsNone(s[k], k)
            self.assertTrue(all(v is None for v in s["rates"].values()))
            self.assertEqual(s["tunnel_ip"], "10.8.0.2")

        def test_fingerprints_come_from_key_files(self):
            s = self.make().snapshot()
            self.assertEqual(s["client_fingerprint"], hs.fingerprint(hs.public_bytes(self.cstatic)))
            self.assertEqual(s["server"]["fingerprint"], hs.fingerprint(self.server.pub))

        def test_missing_key_means_sign_in_first(self):
            self.args.client_key = Path(self.tmp.name) / "nope.key"
            ctl = self.make()
            snap = ctl.snapshot()
            self.assertIsNone(snap["client_fingerprint"])
            self.assertTrue(snap["account"]["needs_sign_in"])
            self.assertFalse(ctl.connect()["ok"])
            self.assertEqual(self.tuns, [])                  # nothing was created

        def test_broken_key_is_reported_not_hidden(self):
            bad = Path(self.tmp.name) / "broken.key"
            bad.write_text("not a key")
            self.args.client_key = bad
            ctl = self.make()
            self.assertIsNone(ctl.snapshot()["client_fingerprint"])
            ctl.connect()
            self.assertTrue(wait_for(lambda: ctl.state() == "error"))
            self.assertIn("broken.key", ctl.snapshot()["error"])
            self.assertEqual(self.tuns, [])

        def test_not_admin_refuses_to_connect(self):
            ctl = self.make(admin=False)
            ctl.connect()
            self.assertTrue(wait_for(lambda: ctl.state() == "error"))
            self.assertIn("Administrator", ctl.snapshot()["error"])
            self.assertFalse(ctl.snapshot()["admin"])
            self.assertEqual(self.tuns, [])

    class TestRouting(unittest.TestCase):
        def test_ics_laptop_locks_full_and_kill(self):
            r = routing_info("192.168.137.42", True, True, True)
            self.assertFalse(r["full_tunnel_allowed"])
            self.assertFalse(r["kill_switch_allowed"])
            self.assertEqual(r["mode"], "split")
            self.assertFalse(r["kill_switch"])
            # the reason IS vpn_client.routing_mode_problem(), not our own text
            self.assertEqual(r["full_tunnel_reason"],
                             vc.routing_mode_problem("192.168.137.42", True, False, True))
            self.assertIn("ICS", r["full_tunnel_short"])
            self.assertEqual(r["kill_switch_short"], "Requires full tunnel.")

        def test_other_network_allows_full_and_kill(self):
            r = routing_info("10.20.0.5", True, True, True)
            self.assertTrue(r["full_tunnel_allowed"] and r["kill_switch_allowed"])
            self.assertEqual(r["mode"], "full")
            self.assertTrue(r["kill_switch"])
            self.assertIsNone(r["full_tunnel_reason"])

        def test_unresolvable_server_locks_full(self):
            r = routing_info(None, True, False, False)
            self.assertFalse(r["full_tunnel_allowed"])

    class TestSetRouting(_Base):
        def test_refuses_full_on_ics(self):
            ctl = self.make(resolver=lambda h, p: "192.168.137.42")
            res = ctl.set_routing(True, False)
            self.assertFalse(res["ok"])
            self.assertIn("ICS", res["error"])
            self.assertFalse(ctl.full_tunnel)

        def test_kill_switch_needs_full(self):
            ctl = self.make(resolver=lambda h, p: "10.20.0.5")
            self.assertFalse(ctl.set_routing(False, True)["ok"])
            self.assertTrue(ctl.set_routing(True, True)["ok"])
            self.assertTrue(ctl.snapshot()["routing"]["kill_switch"])

    class TestLifecycle(_Base):
        def test_connect_handshake_traffic_disconnect(self):
            ctl = self.make(windows=False)
            ctl.connect()
            self.assertTrue(wait_for(lambda: ctl.state() == "connected"), ctl.snapshot()["error"])
            s = ctl.snapshot()
            self.assertEqual(s["handshakes"], 1)
            self.assertIsNotNone(s["rtt_ms"])
            self.assertIsNotNone(s["session_age_s"])
            self.assertEqual(s["counters"]["auth_failed"], 0)
            self.assertTrue(wait_for(lambda: ctl.snapshot()["connected_s"] is not None, 3))
            self.assertIsNotNone(s["totals"])
            tun = self.tuns[0]
            self.assertTrue(tun.opened)
            # traffic from "the OS" reaches the fake server; rates appear within ~2 s
            src = socket.inet_aton("10.8.0.2")
            udp = struct.pack("!HHHH", 40000, 9, 13, 0) + b"hello"
            ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 0, 0x4000, 64, 17, 0,
                             src, socket.inet_aton("10.8.0.1")) + udp
            for _ in range(5):
                tun.inject.put(ip)
            self.assertTrue(wait_for(lambda: (ctl.snapshot()["totals"] or {}).get("tx_packets", 0) >= 5))
            self.assertTrue(wait_for(lambda: (ctl.snapshot()["rates"]["tx_pps"] or 0) > 0, 4))
            texts = [e["text"] for e in ctl.snapshot()["events"]]
            self.assertTrue(any(t.startswith("Tunnel UP") for t in texts), texts)
            ctl.disconnect()
            self.assertTrue(wait_for(lambda: ctl.state() == "disconnected"))
            self.assertTrue(tun.closed)
            s = ctl.snapshot()
            self.assertIsNone(s["totals"])                     # per connection: gone after disconnect
            self.assertIsNone(s["connected_s"])
            self.assertTrue(all(v is None for v in s["rates"].values()))

        def test_watchdog_shows_error_never_connected(self):
            ctl = self.make(windows=False)
            ctl.connect()
            self.assertTrue(wait_for(lambda: ctl.state() == "connected"))
            self.tuns[0].fail = True                            # tx thread dies
            self.assertTrue(wait_for(lambda: ctl.state() == "error"))
            s = ctl.snapshot()
            self.assertIn("adapter vanished", s["fatal"])
            self.assertIsNone(s["rtt_ms"])
            self.assertTrue(self.tuns[0].closed)                 # cleaned up
            ctl.ack_fatal()
            self.assertIsNone(ctl.snapshot()["fatal"])
            ctl.disconnect()                                    # error -> idle
            self.assertEqual(ctl.state(), "disconnected")

        def test_no_reply_stays_handshaking(self):
            self.server.stop.set()                              # server never answers
            ctl = self.make(windows=False)
            ctl.connect()
            self.assertTrue(wait_for(lambda: ctl.state() == "handshaking"))
            time.sleep(0.6)
            self.assertEqual(ctl.state(), "handshaking")        # never claims connected
            self.assertIsNone(ctl.snapshot()["rtt_ms"])

        def test_shutdown_cleans_up(self):
            ctl = self.make(windows=False)
            ctl.connect()
            self.assertTrue(wait_for(lambda: ctl.state() == "connected"))
            ctl.shutdown(5)
            self.assertTrue(self.tuns[0].closed)
            self.assertEqual(ctl.state(), "disconnected")

    class TestEventsAndApi(_Base):
        def test_event_levels(self):
            rec = lambda lvl, msg: logging.LogRecord("vpn_client", lvl, __file__, 1, msg, None, None)
            self.assertEqual(EventLog.level_for(rec(logging.INFO, "Handshake complete with server")), "ok")
            self.assertEqual(EventLog.level_for(rec(logging.INFO, "Handshake renewed (rekey)")), "info")
            self.assertEqual(EventLog.level_for(rec(logging.WARNING, "No reply")), "warn")
            self.assertEqual(EventLog.level_for(rec(logging.ERROR, "boom")), "critical")

        def test_api_never_raises(self):
            api = GuiApi(self.make())
            self.assertIsInstance(api.status(), dict)
            api._c.snapshot = lambda: 1 / 0                      # simulate a bug
            res = api.status()
            self.assertFalse(res["ok"])
            self.assertIn("ZeroDivisionError", res["error"])

        def test_logging_never_blocks_vpn_threads(self):
            q = queue.Queue(maxsize=2)                         # nobody drains it (stalled console)
            h = _DropQueueHandler(q)
            lg = logging.getLogger("vpn_gui.test_block")
            lg.addHandler(h); lg.propagate = False; lg.setLevel(logging.INFO)
            t0 = time.monotonic()
            for i in range(500):
                lg.info("record %d", i)
            lg.removeHandler(h)
            self.assertLess(time.monotonic() - t0, 0.5)        # dropped, never waited
            self.assertEqual(q.qsize(), 2)
            ev = EventLog(maxlen=5)
            for i in range(50):
                ev.emit(logging.LogRecord("vpn_client", logging.INFO, __file__, 1, f"m{i}", None, None))
            self.assertEqual([e["text"] for e in ev.snapshot()], [f"m{i}" for i in range(45, 50)])

        def test_rates_do_not_zigzag_on_bursty_traffic(self):
            from unittest import mock
            ctl = self.make()

            class Stub:                                      # just what _sample() reads
                counters = collections.Counter()
                tunnel_up, last_reply = True, None

            clock = [100.0]
            seen = []
            with mock.patch.object(time, "monotonic", lambda: clock[0]):
                for sec in range(8):                         # 200 kB in even seconds, nothing in odd ones
                    Stub.counters["rx_bytes"] += 200_000 if sec % 2 == 0 else 0
                    ctl._sample(Stub)
                    clock[0] += 1.0
                    if sec >= 3:
                        seen.append(ctl._rates["rx_Bps"])
            self.assertLess(max(seen) / min(seen), 1.6, seen)   # a 1 s window would swing 200k <-> 0
            self.assertAlmostEqual(sum(seen) / len(seen), 100_000, delta=20_000)

        def test_window_fits_the_screen(self):
            w, h = initial_window_size()
            self.assertEqual(w, 460)
            self.assertTrue(560 <= h <= 900, h)

        def test_api_exposes_no_public_state(self):
            api = GuiApi(self.make())
            public = {n for n in dir(api) if not n.startswith("_")}
            self.assertEqual(public, {"status", "connect", "disconnect", "set_routing", "ack_fatal", "sign_in"})

        def test_bridge_reaches_no_object_graph(self):
            class FakeWindow:                                # what pywebview's call dispatch reads
                _functions, _js_api = {}, None

                def expose(self, *fns):
                    self._functions.update({f.__name__: f for f in fns})

            win = FakeWindow()
            expose_api(win, GuiApi(self.make()))

            def resolve(name):                               # pywebview 6.2.1 util.js_bridge_call
                func = win._functions.get(name)
                if func is None:
                    obj = win._js_api
                    for attr in name.split("."):
                        obj = getattr(obj, attr, None)
                        if obj is None:
                            break
                    func = obj
                return func

            self.assertEqual(set(win._functions),
                             {"status", "connect", "disconnect", "set_routing", "ack_fatal", "sign_in"})
            self.assertIsInstance(resolve("status")(), dict)
            for evil in ("_c.args.client_key.read_text", "_c.conf_path.write_text",
                         "status.__closure__", "status.__globals__.get", "status.__self__"):
                self.assertIsNone(resolve(evil), evil)

    class TestUiServer(unittest.TestCase):
        def test_serves_ui_locally_only_and_read_only(self):
            srv = start_ui_server()
            try:
                host, port = srv.server_address[:2]
                self.assertEqual(host, "127.0.0.1")
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/theme.css", timeout=3) as r:
                    self.assertIn(b"--accent", r.read())
                    self.assertEqual(r.headers["Cache-Control"], "no-store")
                for path, code in (("/js/", 404), ("/../vpn_gui.py", 404)):
                    with self.assertRaises(urllib.error.HTTPError) as cm:
                        urllib.request.urlopen(f"http://127.0.0.1:{port}{path}", timeout=3)
                    self.assertEqual(cm.exception.code, code, path)
                req = urllib.request.Request(f"http://127.0.0.1:{port}/theme.css", data=b"x", method="POST")
                with self.assertRaises(urllib.error.HTTPError) as cm:
                    urllib.request.urlopen(req, timeout=3)
                self.assertEqual(cm.exception.code, 405)
            finally:
                srv.shutdown()

        def test_ui_assets_are_bundled(self):
            for rel in ("theme.css", "js/charts.js", "js/topology.js", "client/index.html",
                        "client/client.js", "client/client.css", "fonts/InterVariable.woff2",
                        "fonts/JetBrainsMono-Variable.ttf"):
                self.assertTrue((UI_DIR / rel).is_file(), rel)
            html = (UI_DIR / "client" / "index.html").read_text(encoding="utf-8")
            self.assertNotIn("http://", html.replace("http://www.w3.org", ""))   # no CDN at runtime
            self.assertNotIn("https://", html)

    logging.basicConfig(level=logging.CRITICAL)
    for h in logging.getLogger().handlers:              # keep test output clean
        h.setLevel(logging.CRITICAL)
    suite = unittest.TestSuite()
    for cls in (TestIdle, TestSignIn, TestRouting, TestSetRouting, TestLifecycle, TestEventsAndApi, TestUiServer):
        suite.addTests(unittest.defaultTestLoader.loadTestsFromTestCase(cls))
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    if "--selftest" in sys.argv:
        sys.exit(_run_selftests())
    sys.exit(main())
