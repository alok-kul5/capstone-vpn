#!/usr/bin/env python3
"""
dashboard.py - read-only web dashboard for the CapstoneVPN gateway (runs on the Pi).

A separate Flask process that only READS the server's runtime/ directory and never
touches the data path (AGENTS.md, contract #5):

    runtime/status.json      written atomically every second by vpn_server.py
    runtime/security.jsonl   security events (security_log.py), tailed
    alerts.jsonl / metrics.json / confusion_matrix.png
                             the ML outputs (contract #4, owned by Manya). Until
                             they exist the UI shows "Awaiting ML model".

Security
  * Binds to the tunnel address 10.8.0.1 by default, and answers only clients
    inside 10.8.0.0/24 (plus localhost): Linux accepts packets for 10.8.0.1 on
    any interface, so the bind alone would not keep LAN hosts out (--allow). Only GET/HEAD; there is no endpoint that changes state.
  * Static files come only from ui/ (theme, fonts, JS); no CDNs (offline-safe).
  * Strict headers: CSP 'self', no framing, nosniff, no-store on the API.

Honest data
  * Every number is from status.json / security.jsonl. If status.json stops
    updating (server stopped or crashed) the API says "stale" and the UI shows
    it, instead of freezing the last numbers on screen as if live.
  * --fixture runs against copies in dashboard/fixtures/ and the UI shows a
    "Fixture data" banner. Used to develop/test on the laptop.

Run on the Pi (Flask lives in a venv because of PEP 668):
    ~/vpn/.venv/bin/python dashboard.py                  # http://10.8.0.1:8080
    ~/vpn/.venv/bin/python dashboard.py --selftest
On the laptop with fixtures:
    .\\.venv\\Scripts\\python.exe dashboard.py --fixture active --bind 127.0.0.1
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import sys
import time
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
UI_DIR = SCRIPT_DIR / "ui"
FIXTURE_DIR = SCRIPT_DIR / "dashboard" / "fixtures"
STALE_AFTER_S = 5.0            # status.json is rewritten every second
TAIL_BYTES = 256 * 1024        # how much of a .jsonl file to scan for the newest lines


# =========================================================================== #
# Readers (pure functions: easy to test, no Flask needed)
# =========================================================================== #
def read_json(path: Path) -> tuple[Any | None, str | None]:
    """(data, error). Never raises: a missing or half-written file is reported."""
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f), None
    except FileNotFoundError:
        return None, f"{path.name} not found"
    except (OSError, ValueError) as exc:
        return None, f"{path.name} unreadable: {exc}"


def tail_jsonl(path: Path, n: int, max_bytes: int = TAIL_BYTES) -> list[dict]:
    """The last `n` valid JSON objects of a .jsonl file, oldest first. Skips bad lines."""
    try:
        size = path.stat().st_size
        with open(path, "rb") as f:
            if size > max_bytes:
                f.seek(size - max_bytes)
                f.readline()                       # drop the partial first line
            lines = f.read().decode("utf-8", "replace").splitlines()
    except OSError:
        return []
    out: list[dict] = []
    for line in reversed(lines):
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except ValueError:
            continue
        if isinstance(obj, dict):
            out.append(obj)
            if len(out) >= n:
                break
    out.reverse()
    return out


class Sources:
    """Where the dashboard reads from: the live runtime/ dir, or a fixture set."""

    def __init__(self, runtime: Path, ml_dir: Path, fixture: str | None = None):
        self.fixture = fixture
        self.ml_dir = ml_dir
        if fixture:
            self.status_path = FIXTURE_DIR / f"status_{fixture}.json"
            self.event_paths = [FIXTURE_DIR / "security.jsonl", FIXTURE_DIR / "security_attack.jsonl"]
        else:
            self.status_path = runtime / "status.json"
            self.event_paths = [runtime / "security.jsonl"]
        self.alerts_paths = [runtime / "alerts.jsonl", ml_dir / "alerts.jsonl"]

    # ------------------------------------------------------------------ status
    def status(self, now: float | None = None) -> dict:
        now = time.time() if now is None else now
        data, err = read_json(self.status_path)
        age = None
        if isinstance(data, dict) and isinstance(data.get("timestamp"), (int, float)):
            age = now - data["timestamp"]
        elif data is not None:
            data, err = None, "status.json has no timestamp"
        # fixtures are old by nature; live data older than a few seconds is stale
        stale = data is None or (not self.fixture and (age is None or age > STALE_AFTER_S))
        return {"source": "fixture" if self.fixture else "live", "now": now,
                "status": data, "age_s": age, "stale": stale, "error": err}

    def events(self, n: int = 80) -> dict:
        evs: list[dict] = []
        for p in self.event_paths:
            evs.extend(tail_jsonl(p, n))
        evs = [e for e in evs if isinstance(e.get("ts"), (int, float))]
        evs.sort(key=lambda e: e["ts"])
        return {"source": "fixture" if self.fixture else "live", "events": evs[-n:]}

    # ------------------------------------------------------------------ ML (Manya's outputs)
    def ml(self) -> dict:
        metrics, merr = read_json(self.ml_dir / "metrics.json")
        alerts: list[dict] = []
        for p in self.alerts_paths:
            if p.exists():
                alerts = tail_jsonl(p, 50)
                break
        cm = (self.ml_dir / "confusion_matrix.png").is_file()
        return {"available": metrics is not None or bool(alerts) or cm,
                "metrics": metrics if isinstance(metrics, dict) else None,
                "metrics_error": None if metrics is not None or merr is None or "not found" in merr else merr,
                "alerts": alerts, "confusion_matrix": cm}


# =========================================================================== #
# Flask app
# =========================================================================== #
DEFAULT_ALLOW = "10.8.0.0/24,127.0.0.0/8"


def parse_allow(text: str) -> list[ipaddress.IPv4Network]:
    return [ipaddress.IPv4Network(n.strip()) for n in text.split(",") if n.strip()]


def create_app(sources: Sources, allow: list[ipaddress.IPv4Network] | None = None):
    from flask import Flask, abort, jsonify, request, send_from_directory

    app = Flask(__name__, static_folder=str(UI_DIR), static_url_path="/ui")
    app.config["JSON_SORT_KEYS"] = False
    allow = parse_allow(DEFAULT_ALLOW) if allow is None else allow

    @app.before_request
    def only_tunnel_clients():
        # status.json lists every user's real endpoint, so answer VPN clients only.
        try:
            ip = ipaddress.IPv4Address(request.remote_addr or "")
        except ValueError:
            abort(403)
        if not any(ip in net for net in allow):
            abort(403)

    @app.after_request
    def headers(resp):
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Content-Security-Policy"] = (
            "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
            "script-src 'self'; connect-src 'self'; frame-ancestors 'none'")
        if request.path.startswith("/api/"):
            resp.headers["Cache-Control"] = "no-store"
        return resp

    @app.get("/")
    def index():
        return send_from_directory(UI_DIR / "dashboard", "index.html")

    @app.get("/api/status")
    def api_status():
        return jsonify(sources.status())

    @app.get("/api/events")
    def api_events():
        try:
            n = max(1, min(200, int(request.args.get("n", 80))))
        except ValueError:
            n = 80
        return jsonify(sources.events(n))

    @app.get("/api/ml")
    def api_ml():
        return jsonify(sources.ml())

    @app.get("/api/ml/confusion_matrix.png")
    def api_cm():
        if not (sources.ml_dir / "confusion_matrix.png").is_file():
            abort(404)
        return send_from_directory(sources.ml_dir, "confusion_matrix.png", max_age=0)

    return app


# =========================================================================== #
# Entry point
# =========================================================================== #
def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description="CapstoneVPN read-only gateway dashboard")
    p.add_argument("--bind", default="10.8.0.1",
                   help="address to listen on (default: the tunnel IP, so only VPN clients can open it)")
    p.add_argument("--port", type=int, default=8080)
    p.add_argument("--allow", default=DEFAULT_ALLOW, type=parse_allow,
                   help=f"comma-separated client networks allowed in (default: {DEFAULT_ALLOW})")
    p.add_argument("--runtime", type=Path, default=SCRIPT_DIR / "runtime",
                   help="the VPN server's runtime/ directory")
    p.add_argument("--ml-dir", type=Path, default=SCRIPT_DIR,
                   help="where model_pipeline.py writes metrics.json / confusion_matrix.png")
    p.add_argument("--fixture", choices=("idle", "active"), default=None,
                   help="serve dashboard/fixtures/ instead of live data (banner shown)")
    p.add_argument("--selftest", action="store_true")
    return p.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        import flask  # noqa: F401
    except ImportError:
        print("Flask is missing. On the Pi:  python3 -m venv ~/vpn/.venv && ~/vpn/.venv/bin/pip install flask==3.1.3")
        return 1
    app = create_app(Sources(args.runtime, args.ml_dir, args.fixture), args.allow)
    print(f"CapstoneVPN dashboard ({'fixture: ' + args.fixture if args.fixture else 'live'}) "
          f"on http://{args.bind}:{args.port}/  (read-only)")
    try:
        app.run(host=args.bind, port=args.port, threaded=True, debug=False, use_reloader=False)
    except OSError as exc:
        print(f"Cannot listen on {args.bind}:{args.port}: {exc}\n"
              "Is the VPN server running (tun0 = 10.8.0.1 exists)? Or use --bind <address>.")
        return 1
    return 0


# =========================================================================== #
# Self-tests:  python dashboard.py --selftest   (no network, no Pi needed)
# =========================================================================== #
def _run_selftests() -> int:
    import shutil
    import tempfile
    import unittest

    class _Tmp(unittest.TestCase):
        def setUp(self):
            self._td = tempfile.TemporaryDirectory()
            self.rt = Path(self._td.name) / "runtime"
            self.ml = Path(self._td.name) / "ml"
            self.rt.mkdir(); self.ml.mkdir()

        def tearDown(self):
            self._td.cleanup()

        def write_status(self, ts_offset=0.0, **extra):
            d = json.loads((FIXTURE_DIR / "status_active.json").read_text(encoding="utf-8"))
            d["timestamp"] = time.time() + ts_offset
            d.update(extra)
            (self.rt / "status.json").write_text(json.dumps(d), encoding="utf-8")
            return d

    class TestReaders(_Tmp):
        def test_fresh_status_is_live(self):
            self.write_status(-1)
            s = Sources(self.rt, self.ml).status()
            self.assertFalse(s["stale"])
            self.assertEqual(s["source"], "live")
            self.assertEqual(s["status"]["protocol"], "v2-handshake")

        def test_old_status_is_stale(self):
            self.write_status(-30)
            s = Sources(self.rt, self.ml).status()
            self.assertTrue(s["stale"])                    # server stopped: never shown as live
            self.assertGreater(s["age_s"], 29)

        def test_missing_or_corrupt_status(self):
            s = Sources(self.rt, self.ml).status()
            self.assertIsNone(s["status"]); self.assertTrue(s["stale"]); self.assertIn("not found", s["error"])
            (self.rt / "status.json").write_text("{half", encoding="utf-8")
            s = Sources(self.rt, self.ml).status()
            self.assertIsNone(s["status"]); self.assertIn("unreadable", s["error"])
            (self.rt / "status.json").write_text('{"no": "timestamp"}', encoding="utf-8")
            self.assertIsNone(Sources(self.rt, self.ml).status()["status"])

        def test_tail_skips_bad_lines_and_keeps_order(self):
            p = self.rt / "security.jsonl"
            lines = [json.dumps({"ts": i, "event": "e", "severity": "info"}) for i in range(10)]
            lines.insert(4, "{not json")
            lines.insert(7, "[1, 2]")
            p.write_text("\n".join(lines) + "\n", encoding="utf-8")
            got = tail_jsonl(p, 5)
            self.assertEqual([e["ts"] for e in got], [5, 6, 7, 8, 9])
            self.assertEqual(tail_jsonl(self.rt / "nope.jsonl", 5), [])

        def test_tail_reads_only_the_end_of_big_files(self):
            p = self.rt / "security.jsonl"
            with open(p, "w", encoding="utf-8") as f:
                for i in range(20000):
                    f.write(json.dumps({"ts": i, "event": "session_established", "severity": "info"}) + "\n")
            got = tail_jsonl(p, 3, max_bytes=4096)
            self.assertEqual([e["ts"] for e in got], [19997, 19998, 19999])

        def test_ml_awaiting_then_available(self):
            src = Sources(self.rt, self.ml)
            m = src.ml()
            self.assertFalse(m["available"]); self.assertIsNone(m["metrics"]); self.assertFalse(m["confusion_matrix"])
            (self.ml / "metrics.json").write_text(json.dumps({"accuracy": 0.97, "f1": 0.95}), encoding="utf-8")
            (self.rt / "alerts.jsonl").write_text(json.dumps({"ts": 1, "label": 1, "score": 0.9}) + "\n", encoding="utf-8")
            m = src.ml()
            self.assertTrue(m["available"]); self.assertEqual(m["metrics"]["f1"], 0.95); self.assertEqual(len(m["alerts"]), 1)

        def test_fixture_sources(self):
            s = Sources(self.rt, self.ml, "idle")
            st = s.status()
            self.assertEqual(st["source"], "fixture"); self.assertFalse(st["stale"])
            self.assertEqual(st["status"]["clients"][0]["key"], "Vzifg1y8xq")
            ev = s.events(200)["events"]
            self.assertTrue(any(e["severity"] == "alert" for e in ev))
            self.assertEqual([e["ts"] for e in ev], sorted(e["ts"] for e in ev))

    class TestApp(_Tmp):
        def setUp(self):
            super().setUp()
            try:
                import flask  # noqa: F401
            except ImportError:
                self.skipTest("flask not installed")
            self.write_status(-0.5)
            shutil.copy(FIXTURE_DIR / "security.jsonl", self.rt / "security.jsonl")
            self.c = create_app(Sources(self.rt, self.ml)).test_client()

        def test_index_and_assets(self):
            r = self.c.get("/")
            self.assertEqual(r.status_code, 200); self.assertIn(b"dashboard.js", r.data)
            self.assertEqual(self.c.get("/ui/theme.css").status_code, 200)
            self.assertEqual(self.c.get("/ui/fonts/Outfit-Variable.ttf").status_code, 200)
            self.assertNotIn(b"https://", r.data)                  # no CDN at runtime

        def test_api_status_and_headers(self):
            r = self.c.get("/api/status")
            j = r.get_json()
            self.assertFalse(j["stale"]); self.assertEqual(j["status"]["clients"][0]["tunnel_ip"], "10.8.0.2")
            self.assertEqual(r.headers["Cache-Control"], "no-store")
            self.assertIn("default-src 'self'", r.headers["Content-Security-Policy"])
            self.assertEqual(r.headers["X-Frame-Options"], "DENY")

        def test_api_events_limit(self):
            j = self.c.get("/api/events?n=5").get_json()
            self.assertEqual(len(j["events"]), 5)
            self.assertEqual(self.c.get("/api/events?n=abc").status_code, 200)

        def test_read_only(self):
            for path in ("/", "/api/status", "/api/events", "/api/ml"):
                for method in ("post", "put", "delete", "patch"):
                    self.assertEqual(getattr(self.c, method)(path).status_code, 405, (method, path))

        def test_only_tunnel_clients_get_in(self):
            # Linux accepts traffic for 10.8.0.1 on eth0/wlan0 too, so the app checks.
            for ip, code in (("10.8.0.2", 200), ("127.0.0.1", 200), ("192.168.137.1", 403),
                             ("10.42.0.7", 403), ("10.8.1.2", 403)):
                for path in ("/", "/api/status", "/api/events"):
                    r = self.c.get(path, environ_base={"REMOTE_ADDR": ip})
                    self.assertEqual(r.status_code, code, (ip, path))
            self.assertEqual([str(n) for n in parse_allow(" 10.8.0.0/24 , 127.0.0.0/8 ")],
                             ["10.8.0.0/24", "127.0.0.0/8"])

        def test_no_path_traversal(self):
            for path in ("/ui/../dashboard.py", "/ui/..%2fdashboard.py", "/ui/%2e%2e/vpn_server.py",
                         "/api/ml/confusion_matrix.png"):
                self.assertEqual(self.c.get(path).status_code, 404, path)

        def test_confusion_matrix_served_when_present(self):
            (self.ml / "confusion_matrix.png").write_bytes(b"\x89PNG\r\n\x1a\nfake")
            r = self.c.get("/api/ml/confusion_matrix.png")
            self.assertEqual(r.status_code, 200)
            self.assertTrue(self.c.get("/api/ml").get_json()["confusion_matrix"])

    class TestArgs(unittest.TestCase):
        def test_binds_to_tunnel_ip_by_default(self):
            a = parse_args([])
            self.assertEqual((a.bind, a.port), ("10.8.0.1", 8080))
            self.assertIsNone(a.fixture)

    suite = unittest.TestSuite()
    for cls in (TestReaders, TestApp, TestArgs):
        suite.addTests(unittest.defaultTestLoader.loadTestsFromTestCase(cls))
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    if "--selftest" in sys.argv:
        sys.exit(_run_selftests())
    sys.exit(main())
