#!/usr/bin/env python3
"""
security_log.py - Structured security event log (runtime/security.jsonl).

Every security-relevant decision the server makes (handshake accepted or
rejected, packets failing authentication, replays, spoofed sources, cookie
challenges, revocations) becomes one JSON line:

    {"ts": 1791208716.82, "event": "handshake_rejected", "severity": "warning",
     "reason": "unknown_peer", "src": "192.168.137.1:58202", "peer": "Ab3dE9xYz1"}

An attacker controls how often these events happen, so the log is
rate-limited per (event, reason): at most `burst` lines per second each.
Anything above that is counted and summarised once per second as a
`suppressed` line. A flood therefore produces a handful of lines per second,
not millions, and can't fill the Pi's SD card.

Severity: "info" (normal operation), "warning" (rejected input),
"alert" (likely attack: replays, spoofing, floods, unknown keys).

The dashboard and the ML pipeline can tail this file; the format is stable.
"""

from __future__ import annotations

import collections
import json
import threading
import time
from pathlib import Path

SEVERITY = {
    "server_started": "info",
    "server_stopped": "info",
    "session_established": "info",
    "session_expired": "info",
    "peer_added": "info",
    "peer_revoked": "warning",
    "peer_roamed": "info",
    "peer_enrolled": "info",          # a device signed itself up (peers.py Enroller)
    "enroll_rejected": "warning",
    "handshake_rejected": "warning",
    "cookie_challenge": "warning",
    "rate_limited": "alert",
    "auth_failed": "warning",
    "replay_dropped": "alert",
    "spoofed_source": "alert",
    "unknown_session": "warning",
    "expired_session": "warning",
    "malformed": "warning",
    "suppressed": "warning",
}
# Reasons that indicate deliberate misuse rather than noise.
ALERT_REASONS = {"unknown_peer", "replayed_initiation", "initiation_flood", "decrypt_failed",
                 "locked_out", "key_revoked", "replayed"}


class SecurityLog:
    def __init__(self, path: Path | None, burst: int = 5, echo=None):
        """
        path:  JSONL file to append to (None = keep counters only, e.g. in tests)
        burst: max lines per (event, reason) per second
        echo:  optional callable(str) that also receives each line (e.g. logging)
        """
        self.path = path
        self.burst = burst
        self.echo = echo
        self._lock = threading.Lock()
        self._fh = None
        if path is not None:
            path.parent.mkdir(parents=True, exist_ok=True)
            self._fh = open(path, "a", buffering=1)
        self.counts: collections.Counter[str] = collections.Counter()   # all events, unsuppressed totals
        self._window_start = time.monotonic()
        self._window: collections.Counter[tuple] = collections.Counter()
        self._suppressed: collections.Counter[tuple] = collections.Counter()
        self.recent: collections.deque = collections.deque(maxlen=50)   # for status.json / dashboard

    def _roll_window(self, now: float) -> None:
        if now - self._window_start < 1.0:
            return
        for (event, reason), n in self._suppressed.items():
            self._write({"ts": time.time(), "event": "suppressed", "severity": "warning",
                         "suppressed_event": event, "reason": reason, "count": n})
        self._suppressed.clear()
        self._window.clear()
        self._window_start = now

    def _write(self, rec: dict) -> None:
        line = json.dumps(rec, separators=(",", ":"))
        if self._fh:
            self._fh.write(line + "\n")
        if self.echo:
            self.echo(line)
        self.recent.append(rec)

    def event(self, event: str, reason: str | None = None, **fields) -> None:
        severity = SEVERITY.get(event, "warning")
        if reason in ALERT_REASONS:
            severity = "alert"
        with self._lock:
            now = time.monotonic()
            self._roll_window(now)
            self.counts[event if reason is None else f"{event}:{reason}"] += 1
            key = (event, reason)
            self._window[key] += 1
            if self._window[key] > self.burst:
                self._suppressed[key] += 1
                return
            rec = {"ts": round(time.time(), 3), "event": event, "severity": severity}
            if reason is not None:
                rec["reason"] = reason
            rec.update(fields)
            self._write(rec)

    def flush_suppressed(self) -> None:
        """Called periodically so suppressed counts appear even when traffic stops."""
        with self._lock:
            self._roll_window(time.monotonic())

    def close(self) -> None:
        with self._lock:
            self._window_start = 0.0
            self._roll_window(time.monotonic())
            if self._fh:
                self._fh.close()
                self._fh = None


if __name__ == "__main__" and "--selftest" in __import__("sys").argv:
    import sys
    import tempfile
    import unittest

    class TestSecurityLog(unittest.TestCase):
        def test_writes_jsonl_with_severity(self):
            with tempfile.TemporaryDirectory() as d:
                p = Path(d) / "sub" / "security.jsonl"
                log = SecurityLog(p)
                log.event("handshake_rejected", "unknown_peer", src="1.2.3.4:5")
                log.event("session_established", peer="alok-laptop")
                log.close()
                lines = [json.loads(x) for x in p.read_text().splitlines()]
                self.assertEqual(lines[0]["severity"], "alert")      # unknown_peer escalates
                self.assertEqual(lines[0]["src"], "1.2.3.4:5")
                self.assertEqual(lines[1]["severity"], "info")

        def test_flood_is_rate_limited_and_summarised(self):
            with tempfile.TemporaryDirectory() as d:
                p = Path(d) / "security.jsonl"
                log = SecurityLog(p, burst=5)
                for _ in range(10_000):
                    log.event("auth_failed", src="6.6.6.6:1")
                log.close()
                lines = [json.loads(x) for x in p.read_text().splitlines()]
                self.assertEqual(sum(1 for x in lines if x["event"] == "auth_failed"), 5)
                summary = [x for x in lines if x["event"] == "suppressed"]
                self.assertEqual(summary[0]["count"], 9_995)
                self.assertEqual(log.counts["auth_failed"], 10_000)   # totals stay exact

    r = unittest.TextTestRunner(verbosity=2).run(
        unittest.defaultTestLoader.loadTestsFromTestCase(TestSecurityLog))
    sys.exit(0 if r.wasSuccessful() else 1)
