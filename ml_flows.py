#!/usr/bin/env python3
"""
Flow features for the ML model, built inside the VPN server.

The model in ml/ (Manya, Track B) was trained on UNSW-NB15 flow records and expects
one row per flow. This module computes the 12 UNSW-NB15 columns below; the model
uses the ones listed in ml/feature_columns.json (ml_worker.py picks those and
ignores the rest). Since 2026-12-03 that is all of them except sttl/dttl, because
our tunnel's TTLs (64/128) look nothing like the dataset's:

    dur spkts dpkts sbytes dbytes rate sttl dttl sload dload smean dmean

This module turns the server's per-packet telemetry records (AGENTS.md contract #2)
into those rows. It only uses the standard library, so it runs on the Pi's system
Python next to vpn_server.py. The model itself runs in a separate process,
ml_worker.py, inside a venv that has the scikit-learn version the model was saved
with. The two talk over UDP on 127.0.0.1, so:

  * the VPN never waits for the model (sendto on a local UDP socket does not block,
    and a full or missing receiver only loses feature batches, never packets),
  * the server does not need scikit-learn, pandas or numpy,
  * when ml_worker.py is not running, the exporter backs off and the telemetry
    worker stops parsing packets again (its existing "nobody listens" shortcut).

Flows
-----
A flow is the two directions of one (address, port, protocol) conversation. The
side that sent the first packet we saw is the source ("s..." columns).

  * A flow is sent as final once it has been idle for IDLE_S seconds.
  * A long flow is also sent every ACTIVE_S seconds while it runs (cumulative
    counts, final=False), so a long flood is classified while it is happening.
  * The table is capped at MAX_FLOWS; past that the oldest flows are sent and
    dropped (a port scan creates one flow per port).

Column definitions follow the UNSW-NB15 feature list (Argus):

  dur          last packet time - first packet time, seconds
  spkts/dpkts  packets source->destination / destination->source
  sbytes/dbytes  IP bytes in each direction (total IP length)
  rate         (spkts + dpkts - 1) / dur, 0 when dur == 0
  sttl/dttl    IP TTL of the first packet in each direction, 0 if none
  sload/dload  bits per second in each direction: 8 * bytes * (pkts - 1) / pkts / dur
  smean/dmean  mean IP packet size in each direction, integer bytes

These are computed from packets as seen on tun0, which is not exactly where Argus
saw the UNSW traffic; see ML_INTEGRATION.md for what that means for the model.

Self-tests:  python3 ml_flows.py
"""
from __future__ import annotations

import errno
import json
import logging
import queue
import socket
import threading
import time

log = logging.getLogger("ml_flows")

FEATURE_COLUMNS = ["dur", "spkts", "dpkts", "sbytes", "dbytes", "rate",
                   "sttl", "dttl", "sload", "dload", "smean", "dmean"]

DEFAULT_PORT = 5599          # ml_worker.py listens on 127.0.0.1:5599
IDLE_S = 2.0                 # flow idle this long -> sent as final
ACTIVE_S = 5.0               # long flows: send a snapshot this often
MAX_FLOWS = 50_000
TICK_S = 1.0                 # how often the exporter sends a batch
FLOWS_PER_DATAGRAM = 100     # ~25 KB of JSON, well under the 64 KB UDP limit
BACKOFF_S = 5.0              # receiver missing: stop draining this long
STALE_S = 2.0                # after a backoff, skip records older than this


class _Flow:
    __slots__ = ("s", "d", "proto", "sport", "dport", "start", "last", "spkts", "dpkts",
                 "sbytes", "dbytes", "sttl", "dttl", "reported")

    def __init__(self, rec: dict):
        self.s, self.d = rec["src"], rec["dst"]
        self.proto = rec["proto"]
        self.sport, self.dport = rec.get("sport"), rec.get("dport")
        self.start = self.last = rec["ts"]
        self.spkts = self.dpkts = self.sbytes = self.dbytes = 0
        self.sttl = self.dttl = 0
        self.reported = rec["ts"]

    def add(self, rec: dict) -> None:
        ts = rec["ts"]
        if ts > self.last:
            self.last = ts
        if ts < self.start:
            self.start = ts
        n = rec.get("length") or 0
        ttl = rec.get("ttl") or 0
        if rec["src"] == self.s and rec.get("sport") == self.sport:
            self.spkts += 1
            self.sbytes += n
            if not self.sttl:
                self.sttl = ttl
        else:
            self.dpkts += 1
            self.dbytes += n
            if not self.dttl:
                self.dttl = ttl

    def features(self) -> dict:
        dur = max(self.last - self.start, 0.0)

        def load(nbytes: int, pkts: int) -> float:
            return 8.0 * nbytes * (pkts - 1) / pkts / dur if dur > 0 and pkts > 1 else 0.0

        return {
            "dur": round(dur, 6),
            "spkts": self.spkts, "dpkts": self.dpkts,
            "sbytes": self.sbytes, "dbytes": self.dbytes,
            "rate": round((self.spkts + self.dpkts - 1) / dur, 4) if dur > 0 else 0.0,
            "sttl": self.sttl, "dttl": self.dttl,
            "sload": round(load(self.sbytes, self.spkts), 4),
            "dload": round(load(self.dbytes, self.dpkts), 4),
            "smean": self.sbytes // self.spkts if self.spkts else 0,
            "dmean": self.dbytes // self.dpkts if self.dpkts else 0,
        }

    def row(self, final: bool) -> dict:
        r = self.features()
        r.update(src=self.s, dst=self.d, proto=self.proto, sport=self.sport,
                 dport=self.dport, final=final)
        return r


def flow_key(rec: dict) -> tuple:
    a = (rec["src"], rec.get("sport"))
    b = (rec["dst"], rec.get("dport"))
    return (rec["proto"],) + ((a, b) if a <= b else (b, a))


class FlowTable:
    """Aggregates telemetry records into flows. Not thread-safe: one owner."""

    def __init__(self, idle_s: float = IDLE_S, active_s: float = ACTIVE_S,
                 max_flows: int = MAX_FLOWS):
        self.idle_s, self.active_s, self.max_flows = idle_s, active_s, max_flows
        self.flows: dict[tuple, _Flow] = {}
        self.evicted = 0

    def __len__(self) -> int:
        return len(self.flows)

    def add(self, rec: dict) -> None:
        k = flow_key(rec)
        f = self.flows.get(k)
        if f is None:
            f = self.flows[k] = _Flow(rec)
        f.add(rec)

    def collect(self, now: float) -> list[dict]:
        """Rows ready to classify: idle flows (removed) and snapshots of long ones."""
        out: list[dict] = []
        for k, f in list(self.flows.items()):
            if now - f.last >= self.idle_s:
                out.append(f.row(final=True))
                del self.flows[k]
            elif now - f.reported >= self.active_s:
                out.append(f.row(final=False))
                f.reported = now
        if len(self.flows) > self.max_flows:
            excess = sorted(self.flows.items(), key=lambda kv: kv[1].last)
            for k, f in excess[:len(self.flows) - self.max_flows + self.max_flows // 10]:
                out.append(f.row(final=True))
                del self.flows[k]
                self.evicted += 1
        return out

    def flush(self) -> list[dict]:
        out = [f.row(final=True) for f in self.flows.values()]
        self.flows.clear()
        return out


class FlowExporter(threading.Thread):
    """
    Drains the telemetry queue, builds flows and sends them to ml_worker.py.

    Datagram format (JSON, one per FLOWS_PER_DATAGRAM rows, at least one per tick):
      {"v": 1, "ts": float, "window_s": float, "pkts": int, "flows": [row, ...]}
    "pkts" and "window_s" are only set on the first datagram of a tick (0 on the
    rest), so the receiver can sum them for packets per second.
    """

    def __init__(self, in_queue: queue.Queue, port: int = DEFAULT_PORT, host: str = "127.0.0.1",
                 table: FlowTable | None = None, tick_s: float = TICK_S):
        super().__init__(name="ml-flows", daemon=True)
        self.q = in_queue
        self.addr = (host, port)
        self.table = table or FlowTable()
        self.tick_s = tick_s
        self._stop_evt = threading.Event()
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._sock.setblocking(False)
        self._sock.connect(self.addr)        # connected UDP: a missing receiver shows up as ECONNREFUSED
        self.receiver_up = False
        self.sent_rows = 0
        self.send_errors = 0
        self._paused_until = 0.0

    # -- status.json -------------------------------------------------------- #
    def stats(self) -> dict:
        return {"ml_receiver_up": self.receiver_up, "ml_flows_open": len(self.table),
                "ml_flows_sent": self.sent_rows, "ml_send_errors": self.send_errors}

    def _send(self, payload: dict) -> bool:
        try:
            self._sock.send(json.dumps(payload, separators=(",", ":")).encode())
            return True
        except (ConnectionRefusedError, ConnectionResetError):
            if self.receiver_up:
                log.warning("ML worker not listening on %s:%d; pausing flow export", *self.addr)
            self.receiver_up = False
            self._paused_until = time.monotonic() + BACKOFF_S
            return False
        except OSError as exc:
            if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK, errno.ENOBUFS):
                self.send_errors += 1            # local buffer full: drop this batch
                return False
            raise

    def tick(self, now: float, pkts: int, window_s: float) -> None:
        rows = self.table.collect(now)
        chunks = [rows[i:i + FLOWS_PER_DATAGRAM] for i in range(0, len(rows), FLOWS_PER_DATAGRAM)] or [[]]
        for i, chunk in enumerate(chunks):
            ok = self._send({"v": 1, "ts": now, "window_s": window_s if i == 0 else 0.0,
                             "pkts": pkts if i == 0 else 0, "flows": chunk})
            if not ok:
                break
            self.sent_rows += len(chunk)
        else:
            if not self.receiver_up:
                log.info("ML worker connected on %s:%d", *self.addr)
            # Connected UDP only reports ECONNREFUSED on the *next* send, so the
            # first send after a restart always "succeeds"; that is fine.
            self.receiver_up = True

    def run(self) -> None:
        last_tick = time.monotonic()
        pkts = 0
        while not self._stop_evt.is_set():
            mono = time.monotonic()
            if mono < self._paused_until:
                # Receiver missing: leave the queue alone so it fills up and the
                # telemetry worker stops parsing (saves CPU on the Pi).
                self._stop_evt.wait(min(self._paused_until - mono, 0.5))
                if time.monotonic() >= self._paused_until:
                    self.table.flush()
                    self._drain_stale()
                    last_tick, pkts = time.monotonic(), 0
                    self.tick(time.time(), 0, 0.0)          # probe the receiver
                continue
            try:
                rec = self.q.get(timeout=0.1)
                self.table.add(rec)
                pkts += 1
            except queue.Empty:
                pass
            except (KeyError, TypeError):
                pass                                       # malformed record: ignore
            mono = time.monotonic()
            if mono - last_tick >= self.tick_s:
                self.tick(time.time(), pkts, round(mono - last_tick, 3))
                last_tick, pkts = mono, 0

    def _drain_stale(self) -> None:
        cutoff = time.time() - STALE_S
        while True:
            try:
                rec = self.q.get_nowait()
            except queue.Empty:
                return
            if rec.get("ts", 0) >= cutoff:
                self.table.add(rec)

    def stop(self, timeout: float = 2.0) -> None:
        self._stop_evt.set()
        if self.is_alive():
            self.join(timeout)
        try:
            self._sock.close()
        except OSError:
            pass


# =========================================================================== #
# Self-tests
# =========================================================================== #
def _rec(ts, src, dst, sport, dport, length=100, ttl=64, proto=17, direction="in"):
    return {"ts": ts, "src": src, "dst": dst, "proto": proto, "length": length,
            "sport": sport, "dport": dport, "tcp_flags": None, "entropy": 0.0,
            "ttl": ttl, "direction": direction}


def _selftest() -> int:
    import unittest

    class TestFlows(unittest.TestCase):
        def test_two_directions_one_flow_and_unsw_columns(self):
            t = FlowTable()
            t.add(_rec(10.0, "10.8.0.2", "1.1.1.1", 5000, 53, length=60, ttl=128))
            t.add(_rec(10.5, "1.1.1.1", "10.8.0.2", 53, 5000, length=120, ttl=57, direction="out"))
            t.add(_rec(11.0, "10.8.0.2", "1.1.1.1", 5000, 53, length=80, ttl=128))
            self.assertEqual(len(t), 1)
            self.assertEqual(t.collect(11.5), [])            # not idle yet
            (row,) = t.collect(13.0)
            self.assertEqual(len(t), 0)
            self.assertTrue(row["final"])
            self.assertEqual((row["src"], row["dst"], row["sport"], row["dport"]),
                             ("10.8.0.2", "1.1.1.1", 5000, 53))
            self.assertEqual((row["spkts"], row["dpkts"], row["sbytes"], row["dbytes"]), (2, 1, 140, 120))
            self.assertEqual((row["sttl"], row["dttl"]), (128, 57))
            self.assertEqual(row["dur"], 1.0)
            self.assertEqual(row["rate"], 2.0)               # (3 - 1) / 1 s
            self.assertEqual(row["sload"], 8 * 140 * 1 / 2 / 1.0)
            self.assertEqual(row["dload"], 0.0)              # one packet: no rate
            self.assertEqual((row["smean"], row["dmean"]), (70, 120))
            self.assertTrue(set(FEATURE_COLUMNS) <= set(row))

        def test_single_packet_flow_is_all_zero_rates(self):
            t = FlowTable()
            t.add(_rec(1.0, "10.8.0.2", "10.8.0.1", 40000, 22, proto=6))
            (row,) = t.collect(5.0)
            self.assertEqual((row["dur"], row["rate"], row["sload"], row["dttl"], row["dpkts"]),
                             (0.0, 0.0, 0.0, 0, 0))

        def test_long_flow_sends_snapshots_and_keeps_counting(self):
            t = FlowTable(idle_s=2, active_s=5)
            for i in range(60):
                t.add(_rec(100 + i * 0.1, "10.8.0.2", "10.8.0.1", 1, 2))
            self.assertEqual(t.collect(103.0), [])
            (snap,) = t.collect(105.95)
            self.assertFalse(snap["final"])
            self.assertEqual(snap["spkts"], 60)
            self.assertEqual(len(t), 1)
            t.add(_rec(106.0, "10.8.0.2", "10.8.0.1", 1, 2))
            self.assertEqual(t.collect(107.0), [])           # snapshot timer restarted

        def test_scan_one_flow_per_port_and_table_is_capped(self):
            t = FlowTable(max_flows=100)
            for p in range(1, 301):
                t.add(_rec(1.0 + p / 1000, "10.8.0.2", "10.8.0.1", 40000, p, proto=6))
            self.assertEqual(len(t), 300)
            rows = t.collect(1.5)                            # nothing idle, but over the cap
            self.assertLessEqual(len(t), 100)
            self.assertEqual(len(rows) + len(t), 300)
            self.assertEqual(rows[0]["dport"], 1)            # oldest go first

        def test_exporter_sends_batches_to_receiver(self):
            rx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            rx.bind(("127.0.0.1", 0))
            rx.settimeout(2)
            q: queue.Queue = queue.Queue()
            ex = FlowExporter(q, port=rx.getsockname()[1], table=FlowTable(idle_s=0.0))
            for p in range(250):
                ex.table.add(_rec(1.0, "10.8.0.2", "10.8.0.1", 40000, p, proto=6))
            ex.tick(10.0, pkts=250, window_s=1.0)
            got = [json.loads(rx.recv(65535)) for _ in range(3)]
            self.assertEqual(sum(len(g["flows"]) for g in got), 250)
            self.assertEqual(sum(g["pkts"] for g in got), 250)
            self.assertEqual(got[0]["window_s"], 1.0)
            self.assertTrue(ex.receiver_up)
            self.assertEqual(ex.sent_rows, 250)
            ex.stop(); rx.close()

        def test_exporter_never_blocks_without_receiver(self):
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
            s.close()                                        # nobody listens on this port now
            ex = FlowExporter(queue.Queue(), port=port)
            t0 = time.perf_counter()
            for _ in range(5):
                ex.tick(1.0, 0, 1.0)
            self.assertLess(time.perf_counter() - t0, 0.5)
            ex.stop()

        def test_thread_drains_queue_end_to_end(self):
            rx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            rx.bind(("127.0.0.1", 0))
            rx.settimeout(3)
            q: queue.Queue = queue.Queue()
            ex = FlowExporter(q, port=rx.getsockname()[1], table=FlowTable(idle_s=0.2), tick_s=0.3)
            ex.start()
            now = time.time()
            for i in range(5):
                q.put(_rec(now, "10.8.0.2", "10.8.0.1", 1234, 80 + i, proto=6))
            rows, deadline = [], time.time() + 3
            while len(rows) < 5 and time.time() < deadline:
                rows += json.loads(rx.recv(65535))["flows"]
            ex.stop(); rx.close()
            self.assertEqual(sorted(r["dport"] for r in rows), [80, 81, 82, 83, 84])

    suite = unittest.defaultTestLoader.loadTestsFromTestCase(TestFlows)
    return 0 if unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful() else 1


if __name__ == "__main__":
    raise SystemExit(_selftest())
