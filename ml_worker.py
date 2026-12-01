#!/usr/bin/env python3
"""
Runs Manya's model on live VPN traffic.

    vpn_server.py ──(flow features, UDP 127.0.0.1:5599, once a second)──▶ ml_worker.py
                                                                            │ model.predict
                                                                            ▼
                                                     runtime/alerts.jsonl ──▶ dashboard

The VPN server builds the flow rows (ml_flows.py, standard library only). This
process loads the model and needs scikit-learn, pandas and joblib, so it runs in a
venv whose scikit-learn version matches the one the model was saved with. It does
not need root and it never touches the VPN: if it stops, the VPN keeps running and
the dashboard simply gets no new alerts.

Inputs (from ml/, Manya's outputs):
    ml/anomaly_model.pkl        the model chosen by ml/compare_models.py
    ml/feature_columns.json     the columns the model expects, in order
    model_comparison_results.csv  optional: copied into metrics.json for the dashboard

Output: one line per second with traffic in runtime/alerts.jsonl (AGENTS.md §5):
    {"ts": 1796063263.7, "label": 1, "score": 0.97, "window_s": 1.0, "pps": 4210.0,
     "flows": 812, "anomalous": 790, "top": [{"src": ..., "dst": ..., "proto": 17,
     "dport": 4444, "score": 0.99}, ...]}
label is 1 when at least one flow in that second was classified as anomalous;
score is the highest anomaly probability of the second.

Blocking is deliberately not automatic: the model was trained on a dataset, not on
this network, so an alert is shown, not acted on.

Run:    .venv/bin/python ml_worker.py           (on the Pi, from ~/vpn)
Tests:  .venv/bin/python ml_worker.py --selftest
"""
from __future__ import annotations

import argparse
import csv
import json
import logging
import os
import socket
import sys
import time
import warnings
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
DEFAULT_PORT = 5599
MAX_ALERTS_BYTES = 10 * 1024 * 1024      # rotate alerts.jsonl -> alerts.jsonl.1
TOP_N = 3

log = logging.getLogger("ml_worker")


class Model:
    """Wraps the saved model. Supervised models give predict_proba; IsolationForest doesn't."""

    def __init__(self, model_path: Path, columns_path: Path, threshold: float = 0.5):
        import joblib
        import sklearn

        self.columns: list[str] = json.loads(columns_path.read_text(encoding="utf-8"))
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            self.model = joblib.load(model_path)
        self.version_warnings = [str(w.message) for w in caught
                                 if "version" in str(w.message).lower()]
        for msg in self.version_warnings:
            log.warning("Model was saved with a different library version: %s", msg)
        self.sklearn_version = sklearn.__version__
        self.name = type(self.model).__name__
        self.threshold = threshold
        classes = list(getattr(self.model, "classes_", []))
        self._pos = classes.index(1) if 1 in classes else None

    def score(self, rows: list[dict]) -> tuple[list[int], list[float]]:
        import pandas as pd

        X = pd.DataFrame(rows).reindex(columns=self.columns).fillna(0).astype(float)
        if hasattr(self.model, "predict_proba") and self._pos is not None:
            p = self.model.predict_proba(X)[:, self._pos]
            return [int(v >= self.threshold) for v in p], [float(v) for v in p]
        raw = self.model.predict(X)
        if self.name == "IsolationForest":              # -1 = outlier
            labels = [1 if v == -1 else 0 for v in raw]
            s = -self.model.decision_function(X)           # higher = more anomalous
            return labels, [float(v) for v in s]
        labels = [int(v) for v in raw]
        return labels, [float(v) for v in labels]


def summarise(batch_ts: float, window_s: float, pkts: int, rows: list[dict],
              labels: list[int], scores: list[float]) -> dict:
    flagged = sorted((i for i, lab in enumerate(labels) if lab == 1), key=lambda i: -scores[i])
    return {
        "ts": round(batch_ts, 3),
        "label": 1 if flagged else 0,
        "score": round(max(scores), 4) if scores else 0.0,
        "window_s": round(window_s, 3),
        "pps": round(pkts / window_s, 1) if window_s > 0 else 0.0,
        "flows": len(rows),
        "anomalous": len(flagged),
        "top": [{"src": rows[i].get("src"), "dst": rows[i].get("dst"), "proto": rows[i].get("proto"),
                 "dport": rows[i].get("dport"), "score": round(scores[i], 4)} for i in flagged[:TOP_N]],
    }


class AlertWriter:
    def __init__(self, path: Path, max_bytes: int = MAX_ALERTS_BYTES):
        self.path, self.max_bytes = path, max_bytes
        path.parent.mkdir(parents=True, exist_ok=True)

    def write(self, rec: dict) -> None:
        try:
            if self.path.stat().st_size > self.max_bytes:
                os.replace(self.path, self.path.with_name(self.path.name + ".1"))
        except FileNotFoundError:
            pass
        with open(self.path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec, separators=(",", ":")) + "\n")


def write_metrics(comparison_csv: Path, out: Path, model: Model) -> bool:
    """
    metrics.json for the dashboard, from Manya's model_comparison_results.csv: the
    row of the model that is actually deployed (the best F1 is what compare_models
    saves). Nothing is written if the CSV is missing; no numbers are made up.
    """
    if not comparison_csv.exists():
        return False
    with open(comparison_csv, newline="", encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))
    if not rows:
        return False
    alias = {"RandomForestClassifier": "RandomForest", "SVC": "SVM", "GaussianNB": "NaiveBayes",
             "KNeighborsClassifier": "KNN", "IsolationForest": "IsolationForest"}
    want = alias.get(model.name, model.name)
    row = next((r for r in rows if r.get("model") == want), None)
    if row is None:
        log.warning("%s is not in %s; metrics.json not written", want, comparison_csv.name)
        return False
    metrics = {k: float(row[k]) for k in ("accuracy", "precision", "recall", "f1") if row.get(k)}
    metrics.update(model=want, dataset="UNSW-NB15 testing set", source=comparison_csv.name,
                   inference_ms=float(row["inference_ms"]) if row.get("inference_ms") else None)
    tmp = out.with_suffix(".tmp")
    tmp.write_text(json.dumps(metrics, indent=2), encoding="utf-8")
    os.replace(tmp, out)
    return True


def serve(model: Model, sock: socket.socket, writer: AlertWriter, stop_after: float | None = None) -> None:
    """Receive flow batches and write one alerts line per server tick with traffic."""
    pending: dict | None = None            # the tick being assembled (several datagrams)
    deadline = time.monotonic() + stop_after if stop_after else None
    sock.settimeout(0.5)

    def flush():
        nonlocal pending
        if pending and (pending["rows"] or pending["pkts"]):
            labels, scores = model.score(pending["rows"]) if pending["rows"] else ([], [])
            writer.write(summarise(pending["ts"], pending["window_s"], pending["pkts"],
                                   pending["rows"], labels, scores))
        pending = None

    while deadline is None or time.monotonic() < deadline:
        try:
            data = sock.recv(65535)
        except socket.timeout:
            flush()
            continue
        except OSError:
            continue                        # Windows: ICMP port-unreachable surfaces here
        try:
            msg = json.loads(data)
        except ValueError:
            continue
        if msg.get("v") != 1:
            continue
        if msg.get("window_s"):            # first datagram of a new tick
            flush()
            pending = {"ts": msg["ts"], "window_s": msg["window_s"], "pkts": msg.get("pkts", 0), "rows": []}
        elif pending is None:
            pending = {"ts": msg["ts"], "window_s": 0.0, "pkts": 0, "rows": []}
        pending["rows"].extend(msg.get("flows", []))
    flush()


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Classify VPN flows with the trained model")
    p.add_argument("--model", type=Path, default=SCRIPT_DIR / "ml" / "anomaly_model.pkl")
    p.add_argument("--features", type=Path, default=SCRIPT_DIR / "ml" / "feature_columns.json")
    p.add_argument("--port", type=int, default=DEFAULT_PORT)
    p.add_argument("--alerts", type=Path, default=SCRIPT_DIR / "runtime" / "alerts.jsonl")
    p.add_argument("--comparison", type=Path, default=SCRIPT_DIR / "model_comparison_results.csv")
    p.add_argument("--metrics-out", type=Path, default=SCRIPT_DIR / "metrics.json")
    p.add_argument("--threshold", type=float, default=0.5, help="anomaly probability that counts as label 1")
    p.add_argument("--selftest", action="store_true")
    args = p.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)-7s %(message)s")

    if args.selftest:
        return _selftest()
    for path in (args.model, args.features):
        if not path.exists():
            log.error("Missing %s. It comes from Manya's training run (python -m ml.compare_models).", path)
            return 1
    try:
        model = Model(args.model, args.features, args.threshold)
    except ImportError as exc:
        log.error("%s. Run this with the ML venv: .venv/bin/python ml_worker.py", exc)
        return 1
    log.info("Model %s loaded (scikit-learn %s), %d features: %s", model.name, model.sklearn_version,
             len(model.columns), " ".join(model.columns))
    if write_metrics(args.comparison, args.metrics_out, model):
        log.info("Dashboard metrics written to %s", args.metrics_out)

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
    sock.bind(("127.0.0.1", args.port))
    log.info("Listening for flows on udp://127.0.0.1:%d, alerts -> %s", args.port, args.alerts)
    try:
        serve(model, sock, AlertWriter(args.alerts))
    except KeyboardInterrupt:
        pass
    finally:
        sock.close()
    return 0


# =========================================================================== #
# Self-tests (need scikit-learn; they train a throwaway model in a temp folder)
# =========================================================================== #
def _selftest() -> int:
    import queue
    import tempfile
    import threading
    import unittest

    import joblib
    from sklearn.ensemble import IsolationForest, RandomForestClassifier

    sys.path.insert(0, str(SCRIPT_DIR))
    import ml_flows

    cols = ml_flows.FEATURE_COLUMNS

    def row(big: bool) -> dict:
        r = dict.fromkeys(cols, 0.0)
        r.update(spkts=1, sbytes=1000 if big else 60, smean=1000 if big else 60, sttl=254 if big else 64)
        return r

    class TestWorker(unittest.TestCase):
        def setUp(self):
            self.td = tempfile.TemporaryDirectory()
            self.dir = Path(self.td.name)
            (self.dir / "cols.json").write_text(json.dumps(cols))
            import pandas as pd
            X = pd.DataFrame([row(False)] * 20 + [row(True)] * 20)[cols]
            y = [0] * 20 + [1] * 20
            joblib.dump(RandomForestClassifier(n_estimators=5, random_state=0).fit(X, y), self.dir / "rf.pkl")
            joblib.dump(IsolationForest(random_state=0).fit(X), self.dir / "iso.pkl")

        def tearDown(self):
            self.td.cleanup()

        def test_supervised_scores_and_summary(self):
            m = Model(self.dir / "rf.pkl", self.dir / "cols.json")
            rows = [dict(row(False), src="10.8.0.2", dst="1.1.1.1", proto=17, dport=53),
                    dict(row(True), src="10.8.0.2", dst="10.8.0.1", proto=17, dport=4444)]
            labels, scores = m.score(rows)
            self.assertEqual(labels, [0, 1])
            s = summarise(100.0, 1.0, 50, rows, labels, scores)
            self.assertEqual((s["label"], s["flows"], s["anomalous"], s["pps"]), (1, 2, 1, 50.0))
            self.assertEqual(s["top"][0]["dport"], 4444)

        def test_missing_columns_are_zero_and_extra_keys_ignored(self):
            m = Model(self.dir / "rf.pkl", self.dir / "cols.json")
            labels, _ = m.score([{"sbytes": 60, "spkts": 1, "sttl": 64, "final": True, "src": "x"}])
            self.assertEqual(labels, [0])

        def test_isolation_forest_has_no_proba(self):
            m = Model(self.dir / "iso.pkl", self.dir / "cols.json")
            labels, scores = m.score([row(False), row(True)])
            self.assertEqual(len(labels), 2)
            self.assertTrue(all(lab in (0, 1) for lab in labels))

        def test_metrics_only_from_real_csv(self):
            m = Model(self.dir / "rf.pkl", self.dir / "cols.json")
            out = self.dir / "metrics.json"
            self.assertFalse(write_metrics(self.dir / "none.csv", out, m))
            self.assertFalse(out.exists())
            (self.dir / "cmp.csv").write_text("model,accuracy,precision,recall,f1,train_s,inference_ms\n"
                                              "KNN,0.8,0.8,0.9,0.85,1,0.04\nRandomForest,0.87,0.83,0.97,0.89,25,0.01\n")
            self.assertTrue(write_metrics(self.dir / "cmp.csv", out, m))
            got = json.loads(out.read_text())
            self.assertEqual((got["model"], got["f1"]), ("RandomForest", 0.89))

        def test_alerts_rotate(self):
            w = AlertWriter(self.dir / "a.jsonl", max_bytes=100)
            for i in range(10):
                w.write({"ts": i, "label": 0, "score": 0.1})
            self.assertTrue((self.dir / "a.jsonl.1").exists())

        def test_end_to_end_server_exporter_to_alerts(self):
            m = Model(self.dir / "rf.pkl", self.dir / "cols.json")
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.bind(("127.0.0.1", 0))
            alerts = self.dir / "alerts.jsonl"
            t = threading.Thread(target=serve, args=(m, sock, AlertWriter(alerts)), kwargs={"stop_after": 4})
            t.start()
            q: queue.Queue = queue.Queue()
            ex = ml_flows.FlowExporter(q, port=sock.getsockname()[1],
                                       table=ml_flows.FlowTable(idle_s=0.3), tick_s=0.5)
            ex.start()
            now = time.time()
            base = {"proto": 17, "tcp_flags": None, "entropy": 0.0, "direction": "in", "src": "10.8.0.2"}
            q.put(dict(base, ts=now, dst="1.1.1.1", sport=5000, dport=53, length=60, ttl=64))
            for p in range(150):                              # flood-like: big packets, odd TTL
                q.put(dict(base, ts=now, dst="10.8.0.1", sport=40000, dport=1000 + p, length=1000, ttl=254))
            t.join(); ex.stop(); sock.close()
            lines = [json.loads(x) for x in alerts.read_text().splitlines()]
            self.assertTrue(lines)
            self.assertEqual(sum(x["flows"] for x in lines), 151)
            self.assertEqual(sum(x["anomalous"] for x in lines), 150)
            self.assertEqual(max(x["label"] for x in lines), 1)

    suite = unittest.defaultTestLoader.loadTestsFromTestCase(TestWorker)
    return 0 if unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful() else 1


if __name__ == "__main__":
    raise SystemExit(main())
