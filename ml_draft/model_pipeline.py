"""
model_pipeline.py - Training, evaluation and real-time inference for the anomaly detector.

Pipeline position
-----------------

    telemetry records --processflow()--> feature DataFrame --AnomalyDetector.detect()--> verdicts / alerts

What this module provides
-------------------------

  * `load_or_train()`: loads `model.pkl` if it exists; otherwise synthesises a labelled
    dataset, trains a baseline RandomForestClassifier, evaluates it, writes the paper
    deliverables (`confusion_matrix.png`, `metrics.json`, console report) and saves
    `model.pkl`.
  * `AnomalyDetector`: the inference hook the VPN server's background thread calls with
    each DataFrame from `processflow()`. It returns per-window predictions and attack
    probabilities and flags windows whose probability exceeds a high-risk threshold
    (default 0.85).
  * `evaluate_and_export_metrics()`: a standalone evaluation function usable on any
    (y_true, y_pred) pair, e.g. when the model is later evaluated on CIC-IDS2017 data.

Labels: 0 = Normal, 1 = Attack/Anomaly (interface contract, AGENTS.md section 4).

Synthetic training data
-----------------------

The baseline is trained on synthetic traffic, but the synthetic data is generated at the
*packet* level, as telemetry records in the same format vpn_server.py emits, and then
run through the real `processflow()`. The model therefore learns from exactly the
feature code that runs in production rather than from hand-drawn feature distributions.

Scenarios (each a "session" of 3-7 one-second windows):
  Normal : web browsing (bursty TCP + DNS), video streaming (large encrypted bursts),
           bulk transfer (sustained high rate), real-time UDP (VoIP / gaming, constant
           rate), idle (keepalives, NTP, pings).
  Attack : SYN flood, UDP flood, ICMP flood, port scan (SYN / FIN / XMAS / NULL), and
           low-rate floods. Attack traffic is always overlaid on background user traffic,
           because on a real VPN the user keeps browsing while the attack runs.

Some normal scenarios are deliberately hard negatives (bulk transfer has flood-like rates;
VoIP is constant-rate UDP like a flood), and low-rate attacks are hard positives, so the
model has to combine features rather than threshold the packet rate.

The train/test split is by session (GroupShuffleSplit). Windows from one session are
strongly correlated, so a random per-window split would leak near-duplicates into the
test set and overstate accuracy.

Important for the report: scores on synthetic data show the pipeline works end to end;
they are not evidence of real-world detection performance. Evaluate on a public dataset
or captured tunnel traffic before quoting numbers as results.

Model file and version pinning
------------------------------

`model.pkl` is a joblib pickle of a dict ("bundle"):
    {"model": RandomForestClassifier, "feature_columns": [...], "versions": {...},
     "trained_at": ISO-8601 str, "training": {...}}
scikit-learn pickles are only guaranteed to load under the same scikit-learn (and numpy)
versions that wrote them, so the versions are recorded and checked on load, and both
machines install from `requirements-ml.txt`. Loading a pickle can execute arbitrary code:
only load a model.pkl you produced yourself.

RandomForest is insensitive to feature scale, so no scaler is used. If the model is ever
swapped for a scale-sensitive one (SVM, logistic regression, MLP), put a StandardScaler
in a sklearn Pipeline and save the Pipeline as "model", so the scaler fitted on the
training set travels with it.

Usage
-----

    python model_pipeline.py              # load model.pkl, or train + export if missing
    python model_pipeline.py --retrain    # force retraining
    python model_pipeline.py --selftest   # unit tests (uses a temp dir, leaves model.pkl alone)
"""

from __future__ import annotations

import datetime as _dt
import json
import math
import os
import sys
import threading
import time
import warnings
from pathlib import Path
from typing import Any, Callable, Optional

import joblib
import numpy as np
import pandas as pd
import sklearn
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix, roc_auc_score
from sklearn.model_selection import GroupShuffleSplit

from feature_extractor import FEATURE_COLUMNS, processflow

__all__ = [
    "DEFAULT_THRESHOLD",
    "AnomalyDetector",
    "evaluate_and_export_metrics",
    "load_model",
    "load_or_train",
    "save_model",
    "synthesize_dataset",
    "train_and_export",
]

HERE = Path(__file__).resolve().parent
DEFAULT_MODEL_PATH = HERE / "model.pkl"
DEFAULT_THRESHOLD = 0.85
LABEL_NAMES = ["Normal", "Attack"]

# IP protocol numbers and TCP flag bits (same values as feature_extractor).
ICMP, TCP, UDP = 1, 6, 17
FIN, SYN, RST, PSH, ACK, URG = 0x01, 0x02, 0x04, 0x08, 0x10, 0x20

CLIENT_IP, REMOTE_IP = "10.8.0.2", "203.0.113.10"


# ===========================================================================
# Synthetic traffic generation (packet level, contract-format records)
# ===========================================================================

def _records(times, proto, length, dport=None, flags=None, entropy=0.0, direction="in") -> list[dict]:
    """Build telemetry records. Each field is a scalar (broadcast) or a per-packet sequence."""
    n = len(times)

    def col(v):
        if v is None or isinstance(v, (str, int, float, np.integer, np.floating)):
            return [v] * n
        return np.asarray(v, dtype=object).tolist() if not isinstance(v, list) else v

    return [
        {
            "ts": float(t), "src": CLIENT_IP, "dst": REMOTE_IP, "proto": int(p), "length": int(ln),
            "sport": 50000 if p in (TCP, UDP) else None,
            "dport": None if d is None else int(d),
            "tcp_flags": None if (f is None or p != TCP) else int(f),
            "entropy": float(e), "direction": dr,
        }
        for t, p, ln, d, f, e, dr in zip(
            np.asarray(times, dtype=float).tolist(), col(proto), col(length), col(dport),
            col(flags), col(entropy), col(direction))
    ]


def _log_uniform(rng: np.random.Generator, lo: float, hi: float) -> float:
    return float(math.exp(rng.uniform(math.log(lo), math.log(hi))))


def _poisson_times(rng, t0, seconds, rate) -> np.ndarray:
    n = rng.poisson(rate * seconds)
    return np.sort(rng.uniform(t0, t0 + seconds, n))


def _regular_times(rng, t0, seconds, rate, jitter_frac) -> np.ndarray:
    """Constant-rate arrivals (tight loop), with Gaussian jitter as a fraction of the period."""
    period = 1.0 / rate
    t = t0 + rng.uniform(0, period) + np.arange(int(rate * seconds)) * period
    t = t + rng.normal(0.0, jitter_frac * period, len(t))
    return np.sort(t[(t >= t0) & (t < t0 + seconds)])


def _bursty_times(rng, t0, seconds, burst_mean, intra, gap_mean) -> np.ndarray:
    """On/off arrivals: geometric-size bursts with tiny gaps, separated by exponential idle gaps."""
    end, t, parts = t0 + seconds, t0 + rng.exponential(gap_mean * 0.5), []
    while t < end:
        k = int(rng.geometric(1.0 / max(burst_mean, 1.0)))
        burst = t + np.cumsum(rng.uniform(intra[0], intra[1], k))
        parts.append(burst)
        t = burst[-1] + rng.exponential(gap_mean)
    if not parts:
        return np.empty(0)
    times = np.concatenate(parts)
    return times[times < end]


# --- Normal scenarios ------------------------------------------------------

def _gen_browsing(rng, t0, s, intensity=1.0):
    times = _bursty_times(rng, t0, s, burst_mean=rng.uniform(3, 30) * intensity,
                          intra=(0.0002, 0.005), gap_mean=rng.uniform(0.05, 0.6) / intensity)
    n = len(times)
    # 0 ACK, 1 TLS data, 2 DNS, 3 SYN, 4 SYN-ACK, 5 FIN, 6 RST
    kind = rng.choice(7, size=n, p=[0.40, 0.40, 0.08, 0.05, 0.03, 0.03, 0.01])
    flag_of = [ACK, ACK | PSH, None, SYN, SYN | ACK, FIN | ACK, RST | ACK]
    web_port = rng.choice([443, 80, 8443, 50000 + rng.integers(0, 15000)], size=n, p=[0.8, 0.1, 0.05, 0.05])
    return _records(
        times,
        proto=np.where(kind == 2, UDP, TCP),
        length=np.select([kind == 0, kind == 1, kind == 2],
                         [rng.integers(52, 67, n), rng.integers(200, 1401, n), rng.integers(60, 131, n)], 60),
        dport=np.where(kind == 2, 53, web_port),
        flags=[flag_of[k] for k in kind],
        entropy=np.select([kind == 1, kind == 2], [rng.uniform(7.6, 7.99, n), rng.uniform(3.5, 4.8, n)], 0.0),
        direction=rng.choice(["in", "out"], size=n),
    )


def _gen_streaming(rng, t0, s):
    data = _bursty_times(rng, t0, s, burst_mean=rng.uniform(100, 600),
                         intra=(0.00005, 0.0003), gap_mean=rng.uniform(0.2, 2.0))
    acks = data[::2] + rng.uniform(0.0001, 0.002, len(data[::2]))
    acks = acks[acks < t0 + s]
    return (_records(data, TCP, rng.integers(1300, 1461, len(data)), dport=50123, flags=ACK | PSH,
                     entropy=rng.uniform(7.95, 7.99, len(data)), direction="out")
            + _records(acks, TCP, 52, dport=443, flags=ACK)
            + _gen_browsing(rng, t0, s, intensity=0.3))


def _gen_bulk(rng, t0, s):
    rate = _log_uniform(rng, 200, 3000)
    data = _poisson_times(rng, t0, s, rate)
    acks = _poisson_times(rng, t0, s, rate / 2)
    return (_records(data, TCP, rng.integers(1300, 1461, len(data)), dport=50123, flags=ACK | PSH,
                     entropy=rng.uniform(7.95, 7.99, len(data)), direction="out")
            + _records(acks, TCP, 52, dport=443, flags=ACK))


def _gen_realtime(rng, t0, s):
    port = int(rng.choice([3478, 27015, 19302, 5004]))
    out = []
    for direction in ("in", "out"):
        t = _regular_times(rng, t0, s, rate=rng.uniform(30, 60), jitter_frac=rng.uniform(0.05, 0.3))
        out += _records(t, UDP, rng.integers(100, 251, len(t)), dport=port,
                        entropy=rng.uniform(7.8, 7.99, len(t)), direction=direction)
    return out + _gen_browsing(rng, t0, s, intensity=0.2)


def _gen_idle(rng, t0, s):
    times = _poisson_times(rng, t0, s, rng.uniform(0.5, 5.0))
    n = len(times)
    kind = rng.choice(3, size=n, p=[0.6, 0.2, 0.2])          # keepalive, ping, NTP
    return _records(
        times,
        proto=np.select([kind == 0, kind == 1], [TCP, ICMP], UDP),
        length=np.select([kind == 0, kind == 1], [52, 84], 76),
        dport=[None if k == 1 else (443 if k == 0 else 123) for k in kind],
        flags=ACK,
        entropy=np.where(kind == 2, rng.uniform(4.0, 5.5, n), 0.0),
        direction=rng.choice(["in", "out"], size=n),
    )


# --- Attack scenarios ------------------------------------------------------

def _flood_times(rng, t0, s, rate):
    if rng.random() < 0.5:
        return _regular_times(rng, t0, s, rate, jitter_frac=rng.uniform(0.0, 0.5))
    return _poisson_times(rng, t0, s, rate)


def _gen_syn_flood(rng, t0, s, rate=None):
    rate = rate or _log_uniform(rng, 80, 6000)
    t = _flood_times(rng, t0, s, rate)
    dport = rng.integers(1, 65536, len(t)) if rng.random() < 0.5 else int(rng.choice([80, 443, 22]))
    return _records(t, TCP, int(rng.choice([40, 44, 60])), dport=dport, flags=SYN)


def _gen_udp_flood(rng, t0, s, rate=None):
    rate = rate or _log_uniform(rng, 80, 6000)
    t = _flood_times(rng, t0, s, rate)
    n = len(t)
    length = (int(rng.choice([64, 512, 1024, 1400])) if rng.random() < 0.6
              else rng.integers(64, 1401, n))
    mode = rng.integers(3)
    if mode == 0:
        entropy = 0.0                                       # zero-filled payload
    elif mode == 1:
        entropy = rng.uniform(7.8, 8.0, n)                  # random bytes
    else:
        entropy = rng.uniform(1.0, 3.0, n)                  # short repeated pattern
    dport = rng.integers(1, 65536, n) if rng.random() < 0.5 else int(rng.choice([53, 123, 1900, 80]))
    return _records(t, UDP, length, dport=dport, entropy=entropy)


def _gen_icmp_flood(rng, t0, s, rate=None):
    rate = rate or _log_uniform(rng, 80, 5000)
    t = _flood_times(rng, t0, s, rate)
    return _records(t, ICMP, int(rng.choice([84, 1028, 1500])), entropy=float(rng.choice([0.0, 0.0, 1.5])))


def _gen_port_scan(rng, t0, s):
    rate = _log_uniform(rng, 20, 1500)
    t = _flood_times(rng, t0, s, rate)
    n = len(t)
    start = int(rng.integers(1, 30000))
    ports = (np.arange(start, start + n) % 65535 + 1) if rng.random() < 0.5 else rng.integers(1, 65536, n)
    probe_flags = int(rng.choice([SYN, SYN, FIN, FIN | PSH | URG, 0]))   # SYN, FIN, XMAS, NULL scans
    probes = _records(t, TCP, 44, dport=ports, flags=probe_flags)
    # Closed ports answer RST|ACK back to the scanner's source port.
    answered = rng.random(n) < 0.85
    rt = t[answered] + rng.uniform(0.0001, 0.005, int(answered.sum()))
    rt = rt[rt < t0 + s]
    return probes + _records(rt, TCP, 40, dport=int(rng.integers(40000, 60000)), flags=RST | ACK, direction="out")


def _gen_low_rate(rng, t0, s):
    rate = rng.uniform(15, 120)
    gen = _gen_syn_flood if rng.random() < 0.6 else _gen_udp_flood
    return gen(rng, t0, s, rate=rate)


def _gen_background(rng, t0, s):
    """User traffic that keeps running underneath an attack."""
    r = rng.random()
    if r < 0.55:
        return _gen_browsing(rng, t0, s, intensity=rng.uniform(0.3, 1.5))
    if r < 0.75:
        return _gen_idle(rng, t0, s)
    if r < 0.90:
        return _gen_streaming(rng, t0, s)
    return _gen_realtime(rng, t0, s)


# name -> (label, generator, sampling weight within its class)
SCENARIOS: dict[str, tuple[int, Callable, float]] = {
    "browsing":   (0, _gen_browsing,   0.35),
    "streaming":  (0, _gen_streaming,  0.15),
    "bulk":       (0, _gen_bulk,       0.15),
    "realtime":   (0, _gen_realtime,   0.15),
    "idle":       (0, _gen_idle,       0.20),
    "syn_flood":  (1, _gen_syn_flood,  0.22),
    "udp_flood":  (1, _gen_udp_flood,  0.22),
    "icmp_flood": (1, _gen_icmp_flood, 0.16),
    "port_scan":  (1, _gen_port_scan,  0.22),
    "low_rate":   (1, _gen_low_rate,   0.18),
}


def synthesize_dataset(n_sessions: int = 500, seed: int = 42, attack_fraction: float = 0.5,
                       window_size: float = 1.0) -> tuple[pd.DataFrame, pd.Series, pd.DataFrame]:
    """Generate labelled feature windows by running synthetic telemetry through processflow().

    Returns:
        X:    DataFrame with FEATURE_COLUMNS, one row per window.
        y:    Series of labels (0 Normal, 1 Attack), aligned with X.
        meta: DataFrame with "session" (int, for grouped splitting) and "scenario" (str).
    """
    rng = np.random.default_rng(seed)
    names = {lbl: [k for k, v in SCENARIOS.items() if v[0] == lbl] for lbl in (0, 1)}
    weights = {lbl: np.array([SCENARIOS[k][2] for k in names[lbl]]) for lbl in (0, 1)}

    frames, labels, metas = [], [], []
    for sid in range(n_sessions):
        label = int(rng.random() < attack_fraction)
        scenario = str(rng.choice(names[label], p=weights[label] / weights[label].sum()))
        seconds = int(rng.integers(3, 8))
        t0 = 1_700_000_000.0 + sid * 100.0               # sessions never overlap; window-aligned
        records = SCENARIOS[scenario][1](rng, t0, seconds)
        if label == 1:
            records += _gen_background(rng, t0, seconds)
        feats = processflow(records, window_size=window_size)
        if feats.empty:
            continue
        frames.append(feats)
        labels.append(np.full(len(feats), label))
        metas.append(pd.DataFrame({"session": sid, "scenario": scenario}, index=range(len(feats))))

    X = pd.concat(frames, ignore_index=True)[FEATURE_COLUMNS]
    y = pd.Series(np.concatenate(labels), name="label")
    meta = pd.concat(metas, ignore_index=True)
    return X, y, meta


# ===========================================================================
# Evaluation and paper deliverables
# ===========================================================================

def _write_json_atomic(path: Path, obj: Any) -> None:
    """Write JSON via a temp file + rename, so the dashboard never reads a half-written file."""
    tmp = path.with_name(path.name + ".tmp")
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(obj, fh, indent=2)
    os.replace(tmp, path)


def _plot_confusion_matrix(cm: np.ndarray, path: Path) -> None:
    """Save a 300-DPI annotated confusion-matrix heatmap (counts + row percentages)."""
    import matplotlib
    if "matplotlib.pyplot" not in sys.modules:
        matplotlib.use("Agg")                               # headless: no display needed
    import matplotlib.pyplot as plt
    import seaborn as sns

    row_totals = cm.sum(axis=1, keepdims=True)
    pct = np.divide(cm, row_totals, out=np.zeros_like(cm, dtype=float), where=row_totals > 0) * 100
    annot = np.array([[f"{cm[i, j]:,}\n({pct[i, j]:.1f}%)" for j in range(2)] for i in range(2)])
    names = [f"{n} ({i})" for i, n in enumerate(LABEL_NAMES)]

    with sns.axes_style("white"), plt.rc_context({"font.family": "DejaVu Sans", "font.size": 11}):
        fig, ax = plt.subplots(figsize=(5.0, 4.2))
        sns.heatmap(cm, annot=annot, fmt="", cmap="Blues", cbar=True, square=True,
                    linewidths=1.0, linecolor="white", xticklabels=names, yticklabels=names,
                    annot_kws={"fontsize": 12}, ax=ax)
        ax.set_xlabel("Predicted label", fontweight="bold")
        ax.set_ylabel("True label", fontweight="bold")
        fig.suptitle("Confusion Matrix: VPN Anomaly Detector", fontweight="bold")
        ax.tick_params(axis="y", rotation=0)
        fig.tight_layout()
        fig.savefig(path, dpi=300, bbox_inches="tight")
        plt.close(fig)


def evaluate_and_export_metrics(y_true, y_pred, output_dir: str | os.PathLike = ".", *,
                                y_proba=None, extra: Optional[dict] = None,
                                plot: bool = True) -> dict:
    """Evaluate binary predictions and export the paper deliverables.

    Writes to `output_dir`:
        confusion_matrix.png  300-DPI seaborn heatmap (skipped if plot=False or seaborn is missing)
        metrics.json          read by dashboard.py; schema below
    and prints the confusion matrix plus sklearn's classification report to the console.

    Args:
        y_true, y_pred: array-likes of 0/1 labels.
        y_proba: optional attack-class probabilities, used for ROC AUC.
        extra: optional JSON-serialisable dict merged into metrics.json (model info, etc.).
        plot: set False on machines without matplotlib/seaborn.

    metrics.json schema (top-level keys):
        accuracy, precision, recall, f1, false_positive_rate   floats; precision/recall/f1
                                                               are for the Attack class (1)
        roc_auc                                                float or null
        confusion_matrix: {tn, fp, fn, tp}                     ints
        support: {normal, attack}                              ints
        classification_report                                  sklearn output_dict
        generated_at                                           ISO-8601 UTC string
        + any keys from `extra`

    Returns:
        The metrics dict that was written.
    """
    y_true = np.asarray(y_true).astype(int).ravel()
    y_pred = np.asarray(y_pred).astype(int).ravel()
    if y_true.shape != y_pred.shape:
        raise ValueError(f"y_true and y_pred differ in length: {len(y_true)} vs {len(y_pred)}")
    if len(y_true) == 0:
        raise ValueError("cannot evaluate an empty prediction set")

    out_dir = Path(output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    cm = confusion_matrix(y_true, y_pred, labels=[0, 1])
    tn, fp, fn, tp = (int(v) for v in cm.ravel())
    report_kw = dict(labels=[0, 1], target_names=LABEL_NAMES, digits=4, zero_division=0)
    report_text = classification_report(y_true, y_pred, **report_kw)
    report = classification_report(y_true, y_pred, output_dict=True, **report_kw)

    roc_auc = None
    if y_proba is not None and len(np.unique(y_true)) == 2:
        roc_auc = float(roc_auc_score(y_true, np.asarray(y_proba, dtype=float).ravel()))

    metrics = {
        "accuracy": float(report["accuracy"]),
        "precision": float(report["Attack"]["precision"]),
        "recall": float(report["Attack"]["recall"]),
        "f1": float(report["Attack"]["f1-score"]),
        "false_positive_rate": fp / (fp + tn) if (fp + tn) else 0.0,
        "roc_auc": roc_auc,
        "confusion_matrix": {"tn": tn, "fp": fp, "fn": fn, "tp": tp},
        "support": {"normal": tn + fp, "attack": fn + tp},
        "classification_report": report,
        "generated_at": _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds"),
    }
    if extra:
        metrics.update(extra)

    # Console report.
    print("=" * 60)
    print("Confusion matrix (rows = true, cols = predicted)")
    print(f"                 Pred Normal   Pred Attack")
    print(f"  True Normal    TN = {tn:<8,}  FP = {fp:,}")
    print(f"  True Attack    FN = {fn:<8,}  TP = {tp:,}")
    print("-" * 60)
    print(report_text)
    print(f"False positive rate: {metrics['false_positive_rate']:.4f}"
          + (f"   ROC AUC: {roc_auc:.4f}" if roc_auc is not None else ""))
    print("=" * 60)

    if plot:
        png = out_dir / "confusion_matrix.png"
        try:
            _plot_confusion_matrix(cm, png)
            print(f"Saved {png}")
        except ImportError as exc:
            warnings.warn(f"confusion_matrix.png not written ({exc}); "
                          "install requirements-ml-train.txt for plotting", stacklevel=2)

    json_path = out_dir / "metrics.json"
    _write_json_atomic(json_path, metrics)
    print(f"Saved {json_path}")
    return metrics


# ===========================================================================
# Training, saving and loading
# ===========================================================================

def _current_versions() -> dict:
    return {
        "python": sys.version.split()[0],
        "scikit-learn": sklearn.__version__,
        "numpy": np.__version__,
        "pandas": pd.__version__,
        "joblib": joblib.__version__,
    }


def train_baseline(X: pd.DataFrame, y, seed: int = 42) -> RandomForestClassifier:
    """Fit the baseline RandomForest. Sized to stay small and fast on the Pi."""
    clf = RandomForestClassifier(
        n_estimators=150,
        max_depth=14,               # caps tree size: model.pkl stays a few MB
        min_samples_leaf=2,
        class_weight="balanced",
        n_jobs=-1,                  # use every laptop core while training...
        random_state=seed,
    )
    clf.fit(X[FEATURE_COLUMNS], y)
    clf.set_params(n_jobs=1)        # ...but predict single-threaded: batches are tiny on the Pi
    return clf


def save_model(bundle: dict, path: str | os.PathLike = DEFAULT_MODEL_PATH) -> Path:
    """joblib-dump the bundle atomically (temp file + rename)."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    joblib.dump(bundle, tmp, compress=3)
    os.replace(tmp, path)
    return path


def load_model(path: str | os.PathLike = DEFAULT_MODEL_PATH) -> dict:
    """Load a model bundle and check it matches this code and these library versions.

    Raises FileNotFoundError if missing, ValueError if the feature columns differ.
    Warns if scikit-learn / numpy versions differ from those used for training.
    """
    path = Path(path)
    if not path.is_file():
        raise FileNotFoundError(f"{path} not found; train it on the laptop with `python model_pipeline.py`")
    bundle = joblib.load(path)
    if not isinstance(bundle, dict):                         # bare estimator saved by hand
        bundle = {"model": bundle, "feature_columns": list(FEATURE_COLUMNS), "versions": {}}
    if "model" not in bundle:
        raise ValueError(f"{path} is not a model bundle (no 'model' key)")

    cols = list(bundle.get("feature_columns", FEATURE_COLUMNS))
    if cols != FEATURE_COLUMNS:
        raise ValueError(f"{path} was trained on columns {cols}, but feature_extractor produces "
                         f"{FEATURE_COLUMNS}; retrain the model")

    trained = bundle.get("versions", {})
    for lib in ("scikit-learn", "numpy"):
        want, have = trained.get(lib), _current_versions()[lib]
        if want and want != have:
            warnings.warn(f"{path} was trained with {lib} {want} but {have} is installed; "
                          f"install requirements-ml.txt to match", stacklevel=2)
    return bundle


def train_and_export(model_path: str | os.PathLike = DEFAULT_MODEL_PATH,
                     output_dir: str | os.PathLike = HERE,
                     n_sessions: int = 500, seed: int = 42, plot: bool = True) -> dict:
    """Synthesise data, train, evaluate on a held-out set of sessions, export and save."""
    t_start = time.perf_counter()
    print(f"Synthesising {n_sessions} traffic sessions...")
    X, y, meta = synthesize_dataset(n_sessions=n_sessions, seed=seed)
    print(f"  {len(X):,} windows ({int((y == 0).sum()):,} normal / {int((y == 1).sum()):,} attack) "
          f"in {time.perf_counter() - t_start:.1f} s")

    splitter = GroupShuffleSplit(n_splits=1, test_size=0.25, random_state=seed)
    train_idx, test_idx = next(splitter.split(X, y, groups=meta["session"]))
    X_train, X_test = X.iloc[train_idx], X.iloc[test_idx]
    y_train, y_test = y.iloc[train_idx], y.iloc[test_idx]
    if y_train.nunique() < 2 or y_test.nunique() < 2:
        raise RuntimeError("train/test split lacks one class; increase n_sessions")

    clf = train_baseline(X_train, y_train, seed=seed)
    y_pred = clf.predict(X_test)
    y_proba = clf.predict_proba(X_test)[:, list(clf.classes_).index(1)]

    # Per-scenario detection rate: which kinds of traffic the model gets wrong.
    test_meta = meta.iloc[test_idx].assign(correct=(y_pred == y_test.to_numpy()))
    per_scenario = {
        name: {"windows": int(len(g)), "accuracy": round(float(g["correct"].mean()), 4)}
        for name, g in test_meta.groupby("scenario")
    }
    importances = dict(sorted(
        ((c, round(float(v), 4)) for c, v in zip(FEATURE_COLUMNS, clf.feature_importances_)),
        key=lambda kv: -kv[1]))

    print("\nPer-scenario accuracy on held-out sessions:")
    for name, info in per_scenario.items():
        print(f"  {name:<11} label={SCENARIOS[name][0]}  windows={info['windows']:<5} acc={info['accuracy']:.4f}")
    print("\nFeature importances:")
    for c, v in importances.items():
        print(f"  {c:<15} {v:.4f}")
    print()

    training_info = {
        "dataset": "synthetic (model_pipeline.synthesize_dataset)",
        "seed": seed,
        "sessions": n_sessions,
        "windows_train": int(len(train_idx)),
        "windows_test": int(len(test_idx)),
        "split": "GroupShuffleSplit by session, test_size=0.25",
    }
    model_info = {
        "type": "RandomForestClassifier",
        "params": {k: v for k, v in clf.get_params().items()
                   if k in ("n_estimators", "max_depth", "min_samples_leaf", "class_weight")},
        "threshold": DEFAULT_THRESHOLD,
        "versions": _current_versions(),
    }
    evaluate_and_export_metrics(
        y_test, y_pred, output_dir, y_proba=y_proba, plot=plot,
        extra={"model": model_info, "training": training_info,
               "per_scenario": per_scenario, "feature_importances": importances,
               "feature_columns": list(FEATURE_COLUMNS)},
    )

    bundle = {
        "model": clf,
        "feature_columns": list(FEATURE_COLUMNS),
        "versions": _current_versions(),
        "trained_at": _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds"),
        "training": training_info,
    }
    saved = save_model(bundle, model_path)
    print(f"Saved {saved} ({saved.stat().st_size / 1024:.0f} KiB) "
          f"in {time.perf_counter() - t_start:.1f} s total")
    return bundle


def load_or_train(model_path: str | os.PathLike = DEFAULT_MODEL_PATH,
                  output_dir: str | os.PathLike = HERE, **train_kwargs) -> dict:
    """Load model.pkl if present, otherwise train, evaluate, export and save it."""
    if Path(model_path).is_file():
        print(f"Loading {model_path}")
        return load_model(model_path)
    print(f"{model_path} not found; training a baseline model")
    return train_and_export(model_path, output_dir, **train_kwargs)


# ===========================================================================
# Real-time inference hook
# ===========================================================================

class AnomalyDetector:
    """Classifies processflow() windows and flags high-risk anomalies.

    Intended use, in the VPN server's background inference thread:

        detector = AnomalyDetector("model.pkl")
        ...
        feats = processflow(batch)
        results = detector.detect(feats)
        for alert in detector.alerts(feats, results):
            append alert as one JSON line to runtime/alerts.jsonl

    The constructor never trains: on the Pi a missing model.pkl is an error to fix on the
    laptop, not something to silently rebuild. Use `load_or_train()` for that.

    `detect()` is meant to be called from one thread; `stats()` may be called from another.
    """

    def __init__(self, model_path: str | os.PathLike = DEFAULT_MODEL_PATH,
                 threshold: float = DEFAULT_THRESHOLD, bundle: Optional[dict] = None):
        if not (isinstance(threshold, (int, float)) and 0.0 <= threshold <= 1.0):
            raise ValueError(f"threshold must be in [0, 1], got {threshold!r}")
        self.bundle = bundle if bundle is not None else load_model(model_path)
        self.model = self.bundle["model"]
        self.threshold = float(threshold)
        classes = list(getattr(self.model, "classes_", [0, 1]))
        self._attack_idx = classes.index(1) if 1 in classes else None

        self._lock = threading.Lock()
        self._windows = 0
        self._predicted_attacks = 0
        self._high_risk = 0
        self._last_ms = 0.0

    def detect(self, features: pd.DataFrame) -> pd.DataFrame:
        """Classify each window.

        Args:
            features: DataFrame from processflow() (must contain FEATURE_COLUMNS).

        Returns:
            DataFrame with the same index and columns:
                prediction (int, 0/1, from model.predict),
                attack_probability (float, from model.predict_proba),
                high_risk (bool, attack_probability > threshold).
        """
        out_cols = ["prediction", "attack_probability", "high_risk"]
        if features is None or len(features) == 0:
            return pd.DataFrame({"prediction": pd.Series(dtype="int64"),
                                 "attack_probability": pd.Series(dtype="float64"),
                                 "high_risk": pd.Series(dtype="bool")})[out_cols]
        missing = [c for c in FEATURE_COLUMNS if c not in features.columns]
        if missing:
            raise ValueError(f"feature frame is missing columns: {missing}")

        X = (features[FEATURE_COLUMNS].astype("float64")
             .replace([np.inf, -np.inf], np.nan).fillna(0.0))

        t = time.perf_counter()
        pred = np.asarray(self.model.predict(X), dtype=np.int64)
        proba = (self.model.predict_proba(X)[:, self._attack_idx] if self._attack_idx is not None
                 else np.zeros(len(X)))
        elapsed_ms = (time.perf_counter() - t) * 1000

        result = pd.DataFrame(
            {"prediction": pred, "attack_probability": proba.astype("float64"),
             "high_risk": proba > self.threshold},
            index=features.index)[out_cols]

        with self._lock:
            self._windows += len(result)
            self._predicted_attacks += int(pred.sum())
            self._high_risk += int(result["high_risk"].sum())
            self._last_ms = elapsed_ms
        return result

    def alerts(self, features: pd.DataFrame, results: Optional[pd.DataFrame] = None) -> list[dict]:
        """JSON-serialisable alert dicts for the high-risk windows (one per alerts.jsonl line)."""
        if results is None:
            results = self.detect(features)
        now = time.time()
        alerts = []
        for idx, row in results[results["high_risk"]].iterrows():
            feats = features.loc[idx, FEATURE_COLUMNS]
            alerts.append({
                "ts": now,
                "window_start": float(idx) if isinstance(idx, (int, float, np.number)) else str(idx),
                "severity": "high",
                "attack_probability": round(float(row["attack_probability"]), 4),
                "threshold": self.threshold,
                "features": {c: round(float(v), 4) for c, v in feats.items()},
            })
        return alerts

    def stats(self) -> dict:
        """Counters for runtime/status.json."""
        with self._lock:
            return {
                "windows_analyzed": self._windows,
                "predicted_attacks": self._predicted_attacks,
                "high_risk_alerts": self._high_risk,
                "last_inference_ms": round(self._last_ms, 3),
                "threshold": self.threshold,
            }


# ===========================================================================
# CLI + self-tests
# ===========================================================================

def _demo(detector: AnomalyDetector) -> None:
    """Run fresh synthetic traffic (unseen seed) through the full inference path."""
    rng = np.random.default_rng(2026)
    t0 = 1_800_000_000.0
    records = (_gen_browsing(rng, t0, 4)
               + _gen_syn_flood(rng, t0 + 4, 3, rate=3000) + _gen_browsing(rng, t0 + 4, 3)
               + _gen_bulk(rng, t0 + 7, 3)
               + _gen_port_scan(rng, t0 + 10, 3))
    feats = processflow(records)
    results = detector.detect(feats)
    truth = ["browsing"] * 4 + ["SYN flood"] * 3 + ["bulk transfer"] * 3 + ["port scan"] * 3
    shown = feats[["pps", "syn_ratio", "iat_std", "uniq_dst_ports"]].join(results)
    shown.index = [f"+{int(i - t0)}s {truth[int(i - t0)]}" for i in shown.index]
    print("\nLive demo on unseen traffic:")
    with pd.option_context("display.width", 200, "display.max_columns", None, "display.precision", 3):
        print(shown)
    print(f"High-risk alerts: {len(detector.alerts(feats, results))}   stats: {detector.stats()}")


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--model", default=str(DEFAULT_MODEL_PATH), help="model bundle path")
    parser.add_argument("--output-dir", default=str(HERE), help="where to write metrics.json / png")
    parser.add_argument("--retrain", action="store_true", help="train even if model.pkl exists")
    parser.add_argument("--sessions", type=int, default=500, help="synthetic sessions to generate")
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--selftest", action="store_true", help="run unit tests and exit")
    args, rest = parser.parse_known_args()

    if not args.selftest:
        if args.retrain:
            bundle = train_and_export(args.model, args.output_dir, n_sessions=args.sessions, seed=args.seed)
        else:
            bundle = load_or_train(args.model, args.output_dir, n_sessions=args.sessions, seed=args.seed)
        _demo(AnomalyDetector(bundle=bundle))
        sys.exit(0)

    import contextlib
    import io
    import tempfile
    import unittest

    def quiet(fn, *a, **kw):
        """Call fn with stdout suppressed (training prints a lot)."""
        with contextlib.redirect_stdout(io.StringIO()):
            return fn(*a, **kw)

    class PipelineTests(unittest.TestCase):
        @classmethod
        def setUpClass(cls):
            cls.tmp = tempfile.TemporaryDirectory()
            cls.dir = Path(cls.tmp.name)
            cls.model_path = cls.dir / "model.pkl"
            cls.bundle = quiet(train_and_export, cls.model_path, cls.dir, n_sessions=80, seed=1)

        @classmethod
        def tearDownClass(cls):
            cls.tmp.cleanup()

        # --- dataset ---------------------------------------------------------
        def test_synthetic_dataset_shape(self):
            X, y, meta = synthesize_dataset(n_sessions=40, seed=3)
            self.assertEqual(list(X.columns), FEATURE_COLUMNS)
            self.assertEqual(len(X), len(y))
            self.assertEqual(len(X), len(meta))
            self.assertEqual(set(y.unique()), {0, 1})
            self.assertTrue(np.isfinite(X.to_numpy()).all())
            self.assertTrue(set(meta["scenario"]) <= set(SCENARIOS))

        def test_dataset_is_deterministic(self):
            a = synthesize_dataset(n_sessions=10, seed=5)[0]
            b = synthesize_dataset(n_sessions=10, seed=5)[0]
            pd.testing.assert_frame_equal(a, b)

        # --- training / persistence -----------------------------------------
        def test_artifacts_written(self):
            self.assertTrue(self.model_path.is_file())
            self.assertTrue((self.dir / "confusion_matrix.png").is_file())
            metrics = json.loads((self.dir / "metrics.json").read_text())
            for key in ("accuracy", "precision", "recall", "f1", "confusion_matrix", "per_scenario",
                        "feature_importances", "model"):
                self.assertIn(key, metrics)
            self.assertGreater(metrics["accuracy"], 0.8)

        def test_png_is_300_dpi(self):
            data = (self.dir / "confusion_matrix.png").read_bytes()
            self.assertEqual(data[:8], b"\x89PNG\r\n\x1a\n")
            i = data.find(b"pHYs")                              # pixels per metre chunk
            ppm = int.from_bytes(data[i + 4:i + 8], "big")
            self.assertAlmostEqual(ppm * 0.0254, 300, delta=1)

        def test_roundtrip_and_load_or_train_loads(self):
            bundle = quiet(load_or_train, self.model_path, self.dir)
            self.assertEqual(bundle["feature_columns"], FEATURE_COLUMNS)
            self.assertEqual(bundle["versions"]["scikit-learn"], sklearn.__version__)
            self.assertEqual(bundle["model"].n_jobs, 1)

        def test_version_mismatch_warns(self):
            path = self.dir / "old.pkl"
            save_model(dict(self.bundle, versions={"scikit-learn": "0.0.1", "numpy": np.__version__}), path)
            with self.assertWarnsRegex(UserWarning, "scikit-learn 0.0.1"):
                load_model(path)

        def test_column_mismatch_raises(self):
            path = self.dir / "badcols.pkl"
            save_model(dict(self.bundle, feature_columns=FEATURE_COLUMNS[::-1]), path)
            with self.assertRaises(ValueError):
                load_model(path)

        def test_missing_model(self):
            with self.assertRaises(FileNotFoundError):
                AnomalyDetector(self.dir / "nope.pkl")

        # --- evaluation -------------------------------------------------------
        def test_evaluate_known_values(self):
            out = self.dir / "eval"
            y_true = [0, 0, 0, 0, 1, 1, 1, 1, 1, 1]
            y_pred = [0, 0, 0, 1, 1, 1, 1, 1, 0, 0]
            m = quiet(evaluate_and_export_metrics, y_true, y_pred, out, plot=False)
            self.assertEqual(m["confusion_matrix"], {"tn": 3, "fp": 1, "fn": 2, "tp": 4})
            self.assertAlmostEqual(m["accuracy"], 0.7)
            self.assertAlmostEqual(m["precision"], 0.8)
            self.assertAlmostEqual(m["recall"], 4 / 6)
            self.assertAlmostEqual(m["f1"], 2 * 0.8 * (4 / 6) / (0.8 + 4 / 6))
            self.assertAlmostEqual(m["false_positive_rate"], 0.25)
            self.assertTrue((out / "metrics.json").is_file())
            self.assertFalse((out / "confusion_matrix.png").exists())

        def test_evaluate_rejects_bad_input(self):
            with self.assertRaises(ValueError):
                evaluate_and_export_metrics([0, 1], [0], self.dir, plot=False)
            with self.assertRaises(ValueError):
                evaluate_and_export_metrics([], [], self.dir, plot=False)

        # --- inference --------------------------------------------------------
        def test_detect_output(self):
            det = AnomalyDetector(bundle=self.bundle)
            rng = np.random.default_rng(9)
            t0 = 1_800_000_000.0
            feats = processflow(_gen_browsing(rng, t0, 3) + _gen_syn_flood(rng, t0 + 3, 3, rate=4000))
            res = det.detect(feats)
            self.assertEqual(list(res.columns), ["prediction", "attack_probability", "high_risk"])
            self.assertTrue(res.index.equals(feats.index))
            self.assertTrue(((res["attack_probability"] >= 0) & (res["attack_probability"] <= 1)).all())
            self.assertTrue((res["prediction"].iloc[3:] == 1).all())       # the flood windows
            self.assertTrue(res["high_risk"].iloc[3:].all())
            self.assertEqual(det.stats()["windows_analyzed"], len(feats))

        def test_threshold_controls_high_risk(self):
            feats = processflow(_gen_syn_flood(np.random.default_rng(1), 1_800_000_000.0, 2, rate=2000))
            self.assertTrue(AnomalyDetector(bundle=self.bundle, threshold=0.0).detect(feats)["high_risk"].all())
            self.assertFalse(AnomalyDetector(bundle=self.bundle, threshold=1.0).detect(feats)["high_risk"].any())
            for bad in (-0.1, 1.5, "0.9"):
                with self.assertRaises(ValueError):
                    AnomalyDetector(bundle=self.bundle, threshold=bad)

        def test_alerts_are_json(self):
            det = AnomalyDetector(bundle=self.bundle)
            feats = processflow(_gen_udp_flood(np.random.default_rng(2), 1_800_000_000.0, 2, rate=3000))
            alerts = det.alerts(feats)
            self.assertEqual(len(alerts), 2)
            line = json.dumps(alerts[0])
            self.assertIn('"severity": "high"', line)
            self.assertEqual(set(alerts[0]["features"]), set(FEATURE_COLUMNS))

        def test_empty_and_bad_frames(self):
            det = AnomalyDetector(bundle=self.bundle)
            self.assertEqual(len(det.detect(processflow([]))), 0)
            self.assertEqual(det.alerts(processflow([])), [])
            with self.assertRaises(ValueError):
                det.detect(pd.DataFrame({"pps": [1.0]}))

        def test_column_order_does_not_matter(self):
            det = AnomalyDetector(bundle=self.bundle)
            feats = processflow(_gen_browsing(np.random.default_rng(4), 1_800_000_000.0, 2))
            a = det.detect(feats)
            b = det.detect(feats[FEATURE_COLUMNS[::-1]])
            pd.testing.assert_frame_equal(a, b)

    unittest.main(argv=[sys.argv[0]] + rest, verbosity=2)
