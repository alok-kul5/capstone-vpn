"""
feature_extractor.py - Turns per-packet VPN telemetry into per-window ML features.

Pipeline position
-----------------

    vpn_server.py --(telemetry dicts, bounded queue)--> processflow() --> DataFrame --> model.predict()

`processflow()` groups packet records into fixed time windows (default 1 s) and
computes one feature vector per window. The columns and their order are part of
the shared interface contract (see AGENTS.md, section 3) and are exported as
`FEATURE_COLUMNS`. `model_pipeline.py` trains on exactly these columns, so do not
reorder or rename them without updating the contract.

Input record (contract section 2)
---------------------------------

    {"ts": float, "src": str, "dst": str, "proto": int, "length": int,
     "sport": int|None, "dport": int|None, "tcp_flags": int|None,
     "entropy": float, "direction": "in"|"out"}

For convenience when building mock or dataset-derived batches, a few alternative
key names are also accepted ("timestamp", "src_ip", "dst_ip", "protocol"), and if a
record carries raw "payload" bytes instead of a precomputed "entropy", the entropy
is computed here. The VPN server should still send contract-format records with
entropy precomputed, so raw payload bytes never leave the data path.

Feature rationale
-----------------

Volume / rate
  * pps, bps: packets and bytes per second within the window. Volumetric DoS
    (UDP/ICMP floods, SYN floods) shows up first as a jump in rate relative to the
    baseline of a single VPN client.

Timing (inter-arrival time, IAT)
  * iat_mean, iat_std: mean and standard deviation of the gaps between consecutive
    packets in the window. Human-driven traffic (browsing, SSH, DNS) is bursty: lots
    of near-zero gaps inside a burst, then long idle gaps, so IAT variance is high
    relative to its mean. Flood tools emit packets in a tight loop at a near-constant
    rate, so the IAT collapses to a small mean with a very small standard deviation.
    A low iat_std together with a high pps is a strong flood signature, and it is
    harder for an attacker to hide than the raw rate alone.

Content (Shannon entropy)
  * entropy_mean: average Shannon entropy of the IP payload,
    H = -sum_x p(x) * log2 p(x), in bits per byte (0..8).
    Plain-text protocols (HTTP headers, DNS names, SMTP) sit roughly at 4-6 bits/byte
    because their byte distribution is skewed toward printable ASCII. Encrypted or
    compressed data (TLS records, an inner tunnel, exfiltrated archives) is close to
    uniformly distributed and approaches 8 bits/byte. At the other extreme, crafted
    flood packets are often zero-filled or a repeated pattern (near 0 bits/byte),
    and pure SYN/ACK segments have no payload at all (0.0 by convention).
    A shift of the window's mean entropy away from the client's usual mix therefore
    flags tunnelling-inside-the-tunnel, bulk exfiltration, or synthetic flood traffic.
    Caveat: entropy only measures byte distribution, not meaning. Normal HTTPS also
    scores high, so this feature is useful in combination with rate and port features,
    not on its own.

Protocol mix and TCP flags
  * tcp_ratio, udp_ratio, icmp_ratio: fraction of the window's packets per protocol.
    An ICMP or UDP flood skews the mix sharply.
  * syn_ratio: fraction of TCP packets that are connection-open attempts (SYN set,
    ACK clear). Normal traffic completes handshakes, so pure SYNs are a small share
    of TCP packets. In a SYN flood or SYN port scan they dominate.
  * fin_ratio, rst_ratio: fraction of TCP packets with FIN / RST set. A spike in RSTs
    is what a scan of closed ports looks like from the scanner's side, and FIN scans
    show up in fin_ratio. These three are 0.0 when the window has no TCP packets.

Scanning
  * uniq_dst_ports: number of distinct destination ports. A port scan touches many
    ports at a low per-port volume, which rate features alone would miss.

Size distribution
  * pkt_len_mean, pkt_len_std: mean and standard deviation of the total IP packet
    length. Floods typically use one fixed packet size (std near 0), while real
    traffic mixes small ACKs with near-MTU data segments.

These map onto the usual CIC-IDS2017 / NSL-KDD flow features (Flow Packets/s,
Flow Bytes/s, Flow IAT Mean/Std, SYN/FIN/RST flag counts, Packet Length Mean/Std),
computed per time window rather than per 5-tuple flow, which is cheaper to compute
on the Pi and fits a single-client tunnel.

Scaling
-------

The output is not standardised here on purpose. Scaling (e.g. StandardScaler) has
to use statistics learned from the training set and then be applied unchanged at
inference time. Fitting a scaler per batch would make a 1-window flood look
"normal" relative to itself. The baseline RandomForest in model_pipeline.py is
scale-invariant and needs no scaler; a scale-sensitive model should carry its
scaler inside the sklearn Pipeline saved to model.pkl.
What *is* guaranteed here: all columns are float64, finite (no NaN or inf), in
FEATURE_COLUMNS order.

Run `python feature_extractor.py` to execute the built-in unit tests.
"""

from __future__ import annotations

import math
from typing import Any, Iterable, Mapping, Optional

import numpy as np
import pandas as pd

__all__ = ["FEATURE_COLUMNS", "processflow", "shannon_entropy"]

# Order is part of the interface contract with model_pipeline.py and the server.
FEATURE_COLUMNS: list[str] = [
    "pps",
    "bps",
    "iat_mean",
    "iat_std",
    "entropy_mean",
    "tcp_ratio",
    "udp_ratio",
    "icmp_ratio",
    "syn_ratio",
    "fin_ratio",
    "rst_ratio",
    "uniq_dst_ports",
    "pkt_len_mean",
    "pkt_len_std",
]

# IP protocol numbers.
PROTO_ICMP = 1
PROTO_TCP = 6
PROTO_UDP = 17

# TCP flag bits (byte 13 of the TCP header).
TCP_FIN = 0x01
TCP_SYN = 0x02
TCP_RST = 0x04
TCP_ACK = 0x10

# Alternative key names accepted on input -> contract key name.
_KEY_ALIASES = {
    "timestamp": "ts",
    "src_ip": "src",
    "dst_ip": "dst",
    "protocol": "proto",
}


# ---------------------------------------------------------------------------
# Entropy
# ---------------------------------------------------------------------------

def shannon_entropy(data: bytes) -> float:
    """Shannon entropy of `data` in bits per byte, in the range 0..8.

    H = -sum over byte values x of p(x) * log2 p(x), where p(x) is the relative
    frequency of x in `data`. Returns 0.0 for empty input.

    Uses numpy.bincount, so a 1500-byte packet costs a few microseconds. The VPN
    server can import this to fill the "entropy" field of each telemetry record.
    """
    if not data:
        return 0.0
    counts = np.bincount(np.frombuffer(data, dtype=np.uint8), minlength=256)
    probs = counts[counts > 0] / len(data)
    # +0.0 turns a -0.0 result (single repeated byte) into 0.0.
    return float(-(probs * np.log2(probs)).sum()) + 0.0


# ---------------------------------------------------------------------------
# Record normalisation
# ---------------------------------------------------------------------------

def _opt_int(value: Any) -> Optional[int]:
    """int(value), or None if value is None."""
    return None if value is None else int(value)


def _normalise_record(rec: Mapping[str, Any]) -> Optional[dict]:
    """Map one input record onto the fields processflow() needs.

    Returns None for a record that is missing its timestamp, protocol or length,
    or has unusable values, so one bad record cannot break a whole batch.
    """
    try:
        get = rec.get
        ts = get("ts", get("timestamp"))
        proto = get("proto", get("protocol"))
        length = get("length")
        if ts is None or proto is None or length is None:
            return None
        ts = float(ts)
        if not math.isfinite(ts):
            return None

        entropy = get("entropy")
        if entropy is None:
            payload = get("payload")
            entropy = shannon_entropy(payload) if payload else 0.0

        return {
            "ts": ts,
            "proto": int(proto),
            "length": int(length),
            "dport": _opt_int(get("dport")),
            "tcp_flags": _opt_int(get("tcp_flags")),
            "entropy": float(entropy),
        }
    except (TypeError, ValueError, AttributeError):
        return None


def _empty_frame() -> pd.DataFrame:
    """A zero-row DataFrame with the contract columns and dtypes."""
    df = pd.DataFrame({c: pd.Series(dtype="float64") for c in FEATURE_COLUMNS})
    df.index = pd.Index([], dtype="float64", name="window_start")
    return df


# ---------------------------------------------------------------------------
# Feature extraction
# ---------------------------------------------------------------------------

def processflow(packet_batch: Iterable[Mapping[str, Any]], window_size: float = 1.0) -> pd.DataFrame:
    """Aggregate packet telemetry into one feature row per time window.

    Args:
        packet_batch: telemetry records (contract section 2). Records that cannot
            be parsed are skipped.
        window_size: window length in seconds. Windows are aligned to multiples of
            window_size on the epoch clock (floor(ts / window_size)), so successive
            batches produce windows on the same grid.

    Returns:
        DataFrame with columns FEATURE_COLUMNS (in that order, all float64),
        indexed by window start time in epoch seconds ("window_start"), sorted
        ascending. Only windows containing at least one packet are returned. An
        empty or fully invalid batch gives a zero-row frame with the same columns.

    Notes:
        * Rates (pps, bps) divide by the nominal window_size. If a batch boundary
          cuts a window in half, that window's rates are understated. The caller
          (the inference thread) should drain the queue on window boundaries or
          drop the newest, still-open window.
        * IAT statistics need at least two packets. A single-packet window gets
          iat_mean = iat_std = 0.0.
        * Standard deviations are population std (ddof=0), so a single-packet
          window gives 0.0 rather than NaN.
    """
    if not (isinstance(window_size, (int, float)) and math.isfinite(window_size) and window_size > 0):
        raise ValueError(f"window_size must be a positive finite number, got {window_size!r}")

    rows = [r for r in map(_normalise_record, packet_batch) if r is not None]
    if not rows:
        return _empty_frame()

    df = pd.DataFrame.from_records(rows)
    df.sort_values("ts", inplace=True, kind="stable")
    df["win"] = np.floor(df["ts"].to_numpy() / window_size).astype(np.int64)

    # Per-packet indicator columns, so every feature becomes a groupby sum or mean.
    proto = df["proto"].to_numpy()
    is_tcp = proto == PROTO_TCP
    flags = df["tcp_flags"].fillna(0).astype(np.int64).to_numpy()
    df["is_tcp"] = is_tcp
    df["is_udp"] = proto == PROTO_UDP
    df["is_icmp"] = proto == PROTO_ICMP
    df["syn"] = is_tcp & ((flags & TCP_SYN) != 0) & ((flags & TCP_ACK) == 0)
    df["fin"] = is_tcp & ((flags & TCP_FIN) != 0)
    df["rst"] = is_tcp & ((flags & TCP_RST) != 0)
    # Gap to the previous packet in the same window. The first packet of each window is NaN.
    df["iat"] = df.groupby("win", sort=False)["ts"].diff()

    g = df.groupby("win", sort=True)
    n = g.size().astype("float64")
    tcp_n = g["is_tcp"].sum().astype("float64")
    # Avoid division by zero for windows without TCP; the flag ratios become 0.
    tcp_div = tcp_n.where(tcp_n > 0, 1.0)

    out = pd.DataFrame(
        {
            "pps": n / window_size,
            "bps": g["length"].sum().astype("float64") / window_size,
            "iat_mean": g["iat"].mean(),
            "iat_std": g["iat"].std(ddof=0),
            "entropy_mean": g["entropy"].mean(),
            "tcp_ratio": tcp_n / n,
            "udp_ratio": g["is_udp"].sum() / n,
            "icmp_ratio": g["is_icmp"].sum() / n,
            "syn_ratio": g["syn"].sum() / tcp_div,
            "fin_ratio": g["fin"].sum() / tcp_div,
            "rst_ratio": g["rst"].sum() / tcp_div,
            "uniq_dst_ports": g["dport"].nunique(dropna=True),
            "pkt_len_mean": g["length"].mean(),
            "pkt_len_std": g["length"].std(ddof=0),
        },
        columns=FEATURE_COLUMNS,
    )

    # Single-packet windows have NaN IAT stats; make every value finite and float64.
    out = out.astype("float64").replace([np.inf, -np.inf], np.nan).fillna(0.0)
    out.index = (out.index.to_numpy(dtype=np.float64) * window_size)
    out.index.name = "window_start"
    return out


# ---------------------------------------------------------------------------
# Self-tests
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    import os
    import random
    import time
    import unittest

    T0 = 1_700_000_000.0  # aligned to a 1 s window boundary

    def rec(ts, proto=PROTO_TCP, length=60, dport=443, flags=TCP_ACK, entropy=0.0, direction="in"):
        """Build one contract-format telemetry record."""
        is_l4 = proto in (PROTO_TCP, PROTO_UDP)
        return {
            "ts": ts,
            "src": "10.8.0.2",
            "dst": "93.184.216.34",
            "proto": proto,
            "length": length,
            "sport": 50000 if is_l4 else None,
            "dport": dport if is_l4 else None,
            "tcp_flags": flags if proto == PROTO_TCP else None,
            "entropy": entropy,
            "direction": direction,
        }

    def mock_normal(start, seconds, rng):
        """Bursty browsing-like traffic: TLS data, ACKs, DNS lookups."""
        out = []
        t = start
        while t < start + seconds:
            for _ in range(rng.randint(3, 15)):           # a burst
                t += rng.uniform(0.0005, 0.005)
                if rng.random() < 0.15:
                    out.append(rec(t, PROTO_UDP, rng.randint(60, 120), dport=53, entropy=rng.uniform(3.5, 4.5)))
                elif rng.random() < 0.5:
                    out.append(rec(t, length=52, flags=TCP_ACK))
                else:
                    out.append(rec(t, length=rng.randint(200, 1400), flags=TCP_ACK | 0x08,
                                   entropy=rng.uniform(7.5, 7.99)))
            t += rng.uniform(0.05, 0.4)                    # idle gap
        return [r for r in out if r["ts"] < start + seconds]

    def mock_syn_flood(start, seconds, rate):
        """Constant-rate SYN flood: identical 60-byte SYNs to random ports."""
        rng = random.Random(7)
        return [rec(start + i / rate, length=60, dport=rng.randint(1, 65535), flags=TCP_SYN)
                for i in range(int(seconds * rate))]

    class TestEntropy(unittest.TestCase):
        def test_bounds(self):
            self.assertEqual(shannon_entropy(b""), 0.0)
            self.assertEqual(shannon_entropy(b"\x00" * 1000), 0.0)
            self.assertAlmostEqual(shannon_entropy(bytes(range(256))), 8.0)
            self.assertAlmostEqual(shannon_entropy(b"abab"), 1.0)

        def test_random_vs_text(self):
            text = b"GET /index.html HTTP/1.1\r\nHost: example.com\r\nAccept: */*\r\n\r\n" * 20
            self.assertGreater(shannon_entropy(os.urandom(4096)), 7.9)
            self.assertLess(shannon_entropy(text), 5.5)

    class TestProcessFlow(unittest.TestCase):
        def test_columns_types_and_shape(self):
            batch = mock_normal(T0, 5, random.Random(1))
            df = processflow(batch)
            self.assertEqual(list(df.columns), FEATURE_COLUMNS)
            self.assertTrue(all(dt == np.float64 for dt in df.dtypes))
            self.assertTrue(np.isfinite(df.to_numpy()).all())
            self.assertEqual(df.index.name, "window_start")
            self.assertEqual(len(df), 5)
            self.assertTrue(df.index.is_monotonic_increasing)

        def test_hand_computed_window(self):
            batch = [
                rec(T0 + 0.0, length=100, dport=80, flags=TCP_SYN),
                rec(T0 + 0.1, length=200, dport=80, flags=TCP_ACK, entropy=4.0),
                rec(T0 + 0.3, PROTO_UDP, length=300, dport=53, entropy=8.0),
                rec(T0 + 0.6, PROTO_ICMP, length=400),
            ]
            row = processflow(batch).iloc[0]
            self.assertEqual(row["pps"], 4.0)
            self.assertEqual(row["bps"], 1000.0)
            self.assertAlmostEqual(row["iat_mean"], 0.2)
            self.assertAlmostEqual(row["iat_std"], np.std([0.1, 0.2, 0.3]))
            self.assertAlmostEqual(row["entropy_mean"], 3.0)
            self.assertEqual((row["tcp_ratio"], row["udp_ratio"], row["icmp_ratio"]), (0.5, 0.25, 0.25))
            self.assertEqual(row["syn_ratio"], 0.5)   # 1 pure SYN out of 2 TCP packets
            self.assertEqual(row["uniq_dst_ports"], 2.0)
            self.assertEqual(row["pkt_len_mean"], 250.0)
            self.assertAlmostEqual(row["pkt_len_std"], np.std([100, 200, 300, 400]))

        def test_window_size_scales_rates(self):
            batch = [rec(T0 + i * 0.1, length=100) for i in range(20)]   # 2 s at 10 pps
            one = processflow(batch, window_size=1.0)
            two = processflow(batch, window_size=2.0)
            self.assertEqual(len(one), 2)
            self.assertEqual(len(two), 1)
            self.assertTrue((one["pps"] == 10.0).all())
            self.assertEqual(two["pps"].iloc[0], 10.0)
            self.assertEqual(two["bps"].iloc[0], 1000.0)
            self.assertEqual(list(one.index), [T0, T0 + 1.0])

        def test_unsorted_input(self):
            batch = [rec(T0 + t) for t in (0.5, 0.1, 0.3)]
            row = processflow(batch).iloc[0]
            self.assertAlmostEqual(row["iat_mean"], 0.2)
            self.assertAlmostEqual(row["iat_std"], 0.0)

        def test_flood_separates_from_normal(self):
            normal = processflow(mock_normal(T0, 10, random.Random(2)))
            flood = processflow(mock_syn_flood(T0 + 100, 3, rate=5000))
            self.assertGreater(flood["pps"].min(), 10 * normal["pps"].max())
            self.assertGreater(flood["syn_ratio"].min(), 0.99)
            self.assertLess(normal["syn_ratio"].max(), 0.2)
            # Constant-rate flood: IAT spread is tiny relative to its mean.
            self.assertLess((flood["iat_std"] / flood["iat_mean"]).max(), 0.01)
            self.assertGreater((normal["iat_std"] / normal["iat_mean"]).min(), 0.5)
            self.assertGreater(flood["uniq_dst_ports"].min(), 1000)
            self.assertEqual(flood["pkt_len_std"].max(), 0.0)

        def test_single_packet_and_no_tcp(self):
            row = processflow([rec(T0, PROTO_ICMP, length=84)]).iloc[0]
            self.assertEqual((row["iat_mean"], row["iat_std"], row["pkt_len_std"]), (0.0, 0.0, 0.0))
            self.assertEqual((row["syn_ratio"], row["fin_ratio"], row["rst_ratio"]), (0.0, 0.0, 0.0))
            self.assertEqual(row["uniq_dst_ports"], 0.0)

        def test_empty_and_invalid_batches(self):
            for batch in ([], [{"src": "x"}], [{"ts": "nope", "proto": 6, "length": 1}],
                          [{"ts": float("nan"), "proto": 6, "length": 1}]):
                df = processflow(batch)
                self.assertEqual(df.shape, (0, len(FEATURE_COLUMNS)))
                self.assertEqual(list(df.columns), FEATURE_COLUMNS)

        def test_bad_records_are_skipped(self):
            batch = [rec(T0), {"garbage": 1}, None, rec(T0 + 0.5)]
            self.assertEqual(processflow(batch)["pps"].iloc[0], 2.0)

        def test_bad_window_size(self):
            for ws in (0, -1, float("nan"), float("inf"), "1"):
                with self.assertRaises(ValueError):
                    processflow([rec(T0)], window_size=ws)

        def test_alias_keys_and_raw_payload(self):
            batch = [
                {"timestamp": T0, "src_ip": "10.8.0.2", "dst_ip": "1.1.1.1", "protocol": 17,
                 "length": 300, "payload": os.urandom(272)},
                {"timestamp": T0 + 0.5, "src_ip": "10.8.0.2", "dst_ip": "1.1.1.1", "protocol": 17,
                 "length": 128, "payload": b"\x00" * 100},
            ]
            row = processflow(batch).iloc[0]
            self.assertEqual(row["udp_ratio"], 1.0)
            self.assertGreater(row["entropy_mean"], 3.5)     # (~7.3 + 0) / 2
            self.assertLess(row["entropy_mean"], 4.0)

        def test_throughput(self):
            # Roughly one second of a heavy flood; should be well under a second to process.
            batch = mock_syn_flood(T0, 1, rate=50_000)
            start = time.perf_counter()
            processflow(batch)
            elapsed = time.perf_counter() - start
            print(f"\n  processflow on {len(batch)} records: {elapsed * 1000:.1f} ms", end=" ")
            self.assertLess(elapsed, 1.0)

    # Show what the model will actually receive.
    demo = processflow(mock_normal(T0, 3, random.Random(3)) + mock_syn_flood(T0 + 3, 2, rate=2000))
    with pd.option_context("display.width", 200, "display.max_columns", None, "display.precision", 3):
        print("Mock batch -> feature frame (3 s normal, then 2 s SYN flood):")
        print(demo)
        print(f"shape={demo.shape}  dtypes={set(map(str, demo.dtypes))}\n")

    unittest.main(verbosity=2)
