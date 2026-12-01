# ML Integration Guide

CapstoneVPN, group P68. Alok (VPN and security) and Manya (ML).

This explains how the ML part connects to the VPN server that is already running on the Pi. The interface
contracts are in `.agents/AGENTS.md` (sections 2, 3 and 4).

## Overview

The server already produces one telemetry record per packet and puts it in a queue. Nothing reads that
queue yet. The plan is:

1. Manya writes the feature extraction and the model.
2. Alok adds a thread to the server that reads the queue, runs Manya's code every second and writes the
   results to `runtime/alerts.jsonl`.
3. The dashboard already reads `alerts.jsonl` and `metrics.json`, so the results show up there.

## 1. Files Manya needs to provide

Put these in the repo root on a branch called `ml` and open a pull request. Please don't change the VPN
files (`vpn_server.py`, `vpn_client.py`, `handshake.py`, `peers.py` and so on).

- `feature_extractor.py` with `FEATURE_COLUMNS` (the 14 agreed columns, in order) and
  `processflow(packet_batch, window_size=1.0)`, which returns a pandas DataFrame with one row per window.
- `model_pipeline.py` with the training and evaluation code, and a `load_model(path="model.pkl")`
  function. The object it returns should have `predict(df)` (0 or 1 per row) and `predict_proba(df)`
  (probability of an anomaly per row). We can change these names if you prefer, just tell me before you
  build around them.
- `model.pkl`, the trained model saved with joblib.
- `metrics.json` with at least `accuracy`, `precision`, `recall` and `f1`, as values between 0 and 1.
- `confusion_matrix.png`.
- `requirements-ml.txt` with the exact versions you trained with.

Each `.py` file should run its own tests when run directly (`python feature_extractor.py`). The old draft
in `ml_draft/` can be reused or ignored.

## 2. Library versions

The server runs on the Pi's system Python 3.13 and uses the Debian packages, so the model has to be saved
with the same versions or it may not load. Train on Python 3.11 or 3.12 with:

```
scikit-learn==1.4.2
pandas==2.2.3
numpy==2.2.4
joblib==1.4.2
```

Setup on Windows:

```
py -3.11 -m venv .venv-ml
.\.venv-ml\Scripts\python.exe -m pip install scikit-learn==1.4.2 pandas==2.2.3 numpy==2.2.4 joblib==1.4.2 matplotlib seaborn
```

Alok will confirm these versions on the Pi with `apt policy python3-sklearn python3-pandas python3-joblib`
before training starts.

## 3. Training data from the VPN

Synthetic data is fine to begin with. For real traffic, Alok records a capture on the Pi for a few minutes
at a time. Logging is not left on because it writes about 2.5 GB per hour.

```
sudo systemctl stop capstone-vpn
cd ~/vpn && sudo python3 vpn_server.py --telemetry-log runtime/telemetry.jsonl
(stop with Ctrl+C after a few minutes)
sudo systemctl start capstone-vpn
scp alok@alok.local:~/vpn/runtime/telemetry.jsonl .
```

Each line in the file is one telemetry record:

```
import json
records = [json.loads(line) for line in open("telemetry.jsonl")]
df = processflow(records, window_size=1.0)
```

For normal traffic we browse, ping and download through the tunnel. For attack traffic we run
`demo/udp_flood.py` and `demo/port_scan.py` from a connected client (they only target 10.8.0.1). We note
the start and end time of each run so the windows can be labelled.

## 4. Server changes (Alok, after the pull request is merged)

A new thread in `vpn_server.py` will:

- collect records from the queue once a second, without ever slowing down the VPN,
- call `processflow()` on them, then `predict()` and `predict_proba()`,
- append one line per window to `runtime/alerts.jsonl`, for example
  `{"ts": 1796063263.7, "label": 1, "score": 0.97, "window_s": 1.0, "pps": 4210.0}`.

If the model or the libraries are missing, the server logs a warning and keeps running without the ML part.

## 5. Deploying on the Pi (Alok)

```
sudo apt install python3-sklearn python3-pandas python3-joblib
scp feature_extractor.py model_pipeline.py model.pkl metrics.json confusion_matrix.png alok@alok.local:~/vpn/
ssh alok@alok.local "cd ~/vpn && python3 feature_extractor.py && python3 model_pipeline.py"
sudo systemctl restart capstone-vpn capstone-dashboard
tail -f ~/vpn/runtime/alerts.jsonl
```

It works if the dashboard at http://10.8.0.1:8080 shows the metrics and alerts, normal browsing is mostly
label 0, and running `demo/udp_flood.py` gives label 1 within a few seconds.

## Task list

| Task | Who |
|---|---|
| Set up the training environment with the versions above | Manya |
| Write `feature_extractor.py` and `model_pipeline.py` with tests | Manya |
| Record real traffic and send it over | Alok |
| Train and evaluate Random Forest, SVM and Isolation Forest; export the metrics and confusion matrix | Manya |
| Open the pull request from the `ml` branch | Manya |
| Add the inference thread and `alerts.jsonl` | Alok |
| Deploy to the Pi and test with the flood and port scan demos | Alok and Manya |
