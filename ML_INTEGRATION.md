# ML Integration Guide

CapstoneVPN, group P68. Alok (VPN and security) and Manya (ML).

This explains how Manya's ML code in `ml/` connects to the VPN server on the Pi. The interface contracts are
in `.agents/AGENTS.md` (sections 2 to 5).

## How it fits together

```
vpn_server.py  (system Python, root)
  telemetry worker: one record per packet (contract #2, now with "ttl")
  ml_flows.py: groups packets into flows, computes the 12 UNSW-NB15 columns
        │  JSON over UDP 127.0.0.1:5599, once a second
        ▼
ml_worker.py  (venv Python, normal user)
  loads ml/anomaly_model.pkl + ml/feature_columns.json
  classifies every flow, writes runtime/alerts.jsonl and metrics.json
        │
        ▼
dashboard.py   shows the metrics and the latest alerts (http://10.8.0.1:8080)
```

The model runs in its own process for two reasons:

- The VPN server runs on the Pi's system Python, which doesn't have scikit-learn. The worker runs in the venv,
  which can have exactly the versions the model was trained with.
- The VPN never waits for the model. If the worker is slow, stopped or crashes, the VPN keeps running and the
  dashboard just gets no new alerts.

An alert is shown on the dashboard. Nothing is blocked automatically, because the model was trained on a
dataset and not on this network.

## What Manya's model expects

`ml/compare_models.py` trains on the UNSW-NB15 training and testing CSVs and saves the best model by F1
(RandomForest in `model_comparison_results.csv`) as `ml/anomaly_model.pkl`. Since 3 Dec it uses 10 per-flow columns:

`dur, spkts, dpkts, sbytes, dbytes, rate, sload, dload, smean, dmean`

`sttl` and `dttl` were dropped (see the TTL note below). `ml_flows.py` still computes all 12; `ml_worker.py` only passes
the model the columns listed in `ml/feature_columns.json`.

That's different from the 14 per-second columns in the old contract #3, so the server now builds flows
instead of per-second windows. To get `sttl` and `dttl`, the telemetry record has a new `ttl` field.

How `ml_flows.py` computes each column (please check against a few rows of the UNSW CSV):

| Column | Computed as |
|---|---|
| `dur` | last packet time minus first packet time, in seconds |
| `spkts`, `dpkts` | packets from the side that sent first / from the other side |
| `sbytes`, `dbytes` | total IP bytes in each direction |
| `rate` | `(spkts + dpkts - 1) / dur`, 0 if `dur` is 0 |
| `sttl`, `dttl` | TTL of the first packet in each direction, 0 if there is none |
| `sload`, `dload` | `8 * bytes * (pkts - 1) / pkts / dur`, 0 for one packet |
| `smean`, `dmean` | mean IP packet size in each direction, whole bytes |

A flow is sent once it has been quiet for 2 seconds. Long flows are also sent every 5 seconds while they
run, with the counts so far, so a flood is caught while it's happening.

One thing to be aware of: UNSW-NB15 was recorded on a different network, and `sttl`/`dttl` are known to be
very strong signals in that dataset. On our tunnel, Windows clients send TTL 128 and Linux/Android send 64.
**Checked 3 Dec:** the 12-column model flagged an ordinary HTTPS-like flow as an attack (p = 0.88) at TTL 128 or 64,
and as normal only at the dataset's TTLs. So the model was retrained without `sttl`/`dttl` (RandomForest only, same
settings): test-set accuracy barely moved, and TTL no longer matters. Other UNSW-vs-tunnel differences remain, so
normal traffic may still be flagged live: hand-made normal flows still scored above 0.5. Check with real traffic
(step 6 of `INTEGRATE_ML_VPN.md`). If it flags too much, raise `ml_worker.py --threshold` (default 0.5) or retrain
on traffic recorded through the VPN.

## Python and library versions

The model file only loads reliably with the same scikit-learn (and numpy) version that saved it. The Python
version matters much less: a model saved on Python 3.11 loads on 3.13 or 3.14 as long as the libraries match.

- **Pinned (3 Dec):** `requirements-ml.txt` in the repo root has the training versions: scikit-learn 1.7.2, numpy 2.2.6,
  scipy 1.15.3, pandas 2.3.3, joblib 1.6.0 (plus their helper packages). All of them have ready-made wheels for the
  Pi (Python 3.13, aarch64), so nothing compiles there. Use these on every machine that loads the model.
- The Pi's venv is Python 3.13 (Debian's version).
- The old plan to use Debian's packages (scikit-learn 1.4.2) is dropped: 1.4.2 doesn't install on Python 3.13
  or 3.14, and a newer model won't load in it.

Manya: please send the output of this from the environment you trained in, and commit it as
`requirements-ml.txt`:

```
python --version
python -m pip freeze | grep -i -E "scikit-learn|numpy|pandas|joblib|scipy"
```

Those exact versions then get installed in the Pi's venv.

## Files

| File | Who | What |
|---|---|---|
| `ml/preprocessing.py`, `ml/compare_models.py`, `ml/classifier.py` | Manya | training and model choice |
| `ml/feature_columns.json` | Manya | the 10 columns the model uses, in order |
| `ml/anomaly_model.pkl` | Manya | the trained model. In Git via **Git LFS** (other `*.pkl` stay ignored); run `git lfs pull` if you get a small pointer file |
| `model_comparison_results.csv` | Manya | results; the deployed model's row becomes `metrics.json` |
| `ml_flows.py` | Alok | flow features inside the server, self-tests: `python3 ml_flows.py` |
| `ml_worker.py` | Alok | runs the model, self-tests: `.venv/bin/python ml_worker.py --selftest` |
| `deploy/capstone-ml.service` | Alok | runs the worker as a service on the Pi |

`integration/`, `security/` and `tests/` are Manya's standalone demo (dataset replay into SQLite). The live
path above doesn't use them.

## Deploying on the Pi

1. Copy the model and the code over (from the laptop, on the home Wi-Fi):

   ```
   scp ml/anomaly_model.pkl ml/feature_columns.json alok@alok.local:~/vpn/ml/
   scp ml_flows.py ml_worker.py vpn_server.py model_comparison_results.csv alok@alok.local:~/vpn/
   scp deploy/capstone-ml.service deploy/install_services.sh alok@alok.local:~/vpn/deploy/
   ```

2. Install the ML libraries in the venv, using Manya's versions from `requirements-ml.txt` (no sudo needed):

   ```
   ssh alok@alok.local
   cd ~/vpn && .venv/bin/pip install -r requirements-ml.txt
   .venv/bin/python ml_worker.py --selftest
   python3 ml_flows.py && python3 vpn_server.py --selftest
   ```

3. Install the services again and restart (this step needs sudo):

   ```
   sudo sh deploy/install_services.sh
   sudo systemctl restart capstone-vpn
   ```

4. Check it:

   ```
   systemctl status capstone-ml
   tail -f ~/vpn/runtime/alerts.jsonl
   ```

It works if the dashboard shows "Model online" with the metrics, normal browsing gives mostly `label 0`, and
`demo/udp_flood.py` or `demo/port_scan.py` from a connected client gives `label 1` within a few seconds.

To try the worker by hand without installing the service:

```
cd ~/vpn && .venv/bin/python ml_worker.py
```

## Task list

| Task | Who |
|---|---|
| ~~Send the Python and library versions used for training, commit `requirements-ml.txt`~~ done 3 Dec | Manya |
| ~~Send `ml/anomaly_model.pkl`~~ on GitHub via Git LFS, 3 Dec | Manya |
| Check the column formulas above against the UNSW CSV | Manya |
| Install the libraries in the Pi venv, copy the files, install `capstone-ml` | Alok |
| Test with normal browsing, the flood and the port scan; decide if the model needs retraining on VPN traffic | Alok and Manya |
