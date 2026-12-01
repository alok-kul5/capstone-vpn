# ML integration guide

How Track B (ML, Manya) plugs into the running VPN (Track A, Alok).
The full interface contracts are in [`.agents/AGENTS.md`](.agents/AGENTS.md) (#2 telemetry, #3 features, #4 model).

```
vpn_server.py            telemetry dicts, one per packet
   │
   ▼
bounded queue
   │
   ▼
inference thread         (Alok adds this)
   │  processflow()      (Manya: feature_extractor.py)
   │  model.predict()    (Manya: model_pipeline.py + model.pkl)
   ▼
runtime/alerts.jsonl ──▶ dashboard.py
```

## 1. What Manya delivers

Put these in the repo root, on a branch called `ml`, and open a pull request. Don't edit Track A files
(`vpn_server.py`, `vpn_client.py`, `handshake.py`, `peers.py`, ...).

| File | Must provide |
|---|---|
| `feature_extractor.py` | `FEATURE_COLUMNS` (the 14 columns, in contract order) and `processflow(packet_batch, window_size=1.0) -> pandas.DataFrame` |
| `model_pipeline.py` | `load_model(path="model.pkl")` returning an object with `predict(df) -> 0/1 per row` and `predict_proba(df) -> P(anomaly) per row`; training and evaluation code |
| `model.pkl` | the trained model, saved with `joblib` |
| `metrics.json` | at least `{"accuracy", "precision", "recall", "f1"}` as numbers from 0 to 1 (the dashboard shows these) |
| `confusion_matrix.png` | the dashboard shows this image |
| `requirements-ml.txt` | the exact versions used to train (see section 2) |

Both `.py` files run their self-tests with `python file.py` (an `if __name__ == "__main__":` block).
`ml_draft/` holds an earlier draft you may reuse or ignore; it isn't graded as your work.

## 2. Train with the Pi's library versions

The VPN service runs the Pi's system `python3` (3.13), so the model must load with the Debian packages.
Train on **Python 3.11 or 3.12** with exactly:

```
scikit-learn==1.4.2
pandas==2.2.3
numpy==2.2.4
joblib==1.4.2
```

```powershell
py -3.11 -m venv .venv-ml
.\.venv-ml\Scripts\python.exe -m pip install scikit-learn==1.4.2 pandas==2.2.3 numpy==2.2.4 joblib==1.4.2 matplotlib seaborn
```

A `model.pkl` saved with other versions may not load on the Pi. (Alok checks these versions against
`apt policy python3-sklearn python3-pandas python3-joblib` before you train.)

## 3. Real tunnel traffic for training and testing

Synthetic data is fine to start. For real traffic, Alok records a time-boxed capture on the Pi
(don't leave logging on: about 2.5 GB per hour at full speed):

```bash
sudo systemctl stop capstone-vpn
cd ~/vpn && sudo python3 vpn_server.py --telemetry-log runtime/telemetry.jsonl   # Ctrl+C after N minutes
sudo systemctl start capstone-vpn
scp alok@alok.local:~/vpn/runtime/telemetry.jsonl .
```

Each line is one telemetry record (contract #2), so this is how you load it:

```python
import json
records = [json.loads(line) for line in open("telemetry.jsonl")]
df = processflow(records, window_size=1.0)
```

Normal traffic: browsing, pings and downloads through the tunnel. Attack traffic: `demo/udp_flood.py` and
`demo/port_scan.py`, run only against `10.8.0.1` from a connected client. Write down the start and end times
of each run so the windows can be labelled.

## 4. What Alok adds to the server (after the PR is merged)

An inference thread in `vpn_server.py` that:

1. drains the telemetry queue every 1 s (never blocks the data path; drops if behind),
2. calls `processflow()` on the batch, then `predict()` and `predict_proba()` on the rows,
3. appends one line per window to `runtime/alerts.jsonl`:

```json
{"ts": 1796063263.7, "label": 1, "score": 0.97, "window_s": 1.0, "pps": 4210.0}
```

`label` is 0 or 1, and `score` is P(anomaly). The dashboard already reads `ts`, `label` and `score`.

If `model.pkl` or the ML libraries are missing, the server logs it once and runs without inference,
so the VPN never depends on the model.

## 5. Deploy and check on the Pi (Alok)

```bash
sudo apt install python3-sklearn python3-pandas python3-joblib
scp feature_extractor.py model_pipeline.py model.pkl metrics.json confusion_matrix.png alok@alok.local:~/vpn/
ssh alok@alok.local "cd ~/vpn && python3 feature_extractor.py && python3 model_pipeline.py"
sudo systemctl restart capstone-vpn capstone-dashboard
tail -f ~/vpn/runtime/alerts.jsonl
```

Done when: the dashboard at `http://10.8.0.1:8080` shows the metrics and live alerts, normal browsing stays
mostly `label 0`, and `demo/udp_flood.py` produces `label 1` windows within a few seconds.

## Checklist

- [ ] Manya: training env with the pinned versions
- [ ] Manya: `feature_extractor.py` + `model_pipeline.py` with self-tests
- [ ] Alok: time-boxed real-traffic capture, sent to Manya
- [ ] Manya: model trained and evaluated (RF, plus SVM and Isolation Forest comparison from the synopsis), `metrics.json`, `confusion_matrix.png`
- [ ] Manya: PR from the `ml` branch
- [ ] Alok: inference thread + `alerts.jsonl`
- [ ] Alok: deploy to the Pi, live test with the flood and port-scan demos
