# Connecting the ML model to the live VPN: steps to finish it

CapstoneVPN, group P68. Alok (VPN) and Manya (ML).

This is the to-do list for getting the model running on the Pi. The background (how the pieces fit, how the 12 features are computed) is in [ML_INTEGRATION.md](ML_INTEGRATION.md). This file is just the steps, in order.

## Where it stands (checked 3 Dec 2026)

| Piece | State |
|---|---|
| VPN server `capstone-vpn` on the Pi | running |
| Dashboard `capstone-dashboard` (http://10.8.0.1:8080) | running |
| `ml_flows.py` inside the server (builds flows, sends them to 127.0.0.1:5599) | in the code, running |
| ML worker `capstone-ml` | **not running** |
| `ml/anomaly_model.pkl` | **on GitHub** (Git LFS, 28 MB compressed; retrained 3 Dec without `sttl`/`dttl`), **not yet copied** to the Pi |
| `ml/feature_columns.json` | in Git (10 columns since 3 Dec), **not copied** to the Pi |
| scikit-learn / pandas / joblib in the Pi venv | **not installed** |
| `requirements-ml.txt` (training versions) | **done**: scikit-learn 1.7.2, numpy 2.2.6, scipy 1.15.3, pandas 2.3.3, joblib 1.6.0 |

The code to connect them is already written. What's missing is the trained model file, the matching library versions, and installing the service.

## Which address to use for the Pi

| Setup | Pi address |
|---|---|
| Home Wi-Fi | `alok.local` |
| Pi plugged into a Windows laptop by Ethernet, with Wi-Fi sharing (ICS) on | `192.168.137.42` |

The steps below use `PI=alok@192.168.137.42`. Swap in `alok@alok.local` on the home Wi-Fi.

## Step 1 (Manya): produce the model and the versions file

On the machine you train on, from the repo root, with the UNSW-NB15 CSVs in `data/`:

```
python -m ml.compare_models
python --version
python -m pip freeze | grep -i -E "scikit-learn|numpy|pandas|joblib|scipy" > requirements-ml.txt
```

On Windows PowerShell, use `findstr /i "scikit-learn numpy pandas joblib scipy"` instead of `grep`.

The first command writes `ml/anomaly_model.pkl` (the best by F1, RandomForest) and `model_comparison_results.csv`.

Commit `requirements-ml.txt` and the model, and push. The model is over GitHub's 100 MB file limit, so it's stored with **Git LFS** (`.gitattributes` tracks `ml/anomaly_model.pkl` only; other `*.pkl` stay ignored). Add it with `git add -f ml/anomaly_model.pkl`. A clone without Git LFS gets a small pointer file instead of the model: run `git lfs install` before cloning, or `git lfs pull` after.

Check: `requirements-ml.txt` should contain one exact `==` version per library, for example `scikit-learn==1.7.2`.

**Done 3 Dec:** the model (retrained without `sttl`/`dttl`, see step 7) and `requirements-ml.txt` are on `main`. Checked on a laptop with those exact versions: `ml_worker.py --selftest` (6), `ml_flows.py` (7) and `pytest` pass; the worker loads the model in about 2 s with no version warnings; it scores 0.869 accuracy / 0.890 F1 on the UNSW-NB15 testing set (the RandomForest row of `model_comparison_results.csv`; the other rows are from the earlier 12-column run, see its `features` column); the worker process uses about 300 MB of RAM (the Pi has about 905 MB). All pinned versions have ready-made Pi wheels (Python 3.13, aarch64).

## Step 2 (Alok): copy everything to the Pi

From the laptop, in the repo folder, with the Pi reachable:

```
scp ml/anomaly_model.pkl ml/feature_columns.json $PI:~/vpn/ml/
scp ml_flows.py ml_worker.py vpn_server.py model_comparison_results.csv requirements-ml.txt $PI:~/vpn/
scp deploy/capstone-ml.service deploy/install_services.sh $PI:~/vpn/deploy/
```

## Step 3 (Alok): install the libraries in the Pi's venv

```
ssh $PI
cd ~/vpn
.venv/bin/pip install -r requirements-ml.txt
.venv/bin/python -c "import sklearn, pandas, joblib; print(sklearn.__version__)"
```

The version printed must match `requirements-ml.txt`. A different scikit-learn version may refuse to load the model, or load it wrongly.

If pip can't find a wheel for that version on the Pi (Python 3.13, ARM), retrain on the laptop with a version that has one, and redo steps 1 and 2.

## Step 4 (Alok): self-tests

Still on the Pi:

```
.venv/bin/python ml_worker.py --selftest
python3 ml_flows.py
python3 vpn_server.py --selftest
```

All three should pass before anything is restarted.

## Step 5 (Alok): install the service and restart

```
sudo sh deploy/install_services.sh
sudo systemctl restart capstone-vpn
systemctl is-active capstone-vpn capstone-dashboard capstone-ml
```

All three should say `active`. If `capstone-ml` is skipped, the installer prints the reason: either the model file isn't in `~/vpn/ml/` or the venv can't import scikit-learn.

## Step 6 (both): test it end to end

1. Connect a laptop to the VPN (`Launch CapstoneVPN.cmd`).
2. Open http://10.8.0.1:8080. It should show **Model online** with the metrics from `model_comparison_results.csv`.
3. Browse normally for a minute. On the Pi, `tail -f ~/vpn/runtime/alerts.jsonl` should show mostly `label 0`.
4. From the connected laptop, run `python demo/udp_flood.py` or `python demo/port_scan.py`. Within a few seconds there should be `label 1` alerts, and they should appear on the dashboard.

## Step 7 (Manya): check the TTL problem

UNSW-NB15 was recorded on another network, and `sttl`/`dttl` are very strong signals in it. Over our tunnel, Windows sends TTL 128 and Linux/Android send 64. If normal Windows browsing is flagged as an attack in step 6, that's the likely cause.

Confirmed 3 Dec on the 12-column model: the same normal HTTPS-like flow scores label 1 (p = 0.88) at TTL 128 or 64, and label 0 only at the dataset's TTLs (31/29). In the dataset, normal traffic has median sttl 62 / dttl 29 and attacks 254 / 0.

**Fixed 3 Dec:** the RandomForest was retrained without `sttl`/`dttl` (same settings; accuracy 0.871 → 0.869). The same flow now gets the same score at any TTL. Hand-made normal flows still scored above 0.5, so the model may still flag normal tunnel traffic for other reasons; step 6 with real traffic is the real test. If it flags too much, raise `ml_worker.py --threshold` (default 0.5), or retrain on traffic recorded through the VPN.

The original options were: either drop `sttl`/`dttl` from `LIVE_FRIENDLY_FEATURES` in `ml/preprocessing.py` and `ml/feature_columns.json` and retrain, or retrain on traffic recorded through the VPN. Then repeat steps 1 to 6.

## If something goes wrong

- The VPN never depends on the model. If `capstone-ml` crashes or is stopped, the VPN and the dashboard keep working, and alerts simply stop.
- To turn ML off: `sudo systemctl disable --now capstone-ml`.
- Worker logs: `journalctl -u capstone-ml -n 50`.

## Cleanup left from the 2 Dec recovery

The Pi still has `/etc/sudoers.d/090-cvpn-recovery`, which gives `alok` sudo without a password. That makes steps 5 and 7 easier, but remove it afterwards:

```
sudo rm /etc/sudoers.d/090-cvpn-recovery
```
