# Presentation & Defense Guidebook

**VPN Service with Enhanced Security Features and ML-Based Network Anomaly Detection**
B.Tech Capstone · Raspberry Pi edge gateway + Windows/Linux client

> How to use this guide: Section 1 is the opening (5 min). Use Section 2 when the panel points at a
> file. Section 3 is a script for the live demo; rehearse it at least once end to end. Section 4
> covers the viva. Section 5 is a one-page card of numbers to memorise.
>
> All numbers here were **measured on this hardware on 2026-10-05**, not copied from papers.
> If anyone asks "where does that number come from?", Section 5 says how to reproduce it.

### Who presents and defends what

| Owner | Scope | Files |
|---|---|---|
| **Alok** (Member 1 + Member 2: VPN setup and security) | VPN architecture, TUN, transport, crypto, anti-replay, firewall/NAT, security features; the VPN side of the demo (server, client, Wireshark, attack tests) | `crypto_utils.py`, `vpn_server.py`, `vpn_client.py`, `handshake.py`, `peers.py`, `security_log.py`, `killswitch.py`, `bench.py`, `demo/udp_flood.py`, `demo/port_scan.py`, `MIGRATION_v2.md`; the **desktop app** `vpn_gui.py` + the **gateway dashboard** `dashboard.py` (`ui/`, `deploy/` services) (`attack_tests.py` on hold) |
| **Manya** (Member 3: ML) | Feature extraction, the model, training data, metrics, ML viva questions, the ML side of the demo (live threat verdicts) | `feature_extractor.py`, `model_pipeline.py`, `model.pkl`, `metrics.json`, `confusion_matrix.png` |
| Shared (integration) | The hand-off between the two halves, and the live monitor used in the demo | Telemetry contract (AGENTS.md §2), `demo/monitor.py` |

Every section below carries a **Presenter** tag. The ML sections stay in this guide so Alok knows
what they connect to. Alok should be able to describe the ML side at the interface level ("the
server hands per-packet telemetry to Manya's `processflow()`"), but defending the ML design
choices, data and results is **Manya's** job. If the panel asks Alok an ML question, the answer
is: *"Manya owns that part. I can explain what my server feeds into it."* Then hand over.

**The hand-off line:** Alok's code ends at the bounded telemetry queue filled by
`vpn_server.TelemetryWorker`. Manya's code starts at `processflow()`. The record format between
them is the shared contract.

---

## Contents

- **[Tomorrow's showcase (2026-10-07)](#tomorrows-showcase-2026-10-07)**

1. [Executive Project Summary](#1-executive-project-summary)
2. [File-by-File Technical Deep Dive](#2-file-by-file-technical-deep-dive) (new: [2.3e the desktop app and the gateway dashboard](#23e-vpn_guipy-and-dashboardpy-the-desktop-app-and-the-gateway-dashboard))
3. [Live Demonstration Playbook](#3-live-demonstration-playbook)
4. [Viva & Defense Q&A Cheatsheet](#4-viva--defense-qa-cheatsheet)
5. [Numbers to Memorise](#5-numbers-to-memorise)
6. [Appendix: Demo Helper Scripts](#6-appendix-demo-helper-scripts)
7. [Prep guides: Wireshark, Kali VM, WireGuard comparison, rehearsal, attack evidence](#7-prep-guides)

For tomorrow (2026-10-07): [Tomorrow's showcase](#tomorrows-showcase-2026-10-07). On the final demo day, start with [0. Demo-day runbook](#0-demo-day-runbook).

---

## Tomorrow's showcase (2026-10-07)

> **Presenter: Alok.** 8–10 minutes. Everything here **works today**; it was measured or verified
> live on 2026-10-05/06. The full submission is next week. ML detector: **Manya, in progress**.

### The 30-second pitch

*"This is a VPN we wrote ourselves, end to end, for a Raspberry Pi gateway. It doesn't use
WireGuard or OpenVPN. We designed our own handshake from cryptographic primitives: X25519,
ChaCha20-Poly1305 and HKDF, following the published Noise IK pattern. That gives every user
their own key, forward secrecy, automatic rekeying every two minutes, live revocation and DoS
cookies. Because we built it ourselves, every decrypted packet passes through our code, so we can
feed per-packet telemetry to an ML anomaly detector. That's the second half of the project, by
Manya. Let me show it running."*

### Live demo order

**Network: cable or Wi-Fi (added 2026-10-07).** The Pi works over either.
- **Ethernet cable** (as measured): laptop ↔ Pi through Windows ICS; the Pi is `192.168.137.42`.
- **Wi-Fi:** a **2.4 GHz** phone hotspot (iPhone: "Maximise compatibility"), with the Pi and the laptop both
  on it. The Pi 3's Wi-Fi can't see 5 GHz networks. Join it once on the Pi with
  `sudo bash ~/vpn/deploy/setup_wifi.sh add "<SSID>" 20` (asks for the password); check with
  `bash ~/vpn/deploy/setup_wifi.sh status`. Avoid campus Wi-Fi: it usually isolates devices and needs a
  browser login. If no saved network is in range 60 s after boot and `setup_wifi.sh fallback-ap` was run,
  the Pi hosts its own Wi-Fi `CapstoneVPN-Pi` (Pi = `10.42.0.1`).
- The app and CLI client find the Pi as **`alok.local`** on either network. If a network blocks that name,
  put the Pi's IP as `"server"` in `client.conf` next to the app.
- The throughput numbers below were measured on the cable. Over 2.4 GHz Wi-Fi expect less; say which link
  you're on.

| # | Step | Command | Point at | Time |
|---|---|---|---|---|
| 1 | Pi gateway: **already running**. The VPN server and the dashboard are boot services (installed 2026-10-06), so nothing needs typing. Just show they're up (T1, `ssh alok@alok.local`) | `systemctl status capstone-vpn --no-pager` then `journalctl -u capstone-vpn -n 12 --no-pager -o cat` | `active (running)`; the log shows `TUN tun0 up: 10.8.0.1/24 mtu 1420` · `1 authorised peer(s): alok-laptop=10.8.0.2` · `Telemetry worker: process` · `DNS forwarder on 10.8.0.1:53` · `Listening on udp://0.0.0.0:5555` | 1 min |
| 2a | Client connect: **the desktop app**, the default (live-verified 2026-10-06) | Double-click **`Launch CapstoneVPN.cmd`** in the project folder → **Yes** on the Windows prompt (Wintun needs Administrator) → click **Connect** | The blob morphs grey → amber ("Securing the tunnel…") → orange, with a spark burst; the "Connected for" timer starts; live Mb/s inside the blob. Then the **Stats** tab (live throughput + the Live path animation), **Security** (cipher suite, key fingerprints, locked full tunnel with the reason), **Activity** (handshakes, rekeys). Maximise the window for the two-phone layout | 1.5 min |
| 2b | Client connect: **CLI**, the fallback (T3, Administrator PowerShell). Only one client can own the adapter, so close the app first | `cd C:\Users\kolae\Desktop\VPN; .\.venv\Scripts\python.exe vpn_client.py` | `Handshake complete with server (session #1, … ms)` → `Tunnel UP: server 10.8.0.1 answered (rtt …)`; Pi journal: `Session established with alok-laptop (10.8.0.2)` | 1 min |
| 2c | *Optional:* the gateway dashboard (a browser on the connected laptop) | Open **http://10.8.0.1:8080/** | The read-only gateway view: tunnel facts, the authorised peer card, live throughput, the security event timeline, and "Anomaly detection: Awaiting model" (Manya). It's bound to the tunnel IP, so only VPN clients can open it | 1 min |
| 3 | Ping through the tunnel (T5) | `ping -n 4 10.8.0.1` | 4/4 replies, about 2–4 ms | 0.5 min |
| 4 | Throughput (Pi T2 sink + laptop T5) | Pi: `cd ~/vpn && python3 bench.py sink` (if it says the address is in use, a sink is already running; that's fine). Laptop: `.\.venv\Scripts\python.exe bench.py send --target 10.8.0.1 --repeat 1 --seconds 5`, then the same with `--target alok.local` (direct, no VPN) | About **20 Mbit/s** through the VPN vs about **95 Mbit/s** direct. Measured medians (3 runs each, 2026-10-06): **20.5** with the CLI client and **19.6** with the desktop app, vs **94.8** direct. Explain why with the talking point below | 2 min |
| 5 | Security log (Pi T2) | `grep -E "session_established\|session_expired" ~/vpn/runtime/security.jsonl \| tail -n 4` | `session_established … "rekey":true` about every 2 minutes: fresh keys, forward secrecy in action | 1 min |
| 6 | *Optional* Wireshark glimpse (only if 7.1 was prepared) | Filter `udp.port == 5555`, then `frame contains "CAPSTONE-MARKER"` | Only UDP ciphertext on the wire; the marker is readable only on the direct path | 1.5 min |
| 7 | *Optional* clean teardown: **Disconnect** in the app, then stop the service (T1) and check | `sudo systemctl stop capstone-vpn` then `journalctl -u capstone-vpn -n 5 --no-pager -o cat; ip link show tun0; cat /proc/sys/net/ipv4/ip_forward; sudo nft list tables` | `Firewall rules removed`, `net.ipv4.ip_forward restored to 0`, `TUN tun0 closed`; tun0 gone; `0`; no `vpn_gateway` table (verified live 2026-10-06). Bring it back with `sudo systemctl start capstone-vpn` | 1 min |

> **The desktop app has no console window,** so it can't freeze the way a console can. If you use the CLI client instead: **after starting it, don't click inside its console window.** If its title ever shows **"Select"**, press **Esc**. Windows' QuickEdit selection pauses any program writing to that console. The current build switches QuickEdit off and never lets logging block the tunnel, but older builds are vulnerable, so keep the habit.

**Throughput talking point (step 4).**
- *"The link does 95 Mbit/s. Our VPN carries about 20 (20.5 measured with the CLI client, 19.6 with
  the desktop app) with full per-packet inspection for the ML detector. Without the inspection,
  the VPN path alone handles about 54."*
- *"During the test the server process sits at about 108% CPU: one of the Pi 3's four cores is
  saturated by our single-threaded Python data path, while the other three are mostly idle
  (load 1.0 of 4). So the limit is per-packet Python work on one core, not the network or the
  cipher. WireGuard's standard Linux implementation runs in the kernel, in C, and doesn't
  inspect packets. We'll measure it on the same Pi next week rather than guess."*

### Slide: done today vs next week

| **Done and verified** | **Next week** |
|---|---|
| Protocol v2, live: our own 1-RTT handshake (Noise IK pattern, built from primitives), per-user keys, forward secrecy, rekey every 120 s, access control and live revocation, DoS defences (mac1, cookies, rate limits), security log | Kill switch / DNS-leak **live** test on the Kali VM |
| **Desktop client app** (live-verified) and a **read-only gateway dashboard** at http://10.8.0.1:8080, sharing one design. The Pi runs the VPN and the dashboard as **boot services** | WireGuard comparison on the same Pi (Section 7.3) |
| Kill switch and DNS-leak protection in code and unit-tested; DNS forwarder running on the Pi | ML detector integration: **Manya** |
| Tests: **33 server + 29 client + 21 app + 14 dashboard** (plus 32 crypto, 20 handshake, 24 kill switch …) | Written report |
| Live: ping 2–4 ms; **about 20 Mbit/s** with full telemetry (20.5 CLI / 19.6 app; direct 94.8); one Pi core is the limit; clean v2 teardown | |

### The 5 questions most likely tomorrow

| Question | One-line answer | Full answer |
|---|---|---|
| Why build your own VPN instead of WireGuard? | So every packet is visible to the ML detector, and so we understand and can explain every byte. Security follows the same published design ideas. | Q13, Section 1.2 |
| What makes it secure? | Per-user X25519 keys, a handshake with forward secrecy, ChaCha20-Poly1305 with an authenticated sequence number, a 64-packet replay window, rekey every 2 minutes, and revocation. | Q7, Section 2.3c, Q2 |
| Why only ~20 Mbit/s? | Python in user space on a Pi 3, inspecting every packet: one core is saturated (~108% for the server process, load 1.0 of 4); the VPN path alone does ~54. We measured and fixed a 5.5× bottleneck. | Q16, Q6 |
| How do you know the defences work? | 33 server tests fire crafted bad packets at the real server code: tampering, replays, unknown keys, floods. Plus live access control and revocation. | Segment E, Section 7.5 |
| How does the ML part work? | **Manya, in progress.** The VPN already produces the per-packet telemetry feed. | Manya |

### If something fails

| Failure | Fallback |
|---|---|
| The app doesn't start or connect | Close it, then use the CLI client (step 2b). The app says "No answer from the Pi yet…" if the service isn't answering: check `systemctl status capstone-vpn` on the Pi |
| The Pi doesn't answer at all (`ssh` fails) | Power-cycle the Pi and wait ~60 s; the services start by themselves. **Cable:** reseat it; try `ssh alok@192.168.137.42` if `alok.local` doesn't resolve. **Wi-Fi:** check the laptop is on the same hotspot as the Pi (2.4 GHz); if the Pi fell back to its own `CapstoneVPN-Pi` network, join that and use `10.42.0.1` |
| The app says it can't resolve `alok.local` | The network blocks mDNS: set the Pi's IP as `"server"` in `client.conf` next to the app, then Connect again |
| The tunnel doesn't come up within 2 minutes | v1 rollback lines (Section 0), or the troubleshooting table in Section 0 |
| Nothing works | Run the self-tests (`cd ~/vpn && python3 vpn_server.py --selftest` on the Pi; the laptop suites from Section 3.1) and present the measured numbers from Section 5.1 |

---

## 0. Demo-day runbook

> **Presenter: Alok.** One page, for the morning of the demo. Each step points to the segment
> with the full explanation. The commands here are the same ones used there.

**Order: power on the Pi (the services start themselves) → laptop app → ping → health check.**

Since 2026-10-06 the Pi runs the VPN server (`capstone-vpn`) and the dashboard (`capstone-dashboard`)
as systemd services that start at boot. Installed once with `cd ~/vpn && sudo sh deploy/install_services.sh`;
see `GUI_README.md`. There's no server terminal to keep open, and a stray Ctrl+C can't stop the gateway.

| # | Where | Command | Healthy output |
|---|---|---|---|
| 1 | **T1, Pi** (`ssh alok@alok.local`; if the name doesn't resolve: cable `ssh alok@192.168.137.42`, the Pi's own Wi-Fi `ssh alok@10.42.0.1`) | `systemctl status capstone-vpn capstone-dashboard --no-pager` · live log: `journalctl -u capstone-vpn -f` (Ctrl+C only closes the log view) | Both `active (running)`. Log: `TUN tun0 up: 10.8.0.1/24 mtu 1420` · `1 authorised peer(s): alok-laptop=10.8.0.2` · `Telemetry worker: process` · `DNS forwarder on 10.8.0.1:53 -> …` · `Listening on udp://0.0.0.0:5555` (Segment A). After copying new server code: `sudo systemctl restart capstone-vpn` |
| 2 | **Laptop** | Double-click **`Launch CapstoneVPN.cmd`** → **Yes** (UAC) → **Connect**. CLI fallback (close the app first): `cd C:\Users\kolae\Desktop\VPN; .\.venv\Scripts\python.exe vpn_client.py` in an Administrator PowerShell | The app goes amber → orange with the "Connected for" timer; the journal shows `Session established with alok-laptop (10.8.0.2) at <laptop address>:<port>` (Segment B). The address may be the laptop's Wi-Fi IP (Windows' source-address choice); traffic still uses the cable |
| 3 | **T5, laptop** | `ping -n 4 10.8.0.1` | 4/4 replies, about 2–4 ms. A session should be established within about 3 s of starting the client (seen live 2026-10-06) |
| 4 | **T2, Pi** | the status check below, then `tail -n 3 ~/vpn/runtime/security.jsonl` | `up True`, `dns_forwarder True`, `alok-laptop … active True, handshakes ≥ 1`, no `auth_failed` or `replay_dropped` in `drops`; log shows `server_started` and `session_established` |

> **After starting the CLI client, don't click inside its console window.** If its title ever shows **"Select"**, press **Esc**. Windows' QuickEdit selection pauses any program writing to that console. The current build switches QuickEdit off and never lets logging block the tunnel, but older builds are vulnerable, so keep the habit.

Status check for step 4:

```bash
python3 -c "import json; d=json.load(open('/home/alok/vpn/runtime/status.json')); print('up', d['tunnel']['up'], 'dns_forwarder', d['tunnel'].get('dns_forwarder')); print('drops', d['drops']); [print(c['name'], c['tunnel_ip'], 'active', c['active'], 'handshakes', c['handshakes']) for c in d['clients']]"
```

**If something looks wrong:**

| Symptom | Meaning / action |
|---|---|
| The app says **"No answer from the Pi yet. Is the VPN service running on it?"** | `systemctl status capstone-vpn` on the Pi. If it's `failed`, `journalctl -u capstone-vpn -n 30` shows why (the service gives up after 5 failed starts in 60 s, e.g. a missing `server.key`); fix it, then `sudo systemctl restart capstone-vpn` |
| Client repeats `No handshake response yet; retrying …` | Server not running, wrong `server.pub`, or the laptop's key isn't in `peers.json` (`cd ~/vpn && python3 peers.py list`). The server logs `handshake_rejected` with the reason in `security.jsonl` |
| Client is running but **silent**: no status lines, no re-handshake, pings fail | Check the console title for **"Select"** (QuickEdit). Press **Esc**. If that doesn't help, restart the client; the current build disables QuickEdit and is immune |
| Client exits with `worker thread(s) died` | The fail-loud watchdog fired (Section 2.3). Restart the client |
| Client logs `No reply from the server for … s: re-establishing the session` | Normal recovery after a server restart (dead-session detection). It should reconnect within seconds |
| `ps -ef \| grep [p]ython3` shows **two** extra python3 processes | Normal: the telemetry child (`multiprocessing.spawn`, ~36 MB) and its `resource_tracker` helper (~12 MB), from the default `--telemetry-mode process` |
| `status.json` → `telemetry.ml_queue_dropped` keeps growing | Expected for now: no ML consumer is attached yet (the inference thread is still planned), so the bounded ML queue fills and further records are dropped. The VPN itself isn't affected |
| Telemetry child misbehaves (for example, high memory use) | `sudo systemctl stop capstone-vpn`, then run `cd ~/vpn && sudo python3 vpn_server.py --telemetry-mode thread` (the in-process fallback) by hand; `sudo systemctl start capstone-vpn` when done |
| After a **force-kill** of the server, a python3 process is still there | The telemetry child should exit on its own within about 1 s (unit-tested; not yet seen live). If one is left, find it with `pgrep -af multiprocessing` and stop it before restarting |
| Pi not on the Wi-Fi | `bash ~/vpn/deploy/setup_wifi.sh status` (over the cable). The network must be 2.4 GHz and saved with `setup_wifi.sh add`. Or fall back to the cable |
| Still not working after 2 minutes | **Roll back to v1** (below), or use the fallback plan (Section 3.9) |

**Rollback to v1** (from `MIGRATION_v2.md`; `psk.key` is unchanged on both machines). Stop the v2
service first, because two servers can't share UDP 5555 / tun0:

```bash
sudo systemctl stop capstone-vpn
cd ~/vpn && sudo python3 known_good/vpn_server.py --key-file ~/vpn/psk.key --status-file ~/vpn/runtime/status.json
```

Back to v2 afterwards: Ctrl+C the v1 server, then `sudo systemctl start capstone-vpn`.

```powershell
cd C:\Users\kolae\Desktop\VPN\known_good_v1; ..\.venv\Scripts\python.exe vpn_client.py --key ..\psk.key --wintun-dll ..\wintun.dll
```

**Preparing the remaining live items** (Wireshark, the Kali VM and kill switch, the WireGuard comparison,
a full rehearsal, attack evidence): see [Section 7, Prep guides](#7-prep-guides).

**Shutting down:** Disconnect in the app (or Ctrl+C the CLI client) first, then
`sudo systemctl stop capstone-vpn` on the Pi if you want the gateway down (Segment F). To power off the Pi safely,
`sudo shutdown -h now`; the services start again at the next boot. To check v2 leaves no
state behind, follow `MIGRATION_v2.md` → "Verify v2 teardown". It passed live on 2026-10-06.

---

## 1. Executive Project Summary

> **Presenter:** Alok opens with 1.1–1.5 (problem, motivation, architecture, data flow).
> **Manya** presents 1.6 (results).

### 1.1 Problem statement

Commercial VPNs encrypt traffic, but they are **blind to what they carry**. A compromised or
malicious client can launch a SYN flood, a port scan or a UDP flood *through* the encrypted tunnel,
and the gateway forwards it faithfully. Meanwhile, middleboxes on the path can't help, because they
only see ciphertext.

The one place that sees both the cleartext and the network context is the **VPN gateway itself**,
right after decryption. This project builds that gateway:

1. **A custom Layer-3 VPN** that we wrote and therefore fully understand. It uses a TUN device,
   UDP transport, ChaCha20-Poly1305 authenticated encryption, and a 64-packet anti-replay window.
2. **An ML anomaly-detection pipeline** fed by per-packet telemetry from the decrypted tunnel traffic.
   It turns packets into 1-second feature windows and classifies them with a Random Forest small
   enough to run on a Raspberry Pi 3.

### 1.2 Motivation: why build a VPN instead of using WireGuard?

- **Visibility.** WireGuard's standard Linux implementation runs in the kernel, so its packets
  are invisible to user-space code unless you add eBPF or packet capture. (User-space ports such
  as wireguard-go exist, but would still need modifying to export telemetry.) Our user-space data path *already holds each packet in
  Python*, so telemetry is just one O(1) `put_nowait` call.
- **Learning objective.** We implemented the hard parts ourselves: nonce construction, AEAD with
  associated data, replay protection, TUN ioctls, NAT and MSS clamping. Each one is something the
  panel can question us on.
- **Edge constraint.** The target is a 905 MB, 4-core ARM board without AES hardware instructions.
  That rules out heavy IDS stacks and deep learning, and it shaped every design decision.

### 1.3 High-level architecture

```
 ┌───────────────────────────── LAPTOP (Windows 11) / Kali VM ──────────────────────────────┐
 │                                                                                          │
 │  Applications (browser, ssh, curl, attack tools)                                         │
 │        │  route 10.8.0.0/24 (split tunnel)  or  0/1 + 128/1 (full tunnel)                │
 │        ▼                                                                                 │
 │  ┌───────────┐  read   ┌────────────────────────── vpn_client.py ───────────────────┐    │
 │  │ tun0      │ ──────▶ │ filter IPv6/multicast → seq++ → ChaCha20-Poly1305 (c2s key)│    │
 │  │ 10.8.0.2  │ ◀────── │ write ← AntiReplay.accept ← decrypt (s2c key)              │    │
 │  │ (Wintun / │         └──────────────────────────────┬─────────────────────────────┘    │
 │  │ /dev/net/ │                                        │ UDP datagram                     │
 │  │  tun)     │                                        │ [seq 8][nonce 12][ct][tag 16]    │
 └──┴───────────┴────────────────────────────────────────┼──────────────────────────────────┘
                                                         │  Ethernet / ICS 192.168.137.0/24
                                                         ▼
 ┌──────────────────────── RASPBERRY PI 3B (Debian 13, 192.168.137.42) ─────────────────────┐
 │                                                                                          │
 │  eth0 ─▶ UDP :5555 ─▶ ┌──────────────── vpn_server.py (one epoll loop) ───────────────┐  │
 │                       │ decrypt(c2s) → anti-spoof (src ∈ 10.8.0.0/24) → replay check  │  │
 │                       │        │                                     ▲                │  │
 │                       │        ▼ os.write                            │ encrypt(s2c)   │  │
 │                       │   ┌─────────┐   kernel routing + nftables    │                │  │
 │                       │   │  tun0   │ ─▶ NAT masquerade ─▶ eth0 ─▶ LAN / Internet     │  │
 │                       │   │10.8.0.1 │ ◀─ conntrack reverse NAT ◀──── replies          │  │
 │                       │   └─────────┘                                                 │  │
 │                       │        │ submit(ts, dir, pkt)   (O(1), drop if full)          │  │
 │                       └────────┼──────────────────────────────────────────────────────┘  │
 │                                ▼                                                         │
 │                  TelemetryWorker thread: parse IP/TCP/UDP header, Shannon entropy        │
 │                                │  telemetry dict  →  bounded queue  (+ JSONL log)        │
 │                                ▼                                                         │
 │                  feature_extractor.processflow()  →  14 features per 1-s window          │
 │                                ▼                                                         │
 │                  model_pipeline.AnomalyDetector  →  Random Forest  →  p(attack) > 0.85 ? │
 │                                ▼                                                         │
 │                  alerts / runtime/status.json  →  dashboard (planned)                    │
 └──────────────────────────────────────────────────────────────────────────────────────────┘

 OFFLINE (laptop): synthetic telemetry → processflow() → train RF → evaluate on held-out sessions
                   → confusion_matrix.png + metrics.json + model.pkl  ──scp──▶  Pi
```

The diagram shows the **v1** data path. **In v2** (Section 1.4b):
- Before any data flows, the client sends a 148-byte INITIATION and the server answers with a
  92-byte RESPONSE.
- Each DATA packet then carries an 8-byte header with the receiver's session index. The server
  uses it to find that session's keys in O(1).
- "Anti-spoof" becomes stricter: each peer may use **only its own** tunnel IP.

The telemetry and ML half is identical in both versions.

### 1.4 End-to-end data flow in one line

```
Client app → TUN → ChaCha20-Poly1305 → UDP → Pi server → decrypt + replay check → tun0/NAT
                                                       └→ telemetry → processflow() → Random Forest
                                                                                        → alert
Offline evaluation of that same Random Forest → Confusion Matrix + metrics.json
```

The confusion matrix belongs to the **offline evaluation path**. At runtime the model produces
per-window predictions and alerts. Both paths share the same `processflow()` code, so the model
is trained on exactly the features it sees in production.

### 1.4b Protocol v1 and v2: what is live

**v2 is live** between the laptop and the Pi (since 2026-10-05), and v1 is the rollback path. Confirm on demo day which one is running, and say so in the opening.

| | **v1: pre-shared key** | **v2: handshake** |
|---|---|---|
| Status | Live-verified earlier on 2026-10-05; now the **rollback / fallback** path, kept in `~/vpn/known_good/` (Pi) and `known_good_v1/` (laptop). Rollback steps are in `MIGRATION_v2.md` | **LIVE** (2026-10-05): session `alok-laptop` (10.8.0.2) established, `ping 10.8.0.1` 4/4 at 2–4 ms, rekeys every ~2 min, no auth or replay drops; `security.jsonl` shows `server_started` and `session_established` |
| Keys | One 32-byte PSK shared by everyone; HKDF splits it into two direction keys | Every client and the server have their own X25519 key pair; fresh session keys per connection |
| Who is a client? | Anyone holding the PSK | Only public keys listed in `peers.json`, each bound to one tunnel IP |
| Forward secrecy | No | **Yes**: ephemeral X25519 keys, rekey every 120 s, keys never used after 180 s |
| Replay after server restart | Possible once (replay state is in memory) | **Prevented.** Captured DATA belongs to a session that no longer exists, and each peer's newest handshake timestamp is **persisted** to `runtime/peer_state.json`, so a captured INITIATION is rejected even after a restart (`test_replayed_initiation_rejected_after_server_restart`; that build has run live since 2026-10-06; a live replay attempt is not yet done) |
| DoS on the handshake | n/a (no handshake) | mac1 (one HMAC before any DH), cookies above 50 initiations/s, per-source rate limit |
| DATA packet on the wire | `seq 8 · nonce 12 · ciphertext · tag 16` (64 B total overhead) | `type 1 · reserved 3 · receiver index 4` + the v1 record (72 B total overhead) |
| Kill switch / DNS | Standalone `killswitch.py`; no resolver on the Pi, so protected DNS fails closed | Client `--kill-switch` flag; DNS forwarder on 10.8.0.1:53, so protected DNS resolves through the tunnel |
| Security audit trail | Drop counters in `status.json` | Counters **plus** `runtime/security.jsonl` |

Talking point: *"v1 is the minimal secure tunnel we proved first. v2 replaces the shared key with a
per-user handshake: our own implementation of the published Noise IK pattern, built only from
the `cryptography` library's primitives. It adds identity, forward secrecy and DoS resistance.
The data-packet format underneath didn't change."*

### 1.5 Division of components

| Track | Owner | File | Lines (2026-10-06) | Responsibility | Status |
|---|---|---|---|---|---|
| A: Networking | Alok | `crypto_utils.py` | 630 | Wire format, AEAD, HKDF direction keys, anti-replay window | Done, 32 tests |
| A: Networking | Alok | `vpn_server.py` | 1998 | TUN, epoll loop, NAT/firewall, telemetry, status.json; v2: sessions, peers, DoS defences, DNS forwarder, security log | v2: 33 tests (Linux/Pi; 1 skipped without root), **live**. v1 (`known_good/`): rollback |
| A: Networking | Alok | `vpn_client.py` | 1673 | Linux TUN / Windows Wintun, routing, keepalive; v2: auto handshake, rekey, cookies, `--kill-switch` | v2: 29 tests on Windows / 30 on the Pi, **live** on the Windows laptop. v1 (`known_good_v1/`): rollback |
| A: Networking | Alok | `handshake.py` | 829 | Protocol v2: Noise-IK-style 1-RTT handshake (X25519, ChaCha20-Poly1305, SHA-256/HKDF), mac1 and cookies | 20 tests; **live** |
| A: Networking | Alok | `peers.py` | 294 | Public key → tunnel IP registry, access control, live revocation, `enroll` for new devices | 7 tests; **live** (1 peer: `alok-laptop`) |
| A: Networking | Alok | `security_log.py` | 160 | Rate-limited security event log, `runtime/security.jsonl` | 2 tests; **live** (`runtime/security.jsonl`) |
| A: Networking | Alok | `killswitch.py` | 1095 | Client kill switch + DNS-leak protection (nftables / Windows Firewall) | 24 tests (1 skipped on Windows); wired into the v2 client as `--kill-switch`; refuses `--enable` on the ICS laptop; live test pending |
| A: Networking | Alok | `attack_tests.py` | none | Endpoint attack suite | **On hold** (deleted; pending Alok's decision). Interim evidence: the server's v2 self-tests |
| A: Networking | Alok | `bench.py` | 410 | Data-path and live throughput benchmarks | v2 data path measured on the Pi (corrected method), now also `--with-telemetry` (predicted 21.3 Mbit/s with process telemetry); live VPN throughput **20.5 Mbit/s** median (2026-10-06), up from 3.7 |
| B: ML | Manya | `feature_extractor.py` | 477 | `processflow()`: telemetry → 14 window features | **Draft**, archived in `ml_draft/` (13 tests); Manya's final version pending |
| B: ML | Manya | `model_pipeline.py` | 946 | Synthetic data, RF training, metrics, `AnomalyDetector` | **Draft**, archived in `ml_draft/` (15 tests); Manya's final version pending |
| A: Desktop app | Alok | `vpn_gui.py` | 1093 | Windows client app (pywebview) driving `VPNClient`; UI in `ui/client/` | 21 tests; **live-verified** 2026-10-06 (19.6 Mbit/s through the app) |
| A: Dashboard | Alok | `dashboard.py` | 376 | Flask read-only view of `runtime/` at http://10.8.0.1:8080 | 14 tests (laptop and Pi); **live** as the `capstone-dashboard` boot service |
| Integration | Shared | inference thread in server | none | Queue → processflow → detect → `alerts.jsonl` | **Planned** (the demo uses `demo/monitor.py`, Section 6) |

> **Be upfront about the "planned" row and the ML drafts.** Panels respect a clear "done vs. future work" line far
> more than a demo that hides it. Our talking point: *"The interfaces are fixed and tested on both
> sides. The integration thread is about 40 lines that wire existing tested functions together.
> For the demo, a small monitor script does exactly that over SSH, once Manya's final model is in place."*

### 1.6 Results headline

> **⚠ Placeholder (ML, Manya):** this describes an *earlier draft* (now archived in
> `ml_draft/`), **not** Manya's final model. The 99.67 % figure is a synthetic-data draft
> result and **must not be quoted**.

> **Presenter: Manya.** These are the ML model's results.

| Metric (held-out **synthetic** sessions, n = 610 windows) | Value |
|---|---|
| Accuracy | **99.67 %** |
| Precision / Recall / F1 (Attack class) | 99.70 % / 99.70 % / 99.70 % |
| False-positive rate | 0.36 % (1 of 280 normal windows) |
| ROC AUC | 0.99998 |
| Confusion matrix | TN 279 · FP 1 · FN 1 · TP 329 |
| Hardest scenarios | ICMP flood 97.9 %, real-time UDP (VoIP-like) 98.2 % |

**Say this caveat before the panel does:** these scores show the pipeline works end to end on
traffic we generated. They are not evidence of real-world performance. The next step is evaluation
on captured tunnel traffic (`--telemetry-log`) and on public datasets (CIC-IDS2017).

---

## 2. File-by-File Technical Deep Dive

### 2.1 `crypto_utils.py`: the cryptographic core

> **Presenter: Alok**

**Core purpose.** Every byte that crosses the network passes through this file. It defines the
wire format, authenticated encryption, key derivation and replay protection. Both the server and
the client import it, so there is exactly one implementation of the protocol.

#### Wire format

```
 0               8                              20                    N-16        N
 +---------------+------------------------------+---------------------+-----------+
 | seq (u64 BE)  | nonce = 4 random || seq (8)  | ChaCha20 ciphertext | Poly1305  |
 |               |                              | (same len as IP pkt)| tag (16)  |
 +---------------+------------------------------+---------------------+-----------+
 |<---- header: struct "!Q12s" = 20 bytes ----->|<------- AEAD output ----------->|
```

Overhead per packet: 20 (header) + 16 (tag) = 36 bytes. With the outer IPv4 (20) and UDP (8)
headers that is **64 bytes**, which is why the tunnel MTU is 1420 (1420 + 64 = 1484 ≤ 1500).

> **In v2 this record is unchanged.** It is wrapped in an 8-byte header
> (`type u8 · reserved 3 · receiver index u32 LE`), giving 72 bytes of overhead
> (1420 + 72 = 1492 ≤ 1500, so the MTU stays 1420). What changes is **where the key comes
> from**: v1 derives the two direction keys from the shared PSK with HKDF, while v2 takes them
> from each handshake's `Split()` (Section 2.3c). The AEAD, the nonce layout, the
> authenticate-then-replay-check order and the 64-packet window all carry over, now kept *per
> session*.

#### Under-the-hood mechanisms

1. **AEAD with associated data.** `encrypt(pkt, seq, key)` calls
   `ChaCha20Poly1305.encrypt(nonce, pkt, aad=seq_bytes)`. The sequence number travels in clear
   (the receiver needs it before decrypting), but because it is the AAD, the Poly1305 tag covers it.
   Changing even one bit of the header makes `decrypt()` raise `DecryptionError`. This is tested by
   `test_tampered_seq_header_fails`, which rewrites the header and nonce *consistently* and still
   gets rejected.

2. **Nonce construction.** `nonce = secrets.token_bytes(4) + seq.to_bytes(8, "big")`.
   - ChaCha20-Poly1305 fails catastrophically if a (key, nonce) pair repeats: the XOR of two
     plaintexts leaks, and the Poly1305 key can be recovered, which allows forgeries.
   - The seq part guarantees uniqueness for one sender. The 4 random bytes protect against
     accidental reuse after a restart.
   - `decrypt()` checks that `nonce[4:] == seq` *before* running the crypto. A mismatch raises
     `MalformedPacketError`, so the cheap check rejects malformed packets first.

3. **Per-direction keys via HKDF-SHA256.** `derive_direction_keys(psk)` runs HKDF twice with
   different `info` labels (`"capstone-vpn v1 client->server"` / `"...server->client"`).
   - Both peers number packets from the clock, so client and server sequence numbers could collide.
   - Separate keys make a (key, nonce) collision between the two directions impossible.
   - A packet sealed with `c2s` can never be opened with `s2c`, which also stops reflection
     attacks (tested in `test_direction_keys`).

4. **Clock-based initial sequence.** `initial_seq() = time.time_ns() // 1000` (microseconds).
   - v1 has no handshake, so a restarted client must not restart at 0. If it did, the server's
     replay window, which remembers the old high-water mark, would reject everything as TOO_OLD.
     (In v2 every handshake creates a new session with its own window, so this matters less.)
   - Starting from the clock keeps sequence numbers increasing across restarts, as long as a
     sender stays under 10⁶ packets/s.
   - A u64 of microseconds overflows in about 584,000 years.

5. **AEAD object cache.** `@functools.lru_cache` on `_aead_for(key)` avoids rebuilding the cipher
   context for every packet on the Pi's hot path.

6. **Anti-replay: a 64-bit bitmask sliding window** (RFC 4303 §3.4.3 / RFC 6479 style).

   State is two integers per peer: `highest` (the largest accepted seq) and `bitmap`.
   Bit *i* set means "seq `highest - i` already received".

   ```
   seq:   highest-63 ... highest-2  highest-1  highest
   bit:        63    ...     2          1        0
   ```

   | Incoming `seq` | Action | Verdict |
   |---|---|---|
   | `seq > highest` | `bitmap = ((bitmap << shift) \| 1) & (2⁶⁴−1)`, `highest = seq`. A shift ≥ 64 resets `bitmap = 1`. | ACCEPT |
   | `highest − seq ≥ 64` | the packet is behind the window's left edge | TOO_OLD |
   | bit `(highest − seq)` set | seen before | DUPLICATE |
   | otherwise | `bitmap \|= 1 << (highest − seq)` (late but legitimate reordering) | ACCEPT |

   **Worked example.** Start with `highest = 100`, bits 0 and 2 set (seq 100 and 98 received).
   - Packet 103 arrives. Shift by 3: the old bit 0 moves to bit 3 and bit 2 moves to bit 5, then
     bit 0 is set for 103. Now `highest = 103`.
   - Packet 101 arrives. Offset 2, bit 2 is clear → ACCEPT, set bit 2.
   - Packet 101 is replayed. Offset 2, bit set → DUPLICATE.
   - Packet 30 arrives. Offset 73 ≥ 64 → TOO_OLD.

   The `& MASK` after the shift is what keeps the state at exactly 64 bits forever
   (`test_bitmap_stays_64_bits`).

7. **Ordering rule: authenticate first, then check for replay.** `accept()` is only called after
   `decrypt()` succeeds. Otherwise an attacker with no key could send a forged header with
   `seq = 2⁶⁴−2`, slide the window to the far right, and lock out the legitimate client. That would
   be a denial of service with zero cryptographic work.

#### Key functions and classes

| Symbol | Role |
|---|---|
| `encrypt(pkt, seq, key) → bytes` | Build nonce, AEAD-seal with AAD = seq, pack header |
| `decrypt(wire, key) → (seq, pkt)` | Length check → nonce/seq consistency → tag verify. Raises `MalformedPacketError` / `DecryptionError` |
| `pack_packet` / `unpack_packet` | Structural (de)serialisation with `struct "!Q12s"` |
| `derive_direction_keys(psk) → (c2s, s2c)` | HKDF-SHA256 key separation |
| `initial_seq()` | Clock-based starting counter |
| `AntiReplayFilter.accept / check / stats / reset` | Thread-safe (with a `threading.Lock`) window. `check()` is a side-effect-free pre-filter |
| `ReplayVerdict` | `ACCEPT / DUPLICATE / TOO_OLD`, feeds telemetry counters |
| `generate_key / load_key / parse_key` | 32-byte PSK from `$VPN_PSK` (hex/base64) or a key file |

---

### 2.2 `vpn_server.py`: the Raspberry Pi gateway

> **Presenter: Alok.** Mechanism 6 (the telemetry worker) is the hand-off to Manya's side. Alok
> explains how records are produced. What the features and model do with them is Manya's.
> Mechanisms 1–7 describe the core server, which is unchanged between versions. Mechanism 8
> covers the v2 additions, which have been **live since 2026-10-05** (v1 is the rollback).

**Core purpose.** Terminates tunnels from clients, injects their decrypted IP packets into the
Linux network stack, NATs them to the Internet, encrypts replies on the way back, and emits
telemetry for the ML pipeline, all from one non-blocking event loop.

#### Under-the-hood mechanism 1: `/dev/net/tun` and ioctls (`TunDevice`)

```python
fd  = os.open("/dev/net/tun", O_RDWR | O_NONBLOCK | O_CLOEXEC)
ifr = struct.pack("16sH22x", b"tun0", IFF_TUN | IFF_NO_PI)    # struct ifreq, 40 bytes
fcntl.ioctl(fd, TUNSETIFF, ifr)                                # TUNSETIFF = 0x400454CA
```

- `/dev/net/tun` is a character device (major 10, minor 200). Opening it gives an fd attached to
  the TUN driver. `TUNSETIFF` creates the `tun0` network interface and binds it to that fd.
- `0x400454CA` decodes as `_IOW('T', 202, int)`: direction write (`0x4…`), size 4 (`…04…`),
  type `'T'` = 0x54, number 202 = 0xCA.
- `IFF_TUN` (0x0001) means Layer 3: reads and writes are raw IP packets. `IFF_TAP` would give
  Ethernet frames. `IFF_NO_PI` (0x1000) removes the 4-byte packet-info prefix, so one `read()`
  returns exactly one IP packet.
- **Write path:** `os.write(fd, pkt)` makes the driver call `netif_rx()`, so the kernel treats
  `pkt` as if it had *arrived on* tun0. Routing, netfilter and NAT then apply as normal.
- **Read path:** `os.read(fd)` returns the next packet the kernel *routed out of* tun0, i.e.
  anything destined to 10.8.0.0/24.
- **Address, mask, MTU and UP** are set with `SIOCSIFADDR`, `SIOCSIFNETMASK`, `SIOCSIFMTU`,
  `SIOCGIFFLAGS` and `SIOCSIFFLAGS` ioctls on an ordinary `AF_INET` socket. This is what `ip addr`
  and `ifconfig` do internally. Bringing the link up makes the kernel install the connected route
  `10.8.0.0/24 dev tun0` automatically.
- The interface is **non-persistent**: `close(fd)` makes the kernel delete tun0 together with its
  address and routes. Teardown cannot leak state.

#### Under-the-hood mechanism 2: the packet path and its cost

```
INBOUND   UDP recvfrom (kernel→user copy 1) → decrypt → anti-spoof → replay → os.write(tun) (user→kernel copy 2)
          → routing → nftables forward → masquerade → eth0
OUTBOUND  eth0 → conntrack un-NAT → route to tun0 → os.read(tun) (copy 3) → encrypt → sendto (copy 4)
```

Every packet crosses the user/kernel boundary twice per direction. That is the price of a
user-space VPN (WireGuard avoids it by living in the kernel). What we get in return is that every
cleartext packet passes through Python, and that is our telemetry tap.

#### Under-the-hood mechanism 3: the single epoll loop (`VPNServer.run`)

- `selectors.DefaultSelector()` is **epoll** on Linux. Both the UDP socket and the TUN fd are
  registered for `EVENT_READ`.
- One `select(timeout=0.5)` syscall sleeps until either fd is ready, so the server uses 0 % CPU
  when idle. The timeout bounds how long Ctrl+C takes to be noticed.
- Each readiness event drains up to **`RX_BATCH = 64`** packets before yielding. This amortises
  the syscall cost without starving the other direction.
- Both fds are non-blocking. `BlockingIOError` (EAGAIN) means "queue empty", never "wait".
- Send failures (`BlockingIOError` on a full socket buffer) **drop the packet like a router
  would**. They never stall the loop.
- Socket buffers are raised to 4 MiB (`SO_RCVBUF/SO_SNDBUF`) to absorb bursts.

#### Under-the-hood mechanism 4: the inbound security pipeline (`handle_datagram`)

1. `decrypt()`: on failure, count `malformed` / `auth_failed` and drop.
2. **Anti-spoofing:** the inner packet must be IPv4 and `src ∈ 10.8.0.0/24`, and not `.0`, `.1`
   or `.255`. The check uses an integer mask: `(src & mask) == net`. Without it, a key holder could
   inject packets with arbitrary source IPs through our NAT.
3. **Per-client replay check**, keyed by *inner tunnel IP*, not by UDP endpoint. Replaying a
   captured datagram from a different source port is therefore still caught
   (`test_replay_from_new_endpoint_dropped`).
4. **Roaming:** only after a packet is authentic *and* fresh does its UDP source become the return
   endpoint. This handles NAT rebinding, and an attacker can't hijack the return path by replaying.
5. `os.write(tun_fd, pkt)`, then `telemetry.submit(...)`.

#### Under-the-hood mechanism 5: firewall and NAT (`Firewall`)

`setup()` writes `1` to `/proc/sys/net/ipv4/ip_forward` (remembering the old value) and loads
**one private nftables table**, so teardown is a single `nft delete table ip vpn_gateway`:

```
table ip vpn_gateway {
  chain forward {      type filter hook forward priority filter; policy accept;
    iifname "tun0" tcp flags syn tcp option maxseg size > 1380 tcp option maxseg size set 1380
    tcp flags syn tcp option maxseg size set rt mtu
    iifname "tun0" oifname != "tun0" accept
    iifname != "tun0" oifname "tun0" ct state established,related accept
    iifname != "tun0" oifname "tun0" drop       # nothing unsolicited enters the tunnel
  }
  chain postrouting {  type nat hook postrouting priority srcnat; policy accept;
    ip saddr 10.8.0.0/24 oifname != "tun0" masquerade
  }
}
```

- **MSS clamping to 1380** (= 1420 − 20 IP − 20 TCP). A client's SYN advertises the MSS that the
  *remote server* will use when sending back to it. Those replies must fit through the 1420-byte
  tunnel, so we lower the advertised MSS on SYNs coming *in* from tun0. This avoids relying on
  Path-MTU discovery, which ICMP-filtering networks often break.
- **Any uplink (2026-10-07):** the rules name only `tun0`, never the uplink, so the Pi can move between
  `eth0` and `wlan0` without a restart.
- **Masquerade** rewrites the source to the address of whichever interface the packet leaves by. Conntrack remembers the mapping and
  reverses it for replies.
- If `nft` is missing, it falls back to equivalent `iptables` rules (`-I` to add, `-D` to remove).
- **`teardown()` runs in a `finally` block**, so it executes on Ctrl+C, SIGTERM, startup errors or
  normal exit. This was verified live with the v1 server (2026-10-05): tun0, the nft table and
  `ip_forward` all returned to their original state. **Verified live again with the v2 server on
  2026-10-06:** a Ctrl+C logged `Firewall rules removed`, `net.ipv4.ip_forward restored to 0` and
  `TUN tun0 closed`, and `security.jsonl` recorded `server_stopped`. `MIGRATION_v2.md` →
  "Verify v2 teardown" has the full before-and-after check.

#### Under-the-hood mechanism 6: telemetry off the data path (`TelemetryWorker`)

- The data path calls only `submit()`, which does one `queue.put_nowait((ts, dir, pkt))`: O(1),
  never blocks. If the queue is full it increments `dropped_raw` and moves on.
- A separate thread does the expensive work: IP/TCP/UDP header parsing (`parse_packet`, which
  handles the IHL, TCP data offset and non-first fragments) and the per-byte Shannon entropy.
- Entropy uses numpy (`bincount` + a log₂ lookup table), at about 171 µs per 1400-byte packet on
  the Pi. The original pure-Python loop took about 1,613 µs and starved the VPN loop through the
  GIL in the first live test (Q16). A pure-Python fallback remains if numpy is missing. The two
  give the same value to 9 decimal places (`test_entropy_numpy_matches_pure_python`).
- When no one would receive a record (the ML queue is full and no log file is open), the thread
  skips parsing altogether (`test_telemetry_skips_parsing_when_nobody_listens`). `submit()` never
  blocks, and its drops are counted (`test_telemetry_submit_never_blocks_and_counts_drops`).
- Output records go into a **second bounded queue** (10,000) for the ML stage, plus an optional
  JSON-lines log (`--telemetry-log`).
- **Only the payload's entropy leaves this thread; raw payload bytes never reach the ML queue.**
  That is both a privacy property and a memory bound on the 905 MB Pi.
- **The data path never blocks on telemetry, but telemetry competes with it for CPU.** That cost
  was measured live (python3 at 100 % CPU and kernel `RcvbufErrors`, which means lost packets)
  and optimised 9.4×, from 1,613 to 171 µs per packet.
- **Telemetry now runs in a separate process by default** (`ProcessTelemetryWorker`,
  `--telemetry-mode process`). A spawned child process has its own interpreter and GIL, so
  parsing and entropy run in parallel on another of the Pi's 4 cores.
  - The VPN loop only appends to a list. Every 64 packets the batch goes, pickled once, into a
    bounded `multiprocessing.Queue`.
  - A relay thread moves the finished records into the **same** bounded ML queue, so contract #2
    is byte-identical.
  - `submit()` never blocks: if the inter-process queue is full, the whole batch is dropped and
    counted.
  - The child costs about 36 MB RSS.
  - Tests: `test_process_worker_matches_thread_worker`,
    `test_process_worker_never_blocks_when_child_is_slow`.
  - `--telemetry-mode thread` is the fallback.
  - Benchmarked with telemetry included, the process mode sustains +41 % (1420 B), +23 % (512 B)
    and +51 % (64 B) more than the thread mode (Q16). **Live (2026-10-06):** the child runs
    under the latest build, and live throughput (20.5 Mbit/s) matches the process-mode prediction.
  - Process overhead seen live: the telemetry child (~36 MB RSS) plus multiprocessing's
    `resource_tracker` helper (~12 MB RSS).
  - **Crash cleanup:** a clean shutdown (Ctrl+C, SIGTERM) stops the child. If the server is
    **force-killed** (SIGKILL or the OOM killer), the child exits on its own. There are two
    layers: Linux's `prctl(PR_SET_PDEATHSIG, SIGTERM)` signals it when the parent dies, plus a
    portable check every second that notices if its parent has gone.
    - Tests: `test_telemetry_child_exits_when_parent_is_killed` (a real parent is SIGKILLed; the
      child is gone within 5 s) and `test_telemetry_child_polling_fallback`.
    - Unit-tested; live confirmation pending.

#### Under-the-hood mechanism 7: `runtime/status.json`

Written every second by the loop thread. It is first written to `status.tmp`, then `os.replace()`
renames it into place. The rename is atomic on POSIX, so the dashboard never reads half a file.
It contains throughput (pps, kB/s), drop counters (`auth_failed`, `replay_dropped`,
`spoofed_source`, …), queue depths and per-client replay stats.

#### Under-the-hood mechanism 8: protocol v2 additions (live)

Mechanisms 1–3 and 5–7 are unchanged in v2. Mechanism 4, the inbound pipeline, becomes two
pipelines, chosen by the first byte of each datagram (`1` = INITIATION, `4` = DATA; anything
else, including v1-format packets, is counted as `malformed`). Both are ordered **cheapest check
first**, so junk is discarded before any expensive work:

| Step | Handshake INITIATION (148 B) | DATA |
|---|---|---|
| 1 | Exact length (free) | Receiver index → session lookup, O(1) (`unknown_session`) |
| 2 | **mac1**: an HMAC keyed with the server's *public* key, ≈84 µs (`bad_mac1`) | Session younger than 180 s (`expired_session`) |
| 3 | **Under load** (more than 50 initiations/s): no valid **cookie** (mac2) → send a 52-byte cookie reply, **do no DH** | ChaCha20-Poly1305 tag (`auth_failed`) |
| 4 | Per-source-IP token bucket, 5/s with burst 10 (`rate_limited`) | **Per-session** anti-replay window (`replay_dropped`) |
| 5 | X25519 + AEAD, ≈7 ms on the Pi (`decrypt_failed`) | Inner source IP must be **this peer's own** tunnel IP (`spoofed_source`) |
| 6 | Public key listed in `peers.json`? (`unknown_peer`: access control) | → write to tun0 |
| 7 | Timestamp newer than this peer's last one? (`replayed_initiation`) | |
| 8 | Per-peer minimum initiation interval of 50 ms (`initiation_flood`; `test_second_initiation_within_50ms_refused`) | |
| → | Send the 92-byte RESPONSE; the new session stays **pending** | |

- **Key confirmation.** A new session stays *pending* until the client's first DATA packet
  decrypts under it. That packet proves the client really derived the keys. Only then does the
  server promote it and start *sending* with it.
- **Rekey without loss.** The previous session is kept briefly, so packets already in flight
  still decrypt.
- **Sessions by index.** Each side picks a random 32-bit index, and DATA packets name the
  receiver's index. Lookup is O(1) without trial decryption, and indexes reveal nothing about
  identity.
- **Access control is per peer.** In v1 any source inside 10.8.0.0/24 was accepted. In v2 an
  authenticated user can't use *another* user's address (`test_peer_cannot_use_another_peers_ip`).
- **Revocation.** `peers.json` is re-read when it changes (`peers.py`). A removed key's sessions
  are dropped within about 1 s, and it can no longer complete a handshake.
- **DNS forwarder.** A small UDP DNS relay (`DNSForwarder`) listens on **10.8.0.1:53 only**, so
  it isn't an open resolver. It forwards to the Pi's resolver, which it reads from
  `/etc/resolv.conf` or takes from `--dns-upstream`. Transaction IDs are rewritten to random
  values, so queries from different clients can't collide and upstream replies can't be matched
  by guessing IDs. `--no-dns` turns it off.
- **Security log.** Rejections and security events above are also written to
  `runtime/security.jsonl` (Section 2.3d), **rate-limited** per event type. This includes
  `inner_not_ipv4` and `expired_session` drops (`TestSecurityLogCoverage`), so it's a summary of
  every *kind* of rejection, not one line per packet.
- **status.json.** Clients now also show a name, a key fingerprint, a handshake count and the
  session age.
- **Self-tests (33, Linux/Pi; 1 skipped without root).** They cover: process telemetry matching the thread worker, never blocking, and exiting when the server is killed; replayed initiation after a server restart;
  - unknown key, impostor server (mac1), another peer's IP, revocation
  - data replay (including from a new port), replayed initiation, forged and garbage packets
  - cookie challenge, spoofed-source flood with zero DH, per-source rate limit, session expiry
  - key confirmation, rekey continuity, and the DNS forwarder's ID rewriting

#### Key functions and classes

This is the **v2** server; the v1 rollback copy in `known_good/` still has v1's `ClientSession` design.

| Symbol | Role |
|---|---|
| `TunDevice.open/_configure/close` | TUNSETIFF + SIOCSIF* ioctls; non-persistent interface |
| `Firewall.setup/teardown` | ip_forward + private nft table; restores everything on exit |
| `VPNServer.handle_datagram` | Dispatches on the first byte, the message type: `1` INITIATION → `_handle_initiation`, `4` DATA → `_handle_data`. RESPONSE, COOKIE REPLY and v1-format packets are never expected at the server, so they are counted and logged as `malformed` |
| `VPNServer._handle_initiation` | Length → mac1 → cookie when under load → rate limit → X25519/AEAD → `peers.json` check → timestamp → interval → RESPONSE, creating a *pending* session |
| `VPNServer._handle_data` | Index → session lookup → expiry → AEAD → per-session replay window → key confirmation → per-peer source IP → tun write → telemetry |
| `VPNServer.handle_tun_packet` | Outbound: find the peer by destination IP → `peer.current` session → `Session.seal` → sendto |
| `VPNServer.maintenance` | Every ~1 s: reload `peers.json` (revocation), expire sessions, flush suppressed log lines |
| `VPNServer._load/_save_peer_state` | Persist each peer's newest handshake timestamp to `runtime/peer_state.json` atomically, so handshake-replay protection survives restarts |
| `VPNServer.run` | epoll loop + 1 Hz `write_status()` and `maintenance()` |
| `peers.Peer` / `peers.PeerRegistry` | Per-peer identity (key, tunnel IP) and live state: `current` / `previous` / `pending` sessions, endpoint, counters |
| `handshake.Session` | Per-session keys, indexes, its own `AntiReplayFilter`, rekey and expiry timers; `seal` / `open` |
| `TokenBucket` · `DNSForwarder` · `SecurityLog` | Per-source rate limit · 10.8.0.1:53 relay · `runtime/security.jsonl` |
| `parse_packet` / `shannon_entropy` | Telemetry record builder (AGENTS.md contract #2); numpy entropy |
| `ProcessTelemetryWorker` (default) / `TelemetryWorker` (`--telemetry-mode thread`) | Bounded, never-blocking producer for the ML pipeline; the default runs parsing and entropy in a separate process with its own GIL |
| `main()` | Root check, key loading, setup order, signal handlers, `finally` teardown |

---

### 2.3 `vpn_client.py`: cross-platform client

> **Presenter: Alok**

**Core purpose.** Captures the laptop's traffic for 10.8.0.0/24 (or for everything, in full-tunnel
mode), encrypts it to the Pi, and delivers the decrypted replies back to the OS. It runs on Linux
(native TUN, reusing `vpn_server.TunDevice`) and on Windows (the Wintun driver through `ctypes`).

#### Under-the-hood mechanisms

1. **Two threads instead of one epoll loop.**
   - The `tx` thread does TUN read → filter → encrypt → UDP send, and also sends keepalives.
   - The `rx` thread does UDP recv → decrypt → replay check → TUN write.
   - Both wait with a short timeout (`select()` on Linux, `WaitForSingleObject` on Wintun's read
     event on Windows).
   - Windows can't `select()` on a driver handle, which is why the client uses two threads.
   - `ctypes` releases the GIL during the DLL calls, so the threads really do run concurrently.

2. **Wintun (Windows).** This is the Layer-3 driver WireGuard uses on Windows; TAP-Windows emulates
   Ethernet instead.
   - Packets move through **two shared-memory ring buffers** of 4 MiB each:
     `WintunReceivePacket` / `WintunAllocateSendPacket` + `WintunSendPacket`.
   - When packets are already queued, receiving them needs no syscall.
   - The adapter GUID is deterministic (`uuid5`), so Windows reuses one network profile across runs
     instead of creating "Network 2, 3, …".
   - The address is set with `netsh`. Readiness is detected by retrying `bind()` until Windows'
     Duplicate Address Detection finishes.

3. **A connected UDP socket.** `sock.connect((server, 5555))` makes the kernel discard datagrams
   from any other source before Python sees them. Off-path injection is filtered for free, and AEAD
   plus anti-replay cover the rest (`test_connected_socket_ignores_other_senders`).

4. **Outbound filter (`outbound_drop_reason`).** Windows emits IPv6, mDNS, LLMNR and SSDP chatter
   on every new adapter. These are dropped *locally*: non-IPv4, wrong source, multicast
   (224–239.x) and broadcast. This saves bandwidth and keeps OS noise out of the ML telemetry.

5. **ICMP keepalive.** Every 10 s the client builds an ICMP echo to 10.8.0.1 by hand, with correct
   RFC 1071 checksums for both the IP and ICMP headers (`build_icmp_echo`, `inet_checksum`).
   - The Pi's kernel answers it.
   - The reply is matched by ICMP id `0x5650` ("VP") and *consumed* rather than delivered to the OS.
   - It registers the client on the server, keeps NAT mappings alive and measures RTT with
     `perf_counter`. (On Windows before Python 3.13, `monotonic()` ticks only every ~15.6 ms.)

6. **Full-tunnel routing trick** (`FullTunnelRoutes`):
   - First, pin a `/32` route to the VPN server via the *original* gateway. Otherwise the encrypted
     packets themselves would be routed into the tunnel, which is a loop.
   - Then add `0.0.0.0/1` and `128.0.0.0/1` via tun0. Together they cover all of IPv4, and a /1 is
     more specific than the default /0, so they win without the original default route being
     deleted. OpenVPN and WireGuard use the same trick.
   - On exit, the /1 routes disappear with the interface. Only the pinned /32 needs explicit cleanup.
   - **Safety interlock:** the client *refuses* `--full-tunnel` on Windows when the server is on
     the ICS subnet 192.168.137.0/24. The laptop is the Pi's gateway, so the Pi's NAT-ed traffic
     would loop straight back into the tunnel.

#### Protocol v2 additions (live)

The v2 client is the **initiator** of the handshake (Section 2.3c). Its tx thread checks the
session at least every 0.25 s:

| Situation | What the client does |
|---|---|
| No session yet, or the session is older than **120 s** | Send a 148-byte INITIATION (fresh ephemeral key) |
| No RESPONSE within **5 s** | Resend with a *new* ephemeral key |
| COOKIE REPLY (server under load) | Decrypt the cookie and resend at once with a valid mac2 |
| RESPONSE | Verify it; the new session becomes `current` and the old one stays as `previous`, so in-flight packets still decrypt; send an empty DATA packet at once (key confirmation) |
| Session older than **180 s** | Never used again |
| **Nothing authentic received for 15 s** (or 1.5 × the keepalive interval, whichever is longer), despite keepalives | Assume the session is dead (for example, the server restarted) and handshake again at once, as WireGuard does. Found live: before this, a client kept its stale session until the 2-minute rekey |

- **Early-packet queue.** Up to 32 packets the OS sends before the first handshake completes are
  held and flushed afterwards, so the first ping isn't lost.
- **Keys and files.** `client.key` (private, from `handshake.py genkey`) and `server.pub` replace
  `psk.key`. The client logs its own public-key fingerprint and the server's at startup.
- **`--kill-switch`** turns on `killswitch.py` (Section 2.3b) after the tunnel is up. DNS is
  forced to 10.8.0.1, and on Linux `/etc/resolv.conf` is repointed.
  - It **requires `--full-tunnel`**: in split-tunnel mode it would just cut off normal Internet.
  - It is **refused on the Windows ICS laptop**, like `--full-tunnel`.
  - A **clean** exit (Ctrl+C) lifts the switch. A **crash** deliberately leaves it on, so
    recovery is `killswitch.py --disable`.
- **Fail-loud worker threads.** Found live on 2026-10-06: the tunnel was **half-dead**. The
  receive thread had died on an unhandled exception while the send thread carried on, so packets
  went out but nothing came back.
  - The receive loop is now guarded, so one bad packet handler can't kill it.
  - A `check_threads()` watchdog, called by the main thread, **stops the client loudly**
    ("worker thread(s) died") if either worker thread dies.
  - Tests: `test_handler_error_does_not_kill_rx_thread`, `test_rekey_still_completes_after_handler_error`,
    `test_watchdog_stops_client_when_a_thread_dies`. Live confirmation is pending a client restart.
- **Robustness under a Windows console.** Found live on 2026-10-06: the CLI client **froze for
  about 68 minutes**. The likely cause was the Windows console's QuickEdit "Select" mode: one
  click in the console window pauses every thread that writes to it, and our worker threads log.
  The lesson is that the data path must never wait on logging. The fix:
  - On start the client switches QuickEdit off (`disable_console_quick_edit`), and restores it
    at exit. Without a console it does nothing.
  - Logging goes through a **bounded queue** (`DroppingQueueHandler`): if the console is stuck,
    log records are dropped and counted instead of blocking a thread. A `SafeQueueListener` with
    a timed stop writes them out.
  - Tests: `TestConsoleRobustness` (4).
- **Self-tests (29 on Windows, 30 on the Pi, including an end-to-end test against the real server).**
  They cover: re-handshake when the server goes silent (`test_rehandshake_when_server_goes_silent`); handshake then delivery of a queued packet; forged RESPONSE rejected; cookie
  challenge; retry when there's no response; rekey keeping the old session for in-flight packets;
  replay, forged and unknown-index packets dropped.

#### Key functions and classes

| Symbol | Role |
|---|---|
| `VPNClient._tx_loop / _rx_loop` | The two pump threads |
| `VPNClient.handle_datagram` | decrypt(s2c) → `replay.accept` → consume keepalive or write to TUN |
| `LinuxTun` | Thin wrapper over `vpn_server.TunDevice` (one TUN implementation for the whole project) |
| `WintunTun` | ctypes bindings, ring-buffer I/O, netsh configuration |
| `FullTunnelRoutes` | /32 pin + 0/1 + 128/1. Tested with an injected command runner (`test_full_tunnel_routes_linux`, `…_onlink_server_needs_no_pin`, `…_windows`) but **never run live** |
| `routing_mode_problem()` | Refuses `--full-tunnel` / `--kill-switch` on the ICS subnet, and `--kill-switch` without `--full-tunnel` (`test_ics_refusal`). The ICS check is the same `killswitch.ics_gateway_conflict()` used by standalone `killswitch.py --enable` |
| `build_icmp_echo / inet_checksum / match_keepalive_reply` | Hand-built ICMP with RFC 1071 checksums |
| `outbound_drop_reason` | Local filter for non-unicast-IPv4 OS chatter |

---

### 2.3b `killswitch.py`: client kill switch and DNS-leak protection

> **Presenter: Alok.** Status: code complete; `--selftest` 24 tests pass (1 skipped on Windows).
> **Live test pending.** What works depends on the protocol version that is live:
> - **v2 (live):** the v2 client runs it via `--kill-switch` (requires
>   `--full-tunnel`), and the v2 server runs a DNS forwarder on 10.8.0.1:53. Protected DNS
>   therefore **resolves through the tunnel**.
> - **v1 (rollback):** use the standalone `killswitch.py --enable`. There is no resolver on
>   10.8.0.1, so protected DNS **fails closed**: no leak, but no name resolution. Add `--dns none`
>   if names must resolve.

**Core purpose.** In full-tunnel mode, the client's `0/1` and `128/1` routes send all traffic into
`tun0`. If the client crashes or the tunnel drops, `tun0` disappears, its routes go with it, and
the OS **silently falls back to the real default route**. Traffic then leaks in cleartext, and
the user doesn't notice. The kill switch moves the rule "only the tunnel may talk to the
Internet" into the **OS firewall**, so it holds even when the VPN process is gone.

#### What is allowed out while the switch is on

| Allowed | Why |
|---|---|
| Loopback | Local services (for example a 127.0.0.53 stub resolver) |
| Anything through `tun0` | The tunnel itself |
| UDP to `server:5555` | The encrypted outer packets must still reach the Pi |
| DHCP (v4 67/68, v6 546/547) | The physical NIC keeps its address lease |
| DNS **only** to the VPN resolver (10.8.0.1), on Linux only via `tun0` | DNS-leak protection |
| Local LAN (RFC 1918, link-local, local multicast) | Optional; `--no-lan` blocks it too |

Everything else is blocked, IPv4 **and IPv6**, because the tunnel is IPv4-only.

#### Under-the-hood mechanisms

1. **Linux: one private nftables table** (`table inet vpn_killswitch`).
   - It has an `output` chain with **`policy drop`**. `inet` covers IPv4 and IPv6 in one table.
   - **Key nftables property:** a packet must be accepted by *every* base chain on a hook. So
     another table's `accept` can't override our drop.
   - The ruleset loads as **one atomic `nft -f -` transaction**, and `nft delete table inet
     vpn_killswitch` undoes all of it. No other firewall rules on the machine are touched (the
     same pattern as the server's `vpn_gateway` table).
   - Rule order matters. The DNS rules (`th dport 53 oifname "tun0" ip daddr 10.8.0.1 accept`,
     then `th dport 53 reject`) come **before** the generic tunnel and LAN accepts, which would
     otherwise let DNS through.
   - Blocked traffic gets `reject`, not a silent drop, so applications fail fast instead of
     hanging.
   - `--resolv-conf` backs up `/etc/resolv.conf`, copying a symlink as a symlink, and points it
     at the VPN DNS. Disable moves the original back.

2. **Windows: the firewall's rule-precedence model forces a different design.** In Windows
   Defender Firewall, **block rules beat allow rules**, and the profile's default action only
   applies when no rule matches. So the Linux recipe ("block everything, then allow exceptions")
   doesn't translate: a "block all" rule would also beat our allow rules. It uses three layers:
   1. **Default outbound action = Block** for all profiles. The original setting is first saved
      to `C:\ProgramData\CapstoneVPN\killswitch-state.json`, and is never overwritten while that
      file exists, so a re-enable after a crash keeps the *true* original.
   2. **Allow rules** for tunnel, server, DHCP, loopback and LAN. The tunnel is matched by
      *local address* 10.8.0.0/24. Windows' strong host model means a packet can only leave
      through the interface that owns its source address, and this keeps working when the Wintun
      adapter is recreated.
   3. **Block rules** for leaks that the default policy alone misses. Windows ships *enabled*
      outbound allow rules (Core Networking DNS, Teredo, IP-HTTPS), and apps add their own; those
      would punch through a default-block policy. Block rules beat them:
      - IPv4 Internet: sent from outside the tunnel subnet to anything that isn't LAN, loopback
        or the server.
      - All IPv6 except loopback, link-local and ULA.
      - Port 53 to anything except the VPN DNS.

      Firewall rules can only list addresses, not "everything except", so the code computes the
      **complement ranges** in Python.
   - A preflight check **refuses to enable** if any firewall profile is off, because the switch
     would then silently do nothing.
   - **ICS guard.** On Windows, `--enable` **refuses** (exit code 2, before touching the firewall)
     when the VPN server is on the ICS subnet 192.168.137.0/24. That is the laptop that *is* the
     Pi's Internet gateway, where a kill switch would cut the laptop's own Internet and the Pi's
     upstream. `--plan`, `--status` and `--disable` are never blocked. The rule
     (`killswitch.ICS_SUBNET` + `ics_gateway_conflict()`) is shared with `vpn_client.py`, so the
     two can't drift apart, and there is no override flag (`TestICSGuard`, 5 tests).

3. **Fail-closed on crash, on purpose.** The rules live in the kernel or the Windows firewall
   store, not in the Python process. If the client crashes, the block **stays** and the machine
   stays offline (apart from LAN and the Pi) until someone deliberately runs `--disable`. A crash
   must not cause a leak.
   - **Recovery:** `sudo python3 killswitch.py --disable` on Linux, or
     `python killswitch.py --disable` in an Administrator PowerShell on Windows. If the Windows
     state file was lost, add `--reset-policy` to reset outbound to Allow.
   - `--disable` needs no memory of the crashed process: it finds everything by fixed names
     (the nft table name, and the `CapstoneVPN-KillSwitch*` rule prefix).
   - The Linux table is non-persistent and a reboot clears it. **Windows rules persist across
     reboots**, so always run `--disable` there.

4. **Transactional enable.** If any required step fails, the switch is **rolled back
   automatically**, so it is never left half-installed. The one optional step, setting tun0's DNS
   on Windows, may fail when the adapter doesn't exist yet, and the firewall still prevents leaks
   in that case.

5. **Plan-first design.** Every command is built as an explicit list first (`plan()`), and
   `enable()` just runs it. `--plan` prints exactly what would run, without admin rights and
   without changing anything. The self-tests check the plan with a fake runner that executes
   nothing, plus the real PowerShell parser (parse only) and `nft -c` where available.

6. **Input validation.** The interface name, server IP, port, subnet and DNS address are all
   validated before being put into nft, netsh or PowerShell commands. This is an
   injection-safety measure.

**Known limit: DNS-over-HTTPS.** DNS over port 443 looks like ordinary HTTPS and can't be caught by
a port rule. With the switch on it still goes *through the tunnel*, so it doesn't leak to the
LAN; it just doesn't use our resolver.

#### Key functions and CLI

| Symbol / flag | Role |
|---|---|
| `KillSwitch.plan()` / `disable_plan()` | Exact command lists; nothing executed |
| `KillSwitch.enable()` | Admin check → preflight → run steps → **roll back on failure** |
| `KillSwitch.disable()` | Idempotent, best-effort removal by fixed names; safe after a crash |
| `nft_ruleset()` / `windows_rules()` | The Linux ruleset / the Windows rule list |
| `complement_ranges()` | "Everything except X" as explicit address ranges, for Windows rules |
| `--plan` · `--enable` · `--disable` · `--status` · `--selftest` | Modes (`--plan` and `--selftest` need no admin) |
| `--server-ip` · `--server-port` · `--tun` · `--tunnel-subnet` · `--dns <ip>\|none` · `--no-lan` · `--resolv-conf` · `--reset-policy` · `--platform` | Options (`--platform linux\|win32` works only with `--plan`) |

---

### 2.3c `handshake.py`: the protocol v2 key exchange

> **Presenter: Alok.** Status: **live since 2026-10-05** (laptop ↔ Pi), 20 self-tests.
> Say it precisely: *"our own implementation of the Noise IK pattern, built from `cryptography`
> primitives"*. It is **not** a certified or audited Noise implementation, and it doesn't use
> any Noise or WireGuard library.

**Core purpose.** v1 has one shared key, which means no per-user identity, no forward secrecy,
and replay state that a server restart loses. v2 gives every client and the server their own
**X25519 key pair** and runs a **1-round-trip handshake** per connection. The handshake derives
brand-new session keys, which are discarded after at most 3 minutes.

**Primitives** (all from the `cryptography` package): X25519 for Diffie-Hellman,
ChaCha20-Poly1305 for AEAD, SHA-256 for hashing, and HKDF built from HMAC-SHA256.

#### The message pattern (Noise "IK")

"IK" means the **I**nitiator (client) already **K**nows the server's static public key
(`server.pub`), and sends its own static key **I**mmediately, encrypted.

```
INITIATION  client → server  (148 B):  e, es, s, ss, {timestamp}
RESPONSE    server → client  ( 92 B):  e, ee, se, {}
```

| Token | Meaning | What it buys |
|---|---|---|
| `e` | Sender's fresh **ephemeral** public key, in clear | Freshness |
| `es` | DH(client ephemeral, server static) | Only the real server can read the rest of the initiation |
| `s` | Client's static public key, **encrypted** | **Identity hiding**: an observer can't tell who is connecting |
| `ss` | DH(client static, server static) | Authenticates the client |
| `ee` | DH(client ephemeral, server ephemeral) | **Forward secrecy** |
| `se` | DH(client static, server ephemeral) | Client confirms the server's freshness |

- Every DH output is folded into a **chaining key** with HKDF (MixKey).
- Every transmitted byte is folded into a **transcript hash** (MixHash), which is used as AEAD
  associated data. Tampering with *any* byte, or an attacker in the middle, makes a later AEAD
  check fail.
- After the RESPONSE, both sides run **Split()** to get two 32-byte transport keys, one per
  direction. These replace v1's HKDF(PSK) direction keys and feed the unchanged `crypto_utils`
  DATA record.

#### Security properties and how each is enforced

| Property | Mechanism | Evidence (self-test) |
|---|---|---|
| Mutual authentication | Only the server's private key can produce a valid RESPONSE; only a registered client key passes `ss` and the `peers.json` check | `test_response_from_impostor_rejected`, `test_wrong_server_key_fails` |
| Forward secrecy | Session keys depend on ephemeral keys that are never stored and are dropped after the handshake (Python can't guarantee memory wiping); rekey every **120 s**, keys rejected after **180 s** | `test_forward_secrecy_fresh_keys_each_time` (fresh keys per handshake; forward secrecy itself is a design property of `ee`, not unit-testable), `test_rekey_and_expiry_timers` |
| Identity hiding (from passive observers) | Client static key travels encrypted under `es` | `test_identity_hidden_on_wire` |
| Integrity of the handshake | Transcript hash as AD; flipping any one of the **108 protected initiation bytes** (8–115) fails | `test_every_initiation_byte_is_protected`, `test_tampered_response_rejected` |
| Handshake replay protection | 12-byte authenticated timestamp (seconds + nanoseconds); the server requires it to be newer than the peer's last one. **Persisted per peer** to `runtime/peer_state.json`, so it survives server restarts | `test_timestamp_monotonic` + server `test_replayed_initiation_rejected`, `test_replayed_initiation_rejected_after_server_restart` |
| Response binding | A RESPONSE only completes the initiation it answers | `test_response_for_other_initiation_rejected` |
| Invalid-curve safety | Low-order X25519 points (an all-zero shared secret) are rejected | `test_low_order_point_rejected` |
| Correct KDF | HKDF checked against the published **RFC 5869 A.3** test vector (PRK and OKM) | `test_hkdf_rfc5869_published_vector`, `test_hkdf_matches_rfc5869` |

#### DoS defences (the handshake is the expensive part)

A full handshake costs about **15 ms on the Pi**, of which the server's share is ≈6.8 ms, or
roughly 148 handshakes/s. These are Track A's measurements. An attacker could try to exhaust
that, so there are three layers:
1. **mac1** = HMAC(SHA-256("mac1----" ‖ server public key), message). Anyone who knows the
   server's *public* key can compute it, but random Internet noise can't. Checking it costs
   **≈84 µs, about 80× cheaper than a handshake**, and happens *before* any X25519 work.
2. **Cookies.** When the server sees **more than 50 initiations/s**, it stops doing DH for
   sources that haven't proven their address. It replies with a 52-byte encrypted cookie,
   HMAC(secret, ip:port), whose secret rotates every 120 s, so the server stores no per-source
   state. The client must echo it as **mac2**. A spoofed-source flood never receives the cookie,
   so it costs the server **zero DH** (server test `test_spoofed_flood_costs_no_dh`). The cookie
   reply is AEAD-bound to the triggering message's mac1, so it can't be replayed against
   another handshake.
3. **Rate limits.** The server allows 5 handshakes/s per source IP (burst 10), and each peer must
   wait at least 50 ms between accepted initiations.

#### Key functions and CLI

| Symbol | Role |
|---|---|
| `create_initiation` / `consume_initiation` | Client builds / server verifies message 1 |
| `create_response` / `consume_response` | Server builds / client verifies message 2 |
| `SymmetricState` (`mix_hash`, `mix_key`, `encrypt_and_hash`, `split`) | The Noise symmetric state: chaining key + transcript hash |
| `verify_mac1`, `CookieChecker`, `open_cookie_reply` | DoS layer |
| `Session` | Per-session transport keys, index, replay window, `needs_rekey` / `expired` timers |
| `(umask 077; python3 handshake.py genkey > client.key)` · `pubkey client.key` | Key generation (base64) and public-key export; `fingerprint()` = first 10 base64 chars, for logs. On Windows, a plain PowerShell `>` now works: `handshake.read_text_file()` accepts UTF-8 and UTF-16 files with a byte-order mark, which is what Windows PowerShell 5.1 and 7 write (`test_key_files_with_bom_and_utf16_load`; a bad key gives a clear error, `test_bad_key_gives_clear_error`). `cmd /c "python handshake.py genkey > client.key"` still works, but is no longer required. Found and fixed 2026-10-06 |

---

### 2.3d `peers.py` and `security_log.py`: access control and audit trail

> **Presenter: Alok.** Status: **live** (6 + 2 self-tests). The Pi's `peers.json` holds `alok-laptop` → 10.8.0.2.

**`peers.py`: who may connect, and as which address.**
- `peers.json` lists each authorised client as `{name, public_key, tunnel_ip}`. The server
  accepts a handshake **only** from a listed key, and DATA **only** with that peer's own tunnel IP
  as the source. An authenticated user therefore can't impersonate another user's address.
- **Revocation:** run `peers.py remove --name kali-vm` (or edit the file). The running server
  notices the change within about **1 s**, drops that peer's sessions, and logs `peer_revoked`.
  The key can no longer complete a handshake.
- **CLI:**
  - `peers.py add --name <n> --pubkey <base64|file> --ip 10.8.0.x`
  - `peers.py remove --name <n>`
  - `peers.py list`
  - `peers.py enroll --name <n>` (new device: creates its key pair, takes the next free IP and writes
    `clients/<n>/{client.key, server.pub, client.conf}` to copy into that device's app folder)
  - `peers.py --selftest` (7 tests)

  `MIGRATION_v2.md` shows the full flow for adding the Kali VM.

**`security_log.py`: `runtime/security.jsonl`.**
- Each security-relevant event (handshake results, authentication failures, replays, spoofing,
  cookies, rate limits, revocations, session start and expiry) becomes one JSON line, for example
  `{"ts": …, "event": "handshake_rejected", "severity": "warning", "reason": "unknown_peer", "src": "192.168.137.1:58202", …}`.
- **Severities:**
  - `info`: normal operation (`session_established`, `peer_roamed`)
  - `warning`: rejected input (`auth_failed`, `malformed`, `cookie_challenge`)
  - `alert`: likely attack (`replay_dropped`, `spoofed_source`, `rate_limited`, and the
    `unknown_peer`, `replayed_initiation`, `initiation_flood` and `decrypt_failed` reasons)
- **Rate-limited per (event, reason):** at most 5 lines/s each. Excess events are counted and
  summarised once per second as a `suppressed` line. An attacker who controls how often events
  happen still can't fill the Pi's SD card.
- The format is stable, so the planned dashboard and the ML side can tail it.

---

### 2.3e `vpn_gui.py` and `dashboard.py`: the desktop app and the gateway dashboard

> **Presenter: Alok.** Built 2026-10-06; the app was live-verified against the Pi the same day
> (connect, ping 2–4 ms, rekeys, **19.6 Mbit/s** through the tunnel).

**What they are.** Two front ends with one shared design system (`ui/theme.css`, "Sunrise": a warm
gradient, a navy hero card, cream cards, bundled fonts, so it works fully offline):

| | Desktop app (`vpn_gui.py`, laptop) | Gateway dashboard (`dashboard.py`, Pi) |
|---|---|---|
| Role | Connect/disconnect and watch your own tunnel | Read-only view of the whole gateway |
| How it works | pywebview: a native window rendering `ui/client/` (Edge WebView2). Runs `vpn_client.VPNClient` **in-process**: the same tested client code as the CLI, no second implementation | Flask, **GET-only**; reads `runtime/status.json` + `runtime/security.jsonl`; never touches the data path |
| Launch | Double-click `Launch CapstoneVPN.cmd` (pythonw, so no console; asks for Administrator via UAC) | Boot service `capstone-dashboard`; open **http://10.8.0.1:8080/** from a connected client |
| Screens | Home (blob orb with live Mb/s, session timer, Connect), Stats (throughput chart, Live path), Security (suite, key fingerprints, drop counters, routing locks), Activity (handshakes, rekeys). ≥ 900×600 → two phones side by side | Tunnel facts, authorised peers, live throughput, security event timeline, packet counters, telemetry, "Anomaly detection: Awaiting model" (switches on automatically when Manya's `metrics.json` / `alerts.jsonl` exist) |
| Tests | **21** (`vpn_gui.py --selftest`: fake TUN + loopback fake server; watchdog, routing locks, bursty-rate smoothing, local-only UI server) | **14** (`dashboard.py --selftest`, on the laptop and the Pi: methods → 405, headers, stale data, .jsonl tailing) |

**Design rules that are also security and honesty rules** (worth saying in the viva):
- **Honest data only.** Every number comes from the real client/server; unknown values show "—", never
  a made-up figure. A design-review demo mode exists, but it's off by default and shows a striped
  "Demo data" banner.
- **No over-claims in the UI.** It says traffic is encrypted *between this PC and the Pi*, never "end to
  end", "anonymous" or "your IP is hidden" (in split mode, normal Internet traffic doesn't use the VPN).
- **Fail loud.** If a VPN worker thread dies, the app shows a red "The VPN stopped" overlay, never a fake
  "connected" (the client's `check_threads()` watchdog, Section 2.3).
- **Safety locks come from the client, not the UI.** Full tunnel and the kill switch show as locked with
  the reason from `vpn_client.routing_mode_problem()` (the ICS rule); the UI can't bypass them.
- **Least privilege on the Pi.** The dashboard runs as the normal user, binds to **10.8.0.1** (so only VPN
  clients can reach it), allows only GET, and sends `Content-Security-Policy: default-src 'self'`,
  `X-Frame-Options: DENY` and `nosniff`.
- **Can't freeze.** The app has no console (no QuickEdit pauses), and its logging is non-blocking.

**Operations.** The Pi runs both as systemd services (`deploy/install_services.sh`): the VPN unit as root
(TUN/nft need it), restarting on failure but giving up after 5 failed starts in 60 s; the dashboard as
the normal user, starting after the VPN. A Ctrl+C in some terminal can no longer stop the gateway.

---

### 2.4 `feature_extractor.py`: packets to features

> **⚠ Placeholder (ML, Manya):** this describes an *earlier draft* (now archived in
> `ml_draft/`), **not** Manya's final model. The 99.67 % figure is a synthetic-data draft
> result and **must not be quoted**.

> **Presenter: Manya (Member 3).** Included here as reference for Alok; Manya defends it.

**Core purpose.** Converts a stream of per-packet telemetry dicts into a fixed-schema numeric
table, one row per 1-second window, that a classifier can consume. `processflow()` and
`FEATURE_COLUMNS` are the contract between the networking and ML tracks.

#### Under-the-hood mechanisms

1. **Window bucketing.** `win = floor(ts / window_size)`. Windows are aligned to the epoch clock,
   so consecutive batches land on the same grid.

2. **Vectorised indicator columns.** Each packet gets boolean columns: `is_tcp`, `is_udp`,
   `is_icmp`, `syn` (SYN set **and ACK clear**, so SYN-ACKs don't count), `fin` and `rst`.
   - With these, every feature becomes a pandas `groupby` sum or mean, with no Python loop per
     packet.
   - Measured: **50,000 records in 71 ms** on the laptop.

3. **Inter-arrival time.** `df.groupby("win")["ts"].diff()` gives the gap to the previous packet in
   the same window. `iat_std` uses the population standard deviation (`ddof=0`), so a single-packet
   window yields 0.0 instead of NaN.

4. **Shannon entropy.**

   $$H(X) = -\sum_{x=0}^{255} p(x)\,\log_2 p(x), \qquad p(x) = \frac{\text{count of byte } x}{n}$$

   It is computed with `np.bincount(..., minlength=256)`. The range is 0 to 8 bits/byte:

   | Payload | H (bits/byte) |
   |---|---|
   | All zeros / one repeated byte | 0.0 |
   | `"abab"` | 1.0 |
   | HTTP headers, DNS names (ASCII text) | ~4–5.5 |
   | TLS records, compressed or encrypted data | ~7.6–8.0 |
   | Perfectly uniform (all 256 values equally often) | 8.0 |

   A payload-less packet (a pure SYN or ACK) is 0.0 by convention.

5. **Robustness.**
   - Bad records are skipped individually (`_normalise_record` returns None).
   - Alias keys (`timestamp`, `src_ip`, `protocol`) are accepted for dataset imports.
   - The output is guaranteed float64 and finite, in `FEATURE_COLUMNS` order.
   - An empty input gives a zero-row frame with the correct columns.

6. **No scaling, on purpose.** A per-batch scaler would make a 1-window flood look normal
   relative to itself. Random Forests are scale-invariant anyway.

#### The 14 features and why each one exists

| Feature | Catches | Normal looks like |
|---|---|---|
| `pps`, `bps` | Volumetric floods | Tens to hundreds of pps for one client |
| `iat_mean`, `iat_std` | Tight-loop tools: small mean, **tiny std** | Bursty traffic, with std ≥ mean |
| `entropy_mean` | Zero-filled or patterned flood payloads (≈0), tunnel-in-tunnel (≈8) | A mix of ACKs (0) and TLS (≈7.9) |
| `tcp/udp/icmp_ratio` | Protocol-mix skew (UDP/ICMP floods) | Mostly TCP plus some DNS |
| `syn_ratio` | SYN flood, SYN scan | < 0.2 (handshakes complete) |
| `fin_ratio`, `rst_ratio` | FIN/XMAS scans, closed-port RST storms | Near 0 |
| `uniq_dst_ports` | Port scans (many ports, low volume each) | A handful (443, 53, …) |
| `pkt_len_mean`, `pkt_len_std` | Fixed-size flood packets (std ≈ 0) | A mix of 52-byte ACKs and 1400-byte data segments |

These correspond to the standard CIC-IDS2017 / NSL-KDD flow features (Flow Packets/s, Flow IAT
Mean/Std, flag counts, Packet Length Mean/Std). We compute them **per time window** instead of
per 5-tuple flow, because that is cheaper on the Pi and suits a single-client tunnel.

#### Key functions

| Symbol | Role |
|---|---|
| `FEATURE_COLUMNS` | The 14-column contract (order matters; `load_model` verifies it) |
| `processflow(batch, window_size=1.0) → DataFrame` | Indexed by `window_start` (epoch seconds) |
| `shannon_entropy(bytes) → float` | Vectorised entropy, usable by the server |

---

### 2.5 `model_pipeline.py`: training, evaluation, inference

> **⚠ Placeholder (ML, Manya):** this describes an *earlier draft* (now archived in
> `ml_draft/`), **not** Manya's final model. The 99.67 % figure is a synthetic-data draft
> result and **must not be quoted**.

> **Presenter: Manya (Member 3).** Included here as reference for Alok; Manya defends it.

**Core purpose.** Produces a trained, version-pinned classifier (`model.pkl`), the evaluation
deliverables (`confusion_matrix.png`, `metrics.json`, a console classification report), and the
runtime `AnomalyDetector` that turns feature rows into verdicts and alerts.

#### Under-the-hood mechanisms

1. **Packet-level synthetic data.**
   - Traffic is generated as *telemetry records* in exactly the server's format, then run through
     the **real** `processflow()`. The model never sees hand-drawn feature distributions.
   - Arrival processes are modelled explicitly:
     - Poisson (`_poisson_times`)
     - constant-rate with jitter, like a tight-loop tool (`_regular_times`)
     - on/off bursts with geometric burst sizes and exponential gaps, like a human
       (`_bursty_times`)

2. **Ten scenarios, including deliberate hard cases.**

   | Normal (label 0) | Attack (label 1, always overlaid on background user traffic) |
   |---|---|
   | browsing, streaming, **bulk transfer** (flood-like rate), **real-time UDP** (constant rate like a flood), idle | SYN flood, UDP flood (zero, random or patterned payload), ICMP flood, port scan (SYN/FIN/XMAS/NULL), **low-rate flood** (15–120 pps) |

   Bulk transfer and VoIP are *hard negatives*, and low-rate floods are *hard positives*. They
   force the model to combine features instead of thresholding `pps`.

3. **Leakage-free split.** `GroupShuffleSplit` by **session** (test_size = 0.25). Windows within
   one session are strongly correlated, so a random per-window split would leak near-duplicates
   into the test set and inflate accuracy.

4. **Model.**
   - `RandomForestClassifier(n_estimators=150, max_depth=14, min_samples_leaf=2,
     class_weight="balanced")`.
   - It trains with `n_jobs=-1` on the laptop, then is set to `n_jobs=1` for inference, because
     batches on the Pi are tiny and thread start-up would cost more than it saves.
   - `predict_proba` is the average of the leaf class distributions across the 150 trees.

5. **Two-level verdict.**
   - `prediction` comes from `model.predict`, i.e. majority vote at p > 0.5.
   - `high_risk` means `attack_probability > 0.85`.
   - Only high-risk windows produce alerts, which trades a little recall for far fewer false
     alarms on an operator's screen.

6. **Model bundle and version pinning.**
   - `model.pkl` is a joblib dict holding `{model, feature_columns, versions, trained_at, training}`.
   - `load_model()` **raises** if the feature columns differ and **warns** if the scikit-learn or
     numpy version differs.
   - The draft pinned both machines to `requirements-ml.txt` (scikit-learn 1.8.0, numpy 2.4.4,
     pandas 3.0.2).
   - **⚠ Found 2026-10-06 (Manya to decide):** those pins don't match the Pi's service.
     `capstone-vpn` runs the system `python3` (3.13), so an in-server inference thread gets its
     libraries from apt: scikit-learn 1.4.2, pandas 2.2.3, joblib 1.4.2 (candidates, not yet
     installed) and numpy 2.2.4 (installed). To keep `model.pkl` loadable (contract #4), train
     with exactly those versions on Python 3.11 or 3.12 (scikit-learn 1.4.2 has no 3.13 wheels; a
     pickle made there loads on 3.13 when the library versions match). The alternative, running
     the service from a venv, is a joint Alok + Manya design decision.
   - The file is saved atomically (temp file + `os.replace`) and compressed: **≈270 KB**.

7. **Evaluation export.**
   - `evaluate_and_export_metrics(y_true, y_pred, …)` writes a 300-DPI seaborn heatmap and a
     `metrics.json` file. The JSON holds accuracy, precision/recall/F1 for the Attack class, FPR,
     ROC AUC, TN/FP/FN/TP, per-scenario accuracy and feature importances.
   - The function takes any `(y_true, y_pred)` pair, so it can be reused unchanged for CIC-IDS2017.

#### Feature importances (what the forest actually relies on)

```
uniq_dst_ports 0.195  ███████████████████▌
entropy_mean   0.162  ████████████████▏
pps            0.150  ███████████████
bps            0.085  ████████▌
pkt_len_std    0.072  ███████▏
syn_ratio      0.071  ███████
iat_std        0.067  ██████▋
pkt_len_mean   0.060  ██████
tcp_ratio      0.053  █████▎
iat_mean       0.034  ███▍
udp_ratio      0.025  ██▌
icmp_ratio     0.020  ██
rst_ratio      0.004  ▍
fin_ratio      0.002  ▏
```

Talking point: the top three cover three *independent* views: **scanning breadth**, **content**
and **volume**. `pps` is only third, which is exactly why bulk transfer isn't flagged.

#### Key functions and classes

| Symbol | Role |
|---|---|
| `synthesize_dataset(n_sessions, seed)` | Labelled `(X, y, meta)` built through `processflow()` |
| `train_baseline` / `train_and_export` / `load_or_train` | Fit → evaluate on held-out sessions → export → save |
| `evaluate_and_export_metrics` | Confusion matrix PNG, `metrics.json`, console report |
| `save_model` / `load_model` | Atomic joblib bundle with column and version checks |
| `AnomalyDetector.detect(features)` | Returns `prediction`, `attack_probability`, `high_risk` per window |
| `AnomalyDetector.alerts(features, results)` | JSON-serialisable alert dicts (for `alerts.jsonl`) |
| `AnomalyDetector.stats()` | `windows_analyzed`, `high_risk_alerts`, `last_inference_ms` |

---

## 3. Live Demonstration Playbook

**Target length: 12–15 minutes.** Every command below was written against the current code.
**Rehearse the whole sequence once on the day before.** The ML model was trained on synthetic
traffic, so check how *your* real traffic scores before the panel sees it.

### 3.0 What you will show

| # | Segment | Proves | Presenter |
|---|---|---|---|
| A | Server start: tun0, nft table, ip_forward | Kernel integration, clean setup | Alok |
| B | Client connect + ping | Working encrypted tunnel, 2–3 ms RTT | Alok |
| B2 | Wireshark on the wire | Only ciphertext is visible; seq/nonce layout | Alok |
| C | Normal traffic: web page, SSH, 5 MB download | No false alarms, including high-rate bulk | Alok generates the traffic; **Manya** narrates the verdicts |
| D | UDP flood + port scan through the tunnel | Real-time ML threat flags | Alok launches the attacks; **Manya** narrates the verdicts |
| B3 | **v2 only:** handshake, security log, live revocation (optional; **not yet rehearsed**) | Per-user identity; a revoked key is cut off within ~1 s | Alok |
| E | Endpoint attack evidence: `attack_tests.py` is **on hold**, so show the server's own attack self-tests | Tampering, replay, spoofing, unknown keys and floods are all rejected | Alok |
| E2 | Kill switch on the **Kali VM** (optional; **live test pending**) | Tunnel drop → traffic blocked, not leaked; DNS can't escape | Alok |
| F | Ctrl+C teardown | No leftover state on the gateway | Alok |
| — | Fallback (if the network fails) | Self-tests + offline ML demo | Alok: VPN self-tests · Manya: ML self-tests + model demo |

### 3.1 Pre-flight (the day before)

**Confirm the version: v2 (live) or the v1 rollback.** (See Section 1.4b.)
- **v2 is the default.** It has been live since 2026-10-05, using the keys already in place
  (`server.key` and `peers.json` on the Pi; `client.key` and `server.pub` on the laptop).
- **v1 is the rollback** if v2 misbehaves on the day: the Pi runs it from `~/vpn/known_good/`,
  the laptop from `known_good_v1\` (`MIGRATION_v2.md`, "Rollback to v1").

Segments A and B below give the commands for both. Every other segment works the same under
either version, except B3 (v2 only).

**On the laptop** (normal PowerShell, project folder):

```powershell
cd C:\Users\kolae\Desktop\VPN
.\.venv\Scripts\python.exe crypto_utils.py              # Alok: 32 tests
.\.venv\Scripts\python.exe handshake.py --selftest       # Alok: 20 tests (v2 handshake)
.\.venv\Scripts\python.exe peers.py --selftest           # Alok: 7 tests (v2 access control)
.\.venv\Scripts\python.exe security_log.py --selftest    # Alok: 2 tests (v2 security log)
.\.venv\Scripts\python.exe vpn_client.py --selftest      # Alok: 29 tests on Windows (30 on the Pi)
.\.venv\Scripts\python.exe killswitch.py --selftest      # Alok: 24 tests, 1 skipped on Windows (changes nothing)
# ML draft (archived in ml_draft\; superseded by Manya's final pipeline):
.\.venv\Scripts\python.exe ml_draft\feature_extractor.py        # Manya (draft): 13 tests
.\.venv\Scripts\python.exe ml_draft\model_pipeline.py --selftest  # Manya (draft): 15 tests
.\.venv\Scripts\python.exe ml_draft\model_pipeline.py           # Manya (draft): loads the draft model.pkl
```

1. Check the demo scripts are in place (Section 6):
   - `demo\udp_flood.py` and `demo\port_scan.py` (Alok) are already saved.
   - `attack_tests.py` is **on hold** (see Segment E).
   - `demo\monitor.py` (Manya / shared) still has to be saved from Section 6.1.
2. The Pi's `~/vpn/` already has the v2 files, and `~/vpn/known_good/` has v1
   (`MIGRATION_v2.md`). Only re-copy if a file changed on the laptop since:

```powershell
scp crypto_utils.py handshake.py peers.py security_log.py killswitch.py vpn_server.py vpn_client.py alok@alok.local:~/vpn/
```

**On the Pi** (`ssh alok@alok.local`):

```bash
cd ~/vpn && python3 vpn_server.py --selftest
```

That runs the v2 server's 33 tests; no root needed (1 is skipped without root).
If one run ever errors with a socket timeout, re-run it: an intermittent test-harness timeout
(1 in 26 runs) was not reproduced in 57 runs after raising the test client's timeout; the root
cause is unconfirmed. It is a test-harness issue, not a VPN defect. For the v1 fallback:

```bash
cd ~/vpn && python3 known_good/vpn_server.py --selftest
```

```bash
mkdir -p ~/demo_site
```

> The server now creates `runtime/` itself and opens the `--telemetry-log` file at startup, so a
> bad path fails loudly instead of silently disabling telemetry. This is covered by the regression
> test `test_telemetry_log_creates_missing_dir`. Copy the **current** `vpn_server.py` to the Pi
> (step 2 above) so the Pi has this fix.

Prepare a small website for "normal traffic" (deliberately **not** `~/vpn`, which contains
`psk.key`, `server.key` and `peers.json`):

```bash
cd ~/demo_site && echo '<h1>Capstone VPN demo page</h1><p>Served from the Pi over the tunnel.</p>' > index.html && head -c 5M /dev/urandom > blob.bin
```

**Rehearsal check:** run Segments B–D once with `demo\monitor.py` open. Confirm that normal
traffic scores "normal" and the attacks score "!!! THREAT". If real normal traffic produces false
positives, note which feature drives it (the monitor prints pps, syn, ports and H) and be ready to
discuss it. Real-world validation is the main future-work item, so this is honest material too.

### 3.2 Terminal layout on the day

| Window | Machine | Shell | Purpose | Driven by |
|---|---|---|---|---|
| T1 | Pi (via SSH) | bash | VPN server log: `journalctl -u capstone-vpn -f` (the server itself is the `capstone-vpn` boot service) | Alok |
| T2 | Pi (via SSH) | bash | Inspection: nft, ip, status.json, web server | Alok |
| T3 | Laptop | **Administrator** PowerShell | VPN client | Alok |
| T4 | Laptop | normal PowerShell | Live threat monitor | Manya (shared at integration) |
| T5 | Laptop | normal PowerShell | Traffic and attack generator | Alok |
| W | Laptop | Wireshark | Outer (encrypted) UDP traffic | Alok |

Make the font large, and put T4 where the panel can see it. It is the "money shot". Agree the
hand-offs in advance, for example: Alok says *"launching the UDP flood now"* and Manya picks up
with *"and here is what the model sees…"*.

### 3.3 Segment A: start the gateway (≈2 min)

**T1 (Pi), v2 (live, default).** Since 2026-10-06 the server is the boot service `capstone-vpn`,
so it is already running when the Pi powers on. This segment *shows* the gateway rather than
starting it:

```bash
systemctl status capstone-vpn --no-pager
journalctl -u capstone-vpn -n 12 --no-pager -o cat
```

Then leave `journalctl -u capstone-vpn -f` running in T1. Later segments that say "T1 logs …"
mean this view (Ctrl+C only closes the view, not the server).

**Telemetry capture for Manya (`--telemetry-log`): a time-boxed window, not during the demo.**
The service deliberately runs without it. At ~20 Mbit/s the log grows by ~1,800 records/s
(≈0.7 MB/s, ≈2.5 GB/hour) and costs CPU on the one core that is already the bottleneck. To
capture (also needed for `demo/monitor.py`, Section 6.1):

```bash
sudo systemctl stop capstone-vpn
cd ~/vpn && sudo python3 vpn_server.py --telemetry-log runtime/telemetry.jsonl   # N minutes, then Ctrl+C
sudo systemctl start capstone-vpn
```

**T1 (Pi), v1 rollback** (the rollback line in `MIGRATION_v2.md`). Stop the v2 service first,
because two servers can't share UDP 5555 / tun0:

```bash
sudo systemctl stop capstone-vpn
cd ~/vpn && sudo python3 known_good/vpn_server.py --key-file ~/vpn/psk.key --status-file ~/vpn/runtime/status.json
```

Back to v2 afterwards: Ctrl+C the v1 server, then `sudo systemctl start capstone-vpn`.

Expected log lines (both versions; for v2 they are in the journal):
- `TUN tun0 up: 10.8.0.1/24 mtu 1420`
- `net.ipv4.ip_forward: 0 -> 1`
- `Firewall (nft): NAT 10.8.0.0/24 -> eth0, …`
- `Listening on udp://0.0.0.0:5555`

v2 additionally prints:
- `Server public key: … (give this to clients)`
- `1 authorised peer(s): alok-laptop=10.8.0.2`
- `Telemetry worker: process`. `ps` then shows two extra python3 processes: the telemetry child and
  multiprocessing's `resource_tracker`.
- `DNS forwarder on 10.8.0.1:53 -> …`

**T2 (Pi)**, to show the panel what the server did to the kernel:

```bash
ip -br addr show tun0
```

```bash
cat /proc/sys/net/ipv4/ip_forward
```

```bash
sudo nft list table ip vpn_gateway
```

Narrate: *"The program created tun0 through `/dev/net/tun` with a TUNSETIFF ioctl, turned on IP
forwarding and installed one private nftables table: masquerade NAT, MSS clamping to 1380, and a
drop rule so nothing unsolicited can enter the tunnel."*

### 3.4 Segment B: connect the client (≈1 min)

**T3 (laptop, Administrator PowerShell), v2 (live, default).** It uses `client.key` and `server.pub`:

```powershell
cd C:\Users\kolae\Desktop\VPN; .\.venv\Scripts\python.exe vpn_client.py
```

Expected:
1. `Wintun adapter tun0 created`
2. `Handshake complete with server (session #1, … ms)`
3. `Tunnel UP: server 10.8.0.1 answered (rtt ~2 ms)`
4. A status line every 5 s, and `Handshake renewed (rekey)` about every 2 minutes.

On T1 the server logs `Session established with alok-laptop (10.8.0.2) at 192.168.137.1:<port>`.

**T3, v1 rollback.** It uses `psk.key`:

```powershell
cd C:\Users\kolae\Desktop\VPN\known_good_v1; ..\.venv\Scripts\python.exe vpn_client.py --key ..\psk.key --wintun-dll ..\wintun.dll
```

Expected: `Wintun adapter tun0 created`, then `Tunnel UP: server 10.8.0.1 answered (rtt ~2 ms)`.
On T1 the server logs `New client 10.8.0.2 at 192.168.137.1:<port>`.

**T5 (laptop):**

```powershell
ping -n 4 10.8.0.1
```

Narrate: *"Each ping is now a UDP datagram encrypted with ChaCha20-Poly1305 under the
client-to-server key, with a microsecond-clock sequence number authenticated as associated data."*
Under v2, add: *"That key didn't exist a second ago. It came out of a fresh X25519 handshake, and
it will be replaced within two minutes."*

### 3.4b Segment B2: Wireshark shows only ciphertext (≈2 min, Alok)

Requires Wireshark (with Npcap) on the laptop.

1. Start a capture on the **wired adapter that is shared to the Pi**: the one whose IPv4 address
   is `192.168.137.1`.
2. Apply the display filter `udp.port == 5555`, then run `ping -n 4 10.8.0.1` in T5.
3. Point out what the panel **cannot** see: Wireshark shows only
   `192.168.137.1 → 192.168.137.42 UDP`. The inner protocol (ICMP), the inner addresses
   (10.8.0.x) and the payload are all hidden.
4. Open one packet's UDP payload in the hex pane and show the wire format from Section 2.1:
   - **Bytes 0–7** are the sequence number. Compare two consecutive packets: it goes up by 1.
   - **Bytes 12–19 repeat bytes 0–7.** The nonce is 4 random bytes followed by the sequence number.
   - **Bytes 8–11** (the random part of the nonce) change on every packet.
   - The UDP payload is the inner packet **plus 36 bytes** (20-byte header + 16-byte tag). A
     default Windows ping is 60 bytes inside the tunnel, so it shows as a 96-byte UDP payload. With
     the outer IP and UDP headers that is **64 bytes** of total overhead, which is why the MTU is 1420.
   - **If protocol v2 is live** (implemented in code, not yet deployed), every DATA packet
     starts with an 8-byte header: type (byte 0 = 4), 3 reserved bytes, and a little-endian
     receiver index. The v1 record follows it, so the sequence number is at **bytes 8–15** and
     is repeated at **bytes 20–27** (inside the nonce at bytes 16–27). Overhead is 72 bytes, not
     64. This follows from `handshake.py`'s `_HDR_DATA = "<B3xI"` header in front of the v1
     record, and Track A has confirmed it (see the table in `MIGRATION_v2.md`).
   - **Under v2 you can also show the handshake itself:** a **148-byte** packet starting `01`
     (INITIATION), answered by a **92-byte** packet starting `02` (RESPONSE). A new pair appears
     about every 2 minutes (rekey). A 52-byte `03` packet is a cookie reply, which only appears
     when the server is under load. Point out that the client's identity isn't visible anywhere
     in the 148 bytes: its public key is encrypted.
5. *Optional contrast:* if Wireshark also lists the **`tun0` (Wintun)** adapter, capture there.
   The same pings appear as plain ICMP from 10.8.0.2 to 10.8.0.1, which is the view *inside* the
   tunnel, before encryption.

Narrate: *"On the wire, an observer learns that two hosts exchange UDP on port 5555, and the
packet sizes. That's all. Tampering with any byte, including the visible sequence number, makes
the Poly1305 check fail. I'll show that live in Segment E."*

**T4 (laptop)**, **Manya**: start the live monitor now, so the panel sees the baseline. It depends
on the ML model; see the warning in Section 6.1.

```powershell
cd C:\Users\kolae\Desktop\VPN; .\.venv\Scripts\python.exe demo\monitor.py
```

You'll see one line per second while there is traffic (keepalives every 10 s and the pings),
all `normal`.

### 3.4c Segment B3: identity, audit log and revocation (≈2 min, Alok; v2 only, not yet rehearsed)

Skip this segment only if you've rolled back to v1.

**T2 (Pi)**: show the per-user identity and the audit trail:

```bash
tail -n 5 ~/vpn/runtime/security.jsonl
```

Expected: a `session_established` line naming `alok-laptop`. `status.json` also shows the
client's name, key fingerprint (`key`), handshake count and session age (`session.age_s`, with
its own replay window under `session.replay`):

```bash
python3 -c "import json; [print(c['name'], c['tunnel_ip'], 'key', c['key'], 'handshakes', c['handshakes'], 'session', c['session'] or 'none') for c in json.load(open('/home/alok/vpn/runtime/status.json'))['clients']]"
```

```bash
cd ~/vpn && python3 peers.py list
```

Narrate: *"The server knows **who** this is, not just that they hold a shared key. Each user has
their own X25519 key, bound to exactly one tunnel IP."*

**Revocation.** Do this **last**, right before Segment F, because it cuts the laptop off:

```bash
cd ~/vpn && python3 peers.py remove --name alok-laptop
```

- Within about 1 s, T1 logs `Peer alok-laptop revoked: sessions dropped`, and
  `security.jsonl` gets a `peer_revoked` line. `ping 10.8.0.1` from the laptop stops getting
  replies.
- No restart and no shared-key rotation were needed. Under v1, revoking one user would have
  meant changing the key for everyone.
- To restore access:
  1. On the laptop, print its public key: `.\.venv\Scripts\python.exe handshake.py pubkey client.key`
  2. On the Pi, re-add it: `cd ~/vpn && python3 peers.py add --name alok-laptop --pubkey <key> --ip 10.8.0.2`
  3. Restart the client.

### 3.5 Segment C: normal traffic (≈2–3 min)

**T2 (Pi)**: serve the demo site, bound to the tunnel address only. Port **8000**, because the
dashboard service already holds 10.8.0.1:8080:

```bash
cd ~/demo_site && python3 -m http.server 8000 --bind 10.8.0.1
```

**Laptop:** open `http://10.8.0.1:8000` in a browser and refresh a few times. Then in **T5**:

```powershell
curl.exe -o NUL http://10.8.0.1:8000/blob.bin
```

```powershell
ssh -o StrictHostKeyChecking=accept-new alok@10.8.0.1 "uname -a; uptime"
```

**Manya** points at T4: the bulk download pushes `pps` into the hundreds or thousands, yet the
verdict stays `normal`. Manya: *"A threshold rule on packets per second would have fired here.
The forest also looks at port breadth, SYN ratio, size distribution and timing regularity, so it
doesn't."*

### 3.6 Segment D: attacks through the tunnel (≈3 min)

> **Note:** this segment belongs to Manya's ML demo and will be finalised when Manya's detector is ready.

Every attack targets **our own Pi's tunnel address (10.8.0.1)**. Never point these tools at
anything you don't own.

**T5: UDP flood** (≈3,000 pps of zero-filled 512-byte datagrams to random ports for 8 s):

```powershell
.\.venv\Scripts\python.exe demo\udp_flood.py
```

**T4 shows** `pps≈3000  ports≈thousands  H=0.00  p(attack)=…  !!! THREAT`.

**Manya** narrates the features: *"Entropy collapses to zero because the payload is zero-filled,
unique destination ports explode, and inter-arrival times are machine-regular. Three independent
signals agree."*

Alok's part of this segment: the attack traffic is encrypted and tunnelled like any other packet,
passes authentication and replay checks (it comes from a legitimate key holder), and is
forwarded. Only the telemetry tap sees what it is, which is the case for putting detection at
the gateway.

**T5: port scan** (TCP connect scan of ports 1–4000 on the Pi):

```powershell
.\.venv\Scripts\python.exe demo\port_scan.py
```

**T4 shows** high `syn` and `ports`, plus the Pi's RST replies (direction "out"), flagged as a threat.

**Optional, from the Kali VM** (run its own client with a different tunnel IP). Under v2 (live) the VM must first be registered
as a peer (Segment E2, one-time setup). Then:

```bash
sudo python3 vpn_client.py --server-ip 192.168.137.42 --tun-ip 10.8.0.3/24
```

Under the v1 rollback, use the v1 client copy, since only it has `--key`. Run from the project
folder:

```bash
sudo python3 known_good_v1/vpn_client.py --server-ip 192.168.137.42 --tun-ip 10.8.0.3/24 --key psk.key
```

SYN flood at ≈2,000 pps with incrementing ports:

```bash
sudo hping3 -S -p ++1 -i u500 10.8.0.1
```

ICMP flood:

```bash
sudo ping -f 10.8.0.1
```

Scapy equivalent of the SYN flood (inside `sudo scapy`):

```python
send(IP(dst="10.8.0.1")/TCP(dport=RandShort(), flags="S"), loop=1, inter=0.0005)
```

> Keep rates in the low thousands of pps. The training data spans 15–6,000 pps, and the Python
> client tops out around there anyway. An unthrottled `--flood` mostly demonstrates client-side
> drops, not detection.

### 3.7 Segment E: attacks on the VPN endpoint (≈2 min, Alok)

> **`attack_tests.py` is on hold.** It was deleted and its v2 version hasn't been written; that
> is pending Alok's decision. Don't present a live endpoint-attack run. Use the server's own
> attack self-tests below as the evidence instead, and say that they are unit-level evidence,
> not a live attack on the deployed Pi.

Segment D attacked *through* the tunnel. This segment is about attacks on the **tunnel itself**:
hostile datagrams sent straight to the Pi's UDP port 5555. The server's self-tests fire those
attacks at the **real `VPNServer` event loop**, through a real UDP socket and a fake TUN device.
Each test checks the exact drop counter.

**T2 (Pi), v2 (live).** This runs the v2 server's 33 tests, with no root needed (1 skipped without root):

```bash
cd ~/vpn && python3 vpn_server.py --selftest
```

| Attack | Defence | v2 self-test |
|---|---|---|
| Handshake from an **unknown key** | Access control (`peers.json`) | `test_unknown_key_rejected` |
| Client targeting the wrong (impostor) server key | mac1 | `test_wrong_server_key_rejected_by_mac1` |
| Authenticated peer using **another peer's IP** | Per-peer source binding | `test_peer_cannot_use_another_peers_ip` |
| **Revoked** key | Live revocation | `test_revocation` |
| **Replayed DATA**, including from a new UDP port | Per-session anti-replay window | `test_data_replay_dropped_even_from_new_port` |
| **Replayed handshake initiation** | Authenticated timestamp | `test_replayed_initiation_rejected` |
| **Forged** packets and garbage | AEAD tag / unknown index / malformed | `test_forged_and_garbage` |
| Handshake flood above the load threshold | Cookie challenge | `test_cookie_challenge_then_success` |
| **Spoofed-source** handshake flood | Cookies, so the server does **zero DH** | `test_spoofed_flood_costs_no_dh` |
| Many handshakes from one source | Per-source token bucket | `test_per_source_rate_limit` |
| Using a session past its lifetime | 180 s key expiry | `test_expired_session_dropped` |

**Under the v1 rollback,** run the v1 server's 15 tests instead:

```bash
cd ~/vpn && python3 known_good/vpn_server.py --selftest
```

Highlight `test_replay_dropped`, `test_replay_from_new_endpoint_dropped`,
`test_wrong_key_and_garbage` and `test_spoofed_inner_source_dropped`. On the laptop,
`crypto_utils.py` (32 tests) covers bit flips, tag flips, sequence/AAD tampering, runts and
nonce mismatches.

Narrate:
- *"Every one of these attacks hits the real server code path, and each test checks the exact
  counter that must go up."*
- *"Under v2 even a valid-looking packet needs a live session index, a fresh session key and an
  unseen sequence number. The handshake itself is protected by mac1, cookies, rate limits and
  timestamps before any expensive X25519 work happens."*

### 3.7b Segment E2: kill switch on the Kali VM (≈3 min, Alok; optional, live test pending)

> **Not rehearsed yet.** Run this segment live only after a successful rehearsal. Otherwise show
> `--plan` and the self-tests.
>
> **Never try `--enable` on the Windows laptop.** It is split-tunnel only (it is the Pi's ICS
> gateway), so a kill switch there would cut the laptop's own Internet, and possibly the Pi's
> upstream too. Both `killswitch.py --enable` and the client's `--kill-switch` now **refuse** this
> combination (exit code 2, nothing changed). On Windows, show `--plan` only.

**Safe on any machine (no admin, changes nothing):** show the panel the rules that *would* be
applied:

```powershell
.\.venv\Scripts\python.exe killswitch.py --plan --platform linux
```

**Live on the Kali VM, v2 (live, default).** The client's built-in `--kill-switch` is used here.
One-time setup (`MIGRATION_v2.md`, "Adding another client"):
1. On the VM: `(umask 077; python3 handshake.py genkey > client.key)`, so the private key is
   readable only by you, then `python3 handshake.py pubkey client.key`.
2. On the Pi: `cd ~/vpn && python3 peers.py add --name kali-vm --pubkey <key> --ip 10.8.0.3`.
3. Copy `server.pub` to the VM.

Then:

1. Bring up the full tunnel **with** the kill switch, in K1:

   ```bash
   sudo python3 vpn_client.py --server-ip 192.168.137.42 --tun-ip 10.8.0.3/24 --full-tunnel --kill-switch
   ```

   Expected: `Handshake complete`, then `Kill switch ON: traffic outside the tunnel is blocked;
   DNS goes to 10.8.0.1`. On Linux the flag also points `/etc/resolv.conf` at 10.8.0.1, and backs
   up the original.

2. Show that traffic **and DNS** flow through the tunnel, in K2:

   ```bash
   ping -c 3 1.1.1.1
   ```

   ```bash
   dig +time=2 +tries=1 example.com
   ```

   The name resolves via the Pi's forwarder at 10.8.0.1. Now try the VM's *original* resolver
   directly (its address is in the backup file):

   ```bash
   grep nameserver /etc/resolv.conf.vpn-killswitch.bak
   ```

   ```bash
   dig +time=2 +tries=1 @<that address> example.com
   ```

   It is **rejected**: DNS can't leave except to 10.8.0.1 through the tunnel.

3. **Simulate a crash.** Don't use Ctrl+C: a clean exit deliberately lifts the switch. Kill the
   process instead:

   ```bash
   sudo pkill -9 -f vpn_client.py
   ```

   ```bash
   ping -c 3 1.1.1.1
   ```

   Expected: an immediate failure (the packet is *rejected* by the firewall), **not** a reply via
   the VM's normal gateway. Without the kill switch this ping would quietly succeed in cleartext,
   which is the leak.

4. Show the counters that caught it:

   ```bash
   sudo nft list table inet vpn_killswitch
   ```

5. Recover with either option:
   - Restart the client from step 1. The switch is re-applied and the saved `resolv.conf` backup
     is kept, so it still holds the true original. Then a clean Ctrl+C lifts everything.
   - Run `sudo python3 killswitch.py --disable`.

**Live on the Kali VM, v1 rollback.** Use the standalone switch. The VM needs its own copy of
the v1 files and `psk.key`.

1. Bring up the full tunnel, in terminal K1:

   ```bash
   sudo python3 known_good_v1/vpn_client.py --server-ip 192.168.137.42 --tun-ip 10.8.0.3/24 --key psk.key --full-tunnel
   ```

2. Enable the kill switch, in K2:

   ```bash
   sudo python3 killswitch.py --enable --server-ip 192.168.137.42
   ```

3. Show that traffic flows *through the tunnel*:

   ```bash
   ping -c 3 1.1.1.1
   ```

4. **Simulate a crash:** press Ctrl+C in K1. The switch is a separate program, so it stays on.
   `tun0` and its routes disappear. Then:

   ```bash
   ping -c 3 1.1.1.1
   ```

   Expected: rejected immediately, not leaked.

5. Show the counters:

   ```bash
   sudo nft list table inet vpn_killswitch
   ```

6. **DNS:**

   ```bash
   dig +time=2 +tries=1 example.com
   ```

   This is rejected rather than leaked. Under v1 there is no resolver on 10.8.0.1, so protected
   lookups **fail closed** even with the tunnel up. `--dns none` disables only the DNS part.

7. Turn it off:

   ```bash
   sudo python3 killswitch.py --disable
   ```

Narrate: *"The rule lives in the kernel, not in my Python process. When the VPN dies, the
firewall still says 'only the tunnel may talk'. So a crash makes us fail closed instead of
leaking. Recovery is a deliberate `--disable`."*

### 3.8 Segment F: clean teardown (≈1 min)

1. Click **Disconnect** in the app (or press Ctrl+C in **T3** for the CLI client, which prints
   `Wintun adapter tun0 removed` and `Disconnected`).
2. In **T1**, stop the service: `sudo systemctl stop capstone-vpn` (Ctrl+C instead if the server
   was started by hand). `journalctl -u capstone-vpn -n 5 --no-pager -o cat` shows
   `Firewall rules removed`, `net.ipv4.ip_forward restored to 0`, `TUN tun0 closed`,
   `Shutdown complete`. Bring it back afterwards with `sudo systemctl start capstone-vpn`.
3. Stop `http.server` in T2 with Ctrl+C.
4. Show in **T2** that nothing is left behind:

```bash
ip link show tun0; cat /proc/sys/net/ipv4/ip_forward; sudo nft list tables
```

Expected: `Device "tun0" does not exist`, `0`, and no `vpn_gateway` table.

### 3.9 Fallback plan (network or hardware failure)

Don't debug live for more than about 60 seconds. Switch to the offline proof:

1. **Alok:** run the self-test suites. None of them needs the network.
   - **Laptop:**
     - `crypto_utils.py` (32): tamper, replay window
     - `handshake.py --selftest` (20): forward secrecy, identity hiding, each of the 108
       protected initiation bytes, impostor server
     - `peers.py --selftest` (7)
     - `security_log.py --selftest` (2)
     - `vpn_client.py --selftest` (29)
     - `killswitch.py --selftest` (24) and `--plan --platform linux`, which needs no admin and
       changes nothing
   - **Pi, no sudo:** `vpn_server.py --selftest` (v2, 33 tests). The attack table in Segment E
     says which test proves which defence. Under the v1 rollback, run `known_good/vpn_server.py --selftest`
     (15) instead.
2. **Manya:** run `.\.venv\Scripts\python.exe model_pipeline.py`. It prints a classification
   table on unseen traffic: browsing → normal, SYN flood → p = 1.00, **bulk → normal**,
   port scan → p = 1.00.
3. **Manya:** open `confusion_matrix.png` and `metrics.json`.

Optionally, record a screen capture of a successful rehearsal to play as a last resort.

---

## 4. Viva & Defense Q&A Cheatsheet

Format: **short answer** (say this first, about 20 s), then **if pressed** (depth). Stop talking
after the short answer and let them ask for more.

**Who answers:**
- **Alok** (VPN and security): Q1, Q2, Q3, Q7, Q9, Q10, Q11, Q12, Q13, Q14, Q15, Q16.
- **Manya** (ML): Q4, Q5, Q8.
- **Shared:** Q6. Alok covers the data path, Manya covers batching and inference.

If an ML question lands on Alok, hand it over rather than improvising.

---

### Q1. Why ChaCha20-Poly1305 instead of AES-256-GCM on a Raspberry Pi?

> **Answers: Alok**

**Short answer.** Our Pi 3B's Cortex-A53 has **no ARMv8 Crypto Extensions**. `/proc/cpuinfo`
shows `fp asimd evtstrm crc32 cpuid`, with no `aes` or `pmull`. Without those instructions AES has
to run as table-based or bitsliced software, and GHASH is slow without carry-less multiply.
ChaCha20 uses only 32-bit add, rotate and XOR (ARX), which NEON executes quickly. We measured it on
the Pi: at a 1420-byte packet, **ChaCha20-Poly1305 does 17.3 MB/s vs. 9.7 MB/s for AES-256-GCM:
1.8× faster.**

**If pressed.**
- **Side channels.** Without AES instructions, a fast table-based software AES is vulnerable
  to cache-timing attacks. A safe software AES has to avoid secret-dependent table lookups:
  OpenSSL uses a vector-permute implementation for this, which costs speed, as our benchmark
  shows. ChaCha20 has no secret-dependent memory access, so it is constant-time by construction.
- **Equal security.** Both are 256-bit-key AEADs with 128-bit tags, and both are in TLS 1.3.
  WireGuard also uses ChaCha20-Poly1305.
- **Honest nuance.** At 64-byte packets the two are equal (~60 µs/packet), because Python call
  overhead dominates. The cipher only matters on large packets. On a Pi 5 (Cortex-A76 *with* AES
  instructions), AES-GCM would likely win.
- **Bandwidth context.** The Pi 3B's Ethernet is 100 Mbit/s (~12 MB/s) behind USB 2.0. ChaCha's
  17 MB/s keeps the cipher *off* the critical path; AES's 9.7 MB/s would not.
- **End to end:** `bench.py` (v2, every packet verified delivered, **telemetry excluded**) puts
  the full server inbound path at **~54 Mbit/s** on this Pi at 1420 B. With full per-packet
  telemetry it carries 20.5 Mbit/s live (Q16). Sealing alone is
  79.6 Mbit/s. So the
  Python packet path, not the cipher, sets the ceiling. A cipher twice as slow would still pull
  that ceiling down.

---

### Q2. How does the 64-packet sliding window stop replays without unbounded memory?

> **Answers: Alok**

**Short answer.** We don't store the sequence numbers we've seen. We store **one integer
(`highest`) and one 64-bit bitmap** per client. Bit *i* means "`highest − i` was received".
- A newer packet shifts the bitmap left and masks it back to 64 bits.
- An older packet inside the window checks and sets one bit.
- Anything 64 or more behind is rejected as TOO_OLD.

Memory is O(1) per peer, and every operation is O(1) with shifts and ANDs.

**If pressed.**
- **Why rejecting old packets is safe.** Every legitimate packet has a unique, increasing
  sequence number, so anything far behind is either a replay or so delayed that TCP has already
  retransmitted it.
- **Why 64.** It tolerates reordering of up to 63 packets, which is typical UDP reordering on a
  LAN or WAN. It's the IPsec default (RFC 4303), and it fits a single machine word. RFC 6479
  describes multi-word windows for high-speed links.
- **Total memory is bounded.** In v1, windows are kept per client, keyed by tunnel IP inside a
  /24: at most 253 clients × (2 ints + counters). In v2, each window belongs to a session, and
  each authorised peer has at most three sessions at a time (current, previous and pending), so
  memory is bounded by the number of peers in `peers.json`.
- **Ordering subtlety.** We authenticate *before* updating the window. Otherwise forged headers
  could slide the window to 2⁶⁴ and lock out the real client.
- **Known v1 limitation, fixed in v2.** In v1, replay state is in memory: if the server restarts,
  a datagram captured before the restart could be accepted once. In v2 (now live):
  - A captured **DATA** packet belongs to a session index that no longer exists after a restart,
    so it is dropped as `unknown_session`.
  - A replayed **handshake** is rejected by its authenticated timestamp. Each peer's newest
    timestamp is **persisted** atomically to `runtime/peer_state.json`, so this holds even across
    restarts (`test_replayed_initiation_rejected_after_server_restart`).
  - Before that persistence was added, a captured initiation replayed after a restart would have
    been answered, though it could never pass key confirmation. That gap is now closed in the
    code, and that build has run live since 2026-10-06; a live replay attempt hasn't been made.
- The window itself is unchanged, but now kept **per session** (Q7).

---

### Q3. Why a Layer-3 TUN interface instead of a Layer-2 TAP interface?

> **Answers: Alok**

**Short answer.** We route IP traffic and never bridge Ethernet segments. TUN gives us exactly one
IP packet per `read()`.
- **14 fewer bytes per packet** (no Ethernet header).
- **No ARP, broadcast or multicast flooding** across the tunnel.
- **The kernel's normal routing, nftables NAT and conntrack just work** on tun0.

TAP is only needed for non-IP protocols or for bridging two LANs into one broadcast domain.

**If pressed.**
- **Security:** with TUN, every frame we read is an IP packet we can parse and anti-spoof. With TAP
  we would also have to police ARP spoofing and MAC learning.
- **Cleaner telemetry:** the ML pipeline sees only IP traffic, without L2 chatter.
- **Cross-platform parity:** Wintun on Windows is also pure L3, matching `IFF_TUN` exactly.
  OpenVPN's TAP-Windows emulates Ethernet. WireGuard is L3-only for the same reasons.
- **MTU math is simpler:** 20 IP + 8 UDP + 44 VPN (v2) = 72 bytes of overhead, and 1420 + 72 = 1492 fits in 1500.

---

### Q4. How does Shannon entropy separate benign encrypted payloads from volumetric attacks?

> **⚠ Placeholder (ML, Manya):** this describes an *earlier draft* (now archived in
> `ml_draft/`), **not** Manya's final model. The 99.67 % figure is a synthetic-data draft
> result and **must not be quoted**.

> **Answers: Manya.** Alok can add how it's computed on the server: the `TelemetryWorker` thread
> computes it per packet, off the data path, and forwards only the number.

**Short answer.** Entropy, H = −Σ p(x) log₂ p(x), measures how uniformly a payload's bytes are
spread, from 0 to 8 bits/byte. TLS and other encrypted payloads are about 7.6–8, plain text is
about 4–5.5, and flood tools typically send **zero-filled or repeated patterns, near 0**. Normal
traffic averages a *mix* of 0 (empty ACKs) and about 8 (TLS data), so a window whose mean entropy
suddenly collapses to 0 or pins near 8 stands out.

**If pressed (this is the honest part, and panels respect it).**
- **Entropy alone cannot separate "encrypted benign" from "random-payload flood"**: both are ≈8.
  That is why it is **one of 14 features**, not a detector by itself. A random-payload UDP flood
  is still caught by `pps`, `uniq_dst_ports`, `udp_ratio` and `pkt_len_std`.
- The training data deliberately includes random-payload floods (H ≈ 7.8–8.0), so the model
  cannot shortcut on entropy.
- It's the **second most important feature (0.162)**, because it is *orthogonal* to volume: it
  captures content, while `pps` captures rate.
- It also flags **tunnel-inside-tunnel or exfiltration** patterns, where a window is
  uniformly ≈8 with no ACK mixture.
- **Privacy:** we compute it in the telemetry thread and forward only the number. Payload bytes
  never reach the ML queue.

---

### Q5. Why a Random Forest instead of deep learning or simple threshold rules?

> **⚠ Placeholder (ML, Manya):** this describes an *earlier draft* (now archived in
> `ml_draft/`), **not** Manya's final model. The 99.67 % figure is a synthetic-data draft
> result and **must not be quoted**.

> **Answers: Manya**

**Short answer.**
- **vs. thresholds:** a `pps > X` rule false-alarms on bulk downloads and misses low-rate floods
  and slow scans. Our data has both as deliberate hard cases. The forest scores **100 % on bulk
  transfer and 100 % on low-rate attacks** because it combines features.
- **vs. deep learning:** we have 14 tabular features per window. On tabular data, tree ensembles
  match or beat neural nets, need no GPU, no feature scaling and far less data, and our model is
  **270 KB and classifies a batch in about 10 ms** on the laptop. The target device has 905 MB of
  RAM and no accelerator.

**If pressed.**
- **Interpretability:** `feature_importances_` tells us *why*. We can show an operator that an
  alert was driven by `uniq_dst_ports`, which a CNN or LSTM can't easily do.
- **Calibration knob:** `predict_proba` (the fraction of tree votes) gives a natural confidence,
  and our 0.85 high-risk threshold tunes alert precision without retraining.
- **Robustness:** bagging plus feature subsampling resists overfitting to noisy windows.
  `class_weight="balanced"` handles class imbalance. `max_depth=14` bounds model size.
- **Where DL would make sense:** raw packet sequences (an LSTM or 1D-CNN over a flow), or
  encrypted-traffic classification. Both need far more labelled data and compute than an edge Pi
  has. We'd consider them for a cloud-side second stage.
- **Unsupervised alternative:** Isolation Forest or an autoencoder could catch novel attacks
  without labels. That's a good future-work answer for "what about zero-days?"

---

### Q6. How does the pipeline keep latency low under high packet rates?

> **Answers: shared.** Alok covers the epoll loop, the drop-on-full queues, the GIL and the Pi
> crypto budget. Manya covers vectorised `processflow`, per-window batching and inference cost.

**Short answer.** **Nothing on the data path blocks on telemetry or ML.**
- The forwarding loop is one non-blocking epoll loop that drains 64 packets per wake-up.
- Telemetry is a single O(1) `put_nowait` into a **bounded** queue that **drops samples when full**.
- Parsing and entropy run in a separate telemetry process by default; feature extraction and ML
  run on 1-second batches outside the forwarding loop.

**But "non-blocking" isn't "free".** In Python every thread shares one CPU lock, the GIL. The
first live test showed the telemetry thread's pure-Python entropy calculation starving the
forwarding loop (Q16). Two fixes followed:
- entropy made 9.4× faster with numpy;
- telemetry moved into a **separate process** with its own GIL (now the default).

With full per-packet telemetry for the ML detector, our Python VPN carries **20.5 Mbit/s** live on a Pi 3 (TCP median of 3 runs, 2026-10-06), matching the benchmark's 21.3 Mbit/s prediction. The VPN path alone handles **~54 Mbit/s**, and the link itself 94.7 Mbit/s. The difference is the cost of inspecting every packet. Measured tunnel RTT: 2–4 ms (ping).

**If pressed.**
- **Batching amortises cost.** `processflow` is vectorised pandas (50k records in 71 ms), and the
  forest runs on a few rows per second, not per packet. The detection delay is about one window
  (≈1 s), which is plenty for volumetric attacks that last seconds to minutes.
- **Bounded memory.** The two queues each hold at most 10,000 items, and the ML queue only holds
  small dicts, never payloads. `status.json` writes are atomic and happen once per second.
- **The GIL.** Python threads share one interpreter lock. The crypto (OpenSSL via `cryptography`)
  and socket syscalls release it, but **pure-Python work holds it**. That's why the per-byte
  entropy loop in the telemetry thread could starve the forwarding loop, and why moving it into
  numpy's C code mattered.
- **Measured budget on the Pi** (`bench.py datapath`, protocol v2, with every packet verified
  delivered):

  | Packet size | Seal | Open + anti-replay | **Full server inbound path** |
  |---|---|---|---|
  | 1420 B | 7,006 pps = 79.6 Mbit/s | 6,531 pps = 74.2 Mbit/s | **4,785 pps = 54.4 Mbit/s** |
  | 512 B | 33.2 Mbit/s | 32.0 Mbit/s | 22.0 Mbit/s |
  | 64 B | 4.6 Mbit/s | 4.4 Mbit/s | 3.0 Mbit/s |

  Small packets are limited by Python's per-packet overhead, not by the crypto. v2's
  per-session header and lock cost about 15 % of raw seal speed. The link is 100 Mbit/s (a
  direct test measured 94.7 Mbit/s), so the user-space Python path, not the network or the
  cipher, is the bottleneck. Live, with full telemetry, the VPN carries a median **20.5 Mbit/s**
  (Q16).
- **With telemetry included** (`bench.py datapath --with-telemetry`, Pi 3B, entropy 171 µs):

  | Packet size | VPN path alone | Thread telemetry: path / **sustained** / dropped | Process telemetry: path / **sustained** / dropped |
  |---|---|---|---|
  | 1420 B | 53.8 Mbit/s | 41.0 / **15.1** Mbit/s / 9.0 % | 42.5 / **21.3** Mbit/s / 2.8 % |
  | 512 B | 21.5 Mbit/s | 16.2 / **6.5** / 16.2 % | 16.4 / **8.0** / 12.3 % |
  | 64 B | 2.9 Mbit/s | 1.9 / **0.9** / 3.6 % | 2.1 / **1.4** / 0.0 % |

  "Sustained" counts packets that went through the data path **and** got a telemetry record,
  divided by the time until telemetry caught up.
- **Honest limit:** a user-space Python VPN costs four user/kernel copies per round trip and won't
  reach WireGuard's throughput. The scaling path is `recvmmsg`/`sendmmsg` batching, or moving the
  data path to C or eBPF while keeping the same telemetry contract.

---

### Q7. v1 uses one pre-shared key. What about forward secrecy and per-user identity?

> **Answers: Alok.** v2 has been **live since 2026-10-05**; v1 is the rollback path.

**Short answer.** v1's static PSK gives **confidentiality, integrity and replay protection, but
no forward secrecy and no per-user identity**: if `psk.key` leaks, recorded traffic can be
decrypted, and every key holder looks the same. **Protocol v2 fixes both.**
- Every client and the server have their own X25519 key pair.
- Each connection runs a 1-RTT handshake (our implementation of the Noise IK pattern) that mixes
  in fresh ephemeral keys.
- Session keys are replaced every 120 s and never used after 180 s.
- Stealing a long-term key later can't decrypt recorded sessions.

**If pressed.**
- **Where forward secrecy comes from:** the `ee` DH (both ephemerals). Ephemeral private keys are
  discarded after the handshake, so past session keys can't be recomputed. This is tested by
  `test_forward_secrecy_fresh_keys_each_time` (fresh keys every handshake).
- **Identity:** each peer is a public key in `peers.json`, bound to one tunnel IP. In v1 any key
  holder could claim any 10.8.0.x address; in v2 each peer may only use its own. The client's
  public key is **encrypted** in the INITIATION, so an observer can't tell who is connecting.
- **The v1 gaps it closes:**
  - No rekeying: v2 rekeys every 120 s.
  - Replay after a server restart (Q2): captured data can't be replayed, because sessions are
    per-connection, and handshake timestamps are persisted per peer, so they survive restarts.
  - Revoking one user meant changing everyone's key: v2 revokes one peer within about 1 s.
- **Honest scope:**
  - It is our own implementation of a published, formally analysed *pattern*, not a certified
    Noise library.
  - v1 mitigations still apply while v1 is live: HKDF direction keys, `chmod 600` warnings on the
    key file, and a clock-based sequence.

---

### Q8. 99.7 % accuracy: isn't that suspiciously high? Is the model just overfitting?

> **⚠ Placeholder (ML, Manya):** this describes an *earlier draft* (now archived in
> `ml_draft/`), **not** Manya's final model. The 99.67 % figure is a synthetic-data draft
> result and **must not be quoted**.

> **Answers: Manya**

**Short answer.** It is high *because the data is synthetic*, and we say so in `metrics.json`
itself. Three things make it more than a toy number:
1. The test set is **whole held-out sessions** (`GroupShuffleSplit`), so near-duplicate windows
   from the same session never leak between train and test.
2. The data includes **hard negatives** (bulk transfer, constant-rate VoIP) and **hard positives**
   (15–120 pps floods).
3. The features come from the **same `processflow()` code that runs in production**.

**If pressed.**
- The errors are where you'd expect: ICMP flood 97.9 % and real-time UDP 98.2 %, the two scenarios
  that look most alike (regular timing, a single protocol).
- The real validation is next: capture tunnel traffic with `--telemetry-log`, label the attack
  periods, and run `evaluate_and_export_metrics()` unchanged. Then cross-check on CIC-IDS2017
  mapped onto our 14 features.

---

### Q9. How do you guarantee a nonce is never reused?

> **Answers: Alok**

**Short answer.**
1. **Separate keys per direction** (HKDF), so the client's and server's counters can never collide
   under one key.
2. **A strictly increasing 64-bit sequence number inside the nonce**, starting from the
   microsecond clock so restarts don't rewind it.
3. **Four random bytes** in front of the sequence number as a safety margin. Even a reused counter
   gives a 1-in-2³² chance of collision instead of certainty.

**If pressed.** The receiver also rejects any datagram whose nonce suffix doesn't match the
authenticated header sequence number. Reaching 2⁶⁴ would require re-keying; `encrypt()` raises
before wrapping. **In v2 it's stronger still:** every session has brand-new keys from the
handshake, so a sequence number would have to repeat *within one session lifetime of at most
180 s* to matter. Rekeys happen long before any counter limit.

---

### Q10. Why MTU 1420 and MSS clamping? What breaks without them?

> **Answers: Alok**

**Short answer.** Each tunnelled packet grows by 64 bytes. With a 1500-byte inner MTU, a full-size
packet becomes a 1564-byte UDP datagram that has to be IP-fragmented, which is slow and often
dropped by NAT and firewalls. 1420 + 64 = 1484 fits in 1500. MSS clamping to 1380 makes remote TCP
servers send segments that fit, without relying on Path-MTU discovery, which breaks wherever ICMP
is filtered. **v2** adds an 8-byte header (type and receiver index), giving 72 bytes of overhead:
1420 + 72 = 1492, which still fits in 1500. So the MTU and MSS didn't need to change.

---

### Q11. If the tunnel drops, does traffic leak? What does your kill switch actually do?

> **Answers: Alok.** Status: code and self-tests done; live test pending.

**Short answer.** Without a kill switch, yes: when `tun0` disappears, its full-tunnel `/1` routes
go with it, and the OS falls back to the real default route in cleartext. `killswitch.py` puts
the policy in the **OS firewall**:
- **Linux:** an nftables `output` chain with `policy drop`.
- **Windows:** default-outbound **Block**, plus allow and block rules.

Only loopback, `tun0`, UDP to the VPN server, DHCP and, optionally, the LAN may leave. Because
the rules live in the kernel and not in our process, a crash **fails closed**: no traffic leaks,
and recovery is a deliberate `--disable`.

**If pressed.**
- **Why another firewall can't undo it on Linux:** in nftables a packet must be accepted by
  *every* base chain on the hook, so our drop policy can't be overridden by another table's
  accept. It is one atomic transaction, and one `nft delete table` removes all of it.
- **Why Windows is different:** in Windows Firewall, block rules beat allow rules, so "block all,
  then allow" fails. We combine a default-Block policy, allow rules for the exceptions, and
  targeted block rules for the leaks that Windows' own built-in allow rules would otherwise let
  through (Core Networking DNS, Teredo, IPv6). The tunnel is matched by its source address
  (10.8.0.0/24), which works because Windows uses the strong host model.
- **Safety engineering:**
  - The plan is built before anything runs (`--plan` shows it, no admin).
  - Enable rolls back on any failure.
  - It refuses to run if a firewall profile is off, because then it would silently do nothing.
  - It refuses to enable on the ICS laptop (the Pi's own gateway), both standalone and via the
    client, using one shared rule (`TestICSGuard`).
  - The original Windows policy is saved once and restored on disable.
- **Honest scope:**
  - It hasn't been tested live.
  - In **v2** it is wired into the client as `--kill-switch` (requires `--full-tunnel`). A clean
    exit lifts it; a crash leaves it on.
  - Under **v1** it runs standalone (`killswitch.py --enable`).
  - Our demo plan runs it on the Kali VM, because the Windows laptop is the Pi's ICS gateway and
    the client refuses `--full-tunnel` there.

---

### Q12. How do you stop DNS leaks?

> **Answers: Alok.** Status: firewall rules done (both versions); the Pi resolver exists in v2
> (live; `dns_forwarder: true` in `status.json`). Kill-switch live test pending.

**Short answer.** A full tunnel can still leak *which sites you visit* if DNS queries go to the
LAN router or ISP resolver instead of through the tunnel. With the kill switch on, **port 53
(UDP and TCP) is allowed only to the VPN resolver 10.8.0.1**, and on Linux only via `tun0`. Every
other DNS destination is rejected, including the LAN router, which the LAN exception would
otherwise allow. Windows also gets tun0's DNS server set to 10.8.0.1.

**If pressed.**
- **Why the rule order matters on Linux:** the DNS accept and reject rules come *before* the
  generic "anything via tun0" and LAN accepts. Otherwise those broader rules would match first.
- **Windows' smart multi-homed name resolution** sends queries to *all* adapters' DNS servers in
  parallel. Our block rules make the non-tunnel ones fail instantly, so the answer comes from the
  tunnel.
- **Linux resolver:** `--resolv-conf` points `/etc/resolv.conf` at 10.8.0.1, backs up the
  original (keeping a symlink as a symlink) and restores it on disable. Without that flag, lookups
  to the old resolver *fail* rather than leak.
- **Honest limits:**
  - **v2** server runs a DNS forwarder on **10.8.0.1:53 only**, so it isn't an open resolver. It
    rewrites transaction IDs to random values, so protected lookups *resolve through the tunnel*.
    Under **v1** there is no forwarder, so protected lookups fail closed: no leak, but no
    resolution. Both are implemented; neither has been tested live yet.
  - DNS-over-HTTPS (port 443) can't be told apart from ordinary HTTPS by a port rule. With the
    switch on it still travels through the tunnel, so it doesn't leak locally; it just bypasses
    our resolver.

---

### Q13. You wrote your own handshake. Isn't "rolling your own crypto" dangerous? Why not use WireGuard or a Noise library?

> **Answers: Alok.** Status: v2 live since 2026-10-05.

**Short answer.** We didn't invent any cryptography. The **primitives** (X25519,
ChaCha20-Poly1305, SHA-256, HMAC) come from the `cryptography` package (OpenSSL), and the
**message pattern** is Noise IK, a published, formally analysed design that WireGuard also builds
on. What we implemented is the *composition*: transcript hashing, key chaining, message
encoding, timers and the DoS layer. That's the part a capstone should demonstrate understanding
of. And we say plainly that it's **not** a certified Noise implementation and hasn't been audited.

**If pressed.**
- **Why not WireGuard:** its standard Linux implementation lives in the kernel. Our whole design depends on a user-space data
  path that the telemetry and ML pipeline can see (Section 1.2), and the learning objective was to
  build these mechanisms ourselves.
- **How we reduce the risk of mistakes:**
  - The KDF is checked against the published **RFC 5869 A.3** test vector (PRK and OKM).
  - Low-order X25519 points are rejected.
  - Flipping **each of the 108 protected initiation bytes** must fail.
  - An impostor server's RESPONSE must fail, and a RESPONSE meant for a different initiation must
    fail.
  - Identity hiding is checked on the wire bytes.
  - 20 handshake tests, plus 33 server and 29 client tests that run it end to end.
- **What a production system would add:** an interoperability test against a reference Noise
  implementation, external review, and constant-time and side-channel review of our own glue code.
- **Naming honesty:** the protocol name string is
  `CapstoneVPN_IK_25519_ChaChaPoly_SHA256_v2`, deliberately *not* a standard Noise name, so it
  can't be confused with a certified implementation.

---

### Q14. The handshake does expensive public-key work. How do you stop a DoS against it?

> **Answers: Alok.** Status: v2 live since 2026-10-05.

**Short answer.** The server checks the cheapest things first and only does X25519 (≈7 ms on the
Pi) for requests that survive all of the checks below:
1. **Exact length.**
2. **mac1**, an HMAC keyed with the server's public key. It costs ≈84 µs, about **80× cheaper**
   than a handshake, and drops random noise.
3. Above **50 initiations/s**, a **cookie challenge**: no DH for a source until it echoes an
   encrypted cookie bound to its IP:port.
4. A **per-source rate limit** (5/s, burst 10).

A spoofed-source flood never receives the cookie, so it costs the server **zero** DH operations.

**If pressed.**
- **The cookie** is HMAC(secret, ip:port) with a secret that rotates every 120 s, so the server
  keeps **no per-source state**. The client echoes it as mac2. The cookie reply is AEAD-encrypted
  and bound to the triggering mac1, so it can't be replayed against another handshake.
- **Per-peer limits:** each peer needs at least 50 ms between accepted initiations, and a stale
  timestamp is rejected as a replayed initiation.
- **Evidence:** `test_cookie_challenge_then_success`, `test_spoofed_flood_costs_no_dh`,
  `test_per_source_rate_limit` and `test_second_initiation_within_50ms_refused` (server). Every rejection is a rate-limited `security.jsonl` event.
- **Honest limit:** this protects the handshake path. A raw bandwidth flood can still saturate
  the Pi's 100 Mbit/s link; no endpoint can fix that, it needs upstream filtering.

---

### Q15. How do you add, restrict and revoke users?

> **Answers: Alok.** Status: v2 live since 2026-10-05.

**Short answer.** `peers.json` maps each user's **public key** to **one tunnel IP**.
- **Add a user:** `peers.py add --name … --pubkey … --ip 10.8.0.x`.
- **Restrict:** a handshake succeeds only for listed keys, and after login a peer may only send
  from **its own** tunnel IP.
- **Revoke:** `peers.py remove --name …`. The server notices the file change within about
  **1 s**, drops that peer's sessions and logs `peer_revoked`. Nobody else has to change keys.

**If pressed.**
- **Why per-peer IP binding matters:** in v1 any PSK holder could inject packets as any 10.8.0.x
  address through our NAT. In v2 an authenticated user still can't impersonate another user
  (`test_peer_cannot_use_another_peers_ip`).
- **Audit:** every accepted session, revocation and rejection (unknown key, replayed initiation,
  spoofed source) is a structured line in `runtime/security.jsonl`, at severity info, warning or
  alert. The planned dashboard can read it.
- **Evidence:** `test_unknown_key_rejected`, `test_revocation`, and 6 `peers.py` tests.

---

### Q16. What throughput does the VPN actually achieve, and did anything go wrong measuring it?

> **Answers: Alok.** Status: measured live on 2026-10-06 (20.5 Mbit/s with full telemetry).

**Short answer.** On the Pi 3B, the *data path alone* (seal, open and replay check, without
telemetry) handles **4,785 packets/s ≈ 54 Mbit/s** at 1420-byte packets, with every packet
verified delivered. The link itself measures 94.7 Mbit/s directly. The first **live** VPN run
managed only **3.7 Mbit/s**, because the server's telemetry thread was starving the forwarding
loop. We found and fixed that, and the benchmark now reproduces it. With full per-packet telemetry for the ML detector, our Python VPN carries **20.5 Mbit/s** live on a Pi 3 (TCP median of 3 runs, 2026-10-06), matching the benchmark's 21.3 Mbit/s prediction. The VPN path alone handles **~54 Mbit/s**, and the link itself 94.7 Mbit/s. The difference is the cost of inspecting every packet. That is **5.5×** the first live run.

**If pressed: what went wrong, and how we found it.**
1. **Not the client.** The laptop client can seal and send about 106,000 packets/s on its own,
   without Wintun in the loop.
2. **The Pi server was saturated.** During a test that lost 349 packets, it ran at **100 % CPU**
   and the kernel's UDP `RcvbufErrors` counter rose by 350. Packets were being dropped before
   Python could read them.
3. **The root cause was the ML telemetry.** The telemetry thread computed each packet's Shannon
   entropy in pure Python, costing **1,613 µs per 1400-byte packet**. It runs in a separate
   thread, but Python threads share one interpreter lock (the GIL), so it starved the VPN loop.
4. **Why the benchmark missed it.** `bench.py datapath` measures the crypto and forwarding path
   **without telemetry**. It predicted about 4,800 packets/s; live, the server managed about 400.
5. **The fix:**
   - Entropy is now computed with numpy (`bincount` plus a precomputed log₂ table): **171 µs**
     per packet, 9.4× faster. The values are identical; we checked to within 10⁻¹³ against the
     pure-Python version on 607 inputs, and the pure-Python version remains as a fallback.
   - The telemetry thread also **skips parsing** when nobody would receive the record (the ML
     queue is full and no log is open).
   - The telemetry record format (contract #2) is unchanged.
6. **Measured so far:** an intermediate version (323 µs per packet) already gave **TCP
   11.9 Mbit/s** (3.2×) and **UDP 17.5 of 20 Mbit/s** offered, at 0.42 % loss.
7. **The benchmark now includes telemetry.** `bench.py datapath --with-telemetry` runs the real
   server path, the real telemetry and an ML-queue consumer.
   - With the thread worker it predicts **15.1 Mbit/s** sustained at 1420 B. That is consistent
     with the live 11.9 Mbit/s measured on the slower 323 µs build.
   - With telemetry in a **separate process**, now the default, it predicts **21.3 Mbit/s**
     (+41 %).
   - **Live result (2026-10-06, latest build, `Telemetry worker: process`):**
     - Through the v2 VPN, TCP: 17.4 / 20.9 / 20.5 Mbit/s, **median 20.5 Mbit/s**.
     - Direct, no VPN: 94.7 / 94.8 / 94.9 Mbit/s.
     - TCP connect RTT through the tunnel: median 10.97 ms (min 2.65, max 20.26) under the test
       load.
     - That matches the 21.3 Mbit/s prediction, and is **5.5×** the first live run.
   - **For comparison:** WireGuard runs in the kernel (or in compiled user-space code), so on the
     same hardware it would be expected to come much closer to the link limit. We **haven't
     measured WireGuard ourselves**, so we don't claim a number. Our point is the trade-off:
     every packet is inspected for the ML detector, in Python.

**Two more honest lessons from the same investigation.**
- **A flawed benchmark.** Our first data-path benchmark used a fake TUN (a socket pair drained by
  a thread) that silently **dropped most writes**. Its server-path figure partly measured the
  drop path, so we withdrew it. The corrected `bench.py` writes to `/dev/null`, which still costs
  one real syscall per packet, and **checks that every packet was delivered**.
- **A client inefficiency fixed along the way.** Wintun's read event fires only when its ring goes
  from *empty* to *non-empty*, but the client waited on it before every read. It now drains first
  and waits only when the ring is empty (`WintunTun.read_packets`, `test_wintun_read_drains_before_waiting`). This was a real
  correctness fix, but **throughput stayed at 3.7 Mbit/s after it**, so it wasn't the cause.
- **The lesson:** measure the whole system, check delivery counts, and profile before blaming a
  component.

---

**Update (2026-10-06 evening, desktop app + boot services):** the same test driven by the new desktop app gave **19.6 / 18.0 / 19.7 Mbit/s (median 19.6)** vs 94.8 direct, the same as the CLI client (20.5), so the app adds no cost. Sampling `top` on the Pi during the run showed the server process at **≈108 % CPU** with a load of **1.0 on 4 cores**: **one core is saturated by the single-threaded Python data path** (decrypt → replay check → TUN write per packet), while the telemetry child (≈8 %) and the dashboard (≈8 %) are minor. That is the honest answer to *"why not 95?"*: not the cipher and not the network, but per-packet Python work on one core. Spreading the data path over cores is future work.

### Rapid-fire extras (one-liners)

| Question | Answer | Who |
|---|---|---|
| Why decrypt *before* the replay check? Isn't that a DoS vector? | Garbage costs one Poly1305 verify either way. Checking the window first would let forged headers move it. Authenticate, then commit. | Alok |
| Why UDP, not TCP, as transport? | TCP-over-TCP causes retransmission meltdown: both layers back off and retransmit. UDP leaves reliability to the inner TCP. | Alok |
| What does the ML see: inner or outer traffic? | Inner (decrypted) traffic. Outer floods against port 5555 die at AEAD and appear as `auth_failed`. | Alok (the tap) / Manya (the model) |
| Why 1-second windows rather than per-flow features? | It's cheap (one groupby), works for flows that never complete (scans, floods), and gives bounded detection delay. Window size is a parameter. | Manya |
| Why no feature scaling? | Trees split on thresholds, so they're scale-invariant. A per-batch scaler would make a flood look normal relative to itself. | Manya |
| What stops a key holder from spoofing source IPs through NAT? | **v1:** inner source must be within 10.8.0.0/24 and not .0, .1 or .255. **v2:** stricter: each peer may use *only its own* tunnel IP from `peers.json`. Anything else is counted as `spoofed_source`, dropped, and in v2 logged as an alert. | Alok |
| Why does the server wait for the client's first data packet before sending? | **Key confirmation.** The first DATA packet that decrypts under the new session proves the client is live and really derived those keys. Until then the session stays *pending*, so the server never starts sending on a session that nobody completed, and the old session keeps working meanwhile. | Alok |
| Did anything strange happen in live testing? | The Windows CLI client once **froze for ~68 min**, most likely the console's QuickEdit "Select" mode pausing threads that log. The fix: QuickEdit off at start, and non-blocking logging (bounded queue, drop and count). Lesson: the data path must never wait on logging (Section 2.3). | Alok |
| What if one of the client's threads crashes? | **Fail loud.** We saw a half-dead tunnel live (sending, not receiving). Now the rx loop is guarded, and a `check_threads()` watchdog exits the client with an error if a worker dies, instead of silently half-working. Tested; live confirmation pending. | Alok |
| What's in the security log, and can an attacker flood it? | One JSON line per decision in `runtime/security.jsonl`, at severity info, warning or alert. It is rate-limited to 5 lines/s per (event, reason), with `suppressed` summaries, so it can't fill the SD card. | Alok |
| How do you avoid leaving the Pi in a broken state? | A private nft table, the saved `ip_forward` value and a non-persistent TUN, all torn down in `finally`. Verified live on v1 (2026-10-05) and on v2 (2026-10-06). | Alok |
| How is model compatibility guaranteed on the Pi? | Train with the exact library versions the Pi's service Python has (apt: scikit-learn 1.4.2, pandas 2.2.3, numpy 2.2.4, joblib 1.4.2; the draft's 1.8.0 pins don't match, see 2.5 mech 6), store the versions in the bundle, warn on a version mismatch and refuse a column mismatch. | Manya |
| Privacy of user data? | Raw payloads never leave the telemetry thread; only entropy does. Status files contain counters, not content. | Alok |
| What would you do with six more months? | **Alok:** finish measuring v2 live and optimise the Python data path; interoperability-test the handshake against a reference Noise implementation; a live endpoint attack suite (`attack_tests.py` is on hold); `sendmmsg` batching. **Manya:** real-traffic and CIC-IDS2017 evaluation, an unsupervised novelty detector. **Shared:** in-server inference thread and dashboard. | Both |

---

## 5. Numbers to Memorise

### 5.1 Alok's numbers (VPN and security)

| Item | Value | Source / how to reproduce |
|---|---|---|
| Hardware | Raspberry Pi 3 Model B, 4 × Cortex-A53, ~905 MB RAM, **no AES/PMULL** | `cat /proc/device-tree/model`, `grep Features /proc/cpuinfo` |
| ChaCha20-Poly1305 @1420 B on the Pi | **17.3 MB/s · 82 µs/pkt** | microbenchmark on the Pi, 2026-10-05 (`cryptography` 43, 20k `encrypt()` calls per cipher and size) |
| AES-256-GCM @1420 B on the Pi | 9.7 MB/s · 147 µs/pkt (**1.8× slower**) | same benchmark |
| Both @64 B | ≈60 µs/pkt (Python overhead dominates) | same benchmark |
| Per-packet overhead | **v1:** 64 B = 20 IP + 8 UDP + 8 seq + 12 nonce + 16 tag · **v2:** 72 B (+8: type + receiver index) | wire format; `handshake.py` `DATA_HEADER_LEN` |
| Tunnel MTU / clamped MSS | 1420 / 1380 (both versions: 1420 + 72 = 1492 ≤ 1500) | `DEFAULT_MTU`, nft rule |
| Replay window | 64 packets, one u64 bitmap + one int; per client (v1) / **per session** (v2) | `REPLAY_WINDOW_SIZE` |
| v2 handshake messages | INITIATION **148 B** · RESPONSE **92 B** · COOKIE REPLY **52 B** · 1 round trip | `handshake.py` constants |
| v2 handshake cost on the Pi | full handshake ≈**15 ms**; server side ≈6.8 ms (≈148/s) | Track A measurement on the Pi (v2 cycle, 2026-10-05); not in a test |
| v2 DoS layer | mac1 ≈**84 µs** (≈80× cheaper than a handshake) · cookies above **50 initiations/s** · 5/s per source (burst 10) · ≥50 ms between a peer's initiations | thresholds: `VPNServer(under_load_threshold=50, source_rate=5.0, source_burst=10.0)`, `hs.MIN_INITIATION_INTERVAL`, each with a server test; the 84 µs is a Track A measurement |
| v2 key lifetime | rekey after **120 s** · keys rejected after **180 s** · retry after 5 s · cookie secret rotates every 120 s | `handshake.py`: `REKEY_AFTER_TIME`, `REJECT_AFTER_TIME`, `REKEY_TIMEOUT`, `COOKIE_SECRET_LIFETIME` |
| v2 revocation | sessions dropped within ≈**1 s** of `peers.py remove` | `peers.py`, server `test_revocation` |
| Telemetry entropy cost on the Pi | pure Python **1,613 µs** → numpy **171 µs** per 1400 B packet (9.4×) | `vpn_server.shannon_entropy` (Track A measurement on the Pi, 2026-10-06); equal values: `test_entropy_numpy_matches_pure_python` |
| Live tunnel RTT | v1: 2–3 ms, 0 % loss · **v2: 4/4 at 2–4 ms** | live tests: v1 2026-10-05; v2 2026-10-05 (reported by Alok's checklist session) |
| Data path @1420 B on the Pi (v2, **excludes telemetry**) | seal 7,006 pps = 79.6 Mbit/s · open + replay 6,531 pps = 74.2 Mbit/s · **full server inbound 4,785 pps = 54.4 Mbit/s** (one-way ceiling) | `python3 bench.py datapath` on the Pi, after the 2026-10-05 benchmark correction (Track A; every packet verified delivered) |
| Data path @512 B / @64 B (v2) | 33.2 / 32.0 / **22.0** Mbit/s · 4.6 / 4.4 / **3.0** Mbit/s (small packets: Python per-packet overhead) | same |
| Data path **with telemetry** @1420 B (benchmark prediction) | VPN path alone 53.8 Mbit/s · thread telemetry **15.1** sustained (9.0 % dropped) · **process telemetry (default) 21.3** sustained (2.8 % dropped). 512 B: 21.5 / 6.5 / 8.0 · 64 B: 2.9 / 0.9 / 1.4 Mbit/s | `bench.py datapath --with-telemetry thread process` on the Pi (Track A, 2026-10-06) |
| Live throughput | direct **94.7 Mbit/s** (the Pi's 100 Mbit/s Ethernet) · VPN first run 3.7 Mbit/s (telemetry entropy starved the server; Q16) · after an intermediate fix: TCP **11.9 Mbit/s**, UDP **17.5 / 20** at 0.42 % loss · **latest build (process telemetry): TCP 17.4 / 20.9 / 20.5, median 20.5 Mbit/s** (5.5× the first run; prediction 21.3). Direct re-check 94.7 / 94.8 / 94.9. TCP connect RTT under load: median 10.97 ms · **desktop app (GUI client), services build: 19.6 / 18.0 / 19.7, median 19.6 Mbit/s** vs direct 94.8; the server process at ≈108 % CPU = one of 4 cores saturated (load 1.0) | Live tests with `bench.py sink` on the Pi + `bench.py send` on the laptop (Track A 2026-10-05/06; CLI run by Alok 2026-10-06 ~06:15; app run 2026-10-06 ~18:00 with `top` sampled on the Pi) |
| Telemetry queues | 10,000 each, drop-on-full | `vpn_server.TELEMETRY_QUEUE_SIZE` |
| Attack evidence | `attack_tests.py` **on hold**; server attack self-tests instead (Segment E table) | `vpn_server.py --selftest` on the Pi |
| Kill switch | Linux: nft `inet vpn_killswitch`, output policy drop · Windows: default-outbound Block + 6 allow / 6 block rules · fail-closed on crash · v2 client `--kill-switch` + DNS forwarder 10.8.0.1:53 · live test pending | `killswitch.py --plan` (rule names checked 2026-10-05) |
| Self-tests (v2) | 32 crypto · 20 handshake · 7 peers · 2 security log · **33 server** (Linux/Pi; 1 skipped without root) · 29 client (Windows; 30 on the Pi) · 24 kill switch (1 skipped on Windows) · **21 desktop app** (`vpn_gui.py`) · **14 dashboard** (laptop and Pi) | run each module (client re-run on the laptop 2026-10-06; server counted from source) |
| Self-tests (v1 fallback) | 15 server · 9 (+1) client | `known_good/`, `known_good_v1/` |

### 5.2 Manya's numbers (ML)

> **⚠ Placeholder (ML, Manya):** this describes an *earlier draft* (now archived in
> `ml_draft/`), **not** Manya's final model. The 99.67 % figure is a synthetic-data draft
> result and **must not be quoted**.

| Item | Value | Source / how to reproduce |
|---|---|---|
| `processflow` speed | 50,000 records in 71 ms (laptop) | `python feature_extractor.py` |
| Inference | 12 windows in ≈10 ms (laptop) | `python model_pipeline.py` → `last_inference_ms` |
| Model | RF, 150 trees, depth ≤ 14, ≈270 KB | `metrics.json → model` |
| Dataset | 500 sessions → 1,813 train / 610 test windows | `metrics.json → training` |
| Accuracy / F1 / FPR / AUC | 99.67 % / 99.70 % / 0.36 % / 0.99998 | `metrics.json` |
| Confusion matrix | TN 279 · FP 1 · FN 1 · TP 329 | `confusion_matrix.png` |
| Top features | uniq_dst_ports 0.195, entropy_mean 0.162, pps 0.150 | `metrics.json → feature_importances` |
| Alert threshold | p(attack) > 0.85 | `DEFAULT_THRESHOLD` |
| Self-tests | 13 features · 15 model | run each module |

---

## 6. Appendix: Demo Helper Scripts

These are **demo harnesses, not project deliverables**. Run them from the project root with
`.\.venv\Scripts\python.exe <path>`.

| Script | Owner | Purpose | Status |
|---|---|---|---|
| `demo\monitor.py` | **Manya** (shared at integration) | Runs the ML model on live telemetry. It stands in for the planned in-server inference thread and calls the same `processflow()` / `AnomalyDetector` APIs. | Listed below; not yet saved to disk (Manya's call) |
| `demo\udp_flood.py`, `demo\port_scan.py` | Alok | Attack traffic **through** the tunnel, for the ML detector (Segment D) | Saved; syntax-checked offline; live run pending |
| `attack_tests.py` | Alok | 14 attacks **on** the tunnel endpoint, UDP 5555 | **On hold**: deleted; v2 version pending Alok's decision. Segment E uses the server self-tests instead |

### 6.1 `demo/monitor.py`: live threat monitor (Manya / shared at integration)

> **⚠ Depends on the draft model.** `monitor.py` imports `feature_extractor` and
> `model_pipeline` from the project root and loads the draft `model.pkl`. Those files are now
> archived in `ml_draft/`, so as written it won't import, and its verdicts would come from the
> draft, not Manya's final model. Use it only once Manya's model and integration are ready.
>
> **It also needs a telemetry log.** The `capstone-vpn` service runs without `--telemetry-log`, so
> `runtime/telemetry.jsonl` only grows during a time-boxed hand-started run (Segment A).

**Integration to-dos before Manya can work on the Pi** (from the 2026-10-06 checks; the `sudo`
steps are Alok's):
- A Pi account for Manya: own user, key-only SSH, **no sudo**, and a `/srv/capstone-ml` drop
  folder. Neither exists yet.
- The ML libraries for the service's Python (apt, versions in Section 2.5 mech 6), and a model
  trained against those versions.
- Real-traffic capture: a time-boxed `--telemetry-log` window (Segment A), not always-on.

Streams the Pi's telemetry log over SSH, cuts it into closed 1-second windows, and prints one
verdict line per window. (Tested on 2026-10-05 against a simulated stream: browsing → normal,
SYN flood → `!!! THREAT` at p = 0.99, bulk → normal.)

```python
"""demo/monitor.py - live threat monitor for the viva demo.

Stand-in for the planned in-server inference thread: streams the Pi's telemetry
log over SSH, cuts it into closed 1-second windows and runs
processflow() + AnomalyDetector on each one.
"""
import json, math, queue, subprocess, sys, threading, time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))   # project root
from feature_extractor import processflow
from model_pipeline import AnomalyDetector

REMOTE = ["ssh", "alok@alok.local", "tail -n0 -F ~/vpn/runtime/telemetry.jsonl"]
if len(sys.argv) > 1:                       # e.g. a local test stream instead of SSH
    REMOTE = sys.argv[1:]

detector = AnomalyDetector()                # loads model.pkl from the project root
lines: queue.Queue = queue.Queue()


def pump() -> None:
    proc = subprocess.Popen(REMOTE, stdout=subprocess.PIPE, text=True)
    for line in proc.stdout:
        lines.put(line)


threading.Thread(target=pump, daemon=True).start()
print("Watching tunnel telemetry (Ctrl+C to stop)...", flush=True)
buf, last_rx = [], time.time()
while True:
    end = time.time() + 1.0
    while time.time() < end:
        try:
            buf.append(json.loads(lines.get(timeout=0.1)))
            last_rx = time.time()
        except (queue.Empty, json.JSONDecodeError):
            pass
    if not buf:
        continue
    if time.time() - last_rx > 1.5:         # traffic stopped: the last window is complete
        closed, buf = buf, []
    else:                                   # hold back the newest, still-open second
        newest = math.floor(max(r["ts"] for r in buf))
        closed = [r for r in buf if r["ts"] < newest]
        buf = [r for r in buf if r["ts"] >= newest]
    if not closed:
        continue
    feats = processflow(closed)
    for ws, r in feats.join(detector.detect(feats)).iterrows():
        verdict = "!!! THREAT" if r.high_risk else ("suspicious" if r.prediction else "normal")
        print(f"{time.strftime('%H:%M:%S', time.localtime(ws))}  pps={r.pps:7.0f}  "
              f"syn={r.syn_ratio:4.2f}  ports={r.uniq_dst_ports:5.0f}  H={r.entropy_mean:4.2f}  "
              f"p(attack)={r.attack_probability:4.2f}  {verdict}", flush=True)
```

### 6.2 `demo/udp_flood.py`: throttled UDP flood at the Pi's tunnel IP (Alok)

```python
"""demo/udp_flood.py - ~3000 pps of zero-filled UDP to random ports on 10.8.0.1 for 8 s."""
import random, socket, time

TARGET, SECONDS, RATE = "10.8.0.1", 8, 3000      # our own Pi only
payload = bytes(512)                              # zero-filled, like many flood tools
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sent, start = 0, time.time()
while time.time() - start < SECONDS:
    try:
        s.sendto(payload, (TARGET, random.randint(1024, 65535)))
        sent += 1
    except OSError:                               # e.g. ICMP unreachable surfaced by Windows
        pass
    if sent % 30 == 0:                            # pace to RATE
        time.sleep(max(0.0, start + sent / RATE - time.time()))
print(f"sent {sent} datagrams in {time.time() - start:.1f} s")
```

### 6.3 `demo/port_scan.py`: TCP connect scan of the Pi's tunnel IP (Alok)

```python
"""demo/port_scan.py - non-blocking TCP connect scan of ports 1-4000 on 10.8.0.1."""
import socket, time

TARGET, LAST_PORT, BATCH = "10.8.0.1", 4000, 200   # our own Pi only
start, pending = time.time(), []
for port in range(1, LAST_PORT + 1):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setblocking(False)
    s.connect_ex((TARGET, port))                    # sends a SYN, does not wait
    pending.append(s)
    if len(pending) >= BATCH:
        time.sleep(0.1)                             # let SYN-ACK / RST replies arrive
        for p in pending:
            p.close()
        pending.clear()
for p in pending:
    p.close()
print(f"probed {LAST_PORT} ports in {time.time() - start:.1f} s")
```

### 6.4 `attack_tests.py`: endpoint attack suite (Alok, Track A)

> **⚠ On hold.** `attack_tests.py` was deleted and its v2 version hasn't been written; that is
> pending Alok's decision. For now the evidence is the server's own attack self-tests (Segment E).
> The description below is the v1 version, kept for reference only.

This is a project file in the repository root, so it isn't reproduced here. It replaces the
earlier five-datagram `replay_attack.py` sketch and covers everything that sketch did (replay,
stale sequence, bit flip, runt) plus ten more cases. The full list is in Segment E (Section 3.7).

| Mode | Command | Needs |
|---|---|---|
| Live (default) | `.\.venv\Scripts\python.exe attack_tests.py` | Server running on the Pi; reads `~/vpn/runtime/status.json` over SSH |
| Live, local status file | `.\.venv\Scripts\python.exe attack_tests.py --status-file runtime\status.json` | A local copy of `status.json` |
| Offline harness check | `.\.venv\Scripts\python.exe attack_tests.py --selftest` | Nothing but `psk.key` (3/3 pass) |

How it decides that a defence held:
- **Live:** it snapshots the server's drop counters before and after each attack. A defence held
  if the expected counter rose by the expected amount (for example `auth_failed +1`). For the
  replay cases, the fake client's `replay_duplicates` or `replay_too_old` counter must also rise.
- **Flood case:** at least 80 % of the flood must show up as `auth_failed`, which allows for UDP
  loss, and the liveness client 10.8.0.203 must still be accepted afterwards.
- **Selftest:** the same datagram builders feed a reference copy of the server's decision tree.

Other flags: `--server-ip`, `--port`, `--ssh-host`, `--remote-status`, `--ssh` and
`--flood-count` (default 2000).

> This v1 design targeted the PSK wire format, so it doesn't work against the v2 server. Fake clients
> 10.8.0.201–203 remain listed in `status.json` until the server restarts.

---

## 7. Prep guides

> **Presenter: Alok.** These are step-by-step preparation guides for the items that still need you in
> person. Each guide has the same parts:
> - what it proves
> - prerequisites
> - commands per machine, in order, with the expected output
> - what to save for the report
> - troubleshooting
> - safety and rollback
> - a talk track, a time estimate, and a "done when" list
>
> **Verification legend.** Everything not marked otherwise was checked statically on 2026-10-06:
> - flags against each script's argparse
> - Wireshark display filters compiled by `tshark` 4.6.5
> - file paths on both machines
> - package availability and services on the Pi, read-only
>
> **UNVERIFIED** marks steps that can only be confirmed live, or on a machine I can't reach (the
> Kali VM).

### 7.1 Wireshark capture: the tunnel on the wire

**What it proves.**
- **Confidentiality, shown directly.** The same HTTP request is sent once directly to the Pi and
  once through the tunnel. The direct copy is readable in Wireshark; the tunnelled copy is
  ChaCha20-Poly1305 ciphertext.
- **The v2 wire format matches the design:**
  - 148-byte INITIATION (type `0x01`) and 92-byte RESPONSE (type `0x02`)
  - DATA packets (type `0x04`) with a receiver index
  - the sequence number at bytes 8–15, repeated inside the nonce at bytes 20–27

**Prerequisites.**

| Item | Status |
|---|---|
| Wireshark 4.6.5 + Npcap on the laptop | Verified installed |
| Capture interface **"Ethernet"**: the ICS adapter to the Pi, 192.168.137.1/24 (Npcap device 7 in `tshark -D`) | Verified |
| Interface **"tun0"** (our Wintun adapter, Npcap device 10) | Listed by Npcap (verified). **Capturing packets on it is UNVERIFIED**: Wintun is a layer-3 adapter, so if it works you'll see raw IP packets, i.e. the cleartext view *inside* the tunnel endpoint |
| v2 tunnel up | Runbook steps 1–3 (Section 0) |
| No input firewall on the Pi blocking port 8000 | Verified: Debian's `nftables` service is disabled; our `vpn_gateway` table filters only forwarded traffic |

**Step 1: Pi (T2), make a page with a marker string.** This goes in `~/demo_site`, never in `~/vpn`.

```bash
mkdir -p ~/demo_site && cd ~/demo_site && echo 'CAPSTONE-MARKER: if you can read this on the wire, it was not encrypted' > marker.txt
```

**Step 2: Pi (T2), serve it on all addresses**, so it can be reached both directly and through the
tunnel. Segment C binds only 10.8.0.1; this guide needs both paths.

```bash
cd ~/demo_site && python3 -m http.server 8000 --bind 0.0.0.0
```

**Step 3: laptop, start the capture.**
1. In Wireshark, double-click **Ethernet**.
2. Optional capture filter, which keeps the file small and private: `host 192.168.137.42`.

**Step 4: laptop (T5), send the same request both ways.**

```powershell
curl.exe http://192.168.137.42:8000/marker.txt
```

```powershell
curl.exe http://10.8.0.1:8000/marker.txt
```

Expected: both print the marker line. The first went directly over Ethernet; the second went
through the tunnel.

**Step 5: capture a handshake.** Either wait up to 2 minutes for the automatic rekey, or press
Ctrl+C in T3 and start the client again (runbook step 2).

**Step 6: Wireshark, apply these display filters one at a time** (all compile in `tshark` 4.6.5):

| Filter | Expected | Point at |
|---|---|---|
| `frame contains "CAPSTONE-MARKER"` | Only the **direct** request's HTTP response | Right-click → Follow → TCP Stream: the marker text is readable |
| `udp.port == 5555` | All tunnel traffic | Info column: UDP only; no HTTP or TCP visible |
| `udp.port == 5555 && udp.length == 156` | INITIATION (148-byte payload + 8-byte UDP header) | Payload byte 0 = `01`. Bytes 8–39 are the client's ephemeral key; its static key is encrypted (identity hiding) |
| `udp.port == 5555 && udp.length == 100` | RESPONSE (92 + 8) | Payload byte 0 = `02` |
| `udp.port == 5555 && udp.length == 60` | COOKIE REPLY | Normally **none**; it only appears under load |
| `udp.port == 5555 && data.data[0] == 04` | DATA packets | Payload bytes 0–7: `04 00 00 00` + receiver index (little-endian); 8–15: sequence number; 20–27: the same 8 bytes again; last 16: Poly1305 tag |
| `udp.port == 5555 && data.data[0] == 04 && data.data[8:8] == data.data[20:8]` | **The same count** as the previous filter | Status bar "Displayed": every DATA packet carries its sequence number inside the nonce |

If Wireshark decodes UDP 5555 as some other protocol, `data.data` won't match. Use
`udp.payload[0] == 04` instead; it also compiles.

**Step 7: the cleartext contrast filter:** `frame contains "CAPSTONE-MARKER" && udp.port == 5555`
gives **0 packets**. The marker never appears inside the tunnel.

**Step 8: for the report.**
- **Save the capture:** File → Save As → `wireshark_v2_tunnel.pcapng`.
- **Conversations:** Statistics → Conversations → UDP tab. It shows one conversation,
  192.168.137.1:<port> ↔ 192.168.137.42:5555, with packet and byte counts. The CLI equivalent
  (syntax verified):

```powershell
& "C:\Program Files\Wireshark\tshark.exe" -r wireshark_v2_tunnel.pcapng -q -z conv,udp
```

**Screenshots to save:**
1. The marker filter, showing the direct request only.
2. The handshake pair, with the bytes pane.
3. One DATA packet, with bytes 8–15 and 20–27 highlighted.
4. The seq-duplication filter count.
5. The Conversations window.

**Optional (UNVERIFIED):** a second capture on **tun0** during step 4. It shows the request to
10.8.0.1 *in clear*: that is the view at the tunnel endpoint, before encryption.

**Troubleshooting.**

| Symptom | Fix |
|---|---|
| No packets at all | Wrong interface. Pick **Ethernet** (the one with 192.168.137.1) |
| `curl.exe http://192.168.137.42:8000/…` times out | The server is bound to 10.8.0.1 only. Restart it with `--bind 0.0.0.0` (step 2) |
| No 156/100-byte packets | No handshake happened during the capture. Restart the client while capturing (step 5) |
| Filters typed into `tshark` in PowerShell fail with "not a valid byte string" | Windows PowerShell 5.1 strips embedded quotes. Escape them as `\"…\"`, or use the Wireshark window. The GUI is unaffected |

**Safety and rollback.**
- Stop `http.server` with Ctrl+C afterwards. It serves only `~/demo_site`.
- Captures can contain other laptop traffic. Keep the capture filter and delete stray files.

**Talk track.** *"Same file, same server, two paths. Over plain Ethernet you can read it
byte for byte. Through our tunnel the same bytes are ChaCha20-Poly1305 ciphertext. All an
observer learns is that two hosts exchange UDP on 5555, and the packet sizes. The handshake is
exactly 148 and 92 bytes, my identity key is encrypted inside it, and every data packet carries
its sequence number twice: once in clear for the replay window, and once inside the nonce."*

**Time:** 15 min to prepare, 3–4 min in the demo.

**Done when:**
- [ ] The marker is readable directly and has 0 hits in the tunnel.
- [ ] The handshake pair was captured.
- [ ] The DATA layout and seq-duplication count are shown.
- [ ] The `.pcapng` and 5 screenshots are saved.

### 7.2 Kali VM: full tunnel, streaming, kill switch and DNS-leak test

> v2 steps. If you've rolled back to v1, use Segment E2's v1 path instead.

**What it proves.**
- **Full-tunnel routing:** all of the VM's IPv4 traffic leaves through the Pi.
- **A second, independent identity:** its own key, bound to 10.8.0.3.
- **Fail-closed kill switch:** a crashed client leaks nothing.
- **DNS-leak protection:** DNS goes only to 10.8.0.1, through the tunnel.

It must run on the VM because the Windows laptop is the Pi's ICS gateway, and the client
refuses `--full-tunnel` and `--kill-switch` there (`test_ics_refusal`).

**Prerequisites.**

| Item | Status |
|---|---|
| VMware Workstation on the laptop | Verified (`vmrun.exe` present) |
| Kali VM network adapter = **NAT (VMnet8)**. The laptop's VMnet8 is 192.168.162.1/24, so Kali gets 192.168.162.x and reaches the Pi through the laptop's routing | VMnet8 verified; **reaching 192.168.137.42 from the VM is UNVERIFIED**: test it in step 1 |
| Kali packages: `python3-cryptography`, `python3-numpy` (optional), `nftables`, `bind9-dnsutils` (for `dig`), `traceroute`, `curl` | **UNVERIFIED on Kali** (Debian package names) |
| Files on the VM: `crypto_utils.py`, `handshake.py`, `peers.py`, `security_log.py`, `vpn_server.py` (the client imports its TUN code), `vpn_client.py`, `killswitch.py`, `server.pub` | List verified from the imports. **Never** copy `client.key`, `psk.key` or `server.key` |
| A VMware **snapshot** of the VM before step 1 | Recommended: the fastest rollback |

**Step 0: laptop (normal PowerShell), build a bundle with only public files.**

```powershell
New-Item -ItemType Directory -Force C:\Users\kolae\Desktop\kali_bundle | Out-Null; cd C:\Users\kolae\Desktop\VPN; Copy-Item crypto_utils.py,handshake.py,peers.py,security_log.py,vpn_server.py,vpn_client.py,killswitch.py,server.pub C:\Users\kolae\Desktop\kali_bundle\
```

Share `kali_bundle` with the VM (VMware → VM Settings → Options → Shared Folders), or drag and
drop the files. **UNVERIFIED:** the shared folder usually appears as `/mnt/hgfs/kali_bundle`
when open-vm-tools is installed.

**Step 1: Kali, connectivity and packages.**

```bash
ping -c 3 192.168.137.42
```

```bash
sudo apt update && sudo apt install -y python3-cryptography python3-numpy nftables bind9-dnsutils traceroute curl
```

```bash
mkdir -p ~/capstone-vpn && cp /mnt/hgfs/kali_bundle/* ~/capstone-vpn/ && cd ~/capstone-vpn && python3 vpn_client.py --selftest
```

Expected: the ping gets 3 replies, and the client self-test passes. It should run 23 tests on
Linux, including the end-to-end test against the real `VPNServer`.

**Step 2: Kali, generate the VM's own key.** The private file is readable only by you.

```bash
(umask 077; python3 handshake.py genkey > client.key) && python3 handshake.py pubkey client.key
```

**Step 3: Pi (T2), register it as a peer.** No sudo is needed; `peers.json` is owned by `alok`
(verified).

```bash
cd ~/vpn && python3 peers.py add --name kali-vm --pubkey <paste the key from step 2> --ip 10.8.0.3
```

```bash
cd ~/vpn && python3 peers.py list && tail -n 2 runtime/security.jsonl
```

Expected: `kali-vm  10.8.0.3  …` in the list, and a `peer_added` line in the security log within
about 1 s.

**Step 4: Kali (K1), full tunnel.**

```bash
sudo python3 vpn_client.py --server-ip 192.168.137.42 --tun-ip 10.8.0.3/24 --full-tunnel
```

Expected: `Handshake complete with server …`, then `Tunnel UP …`. On the Pi, T1 shows
`Session established with kali-vm (10.8.0.3) at 192.168.137.1:<port>`. The source is the
laptop's address, because VMware NAT plus the laptop's routing carry the VM's packets.

**Step 5: Kali (K2), prove the traffic goes via the Pi.** (UNVERIFIED live)

```bash
traceroute -n 1.1.1.1
```

Expected: **hop 1 is `10.8.0.1`** (the Pi's tunnel address), then 192.168.137.1 (the laptop's ICS
adapter), then the home network. On the Pi, the status check (runbook step 4) shows `kali-vm …
active True`, and its byte counters grow as you browse.

> **Don't use "my public IP changed" as proof.** The Pi's upstream *is* the laptop's ICS
> connection, so a what-is-my-IP site shows the same public address with or without the VPN. The
> traceroute's first hop and the Pi's counters are the real evidence.

**Step 6: streaming demo.** Open a video in the VM's browser. On the Pi, watch the throughput:

```bash
python3 -c "import json; print(json.load(open('/home/alok/vpn/runtime/status.json'))['throughput'])"
```

Talk point: an HD stream needs about 5 Mbit/s, well under the 20.5 Mbit/s measured through the
tunnel with full telemetry. (UNVERIFIED live)

**Step 7: kill switch + DNS-leak test.** In K1, stop the client with Ctrl+C (a clean exit), then
restart it **with** the kill switch:

```bash
sudo python3 vpn_client.py --server-ip 192.168.137.42 --tun-ip 10.8.0.3/24 --full-tunnel --kill-switch
```

Expected: `Kill switch ON: traffic outside the tunnel is blocked; DNS goes to 10.8.0.1`. Then in
K2, while the tunnel is up:

```bash
ping -c 3 1.1.1.1
```

```bash
dig +time=2 +tries=1 @10.8.0.1 example.com
```

```bash
dig +time=2 +tries=1 @8.8.8.8 example.com
```

Expected:
- The ping works.
- `@10.8.0.1` **answers**: the Pi's DNS forwarder, reached through the tunnel.
- `@8.8.8.8` **fails at once**: port 53 to anywhere but 10.8.0.1 is rejected. That's the
  DNS-leak protection.

**Step 8: simulate a crash.** Ctrl+C would cleanly lift the switch, so kill the client instead:

```bash
sudo pkill -9 -f vpn_client.py
```

```bash
ping -c 3 1.1.1.1; curl --max-time 5 -s -o /dev/null -w "%{http_code}\n" https://example.com; dig +time=2 +tries=1 @10.8.0.1 example.com
```

Expected:
- **All three fail.** The tunnel is gone, and the firewall blocks the cleartext fallback.
- `sudo nft list table inet vpn_killswitch` shows the reject counters going up.

**Step 9: recover.**

```bash
sudo python3 killswitch.py --disable && cat /etc/resolv.conf && ping -c 3 1.1.1.1
```

Expected:
- The rules are removed.
- `/etc/resolv.conf` is restored from `/etc/resolv.conf.vpn-killswitch.bak`.
- The ping works again, directly this time.

**For the report:**
- Save the outputs of steps 5, 7 and 8:
  - in the terminal: `script -q ~/kali_demo.log`, or
  - copy-paste them, or
  - take screenshots.
- Save the Pi's status line showing `kali-vm` active.
- Save `sudo nft list table inet vpn_killswitch` from step 8.

**Troubleshooting.**

| Symptom | Fix |
|---|---|
| Step 1 ping to 192.168.137.42 fails | The VM adapter isn't on NAT (VMnet8), or the laptop's ICS link is down. Check the laptop can `ping 192.168.137.42` |
| Client repeats `No handshake response yet; retrying` | `kali-vm` isn't registered (step 3), the wrong `server.pub` was copied, or the key was pasted with a typo. The Pi's `security.jsonl` shows `handshake_rejected` with reason `unknown_peer` |
| `handshake_rejected` with reason `replayed_initiation` | The VM's clock is behind its last accepted handshake: timestamps are persisted in `runtime/peer_state.json`. Fix the VM clock (VMware time sync). Only as a last resort, with the server stopped, delete `~/vpn/runtime/peer_state.json`; this resets handshake-replay history |
| `--kill-switch` errors that `nft` isn't found | `sudo apt install nftables` |
| `dig: command not found` | `sudo apt install bind9-dnsutils` |
| No network at all after the demo | Run step 9, or revert the VM snapshot |

**Safety and rollback.**
- **Never try `killswitch.py --enable` on the Windows laptop.** Both paths now refuse it: the
  client's `--kill-switch`, and standalone `killswitch.py --enable`, which exits with code 2
  before touching the firewall (`TestICSGuard`). Treat the guard as a safety net, not a test. On
  the ICS laptop a kill switch would cut the laptop's Internet, and possibly the Pi's.
- **Rollback:** `sudo python3 killswitch.py --disable` on Kali, or revert the VM snapshot.
- **To remove the peer afterwards:** `cd ~/vpn && python3 peers.py remove --name kali-vm`.

**Talk track.**
- *"This VM has its own key and its own tunnel address. The Pi knows it as `kali-vm`, not as 'someone
  with the password'."*
- *"Everything it sends goes through the Pi: first hop 10.8.0.1."*
- *"Now I kill the VPN process outright. Nothing leaks: the firewall rule lives in the kernel, not in
  my program."*
- *"DNS only ever goes to our resolver through the tunnel. Google's DNS is refused, even when
  the tunnel is up."*

**Time:** 45–60 min the first time (packages, files, key); 6–8 min in the demo.

**Done when:**
- [ ] The VM pings the Pi.
- [ ] `kali-vm` is registered.
- [ ] Full tunnel is up, and traceroute shows 10.8.0.1 first.
- [ ] Streaming works.
- [ ] With the kill switch: `@10.8.0.1` answers and `@8.8.8.8` is refused.
- [ ] After `pkill -9`, all traffic is blocked.
- [ ] `--disable` restores everything.
- [ ] The logs and screenshots are saved.

### 7.3 WireGuard comparison (measurement only)

**What it proves.** It gives an honest performance reference, as AGENTS.md asks: *compare against
WireGuard, don't claim parity*. **Our VPN stays our own protocol.** WireGuard is installed
temporarily, measured with the same tool over the same link, and removed afterwards.

**Prerequisites.**

| Item | Status |
|---|---|
| Pi: package `wireguard-tools` | Verified available on Debian 13: candidate `1.0.20210914-3`, not installed |
| Pi: kernel module | Verified: `wireguard.ko.xz` for kernel 6.18.50+rpt-rpi-v8 (`CONFIG_WIREGUARD=m`) |
| Pi: no input firewall to open | Verified: the `nftables` service is disabled; our table filters only forwarded traffic |
| Laptop: **WireGuard for Windows** | **Not installed** (verified). Install it from the official site, wireguard.com/install |
| A separate address plan that never clashes with ours: **10.9.0.1** (Pi) / **10.9.0.2** (laptop), UDP **51820**. Ours stays on 10.8.0.0/24 and UDP 5555; `bench.py` uses TCP/UDP 5201 | Verified: no overlap |
| `bench.py sink` / `send` | Verified CLI. Default port 5201; `send` runs 3 TCP repeats and prints a median |

**Step 1: Pi, install WireGuard and make the Pi's key.**

```bash
sudo apt install -y wireguard-tools && sudo mkdir -p -m 700 /etc/wireguard
```

```bash
sudo sh -c 'umask 077; wg genkey > /etc/wireguard/wg-bench.key; wg pubkey < /etc/wireguard/wg-bench.key'
```

The second command prints the Pi's **public** key; copy it.

**Step 2: laptop, WireGuard app.**
1. Click **Add Tunnel → Add empty tunnel…**. The app generates the laptop's key pair and shows
   its **public key**; copy it.
2. Name the tunnel `wg-bench`.
3. Complete the config so it reads:

```
[Interface]
PrivateKey = (generated by the app; leave it)
Address = 10.9.0.2/32

[Peer]
PublicKey = <the Pi's public key from step 1>
AllowedIPs = 10.9.0.1/32
Endpoint = 192.168.137.42:51820
```

`AllowedIPs` is only the Pi's test address, so this is a split tunnel and can't create the ICS
routing loop.

**Step 3: Pi, write the config and bring it up.** Paste, then replace the placeholder with the
laptop's public key:

```bash
sudo tee /etc/wireguard/wg-bench.conf > /dev/null <<'EOF'
[Interface]
Address = 10.9.0.1/24
ListenPort = 51820
PostUp = wg set %i private-key /etc/wireguard/wg-bench.key

[Peer]
PublicKey = LAPTOP_PUBLIC_KEY_HERE
AllowedIPs = 10.9.0.2/32
EOF
```

```bash
sudo chmod 600 /etc/wireguard/wg-bench.conf && sudo nano /etc/wireguard/wg-bench.conf && sudo wg-quick up wg-bench
```

Then click **Activate** on the laptop, and check:

```powershell
ping -n 4 10.9.0.1
```

```bash
sudo wg show
```

Expected: the ping replies, and `sudo wg show` lists `latest handshake: … seconds ago`.
(UNVERIFIED live, including whether WireGuard's own Wintun adapter coexists with our `tun0`.
The two use different adapters, so they should.)

**Step 4: measure.** Run the three paths one at a time on an otherwise idle link. Our VPN client
stays connected, but idle, during the direct and WireGuard runs.

Pi T2, the bench sink. Leave it running:

```bash
cd ~/vpn && python3 bench.py sink
```

Pi T3, CPU sampling. Start it just before each `send`, changing the label each time:

```bash
top -b -d 1 -n 40 | grep "^%Cpu" > ~/cpu_direct.txt
```

Laptop T5, one path at a time:

```powershell
.\.venv\Scripts\python.exe bench.py send --target 192.168.137.42 | Tee-Object bench_direct.txt
```

```powershell
.\.venv\Scripts\python.exe bench.py send --target 10.8.0.1 | Tee-Object bench_ourvpn.txt
```

```powershell
.\.venv\Scripts\python.exe bench.py send --target 10.9.0.1 | Tee-Object bench_wireguard.txt
```

Each prints `TCP connect RTT: median …`, three `TCP run i/3: … Mbit/s` lines, and
`TCP median: … Mbit/s`.

Read the CPU files with this in mind: WireGuard works **in the kernel**, so its cost shows up as
`sy` and `si` (softirq) in the `%Cpu` lines rather than as a process. Ours shows mostly as `us`
(Python).

**Results table (fill in the WireGuard row):**

| Path | TCP runs (Mbit/s) | **Median** | TCP connect RTT (median) | Pi CPU during the run (us / sy / si) | Notes |
|---|---|---|---|---|---|
| Direct (no VPN) | 94.7 / 94.8 / 94.9 | **94.8** | — | ___ | The Pi 3B's 100 Mbit/s Ethernet limit (2026-10-06) |
| Our VPN v2 (full per-packet telemetry, process mode) | 17.4 / 20.9 / 20.5 | **20.5** | 10.97 ms | ___ | Python user space; every packet inspected for the ML detector (2026-10-06) |
| WireGuard (kernel) | ___ / ___ / ___ | **___** | ___ | ___ | Same link, same tool, same MTU (1420) |

**Step 5: teardown, the same day.**
1. Laptop: in the WireGuard app, **Deactivate**, then remove the tunnel (and optionally
   uninstall the app).
2. Pi:

```bash
sudo wg-quick down wg-bench && sudo rm /etc/wireguard/wg-bench.conf /etc/wireguard/wg-bench.key && ip link show wg-bench
```

Expected: the last command reports that `wg-bench` doesn't exist. Optionally,
`sudo apt remove wireguard-tools`.

**Fairness note, for the report and the panel.**
- Both tunnels use **the same cipher** (ChaCha20-Poly1305), the same link, the same MTU and the
  same benchmark tool. The difference measures the *implementation*:
  - WireGuard is compiled C inside the kernel: no user-space copies, no interpreter.
  - Ours is Python in user space and **inspects every packet** for the ML detector (Q6, Q16).
- It is a **performance** comparison, not a security one. On security properties we follow the
  same design ideas: Noise IK, per-session keys, rekeying, cookies (Section 2.3c).

**Safety and rollback.** WireGuard uses its own interface, subnet and port, so it never touches
our tunnel. If anything misbehaves, run `sudo wg-quick down wg-bench` and deactivate the tunnel
in the app.

**Talk track.** *"Same link, same tool, same cipher. WireGuard in the kernel gets ___ Mbit/s; our
Python VPN with full per-packet inspection gets 20.5. We didn't build our own to beat WireGuard's
speed. We built it so every packet is visible to the detector, and so we understand every byte
of the protocol."*

**Time:** 45–60 min, including install and teardown.

**Done when:**
- [ ] Three runs each for direct, our VPN and WireGuard.
- [ ] CPU files saved.
- [ ] Table filled in.
- [ ] WireGuard removed from both machines (`ip link show wg-bench` → doesn't exist).

### 7.4 Full rehearsal

**What it proves.** That the whole demo runs inside the time slot, every hand-off between Alok and
Manya works, and each segment has a tested fallback.

**The day before:**
- [ ] Laptop self-tests (Section 3.1). Pi: `cd ~/vpn && python3 vpn_server.py --selftest`
      (33, 1 skipped without root).
- [ ] Pi `~/demo_site` exists with `index.html`, `blob.bin` and `marker.txt` (Sections 3.1 and 7.1).
- [ ] Kali VM: snapshot taken; bundle copied; `kali-vm` registered (7.2, steps 0–3).
- [ ] Wireshark capture and screenshots saved (7.1). WireGuard numbers recorded and WireGuard
      removed (7.3).
- [ ] Clocks correct on the laptop, the Pi and the VM. Handshake timestamps are compared across
      restarts, so a clock that jumps backwards gets that client rejected.
- [ ] **Manya (placeholder):** the final model and integration are ready, or the ML segments are
      replaced by Manya's slides.
- [ ] Print Section 0 (runbook), the numbers card (5.1) and the Q&A list below.

**Demo-day morning (about 20 min before):**
- [ ] Runbook steps 1–4 (Section 0): the server's healthy lines, `Handshake complete`, ping 4/4,
      the status check.
- [ ] Open Wireshark on **Ethernet**, ready. Start the http.server for 7.1 if you're using it.
- [ ] Kali VM booted, terminals K1/K2 open in `~/capstone-vpn`.
- [ ] Decide now whether you're on v2 or the v1 rollback, and say which in the opening.

**Run order (≈30 min + Q&A):**

| # | Segment | Who | Time | Fallback if it fails |
|---|---|---|---|---|
| 1 | Opening, Sections 1.1–1.5 | Alok | 4 min | — |
| 2 | Results, Section 1.6 (**placeholder**: Manya's final model) | Manya | 2 min | Manya's slides |
| 3 | Segment A: start the gateway | Alok | 2 min | v1 rollback (Section 0) |
| 4 | Segment B: client + ping | Alok | 1 min | v1 rollback |
| 5 | Section 7.1: Wireshark (direct vs tunnel, handshake, DATA) | Alok | 4 min | Saved `.pcapng` + screenshots |
| 6 | Segment C: normal traffic (**ML narration placeholder**) | Alok + Manya | 2 min | Skip the ML part |
| 7 | Segment D: in-tunnel attack traffic (**ML placeholder**) | Alok + Manya | 3 min | Show status counters only |
| 8 | Segment E / 7.5: attack-defence evidence | Alok | 3 min | Self-test output saved the day before |
| 9 | Section 7.2: Kali full tunnel + kill switch + DNS | Alok | 7 min | Logs and screenshots from the rehearsal |
| 10 | Section 7.3: WireGuard comparison table | Alok | 1 min | — (a table only) |
| 11 | Segment B3: identity, audit log, **revocation (last)** | Alok | 2 min | Show the `security.jsonl` lines |
| 12 | Segment F: teardown | Alok | 1 min | — |

**v1 rollback trigger.** Use the rollback lines in Section 0 if any of these happens:
- no `Handshake complete` within 2 minutes of restarting both sides,
- the client keeps exiting with `worker thread(s) died`,
- the server crashes on start.

Say *"we'll use the earlier v1 build"* and carry on. Most segments work on v1. The exceptions are B3, the
handshake part of 7.1 (v1 has no handshake) and the v2 steps of 7.2; for those, use Segment
E2's v1 path.

**Q&A drill (the most likely questions → where the answer is):**

| Question | Answer in |
|---|---|
| Why build your own VPN instead of WireGuard or OpenVPN? | Q13, Section 1.2, 7.3 |
| Isn't writing your own crypto dangerous? | Q13 |
| Why ChaCha20-Poly1305 and not AES-GCM? | Q1 |
| How does the replay window work, and what if packets arrive out of order? | Q2 |
| What happens if your server restarts: can old packets be replayed? | Q2, 1.4b |
| Forward secrecy? Identity? | Q7, 2.3c |
| How do you avoid nonce reuse? | Q9 |
| Why MTU 1420? | Q10 |
| What if the tunnel drops: do you leak? DNS leaks? | Q11, Q12, 7.2 |
| How do you resist DoS on the handshake? | Q14 |
| How do you add or revoke a user? | Q15, Segment B3 |
| How fast is it, and why slower than WireGuard? | Q16, Q6, 7.3 |
| How do you know the defences actually work? | Segment E, 7.5 |
| TUN vs TAP? | Q3 |
| Anything about the ML model, features or accuracy | **Manya** (Q4, Q5, Q8) |

**Done when:**
- [ ] One full timed run is completed within 35 min.
- [ ] Every fallback has been tried once (including the v1 rollback lines).
- [ ] Both presenters know their hand-off lines.

### 7.5 Attack-testing evidence: options for Alok to decide

> **Scope.** These options use **only existing tools and normal VPN operations**. This guide
> doesn't add attack scripts or recipes. `attack_tests.py` stays on hold, pending Alok's
> decision. Everything targets the team's own lab equipment only.

**The options**

**A. Server self-tests on the Pi (33 tests).** These drive the **real `VPNServer`** code with
crafted packets in a controlled harness, each checking the exact drop counter.

```bash
cd ~/vpn && python3 vpn_server.py --selftest 2>&1 | tee ~/selftest_$(date +%F).txt
```

The mapping from test to attack is the Segment E table. It covers: unknown key; impostor server
(mac1); another peer's IP; revocation; data replay, including from a new port; replayed
initiation, including after a restart; forged and garbage packets; cookie challenge; a
spoofed-source flood with zero DH; per-source rate limit; the 50 ms initiation interval; and
session expiry.

**B. An unregistered key is rejected, live.** This is normal operation: a client nobody has
authorised. On Kali, stop the `kali-vm` client first (same `tun0` name), then:

```bash
(umask 077; python3 handshake.py genkey > stranger.key) && sudo python3 vpn_client.py --server-ip 192.168.137.42 --tun-ip 10.8.0.9/24 --client-key stranger.key
```

Expected:
- The client repeats `No handshake response yet; retrying …`. Stop it with Ctrl+C.
- On the Pi, `tail -n 3 ~/vpn/runtime/security.jsonl` shows `"event":"handshake_rejected"`,
  `"severity":"alert"`, `"reason":"unknown_peer"` and the stranger's key fingerprint.

(UNVERIFIED live; the code path and log fields are verified.)

**C. Live revocation (Segment B3).**
1. Run `cd ~/vpn && python3 peers.py remove --name kali-vm` (or `alok-laptop`, last).
2. Within about 1 s the server logs `Peer … revoked: sessions dropped` and writes a
   `peer_revoked` event.
3. After the client's 15 s dead-session timeout it tries to handshake again, and is rejected as
   `unknown_peer`.
4. Re-add the peer with `peers.py add` to restore access.

**D. Live counters.** `status.json` keeps every drop counter and a security summary:

```bash
python3 -c "import json; d=json.load(open('/home/alok/vpn/runtime/status.json')); print('drops', d['drops']); print('security', d['security']['event_counts'])"
```

In normal operation the attack counters stay at **zero**: no `auth_failed`, `replay_dropped`,
`handshake_bad_mac1`, `cookie_sent` or `handshake_rate_limited`. After B and C they show the
rejections. (Verified: the keys exist in the live `status.json`.)

**E. In-tunnel traffic for the ML detector:** `demo\udp_flood.py` and `demo\port_scan.py`
(Segment D), aimed at the Pi's own tunnel address.

**F. Wireshark (7.1):** no plaintext on the wire.

**What each option proves, and what it doesn't**

| Option | Proves | Doesn't prove |
|---|---|---|
| A. Server self-tests | Every defence (AEAD, replay window, anti-spoofing, access control, mac1, cookies, rate limits, expiry) rejects the crafted input in the real server code | That the *deployed* Pi rejects the same traffic arriving over the network |
| B. Unregistered key | Access control on the live server; the alert-level audit trail | Behaviour under malicious or crafted packets |
| C. Revocation | Live access withdrawal in about 1 s, with no restart and no key change for others | Anything about tampering or replay |
| D. Counters | The server counts and reports every rejection class; zeros in normal use | That no attack is *possible*. Zero means none was *seen* |
| E. In-tunnel traffic | The tunnel carries and observes high-rate and scan-like traffic (telemetry, throughput) | Detection, which needs Manya's model (not yet integrated). Nothing about the outer endpoint |
| F. Wireshark | Confidentiality on the wire; the wire format | Integrity or replay protection (see A) |

**Recommendation for the decision.** A + B + C + D + F give a strong, honest evidence set using
only normal operations. State clearly in the report that live *adversarial* traffic against the
outer endpoint was **not** generated. The defences against it are shown by A, which exercises
the real server code. Whether to build a dedicated attack harness later stays Alok's decision.

**Talk track.** *"I'll show the defences three ways. First, 33 tests that fire crafted bad packets
at the real server code: tampering, replays, unknown keys, floods. Second, live: a key the server
has never seen is refused and logged as an alert. Third, I revoke a user, and they're gone within
a second. In normal operation every attack counter reads zero."*

**Time:** 20 min to prepare (run A, rehearse B and C); 3 min in the demo.

**Done when:**
- [ ] The self-test output is saved, with a date.
- [ ] B is rehearsed, and its `security.jsonl` line saved.
- [ ] C is rehearsed, and the peer re-added.
- [ ] The D output is saved.
- [ ] The decision is recorded in CHECKLIST.md.
