# VPN Service with Enhanced Security Features and ML-Based Network Anomaly Detection

B.Tech capstone project. Two subsystems:
1. A custom Layer-3 VPN: TUN device, UDP transport, ChaCha20-Poly1305, 64-packet anti-replay window.
2. An ML anomaly-detection pipeline fed by packet telemetry from the VPN, plus an edge dashboard.

## Team ownership (from the group's synopsis)

| Synopsis role | Owner | Track |
|---|---|---|
| Member 1: VPN & Networking | Alok | A |
| Member 2: Cyber Security & Authentication | Alok | A |
| Member 3: ML & Anomaly Detection | Manya | B |

Member 2 work is in scope for Track A: user authentication, access control, firewall rules, secure sessions, DNS-leak protection, kill switch, security logging and attack testing.

**Decision (Alok, 2026-10-05): the VPN stays our own protocol.** Don't use WireGuard, OpenVPN or a Noise/handshake library.
- Build everything from primitives in `cryptography` (X25519, ChaCha20-Poly1305, HKDF/BLAKE2).
- Following published design ideas is fine (e.g. the Noise IK pattern), as long as we implement them ourselves and can explain every step.
- The examiners must see original work that Alok understands end to end.

**Quality bar: the VPN must match WireGuard/OpenVPN on security properties.** That means a real handshake with per-client keys, forward secrecy and rekeying, not just a shared PSK.
- Raw throughput can't match a kernel or C implementation from Python. Measure it, explain why, and compare it against WireGuard numbers rather than claiming parity.

## Working rules

- **Progress reporting:** the session named **"Checklist from other sessions"** holds the master project checklist.
  - Every time you **finish** a checklist item, send it a short update with `SendMessage`, in this form: `[x] <item> - <evidence, e.g. tests passing or live result>`.
  - Also report new items you discover. Use `ListAgents` to find it.

- The user requests files **one at a time**. Implement only the file asked for; don't jump ahead.
- Write clean, commented, non-blocking Python. Each module has self-tests under `if __name__ == "__main__":`.
- Never run root commands yourself. `sudo` on the Pi needs a password, so give the user the exact
  commands (TUN setup, sysctl, nftables) and ask them to run them.

## Work is split into parallel tracks

| Track | Files | Where to test |
|---|---|---|
| A: Networking + Security (Alok) | `crypto_utils.py`, `handshake.py`, `peers.py`, `security_log.py`, `vpn_server.py`, `vpn_client.py`, `killswitch.py`, `bench.py`, `MIGRATION_v2.md` | Pi + laptop |
| B: ML (Manya) | `feature_extractor.py`, `model_pipeline.py`. An earlier draft by a the AI assistant session is archived in `ml_draft/`; it is **not** Manya's deliverable. | **Laptop only** with synthetic or dataset traffic. Don't run anything on the Pi until integration, so you don't clash with Track A over UDP port 5555 or `tun0`. |
| Last | `dashboard.py` | Pi |

If you're in one track, don't edit the other track's files. If an interface below has to change, say so to the user instead of changing it silently.

## Environments

**Laptop** (Windows 11, this folder):
- The `python` on PATH is MSYS2 Python 3.14, and `cryptography` won't build on it.
- Use `py -3.11` (`C:\Users\kolae\AppData\Local\Programs\Python\Python311`) in a venv instead.

**Pi** (VPN server / edge gateway):
- SSH as `alok@alok.local` with key auth from the laptop. Its IP is `192.168.137.42` on `eth0`, bridged via Windows ICS.
- Debian 13 Trixie, aarch64, kernel 6.18, Python 3.13.5. About 905 MB RAM, so keep memory use small.
- `python3-cryptography` 43 is installed system-wide. Other packages need a venv because of PEP 668.
- `/dev/net/tun` is available. IP forwarding is currently off.
- The firewall uses **nftables** (`/usr/sbin/nft`); `iptables` isn't installed. Write NAT and forwarding rules in `nft`.
- Project directory on the Pi: `~/vpn/`. Copy files with `scp <file> alok@alok.local:~/vpn/`.
- **Wi-Fi (added 2026-10-07):** `wlan0` is a BCM43438, **2.4 GHz only**. Networks are managed with `sudo bash ~/vpn/deploy/setup_wifi.sh add|remove|fallback-ap|status`. `fallback-ap` makes the Pi host `CapstoneVPN-Pi` (10.42.0.1) when no saved network is in range 60 s after boot. Clients reach the server by `alok.local` (mDNS) on any network.

## Network plan

| Item | Value |
|---|---|
| Tunnel subnet | `10.8.0.0/24` |
| Server `tun0` | `10.8.0.1` |
| Client | `10.8.0.2` |
| UDP listen address | `0.0.0.0:5555` |
| NAT | tunnel traffic out through the Pi's `eth0` |

## Interface contracts (shared between tracks; don't change silently)

### 1. Wire format v2 (LIVE since 2026-10-05): `handshake.py` framing around the `crypto_utils.py` record

Updated on 2026-10-06 by the supervisor session under Alok's standing go-ahead and checked against the code. Alok to review when he's back. v1 (shared PSK) survives only as the rollback in `known_good_v1/` and Pi `~/vpn/known_good/` (see `MIGRATION_v2.md`).

- Every datagram starts with `type u8 | reserved 3 | receiver_index u32 LE`, packed as `struct "<B3xI"`, 8 bytes.
  - `1` INITIATION, 148 B. `2` RESPONSE, 92 B. `3` COOKIE_REPLY, 52 B. `4` DATA = the 8-byte header + the `crypto_utils` record below.
  - `5` ENROLL_REQUEST, 392 B. `6` ENROLL_RESPONSE, 152 B (added 2026-10-12, device self-enrollment; 1–4 unchanged).
  - Overhead per DATA packet is 72 B (8 + 20 + 16 + IPv4 20 + UDP 8), and 1420 + 72 = 1492 ≤ 1500.
- Handshake: our own Noise-IK-style 1-RTT pattern, `PROTOCOL_NAME = "CapstoneVPN_IK_25519_ChaChaPoly_SHA256_v2"`.
  - Built from X25519, ChaCha20-Poly1305 and SHA-256/HMAC-HKDF. No Noise, WireGuard or other handshake library.
  - mac1 is checked on every initiation. A cookie reply is sent under load (> 50 initiations/s).
  - The server's session stays pending until the client's first DATA packet confirms the keys.
  - Rekey after 120 s (`REKEY_AFTER_TIME`). Keys are never used after 180 s (`REJECT_AFTER_TIME`). The cookie secret rotates every 120 s.
- Keys:
  - The Pi holds `server.key` (mode 600). Each client holds `server.pub` and its own `client.key`.
  - `peers.json` maps each client public key to exactly one tunnel IP. Manage it with `python3 peers.py add|remove|list|enroll`. Revocation takes effect live, within about 1 s.
  - `peers.py enroll --name X` (2026-10-07) generates the key pair on the Pi, picks the next free IP and writes `clients/X/{client.key, server.pub, client.conf}` to copy into that device's app folder. Now the manual fallback.
- **Device self-enrollment (2026-10-12, Alok's choice: username + password).** Users are created once on the Pi (`python3 peers.py user add NAME`, scrypt hashes in `users.json`, mode 600). After that, any device signs itself up with no command on the Pi:
  - The device makes its own key and sends ENROLL_REQUEST: `e, es, s, ss, {timestamp, user, password, device name}` under `ENROLL_PROTOCOL_NAME`. It's padded to a fixed size and protected by mac1/cookies.
  - `peers.Enroller` checks, in order: freshness (±600 s, plus a replay cache), lockout (5 failures per 300 s per IP and per user), a CPU budget, the password, revoked keys and the per-user `max_devices`. It then appends `{name, public_key, tunnel_ip, user, device, enrolled}` to `peers.json`.
  - The server runs this on `EnrollWorker`, off the packet loop. It reloads peers on the loop thread before replying, and logs `peer_enrolled` / `enroll_rejected <reason>`.
  - `peers.py remove` now also adds the key to `peers.json["revoked"]`, so that device can't self-enroll again. `peers.py user remove` revokes all of that user's devices.
- Each session has its own send counter starting at 0 and its own 64-packet replay window.
- Handshake replay protection: the latest accepted initiation timestamp per peer is saved atomically to `runtime/peer_state.json`, so it survives server restarts. `handshake.py` has 20 self-tests, including the RFC 5869 A.3 HKDF vector. Key files may be ASCII, UTF-8 with BOM or UTF-16 (PowerShell redirects): `handshake.read_text_file()`.
- The server drops DATA in this order: `unknown_session`, expired, `auth_failed`, `replay_dropped`, `spoofed_source`. The inner source IP must equal that peer's assigned IP.

**`crypto_utils.py` record (32 tests passing on laptop and Pi), used inside v2 DATA packets:**

- Each record is laid out as `[seq u64 BE (8)] [nonce (12)] [ciphertext] [Poly1305 tag (16)]`.
- The header is `struct "!Q12s"`, 20 bytes. The nonce is 4 random bytes followed by the 8-byte seq.
- The seq bytes are passed to the AEAD as associated data, so they're authenticated.
- API:
  - `encrypt(pkt, seq, key) -> bytes`
  - `decrypt(wire, key) -> (seq, plaintext)`. Raises `DecryptionError` / `MalformedPacketError`.
  - `AntiReplayFilter.accept(seq) -> ReplayVerdict` (ACCEPT / DUPLICATE / TOO_OLD) and `.stats()`.
  - v1 only: `load_key()` reads the 32-byte pre-shared key from `$VPN_PSK` (hex or base64) or a key file.
- **Order matters:** decrypt first, then call `accept()`. Never advance the replay window on unauthenticated data.
- v1 only (rollback):
  - `derive_direction_keys(psk)` returns `(c2s, s2c)`, and counters start at `initial_seq()`.
  - Inner source IPs must be inside `10.8.0.0/24`.
  - In v2, the per-direction keys come from the handshake instead.

### 2. Telemetry record: produced by `vpn_server.py`, consumed by `feature_extractor.py`

One dict per packet. It's pushed into a bounded `queue.Queue`, and dropped if the queue is full, so the data path never blocks.

```python
{
    "ts": float,             # time.time() when the packet was seen
    "src": str, "dst": str,  # IPv4 addresses (from the inner/cleartext IP header)
    "proto": int,            # IP protocol number: 6 TCP, 17 UDP, 1 ICMP
    "length": int,           # total IP packet length, in bytes
    "sport": int | None,     # None unless TCP/UDP
    "dport": int | None,
    "tcp_flags": int | None, # raw TCP flags byte (FIN=0x01 SYN=0x02 RST=0x04 PSH=0x08 ACK=0x10 URG=0x20); None unless TCP
    "ttl": int,              # IP TTL (added 2026-12-01 for the UNSW-NB15 sttl/dttl columns)
    "entropy": float,        # Shannon entropy of the IP payload in bits/byte (0..8); 0.0 if the payload is empty
    "direction": "in" | "out"  # in = client->server (decrypted from the tunnel); out = tun0->client
}
```

### 3. Features: `processflow(packet_batch, window_size=1.0)` in `feature_extractor.py`

- Input: a list of telemetry records.
- Output: a `pandas.DataFrame` with one row per time window and these columns, **in this order**:

  `pps, bps, iat_mean, iat_std, entropy_mean, tcp_ratio, udp_ratio, icmp_ratio, syn_ratio, fin_ratio, rst_ratio, uniq_dst_ports, pkt_len_mean, pkt_len_std`

- Export the column list as `FEATURE_COLUMNS`.

### 4. Model: `model_pipeline.py`

- Labels: `0` = Normal, `1` = Attack/Anomaly.
- `model.pkl` must be loadable on the Pi, so pin the scikit-learn version between training and inference.
- Outputs:
  - `confusion_matrix.png`
  - a classification report (accuracy, precision, recall, F1)
  - `metrics.json`, which the dashboard reads

### 5. Runtime integration

**`vpn_server.py` v2 (live; 33 self-tests pass on the Pi, 1 skipped without root):**
- Telemetry runs in a separate spawned process by default (`--telemetry-mode process`, own GIL, batches of 64, about 36 MB RSS). `--telemetry-mode thread` is the in-process fallback. Both feed the same bounded ML queue, so contract #2 is unchanged. If the server is killed hard, the child exits on its own (`PR_SET_PDEATHSIG` plus a 1 s parent-alive poll).
- Also runs a DNS forwarder on `10.8.0.1:53` (`--no-dns` to disable) and writes `runtime/security.jsonl` (`security_log.py`).
- Keys and peers come from `--server-key` and `--peers` (both default to the script directory).
- Verified live on the Pi (2026-10-05): `tun0`, the nft table and `ip_forward` all come up on start and are fully removed or restored on Ctrl+C.
- Run it with `sudo python3 vpn_server.py`; the self-tests run without root via `python3 vpn_server.py --selftest`.
- Architecture: one epoll loop handles both the UDP socket and `tun0`. A `TelemetryWorker` thread parses packets and computes entropy off the data path, then fills a bounded `queue.Queue` (the ML integration point, in `main()`).
- `--telemetry-log PATH` appends every telemetry record as JSON lines. Use it to capture real traffic for training or testing Track B.
- Raw payload bytes are never queued. Only their entropy is.
- ML (since 2026-12-01): a `FlowExporter` thread (`ml_flows.py`, stdlib only) drains the ML queue into UNSW-NB15-style flow rows (the 12 columns in `ml/feature_columns.json`) and sends them once a second as JSON over UDP to `127.0.0.1:5599` (`--ml-port`, 0 = off). `ml_worker.py` runs Manya's `ml/anomaly_model.pkl` in the venv and writes `runtime/alerts.jsonl` plus `metrics.json`. If the worker isn't listening, the exporter backs off and the queue fills, so packet parsing stops as before. `status.json` `telemetry` gains `ml_receiver_up, ml_flows_open, ml_flows_sent, ml_send_errors`. Service: `deploy/capstone-ml.service`.
- Firewall: a private nft table `ip vpn_gateway`, removed on exit. It falls back to iptables only if `nft` is missing. `ip_forward` is restored on exit.
  - Since 2026-10-07 the forward/NAT rules match `!= tun0` instead of the WAN interface seen at start, so switching between eth0 and wlan0 needs no restart.

**`runtime/status.json`** (written atomically every second):
- Top-level keys (v2):
  - `timestamp`, `uptime_s`, `protocol` (`"v2-handshake"`)
  - `tunnel{up, server_public_key, interface, address, listen, mtu, firewall, dns_forwarder, ...}`
  - `throughput{rx_pps, tx_pps, rx_kBps, tx_kBps}`, `totals{...}`, `drops{...}`
  - `security{event_counts, recent}`, `telemetry{...}`
- `clients[]` has one entry per **authorised peer**:
  - `{name, user, device, tunnel_ip, key (fingerprint), endpoint, active, first_seen, last_seen, handshakes, last_handshake, session, rx/tx packets/bytes}` (`user`/`device` are null for manually added peers)
  - `session` is `null` or `{age_s, rx_packets, tx_packets, replay{...}}`. In v2, replay stats live under **`session.replay`**, not at the top level.

**`vpn_client.py` v2 (live; 26 self-tests on Windows, 27 on the Pi including end-to-end against the real `VPNServer`):**
- Verified live on 2026-10-05 with v2: handshake done, then `ping 10.8.0.1` 4/4 at 2–4 ms.
- Keys: `--client-key` (default `client.key`) and `--server-pubkey` (default `server.pub`).
- Server address defaults to `alok.local` (was `192.168.137.42` before 2026-10-07). An optional `client.conf` JSON next to the script (`{"server", "port", "tunnel_ip"}`) sets per-device defaults for `vpn_client.py` and `vpn_gui.py`; CLI flags win.
- Self-enrollment: `vpn_client.py --enroll USER` (CLI), or the sign-in sheet in `vpn_gui.py` / the APK (`GuiApi.sign_in`). Either one creates `client.key` on the device and writes `{tunnel_ip, user, enrolled: true}` into `client.conf`. A key made but not yet accepted has `"enrolled": false`.
- It handshakes automatically and rekeys at 120 s, keeping the previous session for in-flight packets. It re-handshakes if nothing authentic arrives for 15 s.
- `--kill-switch` requires `--full-tunnel`, so it's refused on the ICS laptop. See `killswitch.py`.
- Run on the laptop from an **Administrator** PowerShell:
  `cd C:\Users\kolae\Desktop\VPN; .\.venv\Scripts\python.exe vpn_client.py`
  - `.venv` is Python 3.11 with `cryptography`. `wintun.dll` (amd64), `client.key` and `server.pub` sit in the project root. `psk.key` is only for the v1 rollback.
- Linux uses `vpn_server.TunDevice`. Windows uses Wintun via ctypes: it needs `wintun.dll` next to the script and an Administrator shell.
- Default is a split tunnel (only `10.8.0.0/24`). `--full-tunnel` adds `0/1 + 128/1` routes plus a pinned `/32` route to the server.
  - The client **refuses** full tunnel on Windows when the server is on the ICS subnet `192.168.137.0/24`: the laptop is the Pi's gateway, so it would loop. Demo full tunnel from the Kali VM instead.
- It sends an ICMP keepalive to `10.8.0.1` every 10 s. This registers the client on the server and measures RTT; the reply is consumed, not delivered to the OS.
- It drops IPv6, multicast and broadcast locally, so OS chatter stays out of the tunnel and the telemetry.
- **The MTU is 1420 on both client and server** (v2: 1420 + 72 bytes of overhead = 1492 ≤ 1500). The server clamps the MSS of SYNs arriving from `tun0` to 1380.

**Still planned:**
- A background inference thread in the server process: it batches the telemetry queue, calls `processflow()`, predicts, and appends alerts to `runtime/alerts.jsonl`.
- `dashboard.py`: a separate Flask process that only **reads** `runtime/`. It never touches the data path.
