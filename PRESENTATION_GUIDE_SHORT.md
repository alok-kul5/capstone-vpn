# Presentation Guide (short version)

**VPN Service with Enhanced Security Features and ML-Based Network Anomaly Detection**
B.Tech Capstone · Raspberry Pi 3B gateway + Windows client · updated 2026-10-06

> This is the short version, for the night before and the day itself. Everything here was measured
> or verified live on 2026-10-05/06. Exact commands for Wireshark, the Kali VM, the WireGuard
> comparison, the full rehearsal and every deep dive are in `PRESENTATION_GUIDEBOOK.md`
> (cited below as "full guide §…").

| Who | Presents and defends |
|---|---|
| **Alok** (Members 1 + 2) | The VPN, the protocol, security features, the desktop app, the dashboard, the demo |
| **Manya** (Member 3) | The ML detector: features, model, data, metrics. **In progress**; not shown tomorrow |

If an ML question lands on Alok: *"Manya owns that part. I can explain what my server feeds into it."*
Alok's code ends at the bounded telemetry queue; Manya's starts at `processflow()`.

---

## 1. Tomorrow (2026-10-07)

### The 30-second pitch

*"This is a VPN we wrote ourselves, end to end, for a Raspberry Pi gateway. It doesn't use
WireGuard or OpenVPN. We built our own handshake from cryptographic primitives (X25519,
ChaCha20-Poly1305 and HKDF), following the published Noise IK pattern. Every user has their own
key, with forward secrecy, rekeying every two minutes, live revocation and DoS cookies. Because
every decrypted packet passes through our code, we can feed per-packet telemetry to an ML anomaly
detector. That's the second half of the project, by Manya. Let me show it running."*

### Demo order (8–10 min)

| # | Step | Do this | Point at |
|---|---|---|---|
| 1 | Pi gateway is **already running** (boot service) | T1: `ssh alok@alok.local`, then `systemctl status capstone-vpn --no-pager` and `journalctl -u capstone-vpn -n 12 --no-pager -o cat` | `active (running)`; `tun0 up 10.8.0.1/24 mtu 1420`, `1 authorised peer(s)`, `Telemetry worker: process`, `Listening on udp://0.0.0.0:5555` |
| 2 | Connect with the **desktop app** | Double-click `Launch CapstoneVPN.cmd` → **Yes** (UAC) → **Connect** | Blob turns amber, then orange; timer starts; live Mb/s. Show the Stats, Security and Activity tabs. Maximise for the two-phone layout |
| 3 | *Optional:* gateway dashboard | Browser on the laptop: http://10.8.0.1:8080/ | Read-only; only reachable through the tunnel |
| 4 | Ping through the tunnel | `ping -n 4 10.8.0.1` | 4/4 at about 2–4 ms |
| 5 | Throughput | Pi: `cd ~/vpn && python3 bench.py sink` · laptop: `.\.venv\Scripts\python.exe bench.py send --target 10.8.0.1 --repeat 1 --seconds 5`, then `--target 192.168.137.42` | About **20 Mbit/s** through the VPN vs **95** direct (talking point below) |
| 6 | Fresh keys every 2 minutes | Pi: `grep session_established ~/vpn/runtime/security.jsonl \| tail -n 4` | `"rekey": true` about every 2 minutes |
| 7 | *Optional* teardown | **Disconnect** in the app; Pi: `sudo systemctl stop capstone-vpn`, then `sudo systemctl start capstone-vpn` | Journal shows the firewall removed, `ip_forward` restored, `tun0` closed |

**CLI fallback for step 2** (close the app first; only one client can own the adapter), in an
Administrator PowerShell:

```powershell
cd C:\Users\kolae\Desktop\VPN; .\.venv\Scripts\python.exe vpn_client.py
```

Don't click inside its console. If the title shows **"Select"**, press **Esc**.

**Throughput talking point.** *"The link does 95 Mbit/s. Our VPN carries about 20 (20.5 with the
CLI client, 19.6 with the app) while inspecting every packet for the ML detector. The VPN path
alone handles about 54. During the test the server sits at about 108 % CPU, so one of the Pi's four
cores is saturated by our single-threaded Python data path. The limit is per-packet Python work
on one core, not the network or the cipher. WireGuard runs in the kernel, in C, and inspects
nothing. We'll measure it on the same Pi next week instead of guessing."*

### Done vs next week

| Done and verified | Next week |
|---|---|
| Protocol v2 live: own handshake, per-user keys, forward secrecy, rekey every 120 s, live revocation, DoS defences, security log | Kill switch and DNS-leak **live** test on the Kali VM |
| Desktop app (live-verified) and read-only dashboard; Pi runs both as boot services | WireGuard comparison on the same Pi |
| Kill switch and DNS-leak protection in code and unit-tested; DNS forwarder live | ML detector and its integration (Manya) |
| Tests: 33 server, 26 client, 21 app, 14 dashboard, 32 crypto, 20 handshake, 24 kill switch | Written report |
| Live: ping 2–4 ms, ~20 Mbit/s with full telemetry, clean teardown | |

### If something fails

| Failure | Do this |
|---|---|
| App won't start or connect | Close it and use the CLI client. On the Pi: `systemctl status capstone-vpn`; if `failed`, `journalctl -u capstone-vpn -n 30` says why, then `sudo systemctl restart capstone-vpn` |
| Pi doesn't answer (`ssh` fails) | Reseat the cable, power-cycle the Pi, wait ~60 s (services start themselves). Try `ssh alok@192.168.137.42` |
| Client repeats `No handshake response yet` | Service down, wrong `server.pub`, or the key isn't in `peers.json` (`cd ~/vpn && python3 peers.py list`) |
| Client exits with `worker thread(s) died` | The watchdog fired on purpose (fail loud). Restart the client |
| Nothing works after 2 min | Run the self-tests (`cd ~/vpn && python3 vpn_server.py --selftest`) and present the numbers in Section 5. v1 rollback is in full guide §0 |

---

## 2. Morning health check (5 min)

1. **Pi** (`ssh alok@alok.local`): `systemctl status capstone-vpn capstone-dashboard --no-pager`. Both should be `active (running)`.
2. **Laptop:** `Launch CapstoneVPN.cmd` → Connect. The journal should show `Session established with alok-laptop (10.8.0.2)`. The endpoint may be the laptop's Wi-Fi address; that's harmless.
3. **Laptop:** `ping -n 4 10.8.0.1`. Expect 4/4.
4. **Pi:** `tail -n 3 ~/vpn/runtime/security.jsonl`. Expect `session_established` and no `auth_failed`.

Normal things that look odd: two extra `python3` processes (the telemetry child and its
`resource_tracker`); `telemetry.ml_queue_dropped` climbing in `status.json` (no ML consumer is
attached yet, so the queue fills; the VPN is unaffected).

---

## 3. How it works (one page)

```
 LAPTOP (Windows 11)                       RASPBERRY PI 3B (192.168.137.42)

 apps                                      vpn_server.py: open -> replay check -> source-IP check
  |  split tunnel: only 10.8.0.0/24          |
  v                                          +--> tun0 10.8.0.1 --> NAT --> eth0 --> LAN / Internet
 Wintun tun0 10.8.0.2                        |
  |                                          +--> telemetry (separate process, never blocks)
  v                                          |      --> bounded queue --> Manya: processflow() + model
 vpn_client.py ===== UDP 5555 ==========>    |
  handshake + seal (ChaCha20-Poly1305)       +--> status.json, security.jsonl --> dashboard :8080
```

**Handshake (v2), our implementation of the Noise IK pattern.** One round trip:

- INITIATION, client → server, 148 B: `e, es, s, ss, {timestamp}`
- RESPONSE, server → client, 92 B: `e, ee, se`
- COOKIE REPLY, 52 B, only when the server is under load

| Token | What it buys |
|---|---|
| `e` (fresh ephemeral key) | Freshness |
| `es` = DH(client ephemeral, server static) | Only the real server can read the rest |
| `s` (client static key, **encrypted**) | Identity hiding from passive observers |
| `ss` = DH(client static, server static) | Authenticates the client |
| `ee` = DH(both ephemerals) | **Forward secrecy** |
| `se` = DH(client static, server ephemeral) | Client confirms the server's freshness |

Every DH output is chained through HKDF, and every byte goes into a transcript hash used as AEAD
associated data, so tampering with any byte fails. Both sides then derive one key per direction.
The server sends nothing on a new session until the client's first DATA packet proves it has the
keys (key confirmation).

**DATA packet:** `type 1 · reserved 3 · receiver index 4` + `seq 8 · nonce 12 · ciphertext · tag 16`.
The seq is authenticated as associated data. The nonce is 4 random bytes + the seq. Overhead is
72 B, and 1420 + 72 = 1492 ≤ 1500.

**Server drop order for DATA:** unknown session → expired → `auth_failed` (bad tag) →
`replay_dropped` (64-packet window) → `spoofed_source` (inner IP must be that peer's own IP).
It authenticates *before* touching the replay window, so forged packets can't move it.

**Keys and users.** The Pi holds `server.key`; each client holds `client.key` and `server.pub`.
`peers.json` maps each client public key to one tunnel IP (`peers.py add|remove|list`).
Revocation takes effect within about 1 s. Rekey after 120 s; keys are never used after 180 s.

**DoS defences, cheapest first:** exact length → mac1 (an HMAC, ~84 µs, about 80× cheaper than a
handshake) → above 50 initiations/s, a stateless cookie challenge → 5 per second per source.
A spoofed-source flood costs the server zero DH operations.

---

## 4. The files

| File | What it does | Tests |
|---|---|---|
| `crypto_utils.py` | ChaCha20-Poly1305 record format, 64-packet anti-replay window | 32 |
| `handshake.py` | v2 handshake, mac1 and cookies, key-file loading | 20 |
| `peers.py` | Authorised clients: public key → tunnel IP, live revocation | 6 |
| `security_log.py` | Rate-limited audit log, `runtime/security.jsonl` | 2 |
| `vpn_server.py` | TUN via ioctl, one epoll loop, sessions, nftables NAT + MSS clamp, DNS forwarder, telemetry, `status.json` | 33 (Pi; 1 skipped without root) |
| `vpn_client.py` | Wintun (Windows) / TUN (Linux), auto handshake and rekey, keepalive, fail-loud watchdog | 26 Windows / 27 Pi |
| `killswitch.py` | Kill switch + DNS-leak protection (nftables / Windows Firewall); refuses to run on the ICS laptop | 24 (1 skipped on Windows) |
| `bench.py` | Data-path and live throughput benchmarks | — |
| `vpn_gui.py` | Desktop app (pywebview) driving the real client | 21 |
| `dashboard.py` | Read-only Flask dashboard on the Pi, http://10.8.0.1:8080 | 14 |
| `feature_extractor.py`, `model_pipeline.py` | **Manya's**, in progress. Earlier drafts are archived in `ml_draft/` and are not her deliverable | — |

---

## 5. Viva answers

Say the short answer, stop, and let them ask for more. **Alok** answers everything below except
the ML block at the end.

**Q1. Why ChaCha20-Poly1305, not AES-GCM?** The Pi 3B's Cortex-A53 has no AES or PMULL
instructions, so AES runs in slow software. ChaCha20 is only add, rotate and XOR. Measured on the
Pi at 1420 B: **17.3 MB/s vs 9.7 MB/s (1.8× faster)**. It's also constant-time by construction,
with no secret-dependent table lookups. Same security level; both are in TLS 1.3, and WireGuard
uses ChaCha too.

**Q2. How does the 64-packet replay window work without unbounded memory?** One integer (the
highest seq) plus one 64-bit bitmap per session. Newer packets shift the bitmap; older packets
inside the window check and set a bit; anything 64 or more behind is rejected. O(1) memory and
time. It's the IPsec default (RFC 4303). We authenticate first, so forged headers can't slide the window.

**Q3. Why TUN (Layer 3), not TAP (Layer 2)?** We route IP; we don't bridge Ethernet. TUN gives one
IP packet per read: no Ethernet header, no ARP or broadcast across the tunnel, and the kernel's
routing, NAT and conntrack just work. Wintun on Windows is also pure L3.

**Q7. What about forward secrecy and per-user identity?** v1 used one shared key: no forward
secrecy, and every user looked the same. v2 gives every client and the server their own X25519
key pair. Each session mixes in fresh ephemeral keys (`ee`), which are dropped after the
handshake, so a key stolen later can't decrypt recorded traffic. Keys rotate every 120 s.

**Q9. How is a nonce never reused?** Separate keys per direction; a strictly increasing 64-bit
seq inside the nonce; 4 random bytes as a safety margin. In v2 every session has brand-new keys
and lives at most 180 s.

**Q10. Why MTU 1420 and MSS 1380?** 72 bytes of overhead: 1420 + 72 = 1492 fits in 1500 with no
fragmentation. Clamping the TCP MSS to 1380 makes servers send segments that fit, without relying on
Path-MTU discovery (which breaks where ICMP is filtered).

**Q11. Does traffic leak if the tunnel drops?** Without a kill switch, yes. `killswitch.py` puts a
default-drop policy into the OS firewall (nftables on Linux, default-outbound Block on Windows).
Only the tunnel, the VPN server, loopback and DHCP may leave. The rules live in the kernel, so a
crash **fails closed**. *Status: unit-tested; live test pending on the Kali VM.*

**Q12. DNS leaks?** With the kill switch on, port 53 is allowed only to the VPN resolver 10.8.0.1
(through the tunnel). The Pi runs a DNS forwarder there, so lookups resolve through the tunnel.
*Same status as Q11.*

**Q13. Isn't rolling your own crypto dangerous?** We didn't invent any cryptography. The primitives
come from the `cryptography` library (OpenSSL), and the message pattern is Noise IK, a published
and formally analysed design that WireGuard also builds on. We implemented the composition and can
explain every step. Checks: the KDF matches the RFC 5869 test vector, flipping any of the 108
protected initiation bytes fails, an impostor server fails, low-order points are rejected. We say
plainly that it's not a certified or audited implementation.

**Q14. How do you stop a DoS on the handshake?** Cheapest checks first. Only requests that pass
length, mac1, the cookie challenge (above 50/s) and the per-source rate limit get the ~7 ms X25519
work. A spoofed-source flood never receives a cookie, so it costs zero DH operations. A raw
bandwidth flood on the 100 Mbit/s link needs upstream filtering; no endpoint can fix that.

**Q15. How do you add, restrict and revoke users?** `peers.py add` binds a public key to one tunnel
IP. Only listed keys can handshake, and each peer may send only from its own IP. `peers.py remove`
drops that peer's sessions within about 1 s, with no restart and nobody else changing keys. Every
decision is logged to `security.jsonl`.

**Q16. What throughput do you get, and what went wrong?** The first live run gave only
**3.7 Mbit/s**. The Pi was at 100 % CPU, and pure-Python entropy (1,613 µs per packet) in the
telemetry thread was starving the VPN loop through Python's GIL. Fixes: numpy entropy (171 µs,
9.4× faster) and telemetry in a separate process. Result: **20.5 Mbit/s live**, matching the
benchmark's 21.3 prediction, 5.5× the first run. Lessons: measure the whole system, check that
packets were actually delivered (our first benchmark had a lossy fake TUN, so we withdrew its number),
and profile before blaming a component.

**How do you know the defences work?** The server's 33 self-tests fire crafted attacks at the real
server code and check the exact drop counter: unknown key, another peer's IP, revoked key,
replayed DATA (including from a new port), replayed handshake (including after a restart),
forged packets, cookie challenge, spoofed flood with zero DH, per-source rate limit, expired
session. These are unit-level tests, not a live attack on the deployed Pi; the live attack suite is
on hold.

### Rapid fire

| Question | Answer |
|---|---|
| Why UDP, not TCP? | TCP inside TCP causes retransmission meltdown. UDP leaves reliability to the inner TCP |
| What does the ML see? | Inner (decrypted) traffic. Floods aimed at port 5555 itself die at the AEAD check as `auth_failed` |
| Privacy? | Raw payloads never leave the telemetry stage; only their entropy does |
| Can someone flood the security log? | Rate-limited to 5 lines/s per event type, with "suppressed" summaries |
| Does it leave the Pi in a broken state? | No: private nft table, saved `ip_forward`, non-persistent TUN, all removed on stop. Verified live |
| What if a client thread crashes? | The watchdog exits loudly instead of half-working (we saw a half-dead tunnel once) |
| Why is the app as fast as the CLI? | It drives the same `VPNClient` in-process: 19.6 vs 20.5 Mbit/s |
| Six more months? | Spread the data path over cores or move it to C/eBPF; test the handshake against a reference Noise implementation; a live attack suite |

### ML questions → Manya

Entropy as a feature (Q4), why a Random Forest (Q5), whether the accuracy is believable (Q8), and
model compatibility on the Pi. The detector is in progress. **Don't quote the archived draft's
99.67 %**; it came from synthetic data. Shared Q6 (latency): Alok says nothing on the forwarding
path waits for telemetry (bounded queues that drop when full, telemetry in its own process);
Manya covers batching and inference.

---

## 6. Numbers to memorise

| Item | Value |
|---|---|
| Hardware | Raspberry Pi 3B: 4 × Cortex-A53, ~905 MB RAM, **no AES instructions** |
| Cipher on the Pi, 1420 B | ChaCha20-Poly1305 **17.3 MB/s** vs AES-256-GCM 9.7 MB/s |
| Overhead / MTU / MSS | 72 B / 1420 / 1380 |
| Replay window | 64 packets, per session |
| Handshake | 148 B + 92 B, 1 round trip; ~15 ms on the Pi; cookie reply 52 B |
| DoS | mac1 ~84 µs (~80× cheaper); cookies above 50/s; 5/s per source |
| Key lifetime | rekey 120 s; keys rejected after 180 s; revocation ~1 s |
| Live ping | 2–4 ms |
| Live throughput | **20.5 Mbit/s** CLI, **19.6** app, vs **94.8** direct; first run was 3.7 |
| VPN path alone (benchmark) | ~54 Mbit/s at 1420 B (with telemetry predicted 21.3) |
| Bottleneck | Server process ~108 % CPU = one of 4 cores saturated |
| Entropy fix | 1,613 µs → 171 µs per packet (9.4×) |
| Tests | 32 crypto · 20 handshake · 6 peers · 2 log · 33 server · 26 client · 24 kill switch · 21 app · 14 dashboard |

---

## 7. Say these limits before the panel does

- Python in user space can't match WireGuard's throughput. We measure it and explain why, and we
  don't claim parity. WireGuard on the same Pi is measured next week.
- The handshake is our own implementation of a published pattern, not certified or audited.
- Kill switch and DNS-leak protection are unit-tested only; the live test is on the Kali VM next week.
- The endpoint attack evidence is the server's self-tests, not a live attack run.
- The ML detector is Manya's and still in progress. The VPN already produces its telemetry feed.
