# CapstoneVPN Manual

**VPN Service with Enhanced Security Features and ML-Based Network Anomaly Detection**
B.Tech Capstone (group P68) · Raspberry Pi 3B gateway + Windows client · protocol v2 · updated 2026-10-07

> **What this is.** A manual for the project: how it works inside, how to run and maintain it, and how
> to work on the code, ending with viva questions. Part 1 explains the networking and cryptography
> ideas from scratch; skip it if you know them.
>
> **Scope.** The VPN, its security features, the desktop app and the dashboard are Alok's. The ML
> detector is Manya's and still in progress, so only the interface the VPN hands to it is covered here.

## Contents

- [Status at a glance](#status-at-a-glance)
- [Part 1. Concepts](#part-1-concepts)
- [Part 2. How CapstoneVPN works](#part-2-how-capstonevpn-works)
- [Part 3. Using and operating it](#part-3-using-and-operating-it)
- [Part 4. Developer guide](#part-4-developer-guide)
- [Part 5. Viva questions](#part-5-viva-questions)
- [Appendix. Numbers](#appendix-numbers)

## Status at a glance

| Part | State |
|---|---|
| VPN protocol v2 (handshake, per-user keys, rekeying, revocation, DoS defences) | **Live** since 2026-10-05 |
| Pi server and dashboard | **Live** as boot services since 2026-10-06 |
| Desktop app | **Live-verified** 2026-10-06 |
| Kill switch and DNS-leak protection | Unit-tested; **live test pending** (Kali VM) |
| Live endpoint attack run | **On hold**; the server's self-tests are the evidence |
| WireGuard comparison | Planned (measurement only) |
| ML detector and integration | **Manya, in progress** |

Measured live: ping 2–4 ms through the tunnel; about **20 Mbit/s** with full per-packet telemetry
(20.5 CLI client, 19.6 desktop app) against 94.8 Mbit/s direct.

---

## Part 1. Concepts

### 1.1 What a VPN does

A VPN wraps each IP packet in an encrypted envelope addressed to a VPN server (**encapsulation**).
The server unwraps it and forwards it as if it came from its own network.

```
 Your packet:            [ IP 10.8.0.2 -> 10.8.0.1 | ICMP ping ]
 What the wire carries:  [ IP laptop -> Pi | UDP 5555 | VPN header | encrypted(your packet) | tag ]
```

Someone watching the cable sees only UDP datagrams full of ciphertext. They can't read the inner
packet, or change it without being detected.

### 1.2 The virtual interface: TUN

The VPN grabs the operating system's packets through a **virtual network interface**: it looks like a
network card, but its "cable" is a program. **TUN** carries IP packets (Layer 3); **TAP** carries
Ethernet frames (Layer 2). We only route IP, so TUN is simpler and keeps broadcast noise out. Linux
provides `/dev/net/tun`; on Windows we use **Wintun**, the Layer-3 driver WireGuard uses.

### 1.3 Why UDP

Most traffic inside the tunnel is TCP, which already retransmits. TCP inside TCP makes both layers
retransmit and back off against each other ("TCP meltdown"), so the outer transport is **UDP**.

### 1.4 Encryption, authentication and AEAD

Encryption hides content; **authentication** proves nothing was changed. We need both, so we use an
**AEAD** cipher: it encrypts and also produces a 16-byte **tag** that only a key holder can compute.
If any bit changes, the tag check fails and the packet is dropped. "Associated data" is authenticated
but not encrypted; we use it for the sequence number, which must be readable but not changeable.

Our AEAD is **ChaCha20-Poly1305** (also used by TLS 1.3 and WireGuard). We chose it over AES-GCM
because the Pi 3B's CPU has no AES instructions; there it measured 1.8× faster.

### 1.5 Nonces and replay protection

A stream cipher must never use the same key and **nonce** ("number used once") twice: an attacker
could cancel the keystream and forge tags. Our nonce is 4 random bytes plus a **sequence number**
that rises by one per packet, and each direction has its own key.

A **replay** is a recorded genuine packet sent again; it decrypts fine because it *is* genuine. The
receiver therefore remembers recent sequence numbers in a **sliding window** of 64: one integer for
the highest seen and a 64-bit bitmap for the 63 before it. It tolerates reordering of up to 63
packets and uses constant memory (the IPsec scheme, RFC 4303).

### 1.6 Public keys, Diffie-Hellman and forward secrecy

Each side has a **key pair**: a private key that never leaves the machine and a public key anyone may
see. **Diffie-Hellman** (DH) combines your private key with the other side's public key so both sides
reach the same shared secret, which an eavesdropper can't compute. We use **X25519** (32-byte keys;
used by TLS 1.3, SSH and WireGuard). DH with a known public key also proves identity: only the
matching private key gives the same result.

A **handshake** is the exchange at the start of a connection where both sides prove who they are and
agree fresh keys for that **session**. Long-term **static** keys identify machines; one-time
**ephemeral** keys are made per handshake and then deleted. Mixing ephemeral keys into the session
keys gives **forward secrecy**: stealing a static key later can't decrypt traffic recorded earlier.
**Rekeying** every two minutes limits how much traffic one key protects.

### 1.7 Hashes, HMAC and HKDF

A **hash** (SHA-256) maps any input to a 32-byte fingerprint. An **HMAC** is a hash keyed with a
secret. **HKDF** (RFC 5869) turns raw DH outputs into clean keys and can split one secret into several
independent keys.

### 1.8 Routing, forwarding, NAT and firewalls

**Routing** picks the interface a packet leaves by. **IP forwarding** lets Linux pass packets between
interfaces like a router (off by default). **NAT masquerade** rewrites the source of packets leaving
the Pi to the Pi's own address; connection tracking (**conntrack**) reverses it for replies. The Pi's
firewall is **nftables**.

### 1.9 MTU and MSS

Ethernet carries at most 1500-byte packets (the **MTU**). Our wrapping adds 72 bytes, so the tunnel's
MTU is **1420** (1420 + 72 = 1492); bigger packets would need slow, often-dropped fragmentation. For
TCP, the Pi also rewrites the maximum segment size announced at connection start (**MSS clamping**)
to **1380**, so servers never send segments too big for the tunnel.

### 1.10 Split tunnel, full tunnel, kill switch, DNS leaks

**Split tunnel** (our default) sends only `10.8.0.0/24` through the VPN. **Full tunnel** sends all
IPv4 traffic, using routes `0.0.0.0/1` and `128.0.0.0/1`, which beat the normal default route because
they're more specific. If a full tunnel drops, the OS silently falls back to the normal route and
traffic leaks; a **kill switch** is a firewall rule that blocks everything except the tunnel. A **DNS
leak** is name lookups bypassing the tunnel; the fix is allowing DNS only to the VPN's resolver.

### 1.11 Telemetry and entropy

**Telemetry** here is a small record per packet that the ML side turns into features. One field is the
payload's **Shannon entropy**, how random its bytes look, from 0 to 8 bits per byte:

$$H(X) = -\sum_{x=0}^{255} p(x)\log_2 p(x)$$

Encrypted data is near 8, text around 4–5.5, and the zero-filled payloads many flood tools send near 0.

---

## Part 2. How CapstoneVPN works

### 2.1 The big picture

```
 LAPTOP (Windows 11)                       RASPBERRY PI 3B (alok.local)

 apps                                      vpn_server.py: open -> replay check -> source-IP check
  |  split tunnel: only 10.8.0.0/24          |
  v                                          +--> tun0 10.8.0.1 --> NAT --> eth0 or wlan0 --> Internet
 Wintun tun0 10.8.0.2                        |
  |                                          +--> telemetry (separate process, never blocks)
  v                                          |      --> bounded queue --> ML detector (Manya)
 vpn_client.py ===== UDP 5555 ==========>    |
  handshake + seal (ChaCha20-Poly1305)       +--> status.json, security.jsonl --> dashboard :8080
```

| Item | Value |
|---|---|
| Physical link | Either the **Ethernet cable** (Pi `eth0`, shared through the laptop's Internet Connection Sharing, ICS, on `192.168.137.0/24`; the laptop is then the Pi's route to the Internet) or a shared **2.4 GHz Wi-Fi** such as a phone hotspot (Pi `wlan0`, Section 3.4a). Clients find the Pi as `alok.local` |
| Tunnel | `10.8.0.0/24`: server `10.8.0.1`, laptop `10.8.0.2`; UDP port `5555` |
| MTU / MSS | 1420 / 1380 |
| Dashboard · DNS forwarder | `http://10.8.0.1:8080` · `10.8.0.1:53` (both reachable only through the tunnel) |

| File | Runs on | Job |
|---|---|---|
| `vpn_server.py` | Pi, root (service `capstone-vpn`) | Terminates tunnels, checks every packet, forwards and NATs, DNS forwarder, telemetry, status |
| `vpn_client.py` | Laptop (Administrator) / Linux (root) | Virtual adapter, handshake, encrypt/decrypt |
| `vpn_gui.py` | Laptop | Desktop app; runs the same client code in-process |
| `handshake.py` | Both | v2 key exchange and per-session state |
| `crypto_utils.py` | Both | Encrypted record format, replay window |
| `peers.py` · `security_log.py` | Pi | Authorised clients · audit log |
| `killswitch.py` | Client | Kill switch and DNS-leak protection |
| `dashboard.py` | Pi (service `capstone-dashboard`) | Read-only web view |
| `bench.py` | Both | Throughput benchmarks |

### 2.2 Life of a connection

1. **The Pi boots** and systemd starts the server. It loads `server.key` and `peers.json`, creates
   `tun0` (10.8.0.1/24, MTU 1420), turns on IP forwarding, loads its nftables table, starts the DNS
   forwarder and the telemetry process, and waits on UDP 5555. The dashboard service starts next.
2. **You click Connect.** The client creates the Wintun adapter (10.8.0.2/24, route for
   10.8.0.0/24) and sends a 148-byte **INITIATION**: a fresh ephemeral key, its encrypted identity and
   an encrypted timestamp.
3. **The server checks it** (cheapest checks first, Section 2.6), finds the client's key in
   `peers.json`, confirms the timestamp is newer than last time, and replies with a 92-byte
   **RESPONSE**. Both sides now hold two fresh session keys, one per direction.
4. **Key confirmation.** The client sends a DATA packet at once. Until it arrives, the server keeps the
   session *pending* and won't send on it.
5. **Traffic flows.** Every 10 s the client sends an ICMP keepalive to 10.8.0.1 to stay registered and
   measure round-trip time (the reply is consumed, not shown).
6. **Rekey every 120 s** with a new handshake; the old session is kept briefly for packets in flight.
   No key is used after 180 s.
7. **Silence for 15 s** (for example, the Pi restarted) makes the client handshake again at once.
8. **Shutdown.** The client removes its adapter and routes. When the server stops, a `finally` block
   deletes its nftables table, restores `ip_forward` and closes `tun0`, leaving the Pi as it was.

### 2.3 Life of a packet

`ping 10.8.0.1` from the laptop:

```
 1  ping builds ICMP echo 10.8.0.2 -> 10.8.0.1
 2  Windows routing: 10.8.0.0/24 -> Wintun adapter
 3  client tx thread reads it from Wintun's ring buffer; IPv6/multicast/broadcast would be dropped here
 4  seal: seq = next counter; nonce = 4 random bytes + seq; ChaCha20-Poly1305 with the send key
 5  prepend the v2 header: type 4 (DATA) + the server's session index; UDP send to the Pi:5555
 --------------------------------------------- the wire: ciphertext only
 6  Pi: the event loop wakes; first byte 4 -> DATA path
 7  checks: session index known -> not expired -> tag OK -> seq unseen -> source = this peer's IP
 8  write to tun0: the kernel sees the ping arrive on tun0, and the Pi replies
 9  the reply (10.8.0.1 -> 10.8.0.2) is routed back out of tun0
10  server reads it, finds the peer by destination IP, seals it, sends it to the laptop
11  client rx thread: decrypt -> replay check -> write to Wintun -> Windows hands it to ping
```

Telemetry is taken at steps 8 and 10 with one non-blocking call.

**Full tunnel** (the Kali VM; the Windows laptop refuses full tunnel while it is the Pi's ICS gateway,
see Section 3.7): after step 8 the kernel routes the packet out of the Pi's uplink (`eth0` or `wlan0`), nftables masquerades its source to the Pi's address, and
conntrack maps the reply back to the VM's tunnel IP, into `tun0`, and through the server to the VM.

### 2.4 The handshake

Our own implementation of the published **Noise IK** pattern ("I": the client sends its identity
immediately; "K": it already knows the server's public key). One round trip. The protocol name mixed
into every transcript is `CapstoneVPN_IK_25519_ChaChaPoly_SHA256_v2`.

| Message | Layout (bytes) | Total |
|---|---|---|
| INITIATION (type 1) | header + sender index 8 · ephemeral key 32 · encrypted static key 48 · encrypted timestamp 28 · mac1 16 · mac2 16 | 148 |
| RESPONSE (type 2) | header + sender and receiver index 12 · ephemeral key 32 · empty encrypted payload 16 · mac1 16 · mac2 16 | 92 |
| COOKIE REPLY (type 3) | header + receiver index 8 · nonce 12 · encrypted cookie 32 | 52 |

| Step | By | What happens | What it buys |
|---|---|---|---|
| `e` | client | send a fresh ephemeral public key | Freshness |
| `es` | client | DH(client ephemeral, server static) | Only the real server can read the rest |
| `s` | client | send its static public key, encrypted | **Identity hiding** from observers |
| `ss` | client | DH(client static, server static) | **Authenticates the client** |
| payload | client | encrypted timestamp | Handshake replay protection |
| `e` | server | send a fresh ephemeral public key | Freshness |
| `ee` | server | DH(both ephemerals) | **Forward secrecy** |
| `se` | server | DH(client static, server ephemeral) | Client knows the server is live |
| Split | both | derive one transport key per direction | Session keys |

Every DH output is folded into a **chaining key** with HKDF. Every transmitted byte is folded into a
**transcript hash** used as AEAD associated data, so changing any byte makes a later check fail (a
self-test flips each of the 108 protected initiation bytes). mac1 and mac2 exist only for DoS defence.

### 2.5 The DATA packet

```
 0       1       4               8                16                  28                   N-16      N
 +-------+-------+---------------+----------------+-------------------+--------------------+---------+
 | type  | 3 B   | receiver index| seq            | nonce             | ciphertext         | tag     |
 | = 4   | zero  | (u32, LE)     | (u64, BE)      | 4 random + seq    | (same length as    | 16 B    |
 |       |       |               |                | (12 B)            | the inner packet)  |         |
 +-------+-------+---------------+----------------+-------------------+--------------------+---------+
```

- **Overhead:** 8 + 20 + 16 = 44 bytes, plus 28 for outer IPv4 + UDP = **72 bytes**.
- **Sealing:** `ciphertext + tag = ChaCha20Poly1305(key).encrypt(nonce, packet, associated_data = seq)`.
- **Opening:** check the length; check the nonce ends with the seq (rejects junk before any crypto);
  verify the tag and decrypt.
- **The receiver index** picks the session (and key) with one lookup. Indexes are random, so they
  reveal nothing about who is connected.

**Replay window example.** State: `highest = 100`, bits 0 and 2 set (100 and 98 received).

| Arrives | Check | Result |
|---|---|---|
| 103 | newer: shift the bitmap left 3, set bit 0, `highest = 103` | ACCEPT |
| 101 | 103 − 101 = 2; bit 2 clear | ACCEPT, set bit 2 |
| 101 again | bit 2 set | DUPLICATE |
| 30 | 103 − 30 = 73 ≥ 64 | TOO_OLD |

The window is updated **only after the tag verifies**. Otherwise a keyless attacker could send a fake
packet with seq = 2⁶⁴ − 2, slide the window to the end, and lock out the real client.

### 2.6 What the server checks, in order

The first byte says what a datagram is. Both paths run the cheapest checks first.

| # | INITIATION | Drop reason | DATA | Drop reason |
|---|---|---|---|---|
| 1 | Exactly 148 bytes | `malformed` | Session index known | `unknown_session` |
| 2 | mac1 valid (≈84 µs) | `bad_mac1` | Session younger than 180 s | `expired_session` |
| 3 | Under load (> 50/s): valid cookie, else send a cookie reply | `cookie_challenge` | Tag verifies | `auth_failed` |
| 4 | Source IP within 5/s (burst 10) | `rate_limited` | Seq not seen before | `replay_dropped` |
| 5 | DH and decryption succeed (≈7 ms) | `decrypt_failed` | Inner source = this peer's own IP | `spoofed_source` |
| 6 | Client key in `peers.json` | `unknown_peer` | → write to `tun0` | |
| 7 | Timestamp newer than this peer's last | `replayed_initiation` | | |
| 8 | ≥ 50 ms since this peer's last initiation | `initiation_flood` | | |
| → | Send RESPONSE; session *pending* | | | |

Other first bytes (including old v1 packets) count as `malformed`. Every drop increments a counter in
`status.json`; every kind of rejection is logged (rate-limited) to `security.jsonl`.

### 2.7 DoS defences

A handshake costs the server ~7 ms, so fake initiations could exhaust it. Four layers stop that:

1. **mac1**: an HMAC keyed with a hash of the server's *public* key. Real clients can compute it;
   random noise can't. Checking it costs ~84 µs, about 80× less than a handshake.
2. **Cookies**: above 50 initiations/s the server does no DH for unproven sources. It replies with an
   encrypted cookie (an HMAC of the sender's IP and port, under a secret rotated every 120 s), which
   the client echoes as mac2. A spoofed-source flood never receives it, so it costs **zero** DH, and
   the server stores nothing per source.
3. **Per-source rate limit**: 5 handshakes/s per IP, burst 10.
4. **Per-peer interval**: at least 50 ms between a peer's accepted initiations.

A plain bandwidth flood can still fill the Pi's 100 Mbit/s link; that needs upstream filtering.

### 2.8 Access control, revocation, audit log

- **`peers.json`** lists each authorised client: name, public key and **one** tunnel IP. The
  handshake proves who a client is (authentication); this file decides if it may connect and which
  address it may use (authorisation).
- **Source binding:** a peer may only send from its own tunnel IP, so a user can't impersonate another.
- **Revocation:** `peers.py remove --name <name>`; the server re-reads the file within ~1 s and drops
  that peer's sessions. Nobody else changes keys.
- **Handshake replay across restarts:** each peer's newest timestamp is saved to
  `runtime/peer_state.json`, so a recorded initiation is rejected even after a restart.
- **`runtime/security.jsonl`:** one JSON line per security event, severity `info`
  (`session_established`), `warning` (`auth_failed`) or `alert` (`replay_dropped`, `spoofed_source`,
  `unknown_peer`). At most 5 lines/s per event type, with `suppressed` summaries, so floods can't fill
  the SD card.

### 2.9 Inside the server

- **One event loop** (epoll) watches the UDP socket and `tun0`, sleeping until either has data, and
  handles up to 64 packets per wake-up. Everything is non-blocking: a full send buffer drops the packet,
  as a router would.
- Once a second it writes `status.json`, re-reads `peers.json`, expires sessions and flushes the log.
- **Firewall:** one private nftables table, so removal is one command and no other rules are touched:

```
table ip vpn_gateway {
  chain forward {     type filter hook forward priority filter; policy accept;
    iifname "tun0" tcp flags syn tcp option maxseg size > 1380 tcp option maxseg size set 1380
    tcp flags syn tcp option maxseg size set rt mtu
    iifname "tun0" oifname != "tun0" accept
    iifname != "tun0" oifname "tun0" ct state established,related accept
    iifname != "tun0" oifname "tun0" drop       # nothing unsolicited enters the tunnel
  }
  chain postrouting { type nat hook postrouting priority srcnat; policy accept;
    ip saddr 10.8.0.0/24 oifname != "tun0" masquerade
  }
}
```

- The rules name only `tun0`, never the uplink, so the Pi can switch between cable and Wi-Fi
  without a restart; masquerade uses whichever interface the kernel routes out of.
- `tun0` is non-persistent: closing its file descriptor makes the kernel delete it with its routes.
  Clean teardown is verified live.

### 2.10 Telemetry: the hand-off to the ML detector

The VPN sees every packet in cleartext right after decryption. That is why the project builds its own
VPN instead of using WireGuard, whose Linux implementation runs in the kernel.

1. The data path appends each packet to a list; every 64 packets the batch goes into a bounded queue to
   a **separate telemetry process**. If the queue is full, the batch is dropped and counted.
2. The child process (its own interpreter, so another CPU core) parses headers and computes entropy.
3. Records go into the bounded **ML queue** (10,000). Manya's code takes over here.
4. Optional: `--telemetry-log PATH` appends every record to a JSON-lines file for training data.

| Record field | Meaning |
|---|---|
| `ts` | Time seen |
| `src`, `dst` | Inner IPv4 addresses |
| `proto` | 6 TCP, 17 UDP, 1 ICMP |
| `length` | IP packet length |
| `sport`, `dport` | Ports (TCP/UDP only) |
| `tcp_flags` | Raw TCP flags (TCP only) |
| `entropy` | Payload entropy, 0–8 bits/byte |
| `direction` | `in` client → server, `out` server → client |

Payload bytes never leave the telemetry stage, only their entropy. The ML side turns records into 14
features per one-second window (`processflow()`) and classifies each window; its outputs will appear on
the dashboard automatically.

### 2.11 Status file, dashboard and desktop app

- **`runtime/status.json`**, rewritten every second (via a temporary file and a rename, so readers
  never see half a file): tunnel facts, throughput, drop counters, security and telemetry counts, and
  one entry per peer (name, IP, key fingerprint, endpoint, handshakes, session and replay stats).
- **`dashboard.py`**: Flask, read-only. GET only, bound to 10.8.0.1, strict security headers, and a
  "stale" warning instead of frozen numbers. It never touches the data path.
- **`vpn_gui.py`**: a native window (pywebview, Edge WebView2) showing `ui/client/`, running the real
  `VPNClient` in the same process. Screens: Home (Connect, live Mb/s, timer), Stats, Security, Activity.
  It shows only real numbers ("—" when unknown), says "encrypted between this PC and the Pi" (never
  "end to end"), shows "The VPN stopped" if a worker thread dies, and takes its safety locks from the
  client code. Launched with `pythonw` (no console); asks for Administrator rights for Wintun.

### 2.12 Kill switch and DNS-leak protection

`killswitch.py` puts "only the tunnel may talk" into the **OS firewall**, so it holds even if the VPN
crashes (**fails closed**). Allowed out: loopback, anything through `tun0`, UDP to the server on 5555,
DHCP, DNS **only** to 10.8.0.1, and optionally the LAN.

- **Linux:** a private nftables table whose output chain drops by default; other tables can't override it.
- **Windows:** block rules beat allow rules there, so it uses default-outbound Block, allow rules for
  the exceptions, and block rules for leaks Windows' built-in rules would open (DNS, IPv6). The
  original policy is saved and restored.
- **Safety:** `--plan` shows the exact commands without changing anything; enabling rolls back on any
  error; it refuses to run on the ICS laptop. Recovery: `killswitch.py --disable`.
- Use with the client as `--full-tunnel --kill-switch`. **Status:** 24 unit tests; live test pending.

### 2.13 Performance: why about 20 Mbit/s

| Measurement (Pi 3B, 1420-byte packets) | Result |
|---|---|
| Direct link over the Ethernet cable, no VPN | 94.8 Mbit/s (all figures here are cable measurements; 2.4 GHz Wi-Fi will be slower) |
| ChaCha20-Poly1305 vs AES-256-GCM | 17.3 vs 9.7 MB/s |
| VPN data path alone (benchmark) | ~54 Mbit/s |
| Through the VPN with full telemetry (live) | **20.5** CLI · **19.6** app |
| First live run, before the fix | 3.7 Mbit/s |

The server is Python in user space: four kernel/user copies per round trip and per-packet work on one
core. During the test the server sits at ~108 % CPU, one of four cores saturated; the cipher and
network aren't the limit. WireGuard runs in the kernel, in C, and inspects nothing, so it will be
faster; we will measure it rather than claim a number.

**The bug that was fixed (3.7 → 20.5).** Pure-Python entropy cost 1,613 µs per packet and, because
Python threads share one lock (the **GIL**), starved the forwarding loop. Entropy moved to numpy
(171 µs, identical values) and telemetry to a separate process: 5.5× faster, matching the benchmark's
21.3 Mbit/s prediction.

---

## Part 3. Using and operating it

### 3.1 What is where

| Location | Contents |
|---|---|
| Laptop `C:\Users\kolae\Desktop\VPN` | Code, `.venv` (Python 3.11), `wintun.dll`, `client.key`, `server.pub`, `Launch CapstoneVPN.cmd`, `runtime\vpn_gui.log` |
| Pi `~/vpn` (`alok@alok.local`; 192.168.137.42 on the cable) | Server code, `server.key` (mode 600), `peers.json`, `deploy/`, `.venv` for the dashboard |
| Pi `~/vpn/runtime/` | `status.json`, `security.jsonl`, `peer_state.json`, optional `telemetry.jsonl` |
| `known_good_v1\` (laptop), `~/vpn/known_good/` (Pi) | v1 rollback copies |

Private keys (`server.key`, `client.key`, `psk.key`) never leave their machine. Public keys are safe
to copy.

### 3.2 Starting and stopping

**Pi** (both services start at boot):

```bash
systemctl status capstone-vpn capstone-dashboard --no-pager   # running?
journalctl -u capstone-vpn -f                                 # live log (Ctrl+C closes the view only)
sudo systemctl restart capstone-vpn                           # after changing code or keys
sudo systemctl stop capstone-vpn                              # stop (clean teardown); start to resume
```

Installed once with `cd ~/vpn && sudo sh deploy/install_services.sh` (`uninstall` removes them). After
5 failed starts in 60 s the service shows `failed`; `journalctl -u capstone-vpn -n 30` says why.

**Laptop, desktop app:** double-click `Launch CapstoneVPN.cmd` → **Yes** → **Connect**. Closing the
window disconnects cleanly.

**Laptop, command line** (close the app first; only one client can own the adapter), Administrator
PowerShell:

```powershell
cd C:\Users\kolae\Desktop\VPN; .\.venv\Scripts\python.exe vpn_client.py
```

Stop with Ctrl+C. Don't click in its console: Windows' "Select" mode can pause it (press Esc if the
title shows "Select").

### 3.3 Checking it works

`ping -n 4 10.8.0.1` on the laptop should give 4/4 at 2–4 ms. On the Pi,
`tail -n 3 ~/vpn/runtime/security.jsonl` should show `session_established`. The dashboard at
http://10.8.0.1:8080 shows the whole gateway.

Normal but odd-looking: two extra `python3` processes on the Pi (the telemetry child and its helper);
`ml_queue_dropped` rising (no ML consumer attached yet); the endpoint showing the laptop's Wi-Fi address.

### 3.4 Adding and removing users

```bash
python3 handshake.py genkey > client.key       # on the new client; keep it private
python3 handshake.py pubkey client.key         # prints the public key
cd ~/vpn && python3 peers.py add --name kali-vm --pubkey <public key> --ip 10.8.0.3   # on the Pi
cd ~/vpn && python3 peers.py remove --name kali-vm                                    # revoke
cd ~/vpn && python3 peers.py list
```

Copy `server.pub` to the new client and start it with `--tun-ip 10.8.0.3/24`. Revocation takes effect
in ~1 s, with no restart.

**One-step enrolment (recommended).** On the Pi, `cd ~/vpn && python3 peers.py enroll --name priya-laptop`
generates the device's key pair, picks the next free tunnel IP and adds it to `peers.json` (live in
about 1 s). It also writes `clients/priya-laptop/{client.key, server.pub, client.conf}`. Copy those three
files into the app folder on that laptop, replacing the ones there, and it connects. `client.conf` holds
that device's server address (default `alok.local`) and tunnel IP, so a second client doesn't collide
with `10.8.0.2`. Having the app alone is not enough: like WireGuard, every device needs its own registered
key. The server handles many clients at once, each with its own session, replay window and IP.

### 3.4a Running over Wi-Fi (no Ethernet cable)

The server listens on `0.0.0.0:5555` and its NAT follows whichever uplink is active (eth0 or wlan0), so
it works over Wi-Fi with no code changes. Clients dial `alok.local` (mDNS), which resolves on any network
the Pi is on. The Pi 3's Wi-Fi is **2.4 GHz only**.

```bash
sudo bash ~/vpn/deploy/setup_wifi.sh add "<SSID>" 20   # e.g. a phone hotspot (2.4 GHz); asks for the password
sudo bash ~/vpn/deploy/setup_wifi.sh fallback-ap       # optional: Pi hosts "CapstoneVPN-Pi" if nothing known is in range at boot
bash ~/vpn/deploy/setup_wifi.sh status                 # what wlan0 is doing, saved networks, what's in range
```

The laptop must be on the same Wi-Fi as the Pi, or on the Pi's own `CapstoneVPN-Pi` (server 10.42.0.1).
Campus Wi-Fi usually blocks device-to-device traffic and needs a browser login, so use a phone hotspot.
If a network blocks mDNS, put the Pi's IP in `client.conf` (`"server": "<ip>"`).

### 3.5 Capturing telemetry for the ML side

The service runs without a telemetry log (it would grow ~2.5 GB/hour at full speed). Capture in a
time-boxed window:

```bash
sudo systemctl stop capstone-vpn
cd ~/vpn && sudo python3 vpn_server.py --telemetry-log runtime/telemetry.jsonl   # N minutes, then Ctrl+C
sudo systemctl start capstone-vpn
```

### 3.6 Troubleshooting

| Symptom | Fix |
|---|---|
| App: "No answer from the Pi yet" | `systemctl status capstone-vpn`; if failed, read `journalctl -u capstone-vpn -n 30`, fix, restart |
| `ssh alok@alok.local` fails | Power-cycle the Pi and wait ~60 s. Cable: reseat it, try `ssh alok@192.168.137.42`. Wi-Fi: the laptop must be on the same network as the Pi; if the Pi started its own `CapstoneVPN-Pi` network, join it and use `10.42.0.1` |
| Pi not on Wi-Fi | `setup_wifi.sh status`: the network must be 2.4 GHz and saved with `setup_wifi.sh add` |
| App: "Cannot resolve alok.local" | The network blocks mDNS: set the Pi's IP as `"server"` in `client.conf` |
| `No handshake response yet; retrying` | Server down, wrong `server.pub`, or key not in `peers.json`; `security.jsonl` gives the reason |
| Rejected as `replayed_initiation` | The client's clock went backwards: fix it (last resort, server stopped: delete `runtime/peer_state.json`) |
| Client exits: `worker thread(s) died` | The watchdog stopped it on purpose; restart it |
| App: Connect disabled, "Not elevated" | Relaunch and accept the Windows prompt |
| Telemetry child misbehaving | Stop the service, run `sudo python3 vpn_server.py --telemetry-mode thread` by hand, start the service again |
| No Internet after a kill-switch test | `killswitch.py --disable` as admin/root (`--reset-policy` on Windows if its state file is lost) |
| v2 badly broken | Roll back to v1: stop the service, then the commands in `MIGRATION_v2.md` |

### 3.7 Safety rules

- **Never enable full tunnel or the kill switch on the Windows laptop while the Pi is on the cable.** The
  laptop is then the Pi's Internet gateway (ICS), so traffic would loop and both machines could lose the
  Internet. The software refuses; use the Kali VM. (Over Wi-Fi this rule doesn't apply, but full tunnel
  from the laptop hasn't been tested live.)
- Keep private keys private, and don't serve `~/vpn` over HTTP.
- Point the demo traffic tools (`demo/`) only at our own Pi (10.8.0.1).

---

## Part 4. Developer guide

### 4.1 Layout and environments

| Path | What |
|---|---|
| `crypto_utils.py`, `handshake.py`, `peers.py`, `security_log.py` | Protocol and security core |
| `vpn_server.py`, `vpn_client.py`, `killswitch.py` | Server, client, kill switch |
| `vpn_gui.py`, `ui/`, `dashboard.py` | Desktop app, shared UI, dashboard |
| `bench.py`, `demo/` | Benchmarks, demo traffic |
| `deploy/` | systemd units and installer |
| `known_good_v1/` · `ml_draft/` | v1 rollback · an archived early ML draft (not Manya's deliverable) |
| `MIGRATION_v2.md`, `GUI_README.md` | Rollback and GUI how-to |

- **Laptop:** use the project `.venv` (Python 3.11 with `cryptography`, pywebview, Flask). The `python`
  on PATH is MSYS2 3.14, where `cryptography` won't build.
- **Pi:** Debian 13, Python 3.13, `python3-cryptography` from apt; extra packages in `~/vpn/.venv`.
  ~905 MB RAM. Firewall is nftables.

### 4.2 Tests

Every module has self-tests; none need admin or root.

```powershell
cd C:\Users\kolae\Desktop\VPN
.\.venv\Scripts\python.exe crypto_utils.py               # 32
.\.venv\Scripts\python.exe handshake.py --selftest       # 20
.\.venv\Scripts\python.exe peers.py --selftest           # 7
.\.venv\Scripts\python.exe security_log.py --selftest    # 2
.\.venv\Scripts\python.exe vpn_client.py --selftest      # 29 (30 on the Pi)
.\.venv\Scripts\python.exe killswitch.py --selftest      # 24 (1 skipped on Windows)
.\.venv\Scripts\python.exe vpn_gui.py --selftest         # 21
.\.venv\Scripts\python.exe dashboard.py --selftest       # 14
```

```bash
cd ~/vpn && python3 vpn_server.py --selftest             # 33 on the Pi (1 skipped without root)
```

The server tests drive the real `VPNServer` over real UDP sockets with a fake TUN and fire crafted
attacks at it, checking the exact drop counter each time.

### 4.3 Deploying a change to the Pi

```powershell
scp vpn_server.py handshake.py crypto_utils.py peers.py security_log.py alok@alok.local:~/vpn/
```

```bash
cd ~/vpn && python3 vpn_server.py --selftest && sudo systemctl restart capstone-vpn
```

### 4.4 Interfaces shared with the ML side

Change these only by agreement between both tracks:

1. **Wire format v2** (Sections 2.4–2.5).
2. **Telemetry record** (Section 2.10): one dict per packet in a bounded queue, dropped if full.
3. **Features:** `processflow(packet_batch, window_size=1.0)` returns a DataFrame with columns
   `pps, bps, iat_mean, iat_std, entropy_mean, tcp_ratio, udp_ratio, icmp_ratio, syn_ratio,
   fin_ratio, rst_ratio, uniq_dst_ports, pkt_len_mean, pkt_len_std`, in that order.
4. **Model:** labels 0 normal / 1 attack; `model.pkl` must load on the Pi, so training library
   versions must match the Pi's; outputs `confusion_matrix.png`, a classification report, `metrics.json`.
5. **Runtime files:** `status.json`, `security.jsonl`, and the planned `alerts.jsonl`.

### 4.5 Design rules

- The data path never blocks: telemetry, logging and status use bounded queues that drop and count.
- Authenticate first, then change state (replay window, endpoints, counters).
- Cheapest check first: length, then MACs, then expensive crypto.
- Fail loud: a dead worker thread stops the client with an error rather than half-working.
- Leave no trace: private nftables table, saved `ip_forward`, non-persistent TUN, undone in `finally`.
- One implementation: the GUI uses the client class; the ICS safety rule is one shared function.

### 4.6 Command reference

| Command | Main options [default] |
|---|---|
| `vpn_server.py` (root) | `--port` [5555] · `--tun-ip` [10.8.0.1/24] · `--mtu` [1420] · `--server-key` · `--peers` · `--wan` [auto] · `--no-firewall` · `--no-dns` · `--dns-upstream` · `--telemetry-log` · `--telemetry-mode` [process]/thread · `-v` · `--selftest` |
| `vpn_client.py` (admin/root) | `--server-ip` [alok.local, or `client.conf`] · `--client-key` · `--server-pubkey` · `--tun-ip` [10.8.0.2/24, or `client.conf`] · `--full-tunnel` · `--kill-switch` · `--keepalive` [10] · `--wintun-dll` · `-v` · `--selftest` |
| `vpn_gui.py` | the client options, plus `--demo` (fake data, with a banner) · `--debug` · `--selftest` |
| `peers.py` | `enroll --name` (new device: keys + next free IP + bundle) · `add --name --pubkey --ip` · `remove --name` · `list` · `--selftest` |
| `handshake.py` | `genkey` · `pubkey <keyfile>` · `--selftest` |
| `killswitch.py` | `--plan` · `--enable` · `--disable` · `--status` · `--dns <ip>`/`none` · `--no-lan` · `--resolv-conf` · `--reset-policy` · `--selftest` |
| `bench.py` | `sink` (Pi) · `send --target <ip> [--seconds 10] [--repeat 3] [--proto tcp/udp]` · `datapath [--with-telemetry thread process]` |
| `dashboard.py` | `--bind` [10.8.0.1] · `--port` [8080] · `--runtime` · `--fixture` · `--selftest` |

### 4.7 Known limits and future work

- Throughput is bound by single-threaded Python on one core; next: system-call batching, more cores,
  or a C/eBPF data path behind the same telemetry interface.
- The handshake is our own code: not certified, audited, or yet tested against a reference Noise
  implementation.
- Kill switch, DNS-leak protection and full-tunnel routing are unit-tested, not yet run live; no live
  endpoint attack run yet.
- IPv4 only inside the tunnel.
- The ML detector and in-server inference are still to come (Manya).

---

## Part 5. Viva questions

Give the short answer first; add detail if asked. ML questions go to Manya.

### 5.1 Basics

| Question | Answer |
|---|---|
| What is a VPN? | An encrypted tunnel: packets are wrapped and sent to a server that unwraps and forwards them |
| VPN vs proxy? | A proxy relays one application's connections; a VPN carries all IP traffic routed into it |
| What is a TUN interface? | A virtual network card whose "cable" is a program that reads and writes IP packets |
| TUN vs TAP? | TUN carries IP packets (Layer 3); TAP carries Ethernet frames (Layer 2) |
| Why UDP, not TCP? | TCP inside TCP makes both layers retransmit and back off against each other |
| Symmetric vs asymmetric? | Symmetric: one shared key, fast (ChaCha20). Asymmetric: key pairs, slower; used only in the handshake (X25519) |
| What is AEAD? | Encryption plus a tag proving nothing changed; associated data is authenticated but not encrypted |
| What does the Poly1305 tag do? | Authenticates the ciphertext and associated data; any change fails the check |
| What is a nonce? | A number used once per key; reuse lets an attacker cancel the keystream and forge |
| What is a replay attack? | Resending a recorded genuine packet; stopped by remembering sequence numbers |
| What is Diffie-Hellman? | Two parties derive the same secret from their private key and the other's public key |
| What is X25519? | Fast, safe elliptic-curve Diffie-Hellman with 32-byte keys |
| What is forward secrecy? | A key stolen later can't decrypt past traffic, because ephemeral keys were deleted |
| Hash vs HMAC? | A hash fingerprints data; an HMAC is a hash keyed with a secret |
| What is HKDF for? | Turning a raw shared secret into proper, independent keys |
| Authentication vs authorisation? | Who you are (the handshake) vs what you may do (`peers.json`) |
| What does NAT masquerade do? | Rewrites outgoing sources to the Pi's address; reverses it for replies |
| What is IP forwarding? | Lets Linux pass packets between interfaces like a router |
| Why MTU 1420? | 72 bytes of overhead: 1420 + 72 = 1492 fits in Ethernet's 1500 |
| What is MSS clamping? | Rewriting TCP's announced segment size (to 1380) so segments fit the tunnel |
| Split vs full tunnel? | Only the VPN subnet vs all traffic through the tunnel |
| What is a kill switch? | A firewall rule that blocks traffic outside the tunnel, so a drop doesn't leak |
| What is a DNS leak? | Name lookups bypassing the tunnel and revealing sites visited |
| What is nftables? | The current Linux firewall framework; we use it for NAT, MSS clamping and forwarding |
| What is an ioctl? | A device-specific system call; `TUNSETIFF` creates `tun0` |
| What is epoll? | Waiting on many file descriptors at once; the server sleeps until the socket or `tun0` has data |
| What is the GIL? | Python's lock letting one thread run Python at a time; why telemetry runs in its own process |
| What is systemd? | Linux's service manager: starts our services at boot, restarts them, keeps their logs |

### 5.2 About this project

**Why not just use WireGuard?** So every decrypted packet passes through our code to feed the ML
detector, and so we understand every part. WireGuard's Linux implementation runs in the kernel.

**Isn't writing your own crypto dangerous?** We invented no cryptography: the primitives come from the
`cryptography` library (OpenSSL) and the pattern is Noise IK, published and formally analysed. We
implemented the composition and test it (RFC 5869 HKDF vector, all 108 protected handshake bytes,
impostor servers, low-order points). It isn't certified or audited.

**Why ChaCha20 instead of AES?** The Pi 3B lacks AES instructions: 17.3 vs 9.7 MB/s measured, and
ChaCha20 is constant-time without special hardware.

**How does the replay window work?** The highest seq plus a 64-bit bitmap; constant memory and time,
updated only after the tag verifies.

**Where does forward secrecy come from?** The `ee` DH between deleted ephemeral keys, plus rekeying
every 120 s and no key used after 180 s.

**How is the client's identity hidden?** Its static key travels encrypted under the `es` DH.

**What stops a replayed handshake?** An encrypted timestamp that must beat the peer's last one, saved
to disk so it survives restarts.

**How do you stop handshake DoS?** Length, mac1 (~84 µs), cookies above 50/s, a per-source limit,
then the ~7 ms DH. A spoofed flood costs zero DH.

**Why wait for the client's first DATA packet?** Key confirmation: it proves the client derived the keys.

**How do you add or revoke users?** `peers.py add` binds a key to one IP; `peers.py remove` takes effect
in ~1 s without changing anyone else's keys.

**Can a user impersonate another?** No: each peer may only send from its own tunnel IP
(`spoofed_source`, logged as an alert).

**What if the tunnel drops?** The client re-handshakes after 15 s of silence; with the kill switch,
nothing leaks (unit-tested; live test pending).

**Why ~20 Mbit/s when the link does 95?** User-space Python inspecting every packet on one saturated
core; the VPN path alone does ~54. We found and fixed a 5.5× bottleneck (entropy starving the loop
through the GIL).

**How do you know the defences work?** 33 server self-tests fire crafted attacks at the real server and
check the exact counter: unknown key, wrong IP, revoked key, replays, forgeries, cookie challenge,
spoofed flood, rate limit, expiry. They're unit-level; a live attack run is still to do.

**How is the Pi left clean?** Private nftables table, saved `ip_forward`, non-persistent `tun0`, all
undone in `finally`; verified live.

**What does the ML side see?** One telemetry record per decrypted packet; payload bytes never leave the
telemetry stage, only their entropy.

**What next?** Measure WireGuard on the same Pi, run the kill switch live, speed up the data path, and
integrate Manya's detector.

### 5.3 ML questions

Features, model choice, data, accuracy and model compatibility are Manya's. Alok's line: *"Manya owns
that part. My server hands her one telemetry record per packet through a bounded queue."* Don't quote
the archived draft's 99.67 %: it came from synthetic data.

---

## Appendix. Numbers

| Item | Value |
|---|---|
| Hardware | Raspberry Pi 3B: 4 × Cortex-A53, ~905 MB RAM, no AES instructions |
| Cipher on the Pi, 1420 B | ChaCha20-Poly1305 17.3 MB/s · AES-256-GCM 9.7 MB/s |
| Overhead · MTU · MSS | 72 B · 1420 · 1380 |
| Handshake | 148 B + 92 B, 1 round trip, ~15 ms on the Pi; cookie reply 52 B |
| DoS | mac1 ~84 µs · cookies above 50/s · 5/s per source · 50 ms per peer |
| Timers | rekey 120 s · keys rejected after 180 s · retry 5 s · keepalive 10 s · dead-session 15 s · revocation ~1 s |
| Live (Ethernet cable) | ping 2–4 ms · 20.5 Mbit/s CLI · 19.6 app · 94.8 direct · first run 3.7 |
| Benchmark | data path alone ~54 Mbit/s · entropy 1,613 → 171 µs per packet |
| Tests | 32 crypto · 20 handshake · 7 peers · 2 log · 33 server · 29 client (30 on the Pi) · 24 kill switch · 21 app · 14 dashboard |
