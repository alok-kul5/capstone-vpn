# CapstoneVPN

**VPN Service with Enhanced Security Features and ML-Based Network Anomaly Detection.** This is a B.Tech capstone project.

CapstoneVPN is a Layer-3 VPN built from cryptographic primitives. It doesn't use WireGuard, OpenVPN or a Noise library.
A Raspberry Pi acts as the gateway. There's a Windows desktop client and an Android client. The server
also exports per-packet telemetry for an ML anomaly detector.

> **Educational project.** The protocol is our own and hasn't been independently audited. Don't rely on it to protect real traffic.

## Features

- **Handshake (protocol v2):** a 1-RTT pattern in the style of Noise IK, which we implemented ourselves.
  - Built on X25519, ChaCha20-Poly1305 and HKDF-SHA256.
  - Every client has its own keys, and the handshake gives forward secrecy.
  - Keys rekey every 120 s and are never used after 180 s.
- **Data path:**
  - Every packet is encrypted with an AEAD.
  - Each session has its own 64-packet anti-replay window.
  - The inner source IP must match the address assigned to that peer, so clients can't spoof each other.
- **DoS defences:**
  - mac1 is checked on every initiation.
  - Under load the server sends stateless cookie replies.
  - Timestamps make handshake replays useless.
  - Enrollment is rate-limited and locks out after repeated failures.
- **Access control:**
  - Each user has an account; passwords are hashed with scrypt.
  - Devices enroll themselves.
  - Revocation takes effect live, within about a second.
  - Every security event goes to a JSONL audit log.
- **Client:**
  - Split tunnel or full tunnel.
  - A kill switch and DNS-leak protection.
  - A desktop app built with pywebview, and an Android app built with Chaquopy.
- **Telemetry:** the server publishes a feature stream for the ML detector, and a read-only dashboard runs on the Pi.

## Repository layout

| Path | What it is |
|---|---|
| `crypto_utils.py` | AEAD record format and anti-replay filter |
| `handshake.py` | v2 handshake, cookies, key derivation |
| `peers.py` | Peer and user management, device self-enrollment |
| `vpn_server.py` | Pi server: TUN, epoll loop, firewall (nftables), DNS forwarder, telemetry |
| `vpn_client.py` | Client: Wintun (Windows) / TUN (Linux) |
| `killswitch.py` | Kill switch and DNS-leak protection |
| `vpn_gui.py`, `ui/` | Desktop app |
| `android/` | Android app (wraps the same client code) |
| `dashboard.py`, `ui/dashboard/` | Read-only web dashboard on the Pi |
| `security_log.py` | Security event log |
| `bench.py`, `demo/` | Benchmarks and attack-test scripts (only run these against your own lab) |
| `deploy/` | systemd units and Pi setup scripts |
| `known_good_v1/` | v1 rollback only, **insecure**: one shared key for everyone and no forward secrecy. See `MIGRATION_v2.md` |

## Quick start

Requirements:

- Python 3.11+ with `cryptography`.
- The desktop app also needs `requirements-gui.txt`.
- On Windows, the client needs [`wintun.dll`](https://www.wintun.net/) (amd64) next to `vpn_client.py`, and an Administrator shell.

**Keys aren't included in this repository.** Every deployment generates its own:

```bash
# on the server: create the server key pair (keep server.key mode 600)
(umask 077; python3 handshake.py genkey > server.key)
python3 handshake.py pubkey server.key > server.pub   # copy server.pub to clients

# create a user (prompts for a password)
python3 peers.py user add alice

# on a client: self-enroll with that username/password
python vpn_client.py --enroll alice
```

Self-tests (no root needed):

```bash
python3 handshake.py --selftest
python3 crypto_utils.py
python3 vpn_server.py --selftest
python3 vpn_client.py --selftest
```

[`VPN_MANUAL.md`](VPN_MANUAL.md) has the full design, the operating guide and the developer notes.

## Team

- **Alok Kulkarni:** VPN, networking, and authentication.
- **Manya:** Security algorihtms and ML models Comparison, ML anomaly detection and security.
