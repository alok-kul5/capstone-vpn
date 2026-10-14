# Switching the live VPN from v1 (shared key) to v2 (handshake)

## Already done (2026-10-05, no root needed)

| Step | Where | Result |
|---|---|---|
| New modules copied | Pi `~/vpn/` | `handshake.py`, `peers.py`, `security_log.py`, `killswitch.py`, `vpn_server.py`, `vpn_client.py` |
| Server key | Pi `~/vpn/server.key` | Created, permissions 600, fingerprint `J+Upo6/OoB` |
| Server public key | Laptop `server.pub` | Fingerprint matches the Pi's key |
| Client key | Laptop `client.key` | Fingerprint `Vzifg1y8xq` |
| Laptop registered | Pi `~/vpn/peers.json` | `alok-laptop` → `10.8.0.2` |
| v1 backup | Laptop `known_good_v1/`, Pi `~/vpn/known_good/` | `crypto_utils.py`, `vpn_server.py`, `vpn_client.py` |

## Steps for Alok

1. **Pi:** since 2026-10-06 the server runs as the boot service `capstone-vpn` (installed once with
   `cd ~/vpn && sudo sh deploy/install_services.sh`), so it's already running after power-on. Check it,
   or restart it after copying new server code:
   ```bash
   systemctl status capstone-vpn --no-pager
   sudo systemctl restart capstone-vpn          # after copying new code
   journalctl -u capstone-vpn -f                # live log (Ctrl+C only closes the view)
   ```
   Expect `1 authorised peer(s): alok-laptop=10.8.0.2` and `Telemetry worker: process` in the journal.
   Without the service (uninstalled with `sudo sh deploy/install_services.sh uninstall`), start it by hand
   with `cd ~/vpn && sudo python3 vpn_server.py`.
   - **One extra process is normal.** Since 2026-10-06, packet parsing and entropy for the ML
     detector run in a separate process: +41% sustained throughput on the Pi 3, about 36 MB of RAM.
     `ps aux | grep [v]pn_server` therefore shows two `python3` processes, both root.
   - **If the extra process misbehaves**, run with the old in-thread worker: `sudo systemctl stop capstone-vpn`,
     then `cd ~/vpn && sudo python3 vpn_server.py --telemetry-mode thread`.
   - **The child cleans itself up.** It exits on Ctrl+C, and also exits by itself if the server
     is ever killed hard (`kill -9` or out-of-memory), so no orphan is left behind.

2. **Laptop:** double-click **`Launch CapstoneVPN.cmd`** (the desktop app; it asks for Administrator rights),
   then click **Connect**. Or use the CLI client in an Administrator PowerShell (close the app first, because
   only one client can own the adapter):
   ```powershell
   cd C:\Users\kolae\Desktop\VPN; .\.venv\Scripts\python.exe vpn_client.py
   ```
   Expect `Handshake complete`, then `Tunnel UP`. A `Handshake renewed (rekey)` line should follow about every 2 minutes.

3. **Check:** run `ping 10.8.0.1` from any window. On the Pi, `tail runtime/security.jsonl` should show `session_established`.

## Verify v2 teardown

Passed live on 2026-10-06. To repeat it:

1. **While the v2 server runs**, in a second Pi window:
   ```bash
   ip addr show tun0; sudo nft list table ip vpn_gateway; cat /proc/sys/net/ipv4/ip_forward
   ss -ulnp | grep -E ":5555|10.8.0.1:53"; ls -l ~/vpn/runtime/
   ```
   **Expect:**
   - `tun0` is UP with 10.8.0.1/24, MTU 1420.
   - The `vpn_gateway` table is listed.
   - `ip_forward` is `1`.
   - UDP 5555 and 10.8.0.1:53 are listening.
   - `runtime/` contains `status.json`, `security.jsonl` and `peer_state.json`.

2. **Stop the server**: `sudo systemctl stop capstone-vpn` (or Ctrl+C if it was started by hand). The log (`journalctl -u capstone-vpn -n 5`) should end with `Firewall rules removed`, then `TUN tun0 closed`, then `Shutdown complete`.

3. **Run the same commands again.**
   **Expect:**
   - `Device "tun0" does not exist.`
   - `Error: No such file or directory` for the nft table.
   - `ip_forward` is back to `0`.
   - Nothing is listening on 5555 or 10.8.0.1:53.
   - `tail -2 ~/vpn/runtime/security.jsonl` ends with `server_stopped`.
   - `status.json` shows `"up": false`.

## Adding another client (e.g. the Kali VM)

```bash
python3 handshake.py genkey > client.key       # on the new client
python3 handshake.py pubkey client.key         # copy this output
python3 peers.py add --name kali-vm --pubkey <output> --ip 10.8.0.3   # on the Pi (no sudo)
```

Copy `server.pub` to the new client too. Start the client with `--tun-ip 10.8.0.3/24`.

To revoke a client:

```bash
python3 peers.py remove --name kali-vm
```

The server drops that client within about a second.

## Rollback to v1

v1 still uses `psk.key`, which is unchanged on both machines.

**Pi** (stop the v2 service first: two servers can't share UDP 5555 / tun0):
```bash
sudo systemctl stop capstone-vpn
cd ~/vpn && sudo python3 known_good/vpn_server.py --key-file ~/vpn/psk.key --status-file ~/vpn/runtime/status.json
# optional, for Manya's traffic capture:  add  --telemetry-log ~/vpn/runtime/telemetry.jsonl
# back to v2 afterwards: Ctrl+C the v1 server, then  sudo systemctl start capstone-vpn
```

**Laptop (Administrator):**
```powershell
cd C:\Users\kolae\Desktop\VPN\known_good_v1; ..\.venv\Scripts\python.exe vpn_client.py --key ..\psk.key --wintun-dll ..\wintun.dll
```

## Wireshark: what a v2 DATA packet looks like on UDP 5555

| Bytes | Field | Format |
|---|---|---|
| 0 | type | `0x04` |
| 1–3 | reserved | zero |
| 4–7 | receiver index | u32, little-endian |
| 8–15 | sequence number | u64, big-endian |
| 16–19 | nonce prefix | random |
| 20–27 | sequence number, repeated inside the nonce | |
| 28 … end−16 | ciphertext | |
| last 16 | Poly1305 tag | |

Handshake packets have fixed sizes, which makes them easy to spot:
- **Initiation:** type `0x01`, 148 bytes.
- **Response:** type `0x02`, 92 bytes.
- **Cookie reply:** type `0x03`, 52 bytes.
