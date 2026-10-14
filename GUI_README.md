# CapstoneVPN GUIs: how to run

Two apps share one design system, `ui/theme.css` ("Sunrise"). All fonts and JS are bundled, so both work offline.

| App | Runs on | File | UI files |
|---|---|---|---|
| Desktop client | Windows laptop | `vpn_gui.py` | `ui/client/` |
| Gateway dashboard (read-only) | Raspberry Pi | `dashboard.py` | `ui/dashboard/` |

## Laptop: desktop client

> Only **one** VPN client can own the Wintun adapter. Stop the CLI client (`vpn_client.py`, Ctrl+C) before starting the GUI.

Double-click **`Launch CapstoneVPN.cmd`**, or run:

```powershell
cd C:\Users\kolae\Desktop\VPN
.\.venv\Scripts\pythonw.exe vpn_gui.py
```

- Windows asks for Administrator rights (UAC); Wintun needs them. If you decline, the window still opens and shows "Not elevated" with Connect disabled.
- There is no console window (`pythonw`), so a stray click can't freeze the app. The log is written to `runtime\vpn_gui.log`.
- Closing the window disconnects cleanly and removes the adapter and routes.
- Design review without the VPN: `.\.venv\Scripts\python.exe vpn_gui.py --demo`. A striped "Demo data" banner is shown.
- Self-tests (no admin needed): `.\.venv\Scripts\python.exe vpn_gui.py --selftest`.
- Keyboard: 1 to 4 switch between Home, Stats, Security and Activity.

## Pi: VPN server and dashboard as services (recommended)

One-time setup on the Pi. It installs both as systemd services that start at boot:

```bash
cd ~/vpn && sudo sh deploy/install_services.sh
```

After that, nothing needs typing before a demo. Power on the Pi and click Connect on the laptop.

| What | Command |
|---|---|
| Is it running? | `systemctl status capstone-vpn` |
| Live server log | `journalctl -u capstone-vpn -f` (Ctrl+C only closes the log view) |
| Restart after copying new code | `sudo systemctl restart capstone-vpn` |
| Stop (tun0, nft and ip_forward are cleaned up) | `sudo systemctl stop capstone-vpn` |
| Go back to starting it by hand | `sudo sh deploy/install_services.sh uninstall` |

The dashboard service (`capstone-dashboard`) starts after the server and stops with it.

## Pi: dashboard by hand

Run this once, without sudo (already done on 2026-10-06):

```bash
cd ~/vpn && python3 -m venv .venv && .venv/bin/pip install flask==3.1.3
```

Run it while `vpn_server.py` is up (tun0 = 10.8.0.1):

```bash
cd ~/vpn && .venv/bin/python dashboard.py
```

Open **http://10.8.0.1:8080/** from a connected VPN client. It is bound to the tunnel IP, so only VPN clients can reach it.

- It only reads `runtime/status.json` and `runtime/security.jsonl`, and offers no buttons that change anything.
- When `metrics.json`, `confusion_matrix.png` and `alerts.jsonl` (Manya's ML outputs) exist, the ML panel shows them. Until then it shows "Awaiting ML model".
- Test with fixtures: `python dashboard.py --fixture active --bind 127.0.0.1` (banner shown).
- Self-tests: `.venv/bin/python dashboard.py --selftest`.

## Updating the Pi copy from the laptop

```powershell
cd C:\Users\kolae\Desktop\VPN
tar --exclude=ui/reference --exclude=ui/screenshots -cf - dashboard.py ui dashboard | ssh alok@alok.local "cd ~/vpn && tar -xf -"
```
