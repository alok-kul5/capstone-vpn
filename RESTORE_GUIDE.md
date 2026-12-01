# Restore guide: set the project up on another laptop

Use this if the main laptop is lost, broken or replaced. It gets the code, the Python environment and the
VPN client working on a fresh Windows 11 laptop.

**What the backups contain.** The GitHub repo (`alok-kul5/capstone-vpn`, private) and the Google Drive folder
**CapstoneVPN backups** both hold all the code and documents, but **no secrets**: no `*.key` files,
`peers.json`, `users.json`, `client.conf` or `clients/`. Each laptop gets its own key from the Pi (step 5).

| Backup | What it is | Use it when |
|---|---|---|
| GitHub repo | Code + full history, always current | You can sign in to GitHub |
| `capstone-vpn-full-history.bundle` (Drive) | Code + full git history, as of the backup date | GitHub is unavailable |
| `capstone-vpn-code-<commit>.zip` (Drive) | Code only, no history | You only need to read or run the files |

## 1. Install the tools

In PowerShell:

```powershell
winget install Git.Git
winget install Python.Python.3.11
winget install GitHub.cli
```

Close and reopen PowerShell after installing, then check: `git --version` and `py -3.11 --version`.

Don't use any other `python` on PATH (MSYS2 Python 3.14 can't build `cryptography`); always use `py -3.11`.

## 2. Get the code

**From GitHub (preferred):**

```powershell
gh auth login
cd $HOME\Desktop
gh repo clone alok-kul5/capstone-vpn VPN
cd VPN
```

**From the Drive bundle** (download `capstone-vpn-full-history.bundle` to Downloads first):

```powershell
cd $HOME\Desktop
git clone $HOME\Downloads\capstone-vpn-full-history.bundle VPN
cd VPN
git remote set-url origin https://github.com/alok-kul5/capstone-vpn.git
```

Check: `git log --oneline -3` shows the latest commits.

## 3. Python environment

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\python.exe -m pip install cryptography==50.0.2
.\.venv\Scripts\python.exe -m pip install -r requirements-gui.txt
```

`wintun.dll` (the Windows tunnel driver) is already in the repo root.

## 4. Self-tests (no keys or admin needed)

```powershell
.\.venv\Scripts\python.exe crypto_utils.py
.\.venv\Scripts\python.exe handshake.py --selftest
.\.venv\Scripts\python.exe peers.py --selftest
.\.venv\Scripts\python.exe vpn_client.py --selftest
.\.venv\Scripts\python.exe killswitch.py --selftest
.\.venv\Scripts\python.exe vpn_gui.py --selftest
```

Every suite should end in `OK`. If one fails, stop and fix it before connecting.

## 5. Reach the Pi and get a VPN key

**a. SSH access to the Pi.** Make a key on the new laptop:

```powershell
ssh-keygen -t ed25519
```

Add `C:\Users\<you>\.ssh\id_ed25519.pub` to the Pi's `~/.ssh/authorized_keys`: from the old laptop if you
still have it, otherwise with a keyboard and monitor plugged into the Pi. Check with `ssh alok@alok.local`.

**b. Network.** The laptop and Pi must be on the same network:

- **Same Wi-Fi (2.4 GHz)**, or the Pi's own hotspot `CapstoneVPN-Pi`: the Pi is `alok.local`.
- **Ethernet cable:** share the laptop's Wi-Fi to the Ethernet adapter (Control Panel → Network Connections →
  Wi-Fi → Properties → Sharing → allow other users to connect). The Pi is then `192.168.137.42`. If the Pi
  stops answering after a reboot, check that the Internet Connection Sharing service is running.

**c. A key for this laptop.** On the Pi, enroll the new laptop and copy its bundle back:

```powershell
ssh alok@alok.local "cd ~/vpn && python3 peers.py enroll --name alok-laptop2"
scp alok@alok.local:~/vpn/clients/alok-laptop2/* .
```

This puts `client.key`, `server.pub` and `client.conf` in the project root (git ignores them).
If the old laptop was lost or stolen, revoke its key so it can't connect:

```powershell
ssh alok@alok.local "cd ~/vpn && python3 peers.py remove --name alok-laptop"
```

## 6. Connect

Double-click `Launch CapstoneVPN.cmd`, say **Yes** to the Administrator prompt, then **Connect**.
Or, from an Administrator PowerShell:

```powershell
cd $HOME\Desktop\VPN
.\.venv\Scripts\python.exe vpn_client.py
```

Check from a second window: `ping 10.8.0.1` gets replies, and the dashboard opens at `http://10.8.0.1:8080`.

## 7. Optional parts

- **Launch film** (`video/`): install Node.js (`winget install OpenJS.NodeJS.LTS`), then `cd video; npm install`.
- **Android app** (`android/`): needs Android Studio; see `android/README.md`.
- **ML** (Manya's track): see `ML_INTEGRATION.md`.

## If the Pi is lost too

The Pi holds the only copies of `server.key`, `peers.json` and `users.json`. Without them, a new Pi needs a
new server key, and **every** device must be enrolled again:

1. Flash Debian 13 for Raspberry Pi, set user `alok` and hostname `alok`, enable SSH.
2. Install: `sudo apt install python3-cryptography nftables`.
3. Copy the code: `scp *.py alok@alok.local:~/vpn/` and `scp -r deploy alok@alok.local:~/vpn/`.
4. Make the server key: `cd ~/vpn && umask 077 && python3 handshake.py genkey > server.key`.
5. Install the services: `sudo sh deploy/install_services.sh`.
6. Enroll each device again (step 5c), and give each one its new bundle.

To avoid this, keep an offline copy (USB stick, not Drive or GitHub) of the Pi's `~/vpn/server.key`,
`~/vpn/peers.json` and `~/vpn/users.json`.
