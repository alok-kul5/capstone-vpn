# CapstoneVPN for Android

The APK is the desktop client on a phone. Nothing is redrawn or rewritten:

| Layer | Desktop (`vpn_gui.py`) | Android (this folder) |
|---|---|---|
| UI | `ui/client/` in a pywebview window | the **same** `ui/client/` files in a WebView |
| JS → Python | pywebview `js_api` (`GuiApi`) | `assets/android/bridge.js` → `MainActivity.JsApi` → `android_vpn.py` → the **same** `GuiApi` |
| Controller | `vpn_gui.GuiController` | the **same** class (`AndroidController` swaps only the TUN and routing policy) |
| Protocol | `vpn_client.py`, `handshake.py`, `crypto_utils.py` | the **same** files, run by CPython 3.13 (Chaquopy) |
| TUN | Wintun (needs Administrator) | Android `VpnService` (needs the one-time "Connection request" OK) |
| Kill switch | `killswitch.py` (netsh/nft) | Android's own: Settings → VPN → CapstoneVPN → Always-on + Block connections without VPN |

The build copies `ui/` and the five `.py` files from the project root, so the APK always matches the laptop app.

**Phone vs. laptop:**
- Full tunnel works on the phone, because a phone is never the Pi's ICS gateway.
- Full tunnel also captures IPv6 and drops it, so IPv6 can't leak, and it sends DNS to the Pi's forwarder (10.8.0.1).

## 1. One-time setup on the Pi (then never again per device)

Create an account once. It asks for a password, and only a scrypt hash is stored:

```bash
cd ~/vpn && python3 peers.py user add alok
```

After that, every phone signs itself up:
- Install the APK, tap **Sign in**, enter the username and password, then Connect.
- The phone makes its own key (the private key never leaves it), and the Pi gives it the next free tunnel address.
- Nothing is copied to or from the Pi.

| Command | What it does |
|---|---|
| `python3 peers.py list` | Shows which devices each user has |
| `python3 peers.py remove --name alok-pixel-8` | Revokes a lost phone (within ~1 s; it can't sign itself back in) |
| `python3 peers.py user passwd alok` | Changes the password; enrolled devices keep working |
| `python3 peers.py user remove alok` | Deletes the account and revokes all its devices |

If the phone can't resolve `alok.local`, edit `android/device/client.conf` to use the Pi's IP and rebuild. This is common on some Android versions and hotspots.

## 2. Build

You need Android SDK + JDK 17+ (Android Studio has both).

The build also needs a Python 3.13 on the laptop. It uses the portable one in `android/.buildpython/`, from the python.org NuGet package, which isn't installed system-wide. If that folder is missing, it falls back to `py -3.13`.

```bash
cd android && ./gradlew assembleRelease
```

Output: `android/app/build/outputs/apk/release/CapstoneVPN-2.0-release.apk` (~39 MB; arm64 phones + x86_64 emulator, 16 KB-page ready).

## 3. Install

Either copy the APK to the phone and open it (allow "install unknown apps"), or with USB debugging on:

```bash
adb install -r app/build/outputs/apk/release/CapstoneVPN-2.0-release.apk
```

## Notes

- **The APK contains no secrets.** It ships only the Pi's public key (`server.pub`) and its address, so the same APK works on every phone and can be shared freely.
- **Closing the app doesn't disconnect.** Like any Android VPN, the tunnel keeps running until you tap Disconnect, or turn it off in Settings or from the key notification.
- **Logs:** `adb logcat -s python.stderr CapstoneVPN`
- **Self-tests (laptop):** `PYTHONPATH=".;android/app/src/main/python" .venv/Scripts/python.exe android/app/src/main/python/android_vpn.py`
