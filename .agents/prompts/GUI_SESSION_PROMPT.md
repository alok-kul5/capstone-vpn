# Prompt for the new GUI session

Paste everything below the line into a new the AI assistant session opened in `C:\Users\kolae\Desktop\VPN`.

---

You are the **GUI session** for my B.Tech capstone: "VPN Service with Enhanced Security Features and ML-Based Network Anomaly Detection". I'm Alok (VPN + security, Track A). Read `AGENTS.md` first: it has the architecture, interface contracts, environments and team rules. `PRESENTATION_GUIDEBOOK.md` explains every module, and `CHECKLIST.md` is the master status.

## Your job: two GUIs, one visual identity

1. **`vpn_gui.py`: a desktop client app for the Windows laptop** that drives the existing VPN client (`vpn_client.py`, protocol v2).
2. **`dashboard.py`: a web dashboard served from the Raspberry Pi**. It's read-only and shows the server's live state, opened in a browser.

Both must look **stunning and non-standard**. Nothing that looks like a default Tkinter/Bootstrap/admin template. Look at Dribbble shots for inspiration (search terms like "VPN app dark UI", "network security dashboard dark", "cyber security dashboard", "connection status orb") and produce an **original** design in that spirit. Don't copy anyone's shots, assets or icons.

### Design direction (decided)
- **Dark, modern.** Near-black layered surfaces (not pure #000), one confident accent colour plus a secondary for warnings/alerts, soft depth (subtle gradients, glass or blur panels where they read well), generous spacing, rounded cards, refined typography (bundle OFL fonts locally, e.g. Inter + JetBrains Mono for numbers).
- **Motion with purpose:** an animated connection "orb" or ring that breathes while handshaking, locks in when connected and pulses on a rekey; smooth number transitions; live sparklines and graphs. Keep it 60 fps and light on CPU.
- **A shared design system** (colour tokens, type scale, spacing, components) used by both apps, so they read as one product. Keep the tokens in one place, e.g. `ui/theme.css`.
- **Offline-safe:** the demo may have no internet. Bundle every font, icon and JS library locally. No CDNs at runtime.
- **Honest data only.** Every number shown must come from the real system. Show "—" when unknown. A clearly labelled demo/fixture mode is fine for development, but never fake live numbers.

### 1. Client app (`vpn_gui.py`, laptop)
- Recommended stack: **pywebview** (a native window with an HTML/CSS/JS UI rendered by Edge WebView2, which is built into Windows 11) plus a Python backend that imports and runs `vpn_client.VPNClient` in-process. Pick something else only if it's clearly better, and say why.
- It must **run as Administrator** (Wintun needs it). Relaunch itself elevated via UAC if it isn't, with a clear message.
- Show and control:
  - Connect/Disconnect, as the hero element.
  - Connection state (disconnected / handshaking / connected / reconnecting / error).
  - Tunnel IP, server endpoint, server key fingerprint.
  - Live RTT, rx/tx throughput graph, session age and a rekey countdown (120 s), handshake count.
  - A security panel: cipher suite, forward secrecy, replay/auth drop counters.
  - Split vs full tunnel and the kill switch. Both are **disabled with an explanation** on this ICS laptop: use `vpn_client.routing_mode_problem()`, never bypass it.
  - A recent-events feed.
- Shut down cleanly: Disconnect and window-close must stop the client properly (routes, Wintun adapter). If a worker thread dies (the client's `fatal` / `check_threads()` watchdog), the UI must show the error loudly, never a fake "connected".

### 2. Dashboard (`dashboard.py`, Pi)
- `AGENTS.md` says a **separate Flask process that only READS `runtime/`** and never touches the data path. Install Flask in a venv on the Pi (`~/vpn/.venv`, pip, no sudo; PEP 668). The Pi has ~905 MB RAM, so stay light.
- Data sources:
  - `runtime/status.json`: schema in `AGENTS.md` contract #5 (v2: `clients[].session.replay`, `security{event_counts, recent}`, `telemetry{...}`).
  - `runtime/security.jsonl`: tail it.
  - **ML panels for Manya's outputs:** `runtime/alerts.jsonl`, `metrics.json` and `confusion_matrix.png` (contract #4). These don't exist yet, so render a tasteful "Awaiting ML model" state.
- Views:
  - a tunnel overview (up, protocol, uptime, firewall, DNS forwarder)
  - per-client cards (name, IP, key fingerprint, active, handshakes, session age, replay stats)
  - live throughput graphs
  - a security event timeline with severity colours
  - drop counters
  - a topology visual (laptop/Kali → Pi → internet)
  - ML alerts and metrics panels
- Security: bind to the tunnel IP **10.8.0.1** by default, so only VPN clients can open it, with a `--bind` option. Keep it read-only: no buttons that change server state.
- Update live with server-sent events or polling at about 1 s. Atomic `status.json` reads are already guaranteed.

## Rules
- **Only create your own files:** `vpn_gui.py`, `dashboard.py`, and a `ui/` (or `gui/`, `dashboard/`) asset folder, plus a requirements file such as `requirements-gui.txt`. **Don't edit** `vpn_client.py`, `vpn_server.py`, `handshake.py` or any other Track A or Track B file. If you need an API change (say, a cleaner status snapshot from `VPNClient`), send the request to the session named **"Checklist from other sessions"** (find it with `ListAgents`, message it with `SendMessage`). It will route the request to the Track A session.
- **Never run sudo or root commands.** Give me the exact commands. Don't change Windows firewall or system settings, and don't start or stop my running VPN server or client yourself. Ask me first.
- Python modules get **self-tests** under `if __name__ == "__main__":` / `--selftest` (backend logic, status parsing with fixture files, state machine, the "—" for missing data). Test the dashboard on the laptop against fixture copies of `status.json` and `security.jsonl` before it goes to the Pi.
- **Show me the design early.** Use the browser pane to render it, screenshot it, and iterate. Make a style board or first screen before wiring everything up.
- **Report progress** to "Checklist from other sessions" each time you finish something, as `[x] <item> - <evidence>`, plus any new items you discover.
- When done, write short run instructions: client, `.venv\Scripts\python.exe vpn_gui.py`; Pi, the venv + `dashboard.py` command and URL.
