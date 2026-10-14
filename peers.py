#!/usr/bin/env python3
"""
peers.py - Authorised-client registry: access control and revocation.

Each client ("peer") is identified by its X25519 public key and is bound to
exactly one tunnel IP address. The server accepts a handshake only from a
public key listed here, and accepts tunnelled packets from that client only
with that client's own tunnel IP as the source. So a user can't impersonate
another user's address even after authenticating.

peers.json format:
    {
      "peers": [
        {"name": "alok-laptop", "public_key": "<base64>", "tunnel_ip": "10.8.0.2"},
        {"name": "kali-vm",     "public_key": "<base64>", "tunnel_ip": "10.8.0.3"}
      ]
    }

Revocation: remove the entry (or run `peers.py remove`). The running server
notices that the file changed within about a second, drops that client's
sessions immediately, and logs a `peer_revoked` security event. Its key can
no longer complete a handshake. `remove` also lists the key under "revoked",
so that device can't sign itself up again.

Self-enrollment (users.json + handshake.py message types 5/6)
--------------------------------------------------------------
Instead of running `enroll` on the Pi for every device, an administrator
creates a USER once; any device then signs itself up with that username and
password (the app makes its own key pair, the private key never leaves it).
`Enroller` below is the server side: it checks freshness and replays, the
lockouts, the password (scrypt), revocation and the per-user device limit,
then adds the device to peers.json with the next free tunnel IP.

users.json (mode 600; only password HASHES are stored):
    {"users": [{"name": "alok", "salt": "<b64>", "hash": "<b64>",
                "n": 16384, "r": 8, "p": 1, "max_devices": 5}]}

CLI:
    python peers.py user add alok [--max-devices 5]   # asks for the password
    python peers.py user passwd alok
    python peers.py user remove alok                  # also revokes alok's devices
    python peers.py user list
    python peers.py enroll --name priya-laptop [--server alok.local]
                           # (manual alternative) makes a key pair on the Pi, picks the
                           # next free tunnel IP, adds it here and writes
                           # clients/<name>/{client.key, server.pub, client.conf}.
    python peers.py add    --name kali-vm --pubkey <base64|file> --ip 10.8.0.3
    python peers.py remove --name kali-vm
    python peers.py list
    python peers.py --selftest
"""

from __future__ import annotations

import argparse
import base64
import collections
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import sys
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path

import handshake as hs

SCRIPT_DIR = Path(__file__).resolve().parent
DEFAULT_PEERS_FILE = SCRIPT_DIR / "peers.json"
DEFAULT_USERS_FILE = SCRIPT_DIR / "users.json"
DEFAULT_SERVER_KEY = SCRIPT_DIR / "server.key"
DEFAULT_CLIENTS_DIR = SCRIPT_DIR / "clients"
TUNNEL_NET = ipaddress.IPv4Network("10.8.0.0/24")
SERVER_TUN_IP = ipaddress.IPv4Address("10.8.0.1")


@dataclass
class Peer:
    """One authorised client plus its live state on the server."""
    name: str
    public_key: bytes
    tunnel_ip: str
    user: str | None = None                             # self-enrolled devices: owner account
    device: str | None = None                           # ... and the name the device gave itself
    # Live state (not saved to disk):
    endpoint: tuple[str, int] | None = None
    last_timestamp: bytes = bytes(hs.TIMESTAMP_LEN)    # newest accepted handshake timestamp
    last_initiation: float = 0.0                        # monotonic time of last accepted initiation
    current: hs.Session | None = None                   # confirmed session used for sending
    previous: hs.Session | None = None                  # kept briefly so in-flight packets still decrypt
    pending: hs.Session | None = None                   # responder session awaiting first data packet
    handshakes: int = 0
    last_handshake: float | None = None                 # wall-clock time of last completed handshake
    rx_packets: int = 0
    rx_bytes: int = 0
    tx_packets: int = 0
    tx_bytes: int = 0
    first_seen: float | None = None
    last_seen: float | None = None

    @property
    def fingerprint(self) -> str:
        return hs.fingerprint(self.public_key)

    def sessions(self) -> list[hs.Session]:
        return [s for s in (self.current, self.previous, self.pending) if s is not None]


class PeerRegistry:
    """Loads peers.json and reloads it when it changes (thread-safe)."""

    def __init__(self, path: Path, tunnel_net: ipaddress.IPv4Network, server_ip: str):
        self.path = Path(path)
        self.tunnel_net = tunnel_net
        self.server_ip = server_ip
        self._lock = threading.RLock()
        self.by_key: dict[bytes, Peer] = {}
        self.by_ip: dict[str, Peer] = {}
        self._mtime: float | None = None
        self.reload()

    # -- loading ------------------------------------------------------------ #
    def _parse(self) -> list[tuple[str, bytes, str, str | None, str | None]]:
        data = json.loads(hs.read_text_file(self.path))
        entries, seen_keys, seen_ips = [], set(), set()
        for i, p in enumerate(data.get("peers", [])):
            name = str(p["name"])
            key = hs.decode_key(p["public_key"])
            ip = str(ipaddress.IPv4Address(p["tunnel_ip"]))
            if ipaddress.IPv4Address(ip) not in self.tunnel_net or ip == self.server_ip \
                    or ip in (str(self.tunnel_net.network_address), str(self.tunnel_net.broadcast_address)):
                raise ValueError(f"peer {name!r}: {ip} is not a usable client address in {self.tunnel_net}")
            if key in seen_keys or ip in seen_ips:
                raise ValueError(f"peer {name!r}: duplicate public key or tunnel IP")
            seen_keys.add(key)
            seen_ips.add(ip)
            entries.append((name, key, ip, p.get("user"), p.get("device")))
        return entries

    def reload(self) -> tuple[list[Peer], list[Peer]]:
        """
        Re-read peers.json. Existing peers keep their live state (sessions,
        counters). Returns (added, removed). Removed peers' sessions are the
        caller's to discard. If the new file is invalid, the old list is kept.
        """
        entries = self._parse()
        with self._lock:
            old = self.by_key
            new_by_key: dict[bytes, Peer] = {}
            for name, key, ip, user, device in entries:
                peer = old.get(key)
                if peer is None or peer.tunnel_ip != ip:
                    peer = Peer(name=name, public_key=key, tunnel_ip=ip)   # new, or re-addressed: fresh state
                else:
                    peer.name = name
                peer.user, peer.device = user, device
                new_by_key[key] = peer
            added = [p for k, p in new_by_key.items() if old.get(k) is not p]
            removed = [p for k, p in old.items() if new_by_key.get(k) is not p]
            self.by_key = new_by_key
            self.by_ip = {p.tunnel_ip: p for p in new_by_key.values()}
            self._mtime = self.path.stat().st_mtime
        return added, removed

    def reload_if_changed(self) -> tuple[list[Peer], list[Peer]] | None:
        try:
            mtime = self.path.stat().st_mtime
        except OSError:
            return None
        if mtime == self._mtime:
            return None
        return self.reload()

    def get_by_key(self, key: bytes) -> Peer | None:
        with self._lock:
            return self.by_key.get(key)

    def get_by_ip(self, ip: str) -> Peer | None:
        with self._lock:
            return self.by_ip.get(ip)

    def all(self) -> list[Peer]:
        with self._lock:
            return list(self.by_key.values())


# =========================================================================== #
# CLI
# =========================================================================== #
def _load(path: Path) -> dict:
    return json.loads(hs.read_text_file(path)) if path.exists() else {"peers": []}


def _save(path: Path, data: dict) -> None:
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, indent=2) + "\n")
    os.replace(tmp, path)          # atomic: the server never reads a half-written file


def next_free_ip(data: dict) -> str:
    """Lowest tunnel address not used by the server or any peer."""
    used = {SERVER_TUN_IP} | {ipaddress.IPv4Address(e["tunnel_ip"]) for e in data["peers"]}
    for ip in TUNNEL_NET.hosts():
        if ip not in used:
            return str(ip)
    raise ValueError(f"no free address left in {TUNNEL_NET}")


def enroll(data: dict, name: str, server_key: Path, out_root: Path, server: str) -> tuple[dict, Path]:
    """
    Create a new client: key pair, tunnel IP, and its bundle directory.

    The private key is generated here, on the server, and written only into
    the bundle (mode 600); the registry keeps just the public key. That is
    the PiVPN/wg-easy convenience trade-off. A device that prefers to keep
    its private key to itself uses `handshake.py genkey` + `peers.py add`.
    Returns (new peers entry, bundle dir). The caller saves peers.json.
    """
    if any(e["name"] == name for e in data["peers"]):
        raise ValueError(f"a peer named {name!r} already exists")
    if not name or any(c in name for c in '/\\:*?"<>| '):
        raise ValueError(f"bad name {name!r}: use letters, digits, - and _")
    server_pub = hs.public_bytes(hs.load_private_key(server_key))
    client = hs.generate_private_key()
    entry = {"name": name, "public_key": hs.encode_key(hs.public_bytes(client)),
             "tunnel_ip": next_free_ip(data)}
    out = out_root / name
    out.mkdir(parents=True, exist_ok=False)
    key_file = out / "client.key"
    fd = os.open(key_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(hs.encode_key(hs.private_bytes(client)) + "\n")
    (out / "server.pub").write_text(hs.encode_key(server_pub) + "\n")
    conf = {"server": server, "port": 5555, "tunnel_ip": f"{entry['tunnel_ip']}/{TUNNEL_NET.prefixlen}"}
    (out / "client.conf").write_text(json.dumps(conf, indent=2) + "\n")
    return entry, out


# =========================================================================== #
# Users: username + scrypt password hash (users.json)
# =========================================================================== #
SCRYPT_N, SCRYPT_R, SCRYPT_P = 2**14, 8, 1        # ~16 MiB, ~0.1 s on the Pi
DEFAULT_MAX_DEVICES = 5

# Enroller verdict for an exact replay of a request already answered. Never put
# on the wire: the reply key and nonce are fixed by the request bytes, so a
# second, different reply (STALE instead of OK) would reuse the AEAD nonce.
# The server must drop it without answering.
ENROLL_REPLAYED = -1
USERNAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,32}$")


def hash_password(password: str, salt: bytes | None = None,
                  n: int = SCRYPT_N, r: int = SCRYPT_R, p: int = SCRYPT_P) -> dict:
    """scrypt (memory-hard, so offline guessing on GPUs is expensive) with a random salt."""
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=n, r=r, p=p, dklen=32, maxmem=64 << 20)
    return {"salt": base64.b64encode(salt).decode(), "hash": base64.b64encode(digest).decode(),
            "n": n, "r": r, "p": p}


def check_password(user: dict, password: str) -> bool:
    expect = base64.b64decode(user["hash"])
    got = base64.b64decode(hash_password(password, base64.b64decode(user["salt"]),
                                         user["n"], user["r"], user["p"])["hash"])
    return hmac.compare_digest(expect, got)       # constant-time comparison


# Checked for unknown usernames too, so a wrong username takes as long as a
# wrong password and response times don't reveal which accounts exist.
_DUMMY_USER = hash_password("not-a-real-account", b"\0" * 16)


def load_users(path: Path) -> dict:
    return json.loads(hs.read_text_file(path)) if path.exists() else {"users": []}


def save_users(path: Path, data: dict) -> None:
    """Atomic, and readable only by the owner (it holds password hashes)."""
    tmp = path.with_suffix(".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(json.dumps(data, indent=2) + "\n")
    os.replace(tmp, path)


def find_user(data: dict, name: str) -> dict | None:
    return next((u for u in data["users"] if u["name"] == name), None)


def device_peer_name(data: dict, user: str, device: str) -> str:
    """'alok-pixel-8', made unique within peers.json."""
    slug = re.sub(r"[^a-z0-9]+", "-", device.lower()).strip("-")[:20] or "device"
    base = f"{user}-{slug}"
    names = {e["name"] for e in data["peers"]}
    name, i = base, 2
    while name in names:
        name, i = f"{base}-{i}", i + 1
    return name


# =========================================================================== #
# Enroller: the server side of device self-enrollment
# =========================================================================== #
class Enroller:
    """
    Decides an authenticated, decrypted handshake.EnrollRequest and, if it is
    allowed, writes the new device into peers.json. Checks, cheapest first:

      1. freshness   timestamp within ENROLL_MAX_SKEW of our clock, and this
                     exact request (its mac1) not seen before -> no replays
      2. lockout     MAX_FAILURES wrong passwords within LOCKOUT_WINDOW, per
                     source IP and per username -> refuse before any scrypt
      3. cpu budget  at most MAX_CHECKS_PER_WINDOW password checks every
                     CHECK_WINDOW seconds, whatever the source (scrypt is slow
                     on purpose; this keeps a flood from hogging the Pi)
      4. password    scrypt, constant-time compare
      5. revoked     a device the admin removed can't sign itself back in
      6. same key    re-enrolling an existing device returns its address
      7. limit       max_devices per user, then the next free tunnel IP

    Returns (status, tunnel_ip_with_prefix or None, detail for the security log).
    Thread-safe; the server calls it from a worker thread.
    """

    MAX_FAILURES = 5
    LOCKOUT_WINDOW = 300.0
    CHECK_WINDOW = 5.0
    MAX_CHECKS_PER_WINDOW = 10

    def __init__(self, peers_path: Path, users_path: Path, clock=time.time):
        self.peers_path = Path(peers_path)
        self.users_path = Path(users_path)
        self._clock = clock
        self._lock = threading.Lock()
        self._seen: dict[bytes, float] = {}                      # request mac1 -> time seen
        # Failure history per source IP / username. Plain dicts, never indexed
        # before a failure is recorded, and swept: attacker-chosen keys must not
        # be able to grow them without bound (905 MB Pi).
        self._fail_ip: dict[str, collections.deque] = {}
        self._fail_user: dict[str, collections.deque] = {}
        self._checks: collections.deque[float] = collections.deque()

    def _recent(self, dq: collections.deque, window: float, now: float) -> int:
        while dq and now - dq[0] > window:
            dq.popleft()
        return len(dq)

    def _failures(self, table: dict[str, collections.deque], key: str, now: float) -> int:
        dq = table.get(key)
        if dq is None:
            return 0
        n = self._recent(dq, self.LOCKOUT_WINDOW, now)
        if n == 0:
            del table[key]
        return n

    def _sweep(self, table: dict[str, collections.deque], now: float) -> None:
        for k in [k for k, dq in table.items() if not dq or now - dq[-1] > self.LOCKOUT_WINDOW]:
            del table[k]

    def handle(self, req: hs.EnrollRequest, source_ip: str) -> tuple[int, str | None, str]:
        now = self._clock()
        who = f"user={req.username!r} device={req.device_name!r} from {source_ip}"
        with self._lock:
            # 1. freshness + replay
            for k in [k for k, t in self._seen.items() if now - t > 2 * hs.ENROLL_MAX_SKEW]:
                del self._seen[k]
            self._sweep(self._fail_ip, now)
            self._sweep(self._fail_user, now)
            if abs(hs.timestamp_seconds(req.timestamp) - now) > hs.ENROLL_MAX_SKEW:
                return hs.ENROLL_STALE, None, f"stale timestamp ({who})"
            if req.mac1 in self._seen:
                return ENROLL_REPLAYED, None, f"replayed request, not answered ({who})"
            self._seen[req.mac1] = now
            # 2. lockouts
            if (self._failures(self._fail_ip, source_ip, now) >= self.MAX_FAILURES
                    or self._failures(self._fail_user, req.username, now) >= self.MAX_FAILURES):
                return hs.ENROLL_LOCKED_OUT, None, f"locked out ({who})"
            # 3. cpu budget
            if self._recent(self._checks, self.CHECK_WINDOW, now) >= self.MAX_CHECKS_PER_WINDOW:
                return hs.ENROLL_LOCKED_OUT, None, f"too many sign-ins right now ({who})"
            self._checks.append(now)

        # 4. password (slow on purpose; outside the lock)
        try:
            users = load_users(self.users_path)
        except (OSError, ValueError) as exc:
            return hs.ENROLL_ERROR, None, f"users.json unreadable: {exc}"
        user = find_user(users, req.username)
        good = check_password(user or _DUMMY_USER, req.password) and user is not None
        with self._lock:
            if not good:
                self._fail_ip.setdefault(source_ip, collections.deque()).append(now)
                self._fail_user.setdefault(req.username, collections.deque()).append(now)
                return hs.ENROLL_BAD_CREDENTIALS, None, f"wrong username or password ({who})"
            self._fail_ip.pop(source_ip, None)
            self._fail_user.pop(req.username, None)
            return self._register(req, user, who)

    def _register(self, req: hs.EnrollRequest, user: dict, who: str) -> tuple[int, str | None, str]:
        key = hs.encode_key(req.device_public)
        try:
            data = _load(self.peers_path)
        except (OSError, ValueError) as exc:
            return hs.ENROLL_ERROR, None, f"peers.json unreadable: {exc}"
        prefix = TUNNEL_NET.prefixlen
        # 5. revoked
        if key in data.get("revoked", []):
            return hs.ENROLL_KEY_REVOKED, None, f"revoked device tried to re-enroll ({who})"
        # 6. already enrolled
        existing = next((e for e in data["peers"] if e["public_key"] == key), None)
        if existing is not None:
            if existing.get("user") not in (None, req.username):
                return hs.ENROLL_KEY_TAKEN, None, f"key belongs to {existing.get('user')!r} ({who})"
            return hs.ENROLL_OK, f"{existing['tunnel_ip']}/{prefix}", \
                f"already enrolled as {existing['name']} ({existing['tunnel_ip']})"
        # 7. per-user limit, then an address
        limit = int(user.get("max_devices", DEFAULT_MAX_DEVICES))
        if sum(1 for e in data["peers"] if e.get("user") == req.username) >= limit:
            return hs.ENROLL_DEVICE_LIMIT, None, f"device limit {limit} reached ({who})"
        try:
            ip = next_free_ip(data)
        except ValueError:
            return hs.ENROLL_POOL_FULL, None, f"tunnel subnet full ({who})"
        entry = {"name": device_peer_name(data, req.username, req.device_name), "public_key": key,
                 "tunnel_ip": ip, "user": req.username, "device": req.device_name,
                 "enrolled": time.strftime("%Y-%m-%dT%H:%M:%S")}
        data["peers"].append(entry)
        _save(self.peers_path, data)
        return hs.ENROLL_OK, f"{ip}/{prefix}", f"enrolled {entry['name']} as {ip} ({who})"


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] == ["--selftest"]:
        return _run_selftests()
    p = argparse.ArgumentParser(description="Manage authorised VPN clients")
    p.add_argument("--file", type=Path, default=DEFAULT_PEERS_FILE)
    sub = p.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("add")
    a.add_argument("--name", required=True)
    a.add_argument("--pubkey", required=True, help="base64 public key or a file containing it")
    a.add_argument("--ip", required=True, help="tunnel IP assigned to this client, e.g. 10.8.0.3")
    r = sub.add_parser("remove")
    r.add_argument("--name", required=True)
    sub.add_parser("list")
    e = sub.add_parser("enroll", help="new device: key pair + next free IP + bundle to copy to it")
    e.add_argument("--name", required=True)
    e.add_argument("--server", default="alok.local",
                   help="address the device dials: mDNS name or IP (default %(default)s)")
    e.add_argument("--server-key", type=Path, default=DEFAULT_SERVER_KEY)
    e.add_argument("--out", type=Path, default=DEFAULT_CLIENTS_DIR)
    u = sub.add_parser("user", help="accounts that let devices sign themselves up")
    u.add_argument("--users", type=Path, default=DEFAULT_USERS_FILE)
    u.add_argument("action", choices=["add", "passwd", "remove", "list"])
    u.add_argument("name", nargs="?")
    u.add_argument("--max-devices", type=int, default=DEFAULT_MAX_DEVICES)
    u.add_argument("--password-stdin", action="store_true", help="read the password from stdin (scripts)")
    args = p.parse_args(argv)

    if args.cmd == "user":
        return _user_cli(args)
    data = _load(args.file)
    if args.cmd == "list":
        for e in data["peers"]:
            owner = f"{e['user']}/{e.get('device', '')}" if e.get("user") else "(manual)"
            print(f"{e['name']:<24} {e['tunnel_ip']:<12} {owner:<28} {e['public_key']}")
        if data.get("revoked"):
            print(f"{len(data['revoked'])} revoked key(s) can't re-enroll")
        return 0
    if args.cmd == "add":
        key = hs.encode_key(hs.load_public_key(args.pubkey))
        ip = str(ipaddress.IPv4Address(args.ip))
        for e in data["peers"]:
            if e["name"] == args.name or e["public_key"] == key or e["tunnel_ip"] == ip:
                print(f"conflict with existing peer {e['name']!r}", file=sys.stderr)
                return 1
        data["peers"].append({"name": args.name, "public_key": key, "tunnel_ip": ip})
        _save(args.file, data)
        print(f"added {args.name} ({ip})")
        return 0
    if args.cmd == "enroll":
        try:
            entry, out = enroll(data, args.name, args.server_key, args.out, args.server)
        except (OSError, ValueError) as exc:
            print(f"enroll failed: {exc}", file=sys.stderr)
            return 1
        data["peers"].append(entry)
        _save(args.file, data)
        print(f"enrolled {entry['name']} as {entry['tunnel_ip']} (live within ~1 s, no restart)")
        print(f"bundle: {out}/  ->  copy client.key, server.pub, client.conf next to the app")
        return 0
    gone = [e for e in data["peers"] if e["name"] == args.name]
    if not gone:
        print(f"no peer named {args.name!r}", file=sys.stderr)
        return 1
    revoke(data, gone)
    _save(args.file, data)
    print(f"removed {args.name} (revoked; a running server drops its sessions within ~1 s, "
          "and the device can't sign itself up again)")
    return 0


def revoke(data: dict, entries: list[dict]) -> None:
    """Remove these peers and remember their keys so they can't self-enroll again."""
    keys = {e["public_key"] for e in entries}
    data["peers"] = [e for e in data["peers"] if e["public_key"] not in keys]
    data["revoked"] = sorted(set(data.get("revoked", [])) | keys)


def _read_new_password(from_stdin: bool) -> str | None:
    if from_stdin:
        pw = sys.stdin.readline().rstrip("\r\n")
    else:
        import getpass
        pw = getpass.getpass("New password: ")
        if getpass.getpass("Repeat it:    ") != pw:
            print("passwords don't match", file=sys.stderr)
            return None
    if not 8 <= len(pw.encode()) <= hs.MAX_PASSWORD:
        print(f"password must be 8..{hs.MAX_PASSWORD} bytes", file=sys.stderr)
        return None
    return pw


def _user_cli(args) -> int:
    users = load_users(args.users)
    if args.action == "list":
        peers = _load(args.file)["peers"]
        for usr in users["users"]:
            n = sum(1 for e in peers if e.get("user") == usr["name"])
            print(f"{usr['name']:<20} devices {n}/{usr.get('max_devices', DEFAULT_MAX_DEVICES)}")
        return 0
    if not args.name or not USERNAME_RE.match(args.name):
        print("give a username: 1-32 of letters, digits, . _ -", file=sys.stderr)
        return 1
    user = find_user(users, args.name)
    if args.action == "add":
        if user:
            print(f"user {args.name!r} already exists (use passwd)", file=sys.stderr)
            return 1
        pw = _read_new_password(args.password_stdin)
        if pw is None:
            return 1
        users["users"].append({"name": args.name, **hash_password(pw), "max_devices": args.max_devices})
        save_users(args.users, users)
        print(f"user {args.name} added: devices can now sign in with it (no restart needed)")
        return 0
    if user is None:
        print(f"no user {args.name!r}", file=sys.stderr)
        return 1
    if args.action == "passwd":
        pw = _read_new_password(args.password_stdin)
        if pw is None:
            return 1
        user.update(hash_password(pw))
        save_users(args.users, users)
        print(f"password changed for {args.name} (enrolled devices keep working)")
        return 0
    users["users"] = [x for x in users["users"] if x["name"] != args.name]       # remove
    save_users(args.users, users)
    data = _load(args.file)
    theirs = [e for e in data["peers"] if e.get("user") == args.name]
    if theirs:
        revoke(data, theirs)
        _save(args.file, data)
    print(f"user {args.name} removed; {len(theirs)} device(s) revoked")
    return 0


def _run_selftests() -> int:
    import tempfile
    import time
    import unittest

    net = ipaddress.IPv4Network("10.8.0.0/24")

    def pub():
        return hs.public_bytes(hs.generate_private_key())

    class TestRegistry(unittest.TestCase):
        def setUp(self):
            self.tmp = tempfile.TemporaryDirectory()
            self.path = Path(self.tmp.name) / "peers.json"
            self.k1, self.k2 = pub(), pub()
            _save(self.path, {"peers": [
                {"name": "a", "public_key": hs.encode_key(self.k1), "tunnel_ip": "10.8.0.2"}]})

        def tearDown(self):
            self.tmp.cleanup()

        def test_lookup(self):
            reg = PeerRegistry(self.path, net, "10.8.0.1")
            self.assertEqual(reg.get_by_key(self.k1).tunnel_ip, "10.8.0.2")
            self.assertIs(reg.get_by_ip("10.8.0.2"), reg.get_by_key(self.k1))
            self.assertIsNone(reg.get_by_key(self.k2))

        def test_reload_keeps_state_and_reports_changes(self):
            reg = PeerRegistry(self.path, net, "10.8.0.1")
            a = reg.get_by_key(self.k1)
            a.handshakes = 7
            time.sleep(0.02)
            _save(self.path, {"peers": [
                {"name": "a", "public_key": hs.encode_key(self.k1), "tunnel_ip": "10.8.0.2"},
                {"name": "b", "public_key": hs.encode_key(self.k2), "tunnel_ip": "10.8.0.3"}]})
            os.utime(self.path, (time.time() + 5, time.time() + 5))
            added, removed = reg.reload_if_changed()
            self.assertEqual([p.name for p in added], ["b"])
            self.assertEqual(removed, [])
            self.assertEqual(reg.get_by_key(self.k1).handshakes, 7)     # live state survived

        def test_revocation(self):
            reg = PeerRegistry(self.path, net, "10.8.0.1")
            _save(self.path, {"peers": []})
            os.utime(self.path, (time.time() + 5, time.time() + 5))
            added, removed = reg.reload_if_changed()
            self.assertEqual([p.name for p in removed], ["a"])
            self.assertIsNone(reg.get_by_key(self.k1))
            self.assertIsNone(reg.get_by_ip("10.8.0.2"))

        def test_peers_json_with_bom_or_utf16(self):
            # e.g. peers.json saved by Notepad/PowerShell on Windows
            text = json.dumps({"peers": [
                {"name": "a", "public_key": hs.encode_key(self.k1), "tunnel_ip": "10.8.0.2"}]})
            for enc in ("utf-8-sig", "utf-16"):
                self.path.write_bytes(text.encode(enc))
                reg = PeerRegistry(self.path, net, "10.8.0.1")
                self.assertEqual(reg.get_by_key(self.k1).tunnel_ip, "10.8.0.2", enc)

        def test_rejects_bad_files(self):
            for bad in (
                [{"name": "x", "public_key": hs.encode_key(self.k1), "tunnel_ip": "10.8.0.1"}],   # server IP
                [{"name": "x", "public_key": hs.encode_key(self.k1), "tunnel_ip": "10.9.0.2"}],   # outside subnet
                [{"name": "x", "public_key": hs.encode_key(self.k1), "tunnel_ip": "10.8.0.2"},
                 {"name": "y", "public_key": hs.encode_key(self.k1), "tunnel_ip": "10.8.0.3"}],   # dup key
            ):
                _save(self.path, {"peers": bad})
                with self.assertRaises(ValueError):
                    PeerRegistry(self.path, net, "10.8.0.1")

        def test_cli_add_remove(self):
            self.assertEqual(main(["--file", str(self.path), "add", "--name", "b",
                                   "--pubkey", hs.encode_key(self.k2), "--ip", "10.8.0.3"]), 0)
            self.assertEqual(len(_load(self.path)["peers"]), 2)
            self.assertEqual(main(["--file", str(self.path), "add", "--name", "c",
                                   "--pubkey", hs.encode_key(pub()), "--ip", "10.8.0.3"]), 1)  # IP taken
            self.assertEqual(main(["--file", str(self.path), "remove", "--name", "b"]), 0)
            self.assertEqual(len(_load(self.path)["peers"]), 1)

        def test_enroll_bundle_matches_registry(self):
            d = Path(self.tmp.name)
            server = hs.generate_private_key()
            (d / "server.key").write_text(hs.encode_key(hs.private_bytes(server)) + "\n")
            common = ["--file", str(self.path), "enroll", "--server-key", str(d / "server.key"),
                      "--out", str(d / "clients")]
            self.assertEqual(main(common + ["--name", "c1"]), 0)
            self.assertEqual(main(common + ["--name", "c2", "--server", "192.168.43.7"]), 0)
            self.assertEqual(main(common + ["--name", "c1"]), 1)                 # name taken
            peers = {e["name"]: e for e in _load(self.path)["peers"]}
            self.assertEqual((peers["c1"]["tunnel_ip"], peers["c2"]["tunnel_ip"]), ("10.8.0.3", "10.8.0.4"))
            b = d / "clients" / "c2"
            priv = hs.load_private_key(b / "client.key")
            self.assertEqual(hs.encode_key(hs.public_bytes(priv)), peers["c2"]["public_key"])
            self.assertEqual(hs.load_public_key(b / "server.pub"), hs.public_bytes(server))
            conf = json.loads((b / "client.conf").read_text())
            self.assertEqual(conf, {"server": "192.168.43.7", "port": 5555, "tunnel_ip": "10.8.0.4/24"})
            PeerRegistry(self.path, net, "10.8.0.1")                             # server accepts the file

    class TestSelfEnroll(unittest.TestCase):
        """users.json + Enroller, driven by real handshake.py enrollment messages."""

        def setUp(self):
            self.tmp = tempfile.TemporaryDirectory()
            d = Path(self.tmp.name)
            self.peers, self.users = d / "peers.json", d / "users.json"
            self.server = hs.generate_private_key()
            self.spub = hs.public_bytes(self.server)
            _save(self.peers, {"peers": [
                {"name": "alok-laptop", "public_key": hs.encode_key(pub()), "tunnel_ip": "10.8.0.2"}]})
            self.users_cli("add", "alok", pw="correct horse", extra=["--max-devices", "2"])
            self.now = time.time()
            self.enr = Enroller(self.peers, self.users, clock=lambda: self.now)

        def tearDown(self):
            self.tmp.cleanup()

        def users_cli(self, action, name=None, pw=None, extra=()):
            import io
            old = sys.stdin
            sys.stdin = io.StringIO((pw or "") + "\n")
            try:
                argv = ["--file", str(self.peers), "user", "--users", str(self.users), action]
                return main(argv + ([name] if name else []) + ["--password-stdin", *extra])
            finally:
                sys.stdin = old

        def request(self, user="alok", pw="correct horse", device="Pixel 8", key=None, ts=None):
            key = key or hs.generate_private_key()
            msg, _ = hs.create_enroll_request(key, self.spub, user, pw, device, timestamp=ts)
            return hs.consume_enroll_request(self.server, msg), key

        def test_password_is_hashed_not_stored(self):
            text = self.users.read_text()
            self.assertNotIn("correct horse", text)
            self.assertTrue(check_password(load_users(self.users)["users"][0], "correct horse"))
            self.assertFalse(check_password(load_users(self.users)["users"][0], "wrong"))

        def test_enroll_adds_device_and_server_accepts_file(self):
            req, key = self.request()
            status, ip, _ = self.enr.handle(req, "192.168.1.20")
            self.assertEqual((status, ip), (hs.ENROLL_OK, "10.8.0.3/24"))
            entry = _load(self.peers)["peers"][-1]
            self.assertEqual((entry["user"], entry["device"], entry["name"]), ("alok", "Pixel 8", "alok-pixel-8"))
            self.assertEqual(entry["public_key"], hs.encode_key(hs.public_bytes(key)))
            reg = PeerRegistry(self.peers, net, "10.8.0.1")
            self.assertEqual(reg.get_by_key(hs.public_bytes(key)).tunnel_ip, "10.8.0.3")

        def test_same_device_again_gets_same_address(self):
            req, key = self.request()
            self.enr.handle(req, "1.1.1.1")
            req2, _ = self.request(key=key)
            self.assertEqual(self.enr.handle(req2, "1.1.1.1")[:2], (hs.ENROLL_OK, "10.8.0.3/24"))
            self.assertEqual(len(_load(self.peers)["peers"]), 2)

        def test_wrong_password_and_unknown_user(self):
            self.assertEqual(self.enr.handle(self.request(pw="nope nope")[0], "1.1.1.1")[0],
                             hs.ENROLL_BAD_CREDENTIALS)
            self.assertEqual(self.enr.handle(self.request(user="mallory")[0], "1.1.1.2")[0],
                             hs.ENROLL_BAD_CREDENTIALS)
            self.assertEqual(len(_load(self.peers)["peers"]), 1)

        def test_lockout_after_failures_even_with_right_password(self):
            for i in range(Enroller.MAX_FAILURES):
                self.now += 0.6                              # stay under the cpu budget
                self.enr.handle(self.request(pw=f"guess {i}x")[0], "6.6.6.6")
            self.now += 0.6
            self.assertEqual(self.enr.handle(self.request()[0], "6.6.6.6")[0], hs.ENROLL_LOCKED_OUT)
            self.now += 0.6
            self.assertEqual(self.enr.handle(self.request()[0], "7.7.7.7")[0], hs.ENROLL_LOCKED_OUT)  # per user too
            self.now += Enroller.LOCKOUT_WINDOW + 1           # lockout expires
            fresh = hs.struct.pack(">QI", int(self.now), 0)
            self.assertEqual(self.enr.handle(self.request(ts=fresh)[0], "6.6.6.6")[0], hs.ENROLL_OK)

        def test_failure_tables_stay_bounded(self):
            # Made-up usernames from made-up IPs: only checked failures are kept,
            # and they are swept once they leave the lockout window.
            for i in range(Enroller.MAX_CHECKS_PER_WINDOW + 3):
                self.enr.handle(self.request(user=f"ghost{i}")[0], f"6.6.6.{i}")
            self.assertEqual(len(self.enr._fail_user), Enroller.MAX_CHECKS_PER_WINDOW)  # budget-refused: no entry
            self.assertEqual(len(self.enr._fail_ip), Enroller.MAX_CHECKS_PER_WINDOW)
            self.now += Enroller.LOCKOUT_WINDOW + 1
            fresh = hs.struct.pack(">QI", int(self.now), 0)
            self.enr.handle(self.request(ts=fresh)[0], "1.1.1.1")
            self.assertEqual((self.enr._fail_user, self.enr._fail_ip), ({}, {}))

        def test_replay_and_stale_refused(self):
            req, _ = self.request()
            self.assertEqual(self.enr.handle(req, "1.1.1.1")[0], hs.ENROLL_OK)
            self.assertEqual(self.enr.handle(req, "1.1.1.1")[0], ENROLL_REPLAYED)          # same request
            old = hs.struct.pack(">QI", int(self.now) - hs.ENROLL_MAX_SKEW - 5, 0)
            self.assertEqual(self.enr.handle(self.request(ts=old)[0], "1.1.1.1")[0], hs.ENROLL_STALE)

        def test_device_limit(self):
            for dev in ("a", "b"):
                self.now += 0.6
                self.assertEqual(self.enr.handle(self.request(device=dev)[0], "1.1.1.1")[0], hs.ENROLL_OK)
            self.now += 0.6
            self.assertEqual(self.enr.handle(self.request(device="c")[0], "1.1.1.1")[0], hs.ENROLL_DEVICE_LIMIT)

        def test_removed_device_cannot_come_back(self):
            req, key = self.request()
            self.enr.handle(req, "1.1.1.1")
            self.assertEqual(main(["--file", str(self.peers), "remove", "--name", "alok-pixel-8"]), 0)
            self.now += 0.6
            self.assertEqual(self.enr.handle(self.request(key=key)[0], "1.1.1.1")[0], hs.ENROLL_KEY_REVOKED)
            self.now += 0.6
            self.assertEqual(self.enr.handle(self.request()[0], "1.1.1.1")[0], hs.ENROLL_OK)  # a new key is fine

        def test_user_remove_revokes_devices_and_passwd(self):
            self.enr.handle(self.request()[0], "1.1.1.1")
            self.assertEqual(self.users_cli("passwd", "alok", pw="new password!"), 0)
            self.now += 0.6
            self.assertEqual(self.enr.handle(self.request(pw="new password!")[0], "1.1.1.1")[0], hs.ENROLL_OK)
            self.assertEqual(self.users_cli("remove", "alok"), 0)
            self.assertEqual([e["name"] for e in _load(self.peers)["peers"]], ["alok-laptop"])
            self.now += 0.6
            self.assertEqual(self.enr.handle(self.request()[0], "1.1.1.1")[0], hs.ENROLL_BAD_CREDENTIALS)

        def test_user_cli_validation(self):
            self.assertEqual(self.users_cli("add", "alok", pw="whatever123"), 1)       # exists
            self.assertEqual(self.users_cli("add", "bob", pw="short"), 1)             # too short
            self.assertEqual(self.users_cli("add", "bad name", pw="long enough"), 1)
            self.assertEqual(self.users_cli("add", "bob", pw="long enough"), 0)

    suite = unittest.TestSuite()
    for case in (TestRegistry, TestSelfEnroll):
        suite.addTests(unittest.defaultTestLoader.loadTestsFromTestCase(case))
    return 0 if unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful() else 1


if __name__ == "__main__":
    sys.exit(main())
