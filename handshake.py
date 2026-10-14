#!/usr/bin/env python3
"""
handshake.py - Authenticated key exchange for the capstone VPN (protocol v2).

Why a handshake?
----------------
Protocol v1 used a single pre-shared key (PSK) for every client and every
session. That has three weaknesses:
  1. No per-user identity: anyone holding the PSK *is* every user.
  2. No forward secrecy: if the PSK leaks later, all recorded traffic can be
     decrypted.
  3. Replay state is lost when the server restarts.

v2 fixes all three. Every client and the server have their own long-term
X25519 key pair. Each connection runs a 1-round-trip handshake that mixes
in fresh ephemeral (single-use) keys, and derives brand-new session keys
that are thrown away after at most 3 minutes.

Design
------
The message flow follows the "IK" pattern from the Noise Protocol Framework
(noiseprotocol.org): a published, formally analysed pattern. It is
*implemented here from scratch* on top of four primitives from the
`cryptography` package (no Noise or WireGuard library is used):

    DH     X25519                  (elliptic-curve Diffie-Hellman)
    AEAD   ChaCha20-Poly1305       (authenticated encryption)
    HASH   SHA-256
    KDF    HKDF built from HMAC-SHA256

"IK" means: the Initiator (client) already Knows the responder's (server's)
static public key, and transmits its own static key Immediately (encrypted).

    Pre-knowledge:  client knows S_server (the server's public key).

    1) INITIATION   client -> server:  e, es, s, ss, {timestamp}
    2) RESPONSE     server -> client:  e, ee, se, {}

    e  = sender's fresh ephemeral public key (sent in clear)
    es = DH(client ephemeral, server static)  -> only the real server can read the rest
    s  = client's static public key, ENCRYPTED (identity hiding)
    ss = DH(client static, server static)     -> authenticates the client
    ee = DH(client ephemeral, server ephemeral) -> forward secrecy
    se = DH(client static, server ephemeral)  -> client confirms the server's freshness

Every DH output is folded into a "chaining key" with HKDF (MixKey), and every
transmitted byte is folded into a transcript hash h (MixHash) that is used as
AEAD associated data. Tampering with any byte, or any active attacker in
the middle, therefore makes a later AEAD check fail.

After message 2, both sides run Split() to get two 32-byte transport keys:
one for client->server, one for server->client.

Security properties (what to tell the examiners)
-----------------------------------------------
  * Mutual authentication: only the holder of the server's private key can
    produce a valid response; only an authorised client's private key passes ss.
  * Forward secrecy: session keys depend on ephemeral keys that are erased,
    so stealing the long-term keys later can't decrypt recorded sessions.
  * Identity hiding: the client's public key is encrypted on the wire.
  * Handshake replay protection: the initiation carries an encrypted,
    authenticated timestamp. The server rejects any initiation whose timestamp
    isn't newer than the last one from that client.
  * DoS resistance:
      - mac1: a keyed MAC over each handshake message, keyed with the server's
        *public* key. Random internet noise is rejected with one cheap HMAC,
        before any expensive X25519 work.
      - cookies: under load the server stops doing DH for unknown sources and
        replies with an encrypted cookie bound to the sender's IP:port. Only a
        sender that really receives at that address can echo it back (mac2),
        so spoofed-source floods cost the server almost nothing.

Wire formats (all integers little-endian except where noted)
------------------------------------------------------------
    INITIATION (type 1), 148 bytes:
        type u8 | reserved 3 | sender_index u32 | ephemeral 32 |
        enc_static 32+16 | enc_timestamp 12+16 | mac1 16 | mac2 16
    RESPONSE (type 2), 92 bytes:
        type u8 | reserved 3 | sender_index u32 | receiver_index u32 |
        ephemeral 32 | enc_empty 0+16 | mac1 16 | mac2 16
    COOKIE REPLY (type 3), 52 bytes:
        type u8 | reserved 3 | receiver_index u32 | nonce 12 | enc_cookie 16+16
    DATA (type 4):
        type u8 | reserved 3 | receiver_index u32 | crypto_utils record
        (the v1 record: seq u64 BE | nonce 12 | ciphertext | tag 16)
    ENROLL REQUEST (type 5), 392 bytes:
        type u8 | reserved 3 | sender_index u32 | ephemeral 32 |
        enc_static 32+16 | enc_payload 256+16 | mac1 16 | mac2 16
    ENROLL RESPONSE (type 6), 152 bytes:
        type u8 | reserved 3 | receiver_index u32 | enc_payload 128+16

Device self-enrollment (types 5 and 6)
--------------------------------------
A new device signs itself up with a username and password instead of an
administrator running `peers.py` on the Pi for every device. The request is
the first half of the same IK pattern, under its own protocol name so the two
kinds of transcript can never be mixed up:

    5) ENROLL REQUEST  device -> server:  e, es, s, ss, {timestamp, user, password, device name}
    6) ENROLL RESPONSE server -> device:  {status, tunnel IP, message}

  * es: only the real server can decrypt the password (it is never sent in clear).
  * ss: proves the device holds the private key of the public key it registers.
  * The payload is padded to a fixed 256 bytes, so the message length reveals
    nothing about the username or password length.
  * The response is encrypted with the transcript's own key and hash, so only
    the real server can produce it, and only for THIS request (a recorded
    response can't be replayed to another device).
  * mac1/mac2/cookies protect the server exactly as for initiations.
  * Freshness: the server refuses requests whose timestamp is more than
    ENROLL_MAX_SKEW seconds from its clock, and (peers.py) remembers recent
    ones, so a recorded request can't be replayed later, e.g. to re-add a
    revoked device.
Checking the password, the lockouts and assigning the IP is peers.py's job.

Session indexes are random 32-bit numbers chosen by each side. A DATA packet
names the *receiver's* index, so the receiver finds the right session keys
in O(1) without trial decryption, and indexes reveal nothing about identity.

Key management CLI
------------------
    python handshake.py genkey > client.key            # new private key (base64)
    python handshake.py pubkey < client.key            # its public key
    python handshake.py --selftest
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import os
import secrets
import struct
import sys
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

import crypto_utils as cu

# --------------------------------------------------------------------------- #
# Constants
# --------------------------------------------------------------------------- #
PROTOCOL_NAME = b"CapstoneVPN_IK_25519_ChaChaPoly_SHA256_v2"
PROLOGUE = b"capstone-vpn group P68"           # bound into the transcript hash
LABEL_MAC1 = b"mac1----"
LABEL_COOKIE = b"cookie--"

MSG_INITIATION = 1
MSG_RESPONSE = 2
MSG_COOKIE_REPLY = 3
MSG_DATA = 4
MSG_ENROLL_REQUEST = 5
MSG_ENROLL_RESPONSE = 6

KEY_LEN = 32
MAC_LEN = 16
AEAD_TAG = 16
TIMESTAMP_LEN = 12

INITIATION_LEN = 4 + 4 + 32 + (32 + AEAD_TAG) + (TIMESTAMP_LEN + AEAD_TAG) + MAC_LEN + MAC_LEN   # 148
RESPONSE_LEN = 4 + 4 + 4 + 32 + AEAD_TAG + MAC_LEN + MAC_LEN                                      # 92
COOKIE_REPLY_LEN = 4 + 4 + 12 + MAC_LEN + AEAD_TAG                                                # 52
DATA_HEADER_LEN = 8                       # type + reserved + receiver_index
DATA_MIN_LEN = DATA_HEADER_LEN + cu.MIN_PACKET_SIZE

# Enrollment (types 5/6)
ENROLL_PROTOCOL_NAME = b"CapstoneVPN_Enroll_IK_25519_ChaChaPoly_SHA256_v2"
ENROLL_PAYLOAD_LEN = 256                  # fixed: hides username/password lengths
ENROLL_REPLY_PAYLOAD_LEN = 128
ENROLL_REQUEST_LEN = 4 + 4 + 32 + (32 + AEAD_TAG) + (ENROLL_PAYLOAD_LEN + AEAD_TAG) + MAC_LEN + MAC_LEN   # 392
ENROLL_RESPONSE_LEN = 4 + 4 + ENROLL_REPLY_PAYLOAD_LEN + AEAD_TAG                                        # 152
ENROLL_MAX_SKEW = 600                     # seconds between device and server clocks
MAX_USERNAME = 32
MAX_PASSWORD = 128
MAX_DEVICE_NAME = 32

# Enrollment status codes (ENROLL RESPONSE). Short reasons for the user.
ENROLL_OK = 0
ENROLL_BAD_CREDENTIALS = 1
ENROLL_LOCKED_OUT = 2
ENROLL_DEVICE_LIMIT = 3
ENROLL_POOL_FULL = 4
ENROLL_KEY_REVOKED = 5
ENROLL_KEY_TAKEN = 6
ENROLL_STALE = 7
ENROLL_ERROR = 8
ENROLL_STATUS_TEXT = {
    ENROLL_OK: "enrolled",
    ENROLL_BAD_CREDENTIALS: "wrong username or password",
    ENROLL_LOCKED_OUT: "too many failed sign-ins; try again in a few minutes",
    ENROLL_DEVICE_LIMIT: "this account already has its maximum number of devices",
    ENROLL_POOL_FULL: "no free tunnel addresses left on the server",
    ENROLL_KEY_REVOKED: "this device was removed by the administrator",
    ENROLL_KEY_TAKEN: "this device key belongs to another account",
    ENROLL_STALE: "request too old or replayed (check the device's clock)",
    ENROLL_ERROR: "the server could not enroll this device",
}

# Session timers (seconds / message counts). Same orders of magnitude as WireGuard.
REKEY_AFTER_TIME = 120            # initiator starts a new handshake after this age
REJECT_AFTER_TIME = 180           # keys are never used after this age
REKEY_TIMEOUT = 5                 # retry an unanswered initiation after this long
REKEY_AFTER_MESSAGES = 2**60
REJECT_AFTER_MESSAGES = 2**64 - 2**13 - 1
COOKIE_SECRET_LIFETIME = 120      # server rotates its cookie secret this often
MIN_INITIATION_INTERVAL = 0.05    # per-peer flood guard: at most 20 accepted initiations/s

_HDR_INIT = struct.Struct("<B3xI")
_HDR_RESP = struct.Struct("<B3xII")
_HDR_COOKIE = struct.Struct("<B3xI")
_HDR_DATA = struct.Struct("<B3xI")


class HandshakeError(Exception):
    """Handshake message rejected. `reason` is a short machine-readable code for the security log."""

    def __init__(self, reason: str, detail: str = ""):
        super().__init__(f"{reason}: {detail}" if detail else reason)
        self.reason = reason


# =========================================================================== #
# Primitives
# =========================================================================== #
def HASH(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def HMAC(key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, hashlib.sha256).digest()


def HKDF2(chaining_key: bytes, ikm: bytes) -> tuple[bytes, bytes]:
    """
    Noise-style HKDF producing two 32-byte outputs:
        temp = HMAC(ck, ikm); out1 = HMAC(temp, 0x01); out2 = HMAC(temp, out1 || 0x02)
    (RFC 5869 extract-then-expand with the chaining key as salt.)
    """
    temp = HMAC(chaining_key, ikm)
    out1 = HMAC(temp, b"\x01")
    out2 = HMAC(temp, out1 + b"\x02")
    return out1, out2


def _aead_nonce(n: int) -> bytes:
    # 32 zero bits + 64-bit little-endian counter (the Noise ChaChaPoly convention).
    return b"\x00\x00\x00\x00" + struct.pack("<Q", n)


def AEAD_ENCRYPT(key: bytes, n: int, ad: bytes, plaintext: bytes) -> bytes:
    return ChaCha20Poly1305(key).encrypt(_aead_nonce(n), plaintext, ad)


def AEAD_DECRYPT(key: bytes, n: int, ad: bytes, ciphertext: bytes) -> bytes:
    return ChaCha20Poly1305(key).decrypt(_aead_nonce(n), ciphertext, ad)


def DH(private: X25519PrivateKey, public_bytes: bytes) -> bytes:
    # A low-order public key gives an all-zero "shared secret" that the attacker
    # knows in advance. OpenSSL refuses it (ValueError); check for zeros anyway,
    # in case a backend doesn't.
    try:
        shared = private.exchange(X25519PublicKey.from_public_bytes(public_bytes))
    except ValueError:
        raise HandshakeError("bad_public_key", "invalid or low-order X25519 point") from None
    if shared == bytes(32):
        raise HandshakeError("bad_public_key", "low-order X25519 point")
    return shared


def public_bytes(private: X25519PrivateKey) -> bytes:
    from cryptography.hazmat.primitives import serialization as ser
    return private.public_key().public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw)


def private_bytes(private: X25519PrivateKey) -> bytes:
    from cryptography.hazmat.primitives import serialization as ser
    return private.private_bytes(ser.Encoding.Raw, ser.PrivateFormat.Raw, ser.NoEncryption())


def timestamp_now() -> bytes:
    """12-byte, big-endian, monotonically comparable timestamp: seconds u64 | nanoseconds u32."""
    ns = time.time_ns()
    return struct.pack(">QI", ns // 1_000_000_000, ns % 1_000_000_000)


def new_index() -> int:
    return secrets.randbits(32)


# =========================================================================== #
# Key handling
# =========================================================================== #
def generate_private_key() -> X25519PrivateKey:
    return X25519PrivateKey.generate()


def encode_key(raw: bytes) -> str:
    return base64.b64encode(raw).decode()


def read_text_file(path: str | os.PathLike) -> str:
    """
    Read a small text file (key, public key, peers.json) robustly.

    On Windows, `python handshake.py genkey > client.key` in PowerShell writes
    the output with a byte-order mark: UTF-8 with BOM (PowerShell 7) or UTF-16
    (Windows PowerShell 5.1). Both are decoded here, so the key loads the
    same as one written by any other shell.
    """
    raw = Path(path).read_bytes()
    if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return raw.decode("utf-16")
    return raw.decode("utf-8-sig")       # strips a UTF-8 BOM if present


def decode_key(text: str) -> bytes:
    text = text.strip().lstrip(chr(0xFEFF)).strip()       # stray BOM character
    try:
        raw = bytes.fromhex(text) if len(text) == 64 else base64.b64decode(text, validate=True)
    except ValueError:                    # binascii.Error is a ValueError subclass
        # Never echo the text: it may be (part of) a private key, and this
        # message ends up in logs and the GUI.
        raise ValueError("not a valid key: expected 44 base64 characters (or 64 hex), "
                         f"got {len(text)} characters") from None
    if len(raw) != KEY_LEN:
        raise ValueError(f"key must be {KEY_LEN} bytes, got {len(raw)}")
    return raw


def load_private_key(path: str | os.PathLike) -> X25519PrivateKey:
    return X25519PrivateKey.from_private_bytes(decode_key(read_text_file(path)))


def load_public_key(value: str | os.PathLike) -> bytes:
    """Accept a public key as base64/hex text or as a path to a file containing it."""
    p = Path(str(value))
    text = read_text_file(p) if p.exists() else str(value)
    return decode_key(text)


def fingerprint(pub: bytes) -> str:
    """Short, human-friendly identifier for logs and the dashboard."""
    return encode_key(pub)[:10]


# =========================================================================== #
# Noise symmetric state (MixHash / MixKey / EncryptAndHash)
# =========================================================================== #
class SymmetricState:
    """
    Holds the chaining key `ck` (key material so far), the transcript hash `h`
    (everything sent so far) and the current handshake encryption key `k`.
    """

    def __init__(self, protocol_name: bytes = PROTOCOL_NAME) -> None:
        h = protocol_name if len(protocol_name) <= 32 else HASH(protocol_name)
        self.h = h.ljust(32, b"\0")
        self.ck = self.h
        self.k: bytes | None = None
        self.n = 0
        self.mix_hash(PROLOGUE)

    def mix_hash(self, data: bytes) -> None:
        self.h = HASH(self.h + data)

    def mix_key(self, ikm: bytes) -> None:
        self.ck, self.k = HKDF2(self.ck, ikm)
        self.n = 0

    def encrypt_and_hash(self, plaintext: bytes) -> bytes:
        ct = AEAD_ENCRYPT(self.k, self.n, self.h, plaintext)
        self.n += 1
        self.mix_hash(ct)
        return ct

    def decrypt_and_hash(self, ciphertext: bytes) -> bytes:
        try:
            pt = AEAD_DECRYPT(self.k, self.n, self.h, ciphertext)
        except InvalidTag:
            raise HandshakeError("decrypt_failed") from None
        self.n += 1
        self.mix_hash(ciphertext)
        return pt

    def split(self) -> tuple[bytes, bytes]:
        """Derive the two transport keys (initiator->responder, responder->initiator)."""
        return HKDF2(self.ck, b"")


# =========================================================================== #
# mac1 / mac2 / cookies (DoS protection)
# =========================================================================== #
def mac1_key(server_pub: bytes) -> bytes:
    return HASH(LABEL_MAC1 + server_pub)


def cookie_key(server_pub: bytes) -> bytes:
    return HASH(LABEL_COOKIE + server_pub)


def compute_mac1(server_pub: bytes, msg_without_macs: bytes) -> bytes:
    return HMAC(mac1_key(server_pub), msg_without_macs)[:MAC_LEN]


def compute_mac2(cookie: bytes, msg_without_mac2: bytes) -> bytes:
    return HMAC(cookie, msg_without_mac2)[:MAC_LEN]


def _seal_macs(body: bytes, server_pub: bytes, cookie: bytes | None) -> bytes:
    mac1 = compute_mac1(server_pub, body)
    mac2 = compute_mac2(cookie, body + mac1) if cookie else bytes(MAC_LEN)
    return body + mac1 + mac2


def verify_mac1(server_pub: bytes, msg: bytes) -> bool:
    body, mac1 = msg[:-2 * MAC_LEN], msg[-2 * MAC_LEN:-MAC_LEN]
    return hmac.compare_digest(mac1, compute_mac1(server_pub, body))


class CookieChecker:
    """
    Server side of the cookie mechanism. The cookie for a source is
    HMAC(secret, ip || port), and the secret is regenerated every 2 minutes,
    so cookies expire automatically and the server stores no per-source state.
    """

    def __init__(self, server_pub: bytes):
        self.server_pub = server_pub
        self._secret = secrets.token_bytes(32)
        self._born = time.monotonic()
        self._lock = threading.Lock()

    def _current_secret(self) -> bytes:
        with self._lock:
            if time.monotonic() - self._born > COOKIE_SECRET_LIFETIME:
                self._secret = secrets.token_bytes(32)
                self._born = time.monotonic()
            return self._secret

    def cookie_for(self, addr: tuple[str, int]) -> bytes:
        ip, port = addr
        return HMAC(self._current_secret(), ip.encode() + b":" + str(port).encode())[:MAC_LEN]

    def verify_mac2(self, msg: bytes, addr: tuple[str, int]) -> bool:
        body_mac1, mac2 = msg[:-MAC_LEN], msg[-MAC_LEN:]
        return hmac.compare_digest(mac2, compute_mac2(self.cookie_for(addr), body_mac1))

    def make_reply(self, msg: bytes, addr: tuple[str, int]) -> bytes:
        """
        Encrypt the cookie for `addr` to the sender. The AEAD's associated data is
        the triggering message's mac1, so a reply can't be replayed to make a
        client adopt a cookie for a different message.
        """
        sender_index = struct.unpack_from("<I", msg, 4)[0]
        mac1 = msg[-2 * MAC_LEN:-MAC_LEN]
        nonce = secrets.token_bytes(12)
        enc = ChaCha20Poly1305(cookie_key(self.server_pub)).encrypt(nonce, self.cookie_for(addr), mac1)
        return _HDR_COOKIE.pack(MSG_COOKIE_REPLY, sender_index) + nonce + enc


def open_cookie_reply(server_pub: bytes, reply: bytes, last_mac1: bytes) -> tuple[int, bytes]:
    """Client side: decrypt a cookie reply. Returns (receiver_index, cookie)."""
    if len(reply) != COOKIE_REPLY_LEN or reply[0] != MSG_COOKIE_REPLY:
        raise HandshakeError("malformed_cookie_reply")
    receiver_index = _HDR_COOKIE.unpack_from(reply)[1]
    nonce, enc = reply[8:20], reply[20:]
    try:
        cookie = ChaCha20Poly1305(cookie_key(server_pub)).decrypt(nonce, enc, last_mac1)
    except InvalidTag:
        raise HandshakeError("bad_cookie_reply") from None
    return receiver_index, cookie


# =========================================================================== #
# Handshake: initiator (client)
# =========================================================================== #
@dataclass
class InitiatorState:
    sym: SymmetricState
    ephemeral: X25519PrivateKey
    sender_index: int
    mac1: bytes                    # remembered to validate a cookie reply
    created: float = field(default_factory=time.monotonic)


def create_initiation(static: X25519PrivateKey, server_pub: bytes,
                      cookie: bytes | None = None,
                      sender_index: int | None = None,
                      timestamp: bytes | None = None) -> tuple[bytes, InitiatorState]:
    """Build handshake message 1 (148 bytes)."""
    sym = SymmetricState()
    sym.mix_hash(server_pub)                          # pre-message: responder's static key

    eph = X25519PrivateKey.generate()
    eph_pub = public_bytes(eph)
    sym.mix_hash(eph_pub)                             # token e
    sym.mix_key(DH(eph, server_pub))                  # token es
    enc_static = sym.encrypt_and_hash(public_bytes(static))     # token s
    sym.mix_key(DH(static, server_pub))               # token ss
    enc_ts = sym.encrypt_and_hash(timestamp or timestamp_now())  # payload

    idx = new_index() if sender_index is None else sender_index
    body = _HDR_INIT.pack(MSG_INITIATION, idx) + eph_pub + enc_static + enc_ts
    msg = _seal_macs(body, server_pub, cookie)
    return msg, InitiatorState(sym, eph, idx, msg[-2 * MAC_LEN:-MAC_LEN])


def consume_response(state: InitiatorState, static: X25519PrivateKey,
                     msg: bytes) -> tuple[int, bytes, bytes]:
    """
    Process handshake message 2. Returns (server_index, send_key, recv_key).
    Raises HandshakeError if the message isn't from the real server for THIS initiation.
    """
    if len(msg) != RESPONSE_LEN or msg[0] != MSG_RESPONSE:
        raise HandshakeError("malformed_response")
    _, sender_index, receiver_index = _HDR_RESP.unpack_from(msg)
    if receiver_index != state.sender_index:
        raise HandshakeError("unknown_index")
    eph_r = msg[12:44]
    enc_empty = msg[44:60]

    sym = state.sym
    sym.mix_hash(eph_r)                               # token e
    sym.mix_key(DH(state.ephemeral, eph_r))           # token ee
    sym.mix_key(DH(static, eph_r))                    # token se
    sym.decrypt_and_hash(enc_empty)                   # proves the server derived the same keys
    send_key, recv_key = sym.split()
    return sender_index, send_key, recv_key


# =========================================================================== #
# Handshake: responder (server)
# =========================================================================== #
@dataclass
class ResponderResult:
    peer_public: bytes
    peer_index: int
    timestamp: bytes
    sym: SymmetricState
    peer_ephemeral: bytes


def consume_initiation(static: X25519PrivateKey, msg: bytes) -> ResponderResult:
    """
    Process handshake message 1 and recover the client's (authenticated) static
    public key. The CALLER must then:
      * check the key is in the authorised-peer list (access control),
      * check the timestamp is newer than the last one from that peer (replay).
    The mac1/mac2 checks are also the caller's job (done before this, as they are cheap).
    """
    if len(msg) != INITIATION_LEN or msg[0] != MSG_INITIATION:
        raise HandshakeError("malformed_initiation")
    sender_index = _HDR_INIT.unpack_from(msg)[1]
    eph_i = msg[8:40]
    enc_static = msg[40:88]
    enc_ts = msg[88:116]

    sym = SymmetricState()
    sym.mix_hash(public_bytes(static))
    sym.mix_hash(eph_i)                               # e
    sym.mix_key(DH(static, eph_i))                    # es
    peer_static = sym.decrypt_and_hash(enc_static)    # s
    sym.mix_key(DH(static, peer_static))              # ss
    ts = sym.decrypt_and_hash(enc_ts)                 # payload
    return ResponderResult(peer_static, sender_index, ts, sym, eph_i)


def create_response(result: ResponderResult, server_pub: bytes,
                    cookie: bytes | None = None,
                    sender_index: int | None = None) -> tuple[bytes, int, bytes, bytes]:
    """
    Build handshake message 2. Returns (msg, our_index, send_key, recv_key).
    For the server, send = server->client and recv = client->server.
    """
    sym = result.sym
    eph = X25519PrivateKey.generate()
    eph_pub = public_bytes(eph)
    sym.mix_hash(eph_pub)                             # e
    sym.mix_key(DH(eph, result.peer_ephemeral))       # ee
    sym.mix_key(DH(eph, result.peer_public))          # se
    enc_empty = sym.encrypt_and_hash(b"")
    k_i2r, k_r2i = sym.split()

    idx = new_index() if sender_index is None else sender_index
    body = _HDR_RESP.pack(MSG_RESPONSE, idx, result.peer_index) + eph_pub + enc_empty
    # Response macs are keyed with the *initiator's* public key (the receiver).
    msg = _seal_macs(body, result.peer_public, cookie)
    return msg, idx, k_r2i, k_i2r


# =========================================================================== #
# Device self-enrollment (types 5 / 6)
# =========================================================================== #
def _put_str(field_name: str, value: str, limit: int) -> bytes:
    raw = value.encode("utf-8")
    if not raw or len(raw) > limit:
        raise ValueError(f"{field_name} must be 1..{limit} bytes of UTF-8, got {len(raw)}")
    return bytes([len(raw)]) + raw


def _get_str(buf: bytes, off: int, limit: int) -> tuple[str, int]:
    n = buf[off]
    if not 1 <= n <= limit or off + 1 + n > len(buf):
        raise HandshakeError("malformed_enroll", "bad field length")
    try:
        return buf[off + 1:off + 1 + n].decode("utf-8"), off + 1 + n
    except UnicodeDecodeError:
        raise HandshakeError("malformed_enroll", "field is not UTF-8") from None


def timestamp_seconds(ts: bytes) -> float:
    """The wall-clock time (Unix seconds) inside a timestamp_now() value."""
    sec, nsec = struct.unpack(">QI", ts)
    return sec + nsec / 1e9


@dataclass
class EnrollPending:
    """Device side: what is needed to read the server's answer."""
    sym: SymmetricState
    sender_index: int
    mac1: bytes                    # for a cookie reply, as with initiations
    created: float = field(default_factory=time.monotonic)


@dataclass
class EnrollRequest:
    """Server side: an authenticated, decrypted enrollment request."""
    device_public: bytes           # proven by the ss token
    username: str
    password: str
    device_name: str
    timestamp: bytes
    sender_index: int
    mac1: bytes                    # unique per request: used to spot replays
    sym: SymmetricState


@dataclass
class EnrollResult:
    status: int
    tunnel_ip: str | None          # "10.8.0.3/24" when status == ENROLL_OK
    message: str

    @property
    def ok(self) -> bool:
        return self.status == ENROLL_OK


def create_enroll_request(device_static: X25519PrivateKey, server_pub: bytes,
                          username: str, password: str, device_name: str,
                          cookie: bytes | None = None,
                          sender_index: int | None = None,
                          timestamp: bytes | None = None) -> tuple[bytes, EnrollPending]:
    """Build an ENROLL REQUEST (392 bytes). Raises ValueError for bad field lengths."""
    payload = ((timestamp or timestamp_now())
               + _put_str("username", username, MAX_USERNAME)
               + _put_str("password", password, MAX_PASSWORD)
               + _put_str("device name", device_name, MAX_DEVICE_NAME))
    payload = payload.ljust(ENROLL_PAYLOAD_LEN, b"\0")

    sym = SymmetricState(ENROLL_PROTOCOL_NAME)
    sym.mix_hash(server_pub)                          # pre-message: server's static key
    eph = X25519PrivateKey.generate()
    eph_pub = public_bytes(eph)
    sym.mix_hash(eph_pub)                             # e
    sym.mix_key(DH(eph, server_pub))                  # es: only the server can read on
    enc_static = sym.encrypt_and_hash(public_bytes(device_static))   # s
    sym.mix_key(DH(device_static, server_pub))        # ss: proof of the device's key
    enc_payload = sym.encrypt_and_hash(payload)

    idx = new_index() if sender_index is None else sender_index
    body = _HDR_INIT.pack(MSG_ENROLL_REQUEST, idx) + eph_pub + enc_static + enc_payload
    msg = _seal_macs(body, server_pub, cookie)
    return msg, EnrollPending(sym, idx, msg[-2 * MAC_LEN:-MAC_LEN])


def consume_enroll_request(server_static: X25519PrivateKey, msg: bytes) -> EnrollRequest:
    """
    Decrypt and authenticate an ENROLL REQUEST. The CALLER (peers.py via the
    server) must still check freshness, the password, lockouts and limits.
    mac1/mac2 are checked by the caller first, as for initiations.
    """
    if len(msg) != ENROLL_REQUEST_LEN or msg[0] != MSG_ENROLL_REQUEST:
        raise HandshakeError("malformed_enroll")
    sender_index = _HDR_INIT.unpack_from(msg)[1]
    eph = msg[8:40]
    enc_static = msg[40:88]
    enc_payload = msg[88:88 + ENROLL_PAYLOAD_LEN + AEAD_TAG]

    sym = SymmetricState(ENROLL_PROTOCOL_NAME)
    sym.mix_hash(public_bytes(server_static))
    sym.mix_hash(eph)
    sym.mix_key(DH(server_static, eph))               # es
    device_pub = sym.decrypt_and_hash(enc_static)     # s
    sym.mix_key(DH(server_static, device_pub))        # ss
    payload = sym.decrypt_and_hash(enc_payload)

    ts = payload[:TIMESTAMP_LEN]
    off = TIMESTAMP_LEN
    username, off = _get_str(payload, off, MAX_USERNAME)
    password, off = _get_str(payload, off, MAX_PASSWORD)
    device_name, off = _get_str(payload, off, MAX_DEVICE_NAME)
    return EnrollRequest(device_pub, username, password, device_name, ts, sender_index,
                         msg[-2 * MAC_LEN:-MAC_LEN], sym)


def create_enroll_response(req: EnrollRequest, status: int,
                           tunnel_ip: str | None = None, message: str = "") -> bytes:
    """
    Build the ENROLL RESPONSE (152 bytes) for `req`.
    Payload: status u8 | ip 4 | prefix u8 | len u8 | message (UTF-8), zero-padded.
    """
    ip_raw, prefix = bytes(4), 0
    if tunnel_ip:
        iface = ipaddress.IPv4Interface(tunnel_ip)
        ip_raw, prefix = iface.ip.packed, iface.network.prefixlen
    text = (message or ENROLL_STATUS_TEXT.get(status, "")).encode("utf-8")[:ENROLL_REPLY_PAYLOAD_LEN - 7]
    payload = bytes([status]) + ip_raw + bytes([prefix, len(text)]) + text
    enc = req.sym.encrypt_and_hash(payload.ljust(ENROLL_REPLY_PAYLOAD_LEN, b"\0"))
    return _HDR_DATA.pack(MSG_ENROLL_RESPONSE, req.sender_index) + enc


def consume_enroll_response(pending: EnrollPending, msg: bytes) -> EnrollResult:
    """Device side. Raises HandshakeError unless the real server answered THIS request."""
    if len(msg) != ENROLL_RESPONSE_LEN or msg[0] != MSG_ENROLL_RESPONSE:
        raise HandshakeError("malformed_enroll_response")
    if _HDR_DATA.unpack_from(msg)[1] != pending.sender_index:
        raise HandshakeError("unknown_index")
    payload = pending.sym.decrypt_and_hash(msg[DATA_HEADER_LEN:])
    status, ip_raw, prefix, n = payload[0], payload[1:5], payload[5], payload[6]
    text = payload[7:7 + n].decode("utf-8", "replace")
    tunnel_ip = None
    if status == ENROLL_OK:
        tunnel_ip = str(ipaddress.IPv4Interface((ipaddress.IPv4Address(ip_raw), prefix)))
    return EnrollResult(status, tunnel_ip, text or ENROLL_STATUS_TEXT.get(status, f"status {status}"))


# =========================================================================== #
# Transport session (after the handshake)
# =========================================================================== #
@dataclass
class Session:
    """
    One set of transport keys. `local_index` is what the peer puts in DATA
    packets sent to us; `remote_index` is what we put in packets to the peer.
    """
    local_index: int
    remote_index: int
    send_key: bytes
    recv_key: bytes
    is_initiator: bool
    created: float = field(default_factory=time.monotonic)
    send_counter: int = 0
    replay: cu.AntiReplayFilter = field(default_factory=cu.AntiReplayFilter)
    # A responder must not send with a new session until it has received
    # data on it. That proves the initiator really derived the keys.
    confirmed: bool = False
    rx_packets: int = 0
    tx_packets: int = 0

    def __post_init__(self) -> None:
        if self.is_initiator:
            self.confirmed = True
        self._lock = threading.Lock()

    @property
    def age(self) -> float:
        return time.monotonic() - self.created

    @property
    def expired(self) -> bool:
        return self.age > REJECT_AFTER_TIME or self.send_counter >= REJECT_AFTER_MESSAGES

    @property
    def needs_rekey(self) -> bool:
        return self.is_initiator and (self.age > REKEY_AFTER_TIME
                                      or self.send_counter >= REKEY_AFTER_MESSAGES)

    def seal(self, payload: bytes) -> bytes:
        """Encrypt an IP packet (or b"" for a keepalive) into a DATA message."""
        with self._lock:                  # counter must never repeat, even across threads
            counter = self.send_counter
            self.send_counter += 1
            self.tx_packets += 1
        return _HDR_DATA.pack(MSG_DATA, self.remote_index) + cu.encrypt(payload, counter, self.send_key)

    def open(self, msg: bytes) -> bytes | None:
        """
        Decrypt and replay-check a DATA message for this session.
        Returns the payload, or None if it was a replay.
        Raises crypto_utils.DecryptionError / MalformedPacketError on bad input.
        """
        seq, payload = cu.decrypt(msg[DATA_HEADER_LEN:], self.recv_key)
        if self.replay.accept(seq) is not cu.ReplayVerdict.ACCEPT:
            return None
        self.confirmed = True
        self.rx_packets += 1
        return payload


def data_receiver_index(msg: bytes) -> int:
    return _HDR_DATA.unpack_from(msg)[1]


# =========================================================================== #
# CLI + self-tests
# =========================================================================== #
def _cli(argv: list[str]) -> int:
    if not argv or argv[0] in ("-h", "--help"):
        print(__doc__.split("Key management CLI")[1])
        return 0
    cmd = argv[0]
    if cmd == "genkey":
        print(encode_key(private_bytes(generate_private_key())))
        return 0
    if cmd == "pubkey":
        text = sys.stdin.read() if len(argv) < 2 else read_text_file(argv[1])
        print(encode_key(public_bytes(X25519PrivateKey.from_private_bytes(decode_key(text)))))
        return 0
    if cmd == "--selftest":
        return _run_selftests()
    print(f"unknown command {cmd!r}", file=sys.stderr)
    return 2


def _run_selftests() -> int:
    import unittest

    def keypair():
        k = generate_private_key()
        return k, public_bytes(k)

    class TestPrimitives(unittest.TestCase):
        def test_hkdf_matches_rfc5869(self):
            # Noise's HKDF is RFC 5869 extract+expand (salt = chaining key, info = "").
            from cryptography.hazmat.primitives import hashes
            from cryptography.hazmat.primitives.kdf.hkdf import HKDF as RFC_HKDF
            ck, ikm = os.urandom(32), os.urandom(32)
            ref = RFC_HKDF(hashes.SHA256(), 64, salt=ck, info=b"").derive(ikm)
            self.assertEqual(b"".join(HKDF2(ck, ikm)), ref)

        def test_hkdf_rfc5869_published_vector(self):
            # RFC 5869 Appendix A.3 (Test Case 3: SHA-256, zero-length salt and info).
            # HKDF2(ck, ikm) is extract(salt=ck) + expand(info="") with L = 64, so its
            # first 42 bytes must equal the RFC's OKM. An empty HMAC key is
            # equivalent to the RFC's "HashLen zeros" salt.
            ikm = bytes([0x0B]) * 22
            self.assertEqual(HMAC(b"", ikm).hex(),                 # PRK
                             "19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04")
            self.assertEqual(b"".join(HKDF2(b"", ikm))[:42].hex(),  # OKM
                             "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d"
                             "9d201395faa4b61a96c8")

        def test_low_order_point_rejected(self):
            k, _ = keypair()
            with self.assertRaises(HandshakeError):
                DH(k, bytes(32))

        def test_key_encoding_roundtrip(self):
            k, pub = keypair()
            self.assertEqual(decode_key(encode_key(pub)), pub)
            self.assertEqual(decode_key(pub.hex()), pub)

        def test_key_files_with_bom_and_utf16_load(self):
            # What `python handshake.py genkey > client.key` produces in Windows
            # PowerShell: UTF-8 with BOM (PowerShell 7) or UTF-16 LE (PowerShell 5.1).
            import codecs
            import tempfile
            k, pub = keypair()
            priv_text = encode_key(private_bytes(k)) + "\r\n"
            encoders = {
                "ascii": lambda t: t.encode("ascii"),
                "utf-8 + BOM": lambda t: t.encode("utf-8-sig"),
                "utf-16 LE + BOM": lambda t: t.encode("utf-16"),          # native order + BOM
                "utf-16 BE + BOM": lambda t: codecs.BOM_UTF16_BE + t.encode("utf-16-be"),
            }
            with tempfile.TemporaryDirectory() as d:
                for i, (name, enc) in enumerate(encoders.items()):
                    f = Path(d) / f"client{i}.key"
                    f.write_bytes(enc(priv_text))
                    self.assertEqual(public_bytes(load_private_key(f)), pub, name)
                    pf = Path(d) / f"server{i}.pub"
                    pf.write_bytes(enc(encode_key(pub) + "\n"))
                    self.assertEqual(load_public_key(pf), pub, name)

        def test_bad_key_gives_clear_error(self):
            for bad in ("not a key", "Zm9v", "é" * 44):
                with self.assertRaises(ValueError) as cm:
                    decode_key(bad)
                self.assertIn("key", str(cm.exception))

        def test_message_sizes(self):
            self.assertEqual((INITIATION_LEN, RESPONSE_LEN, COOKIE_REPLY_LEN), (148, 92, 52))

    class TestHandshake(unittest.TestCase):
        def setUp(self):
            self.cs, self.cpub = keypair()      # client static
            self.ss, self.spub = keypair()      # server static

        def full(self):
            init, ist = create_initiation(self.cs, self.spub)
            self.assertTrue(verify_mac1(self.spub, init))
            res = consume_initiation(self.ss, init)
            resp, sidx, s_send, s_recv = create_response(res, self.spub)
            self.assertTrue(verify_mac1(self.cpub, resp))
            cidx_remote, c_send, c_recv = consume_response(ist, self.cs, resp)
            return init, res, (ist.sender_index, cidx_remote, c_send, c_recv), (sidx, s_send, s_recv)

        def test_both_sides_derive_same_keys(self):
            _, res, (cidx, remote, c_send, c_recv), (sidx, s_send, s_recv) = self.full()
            self.assertEqual(res.peer_public, self.cpub)            # server learned client identity
            self.assertEqual(remote, sidx)
            self.assertEqual(c_send, s_recv)
            self.assertEqual(c_recv, s_send)
            self.assertNotEqual(c_send, c_recv)

        def test_forward_secrecy_fresh_keys_each_time(self):
            k1 = self.full()[2][2]
            k2 = self.full()[2][2]
            self.assertNotEqual(k1, k2)                             # same identities, new keys

        def test_identity_hidden_on_wire(self):
            init, _ = create_initiation(self.cs, self.spub)
            self.assertNotIn(self.cpub, init)

        def test_wrong_server_key_fails(self):
            _, other_pub = keypair()
            init, _ = create_initiation(self.cs, other_pub)          # client targets a different server
            self.assertFalse(verify_mac1(self.spub, init))
            with self.assertRaises(HandshakeError) as cm:
                consume_initiation(self.ss, init)
            self.assertEqual(cm.exception.reason, "decrypt_failed")

        def test_every_initiation_byte_is_protected(self):
            init, _ = create_initiation(self.cs, self.spub)
            for pos in range(8, 116):                                # ephemeral, static, timestamp
                bad = bytearray(init)
                bad[pos] ^= 0x01
                with self.assertRaises(HandshakeError, msg=f"byte {pos}"):
                    consume_initiation(self.ss, bytes(bad))

        def test_response_from_impostor_rejected(self):
            init, ist = create_initiation(self.cs, self.spub)
            impostor, imp_pub = keypair()
            res = consume_initiation(self.ss, init)
            # An attacker without the server's private key can't build a
            # response; simulate one keyed with the wrong static key.
            res_fake = ResponderResult(res.peer_public, res.peer_index, res.timestamp,
                                       SymmetricState(), res.peer_ephemeral)
            res_fake.sym.mix_hash(imp_pub)
            res_fake.sym.mix_key(os.urandom(32))
            resp, *_ = create_response(res_fake, imp_pub)
            with self.assertRaises(HandshakeError):
                consume_response(ist, self.cs, resp)

        def test_tampered_response_rejected(self):
            init, ist = create_initiation(self.cs, self.spub)
            resp, *_ = create_response(consume_initiation(self.ss, init), self.spub)
            bad = bytearray(resp)
            bad[20] ^= 0x80                                          # inside server ephemeral
            with self.assertRaises(HandshakeError):
                consume_response(ist, self.cs, bytes(bad))

        def test_response_for_other_initiation_rejected(self):
            init1, ist1 = create_initiation(self.cs, self.spub)
            init2, ist2 = create_initiation(self.cs, self.spub)
            resp2, *_ = create_response(consume_initiation(self.ss, init2), self.spub)
            with self.assertRaises(HandshakeError):
                consume_response(ist1, self.cs, resp2)

        def test_timestamp_monotonic(self):
            a = timestamp_now()
            time.sleep(0.001)
            self.assertGreater(timestamp_now(), a)                   # byte comparison works

    class TestCookies(unittest.TestCase):
        def test_cookie_roundtrip_and_mac2(self):
            cs, _ = keypair()
            ss, spub = keypair()
            cc = CookieChecker(spub)
            addr = ("192.168.137.1", 50000)
            init, ist = create_initiation(cs, spub)
            self.assertFalse(cc.verify_mac2(init, addr))             # no cookie yet
            reply = cc.make_reply(init, addr)
            self.assertEqual(len(reply), COOKIE_REPLY_LEN)
            idx, cookie = open_cookie_reply(spub, reply, ist.mac1)
            self.assertEqual(idx, ist.sender_index)
            init2, _ = create_initiation(cs, spub, cookie=cookie)
            self.assertTrue(cc.verify_mac2(init2, addr))
            self.assertFalse(cc.verify_mac2(init2, ("10.0.0.9", 50000)))   # bound to source address

        def test_cookie_reply_bound_to_mac1(self):
            cs, _ = keypair()
            ss, spub = keypair()
            cc = CookieChecker(spub)
            init, ist = create_initiation(cs, spub)
            reply = cc.make_reply(init, ("1.2.3.4", 1))
            with self.assertRaises(HandshakeError):
                open_cookie_reply(spub, reply, bytes(16))

    class TestSession(unittest.TestCase):
        def test_data_roundtrip_replay_and_confirmation(self):
            k1, k2 = os.urandom(32), os.urandom(32)
            client = Session(local_index=1, remote_index=2, send_key=k1, recv_key=k2, is_initiator=True)
            server = Session(local_index=2, remote_index=1, send_key=k2, recv_key=k1, is_initiator=False)
            self.assertFalse(server.confirmed)
            msg = client.seal(b"\x45" + bytes(19))
            self.assertEqual(data_receiver_index(msg), 2)
            self.assertEqual(server.open(msg), b"\x45" + bytes(19))
            self.assertTrue(server.confirmed)
            self.assertIsNone(server.open(msg))                       # replay
            self.assertEqual(client.open(server.seal(b"")), b"")      # keepalive
            bad = bytearray(msg)
            bad[-1] ^= 1
            with self.assertRaises(cu.DecryptionError):
                server.open(bytes(bad))

        def test_rekey_and_expiry_timers(self):
            s = Session(1, 2, bytes(32), bytes(32), is_initiator=True)
            self.assertFalse(s.needs_rekey)
            s.created -= REKEY_AFTER_TIME + 1
            self.assertTrue(s.needs_rekey)
            self.assertFalse(s.expired)
            s.created -= REJECT_AFTER_TIME
            self.assertTrue(s.expired)

    class TestEnroll(unittest.TestCase):
        def setUp(self):
            self.ds, self.dpub = keypair()      # device static
            self.ss, self.spub = keypair()      # server static

        def roundtrip(self, status=ENROLL_OK, ip="10.8.0.7/24", **kw):
            msg, pending = create_enroll_request(self.ds, self.spub, "alok", "s3cret pw", "Pixel 8", **kw)
            self.assertEqual(len(msg), ENROLL_REQUEST_LEN)
            self.assertTrue(verify_mac1(self.spub, msg))
            req = consume_enroll_request(self.ss, msg)
            reply = create_enroll_response(req, status, ip if status == ENROLL_OK else None)
            self.assertEqual(len(reply), ENROLL_RESPONSE_LEN)
            return msg, req, consume_enroll_response(pending, reply)

        def test_roundtrip(self):
            _, req, res = self.roundtrip()
            self.assertEqual((req.username, req.password, req.device_name), ("alok", "s3cret pw", "Pixel 8"))
            self.assertEqual(req.device_public, self.dpub)
            self.assertLess(abs(timestamp_seconds(req.timestamp) - time.time()), 5)
            self.assertTrue(res.ok)
            self.assertEqual(res.tunnel_ip, "10.8.0.7/24")

        def test_refusal_carries_reason(self):
            _, _, res = self.roundtrip(status=ENROLL_BAD_CREDENTIALS)
            self.assertFalse(res.ok)
            self.assertIsNone(res.tunnel_ip)
            self.assertIn("password", res.message)

        def test_nothing_readable_on_wire_and_fixed_size(self):
            short, _ = create_enroll_request(self.ds, self.spub, "a", "b", "c")
            msg, _ = create_enroll_request(self.ds, self.spub, "alok", "s3cret pw", "Pixel 8")
            self.assertEqual(len(short), len(msg))                  # lengths leak nothing
            for secret in (b"alok", b"s3cret", b"Pixel", self.dpub):
                self.assertNotIn(secret, msg)

        def test_only_the_real_server_can_read_it(self):
            msg, _ = create_enroll_request(self.ds, self.spub, "alok", "pw", "dev")
            other, _ = keypair()
            with self.assertRaises(HandshakeError):
                consume_enroll_request(other, msg)

        def test_every_request_byte_is_protected(self):
            msg, _ = create_enroll_request(self.ds, self.spub, "alok", "pw", "dev")
            for pos in range(8, ENROLL_REQUEST_LEN - 2 * MAC_LEN, 7):
                bad = bytearray(msg)
                bad[pos] ^= 0x01
                with self.assertRaises(HandshakeError, msg=f"byte {pos}"):
                    consume_enroll_request(self.ss, bytes(bad))

        def test_not_interchangeable_with_initiation(self):
            init, _ = create_initiation(self.ds, self.spub)
            with self.assertRaises(HandshakeError):
                consume_enroll_request(self.ss, init)
            msg, _ = create_enroll_request(self.ds, self.spub, "alok", "pw", "dev")
            with self.assertRaises(HandshakeError):
                consume_initiation(self.ss, msg)

        def test_response_bound_to_its_request(self):
            m1, p1 = create_enroll_request(self.ds, self.spub, "alok", "pw", "dev")
            m2, p2 = create_enroll_request(self.ds, self.spub, "alok", "pw", "dev", sender_index=p1.sender_index)
            reply2 = create_enroll_response(consume_enroll_request(self.ss, m2), ENROLL_OK, "10.8.0.9/24")
            with self.assertRaises(HandshakeError):
                consume_enroll_response(p1, reply2)                 # same index, other transcript
            forged = bytearray(reply2)
            forged[30] ^= 1
            with self.assertRaises(HandshakeError):
                consume_enroll_response(p2, bytes(forged))

        def test_field_limits(self):
            with self.assertRaises(ValueError):
                create_enroll_request(self.ds, self.spub, "", "pw", "dev")
            with self.assertRaises(ValueError):
                create_enroll_request(self.ds, self.spub, "u", "p" * (MAX_PASSWORD + 1), "dev")
            _, req, _ = self.roundtrip()
            self.assertEqual(req.username, "alok")

        def test_cookie_works_for_enroll(self):
            cc = CookieChecker(self.spub)
            addr = ("192.168.1.20", 40000)
            msg, pending = create_enroll_request(self.ds, self.spub, "alok", "pw", "dev")
            _, cookie = open_cookie_reply(self.spub, cc.make_reply(msg, addr), pending.mac1)
            msg2, _ = create_enroll_request(self.ds, self.spub, "alok", "pw", "dev", cookie=cookie)
            self.assertTrue(cc.verify_mac2(msg2, addr))

        def test_sizes(self):
            self.assertEqual((ENROLL_REQUEST_LEN, ENROLL_RESPONSE_LEN), (392, 152))

    suite = unittest.TestSuite()
    for case in (TestPrimitives, TestHandshake, TestCookies, TestSession, TestEnroll):
        suite.addTests(unittest.defaultTestLoader.loadTestsFromTestCase(case))
    return 0 if unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful() else 1


if __name__ == "__main__":
    sys.exit(_cli(sys.argv[1:]))
