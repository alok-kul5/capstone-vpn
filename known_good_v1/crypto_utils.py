"""
crypto_utils.py - Cryptographic core of the custom Layer-3 VPN.

Provides:
  * ChaCha20-Poly1305 AEAD encryption / decryption of tunnelled IP packets.
  * The on-the-wire packet layout (pack_packet / unpack_packet).
  * AntiReplayFilter: a 64-packet bitmask sliding window (RFC 4303 / RFC 6479 style).
  * Pre-shared key generation and loading helpers.

Wire format of one UDP datagram payload
---------------------------------------

    0                   8                              20                 N-16          N
    +-------------------+-------------------------------+--------------------+-----------+
    | Sequence Number   | Nonce (12 B)                  | Ciphertext         | Poly1305  |
    | uint64, big-endian| 4 B random || 8 B seq (BE)    | (same len as IP pkt)| Tag (16 B)|
    +-------------------+-------------------------------+--------------------+-----------+
    |<------- header (20 bytes, struct "!Q12s") ------->|<----- AEAD output ---------->|

Security design notes
---------------------
  * The 8-byte sequence number is sent in clear but is fed to the AEAD as
    Associated Data (AAD). Any modification of it makes tag verification fail.
  * The nonce embeds the sequence number, so as long as a sender never reuses a
    sequence number under one key, nonces never repeat. The 4 random leading
    bytes additionally protect against accidental reuse when a process restarts
    with its counter at 0, or when both tunnel directions share one key.
  * The anti-replay window must only be advanced AFTER a packet authenticates
    (see `AntiReplayFilter` docstring), otherwise an attacker could forge
    headers with huge sequence numbers and push the window forward, causing
    legitimate traffic to be dropped.

Run `python crypto_utils.py` to execute the built-in unit tests.
"""

from __future__ import annotations

import base64
import binascii
import enum
import functools
import os
import secrets
import struct
import threading
import time
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

# --------------------------------------------------------------------------- #
# Protocol constants
# --------------------------------------------------------------------------- #
KEY_SIZE = 32                    # ChaCha20 key length (256 bits)
SEQ_SIZE = 8                     # uint64 sequence number
NONCE_SIZE = 12                  # ChaCha20-Poly1305 IETF nonce (96 bits)
NONCE_RANDOM_SIZE = NONCE_SIZE - SEQ_SIZE   # 4 random bytes prefixing the seq
TAG_SIZE = 16                    # Poly1305 authentication tag

HEADER = struct.Struct("!Q12s")  # network byte order: uint64 seq + 12-byte nonce
HEADER_SIZE = HEADER.size        # 20 bytes
MIN_PACKET_SIZE = HEADER_SIZE + TAG_SIZE    # header + tag with an empty payload

MAX_SEQ = 2**64 - 1              # sender must re-key before reaching this
REPLAY_WINDOW_SIZE = 64          # number of sequence numbers tracked by the bitmask

_SEQ_STRUCT = struct.Struct("!Q")


# --------------------------------------------------------------------------- #
# Exceptions
# --------------------------------------------------------------------------- #
class CryptoError(Exception):
    """Base class for all errors raised by this module."""


class MalformedPacketError(CryptoError):
    """Datagram is too short or structurally inconsistent."""


class DecryptionError(CryptoError):
    """Authentication tag check failed (wrong key, tampering, or corruption)."""


# --------------------------------------------------------------------------- #
# Key management helpers
# --------------------------------------------------------------------------- #
def generate_key() -> bytes:
    """Return a fresh, cryptographically random 32-byte pre-shared key."""
    return secrets.token_bytes(KEY_SIZE)


def _decode_key_text(text: str) -> bytes:
    """Decode a key given as 64 hex characters or standard base64."""
    text = text.strip()
    try:
        # Only treat it as hex if the length fits; a base64 key can consist
        # purely of hex-looking characters by chance.
        if len(text) != KEY_SIZE * 2:
            raise ValueError
        key = bytes.fromhex(text)
    except ValueError:
        try:
            key = base64.b64decode(text, validate=True)
        except binascii.Error as exc:
            raise CryptoError("Key is neither valid hex nor base64") from exc
    if len(key) != KEY_SIZE:
        raise CryptoError(f"Key must be {KEY_SIZE} bytes, got {len(key)}")
    return key


def parse_key(text: str) -> bytes:
    """Decode a 32-byte key given as text (64 hex characters or base64)."""
    return _decode_key_text(text)


def load_key(path: str | os.PathLike | None = None, env_var: str = "VPN_PSK") -> bytes:
    """
    Load the pre-shared key.

    Lookup order:
      1. The environment variable `env_var` (hex or base64 text).
      2. The file at `path` (hex or base64 text, or exactly 32 raw bytes).

    Raises CryptoError if no valid key is found.
    """
    env_value = os.environ.get(env_var)
    if env_value:
        return _decode_key_text(env_value)

    if path is not None:
        raw = Path(path).read_bytes()
        if len(raw) == KEY_SIZE:
            return raw                                  # raw binary key file
        return _decode_key_text(raw.decode("ascii", errors="strict"))

    raise CryptoError(f"No key found: set ${env_var} or pass a key file path")


_KDF_LABEL_C2S = b"capstone-vpn v1 client->server"
_KDF_LABEL_S2C = b"capstone-vpn v1 server->client"


def derive_direction_keys(psk: bytes) -> tuple[bytes, bytes]:
    """
    Derive independent per-direction keys from the pre-shared key (HKDF-SHA256).

    Returns (client_to_server_key, server_to_client_key).

    Why: both peers number their packets with similar counters (see
    initial_seq), so if both directions encrypted under the PSK directly, a
    client packet and a server packet could end up with the same nonce under
    the same key. Nonce reuse in ChaCha20-Poly1305 leaks plaintext XORs and
    enables forgeries. Separate keys per direction make that impossible.
    """
    _validate_key(psk)

    def _derive(label: bytes) -> bytes:
        # HKDF objects are single-use, so build one per derivation.
        return HKDF(algorithm=hashes.SHA256(), length=KEY_SIZE,
                    salt=None, info=label).derive(bytes(psk))

    return _derive(_KDF_LABEL_C2S), _derive(_KDF_LABEL_S2C)


def initial_seq() -> int:
    """
    Starting sequence number for a sender: current time in microseconds.

    Without a handshake, a peer that restarts would otherwise begin again at 0,
    and the receiver's replay window (which remembers the old, higher numbers)
    would reject everything it sends as TOO_OLD. Starting from the clock keeps
    sequence numbers increasing across restarts, provided the sender stays below
    one million packets per second. That is far above what a Raspberry Pi tunnel
    carries. uint64 microseconds will not overflow for roughly 584,000 years.
    """
    return time.time_ns() // 1000


def _validate_key(key: bytes) -> None:
    if not isinstance(key, (bytes, bytearray)) or len(key) != KEY_SIZE:
        raise CryptoError(f"Key must be {KEY_SIZE} bytes")


@functools.lru_cache(maxsize=8)
def _aead_for(key: bytes) -> ChaCha20Poly1305:
    """
    Cache the AEAD object per key. Constructing it on every packet is wasted
    work on a Raspberry Pi's data path; keys are hashable bytes, so this is safe.
    """
    return ChaCha20Poly1305(key)


# --------------------------------------------------------------------------- #
# Wire format packaging
# --------------------------------------------------------------------------- #
def pack_packet(seq_num: int, nonce: bytes, ciphertext: bytes) -> bytes:
    """
    Serialize a tunnel packet.

    `ciphertext` is the AEAD output, i.e. encrypted payload with the 16-byte
    Poly1305 tag already appended (this is what ChaCha20Poly1305.encrypt returns).
    """
    if not 0 <= seq_num <= MAX_SEQ:
        raise ValueError("Sequence number out of uint64 range")
    if len(nonce) != NONCE_SIZE:
        raise ValueError(f"Nonce must be {NONCE_SIZE} bytes")
    if len(ciphertext) < TAG_SIZE:
        raise ValueError("Ciphertext must include the 16-byte Poly1305 tag")
    return HEADER.pack(seq_num, nonce) + ciphertext


def unpack_packet(data: bytes) -> tuple[int, bytes, bytes]:
    """
    Parse a received datagram into (seq_num, nonce, ciphertext_with_tag).

    Only structural checks are done here; authenticity is verified in decrypt().
    Raises MalformedPacketError on short input.
    """
    if len(data) < MIN_PACKET_SIZE:
        raise MalformedPacketError(
            f"Packet too short: {len(data)} bytes (minimum {MIN_PACKET_SIZE})"
        )
    seq_num, nonce = HEADER.unpack_from(data, 0)
    return seq_num, nonce, bytes(data[HEADER_SIZE:])


# --------------------------------------------------------------------------- #
# AEAD encryption / decryption
# --------------------------------------------------------------------------- #
def _make_nonce(seq_num: int) -> bytes:
    """Nonce = 4 random bytes || 8-byte big-endian sequence number."""
    return secrets.token_bytes(NONCE_RANDOM_SIZE) + _SEQ_STRUCT.pack(seq_num)


def encrypt(packet_bytes: bytes, seq_num: int, key: bytes) -> bytes:
    """
    Encrypt one cleartext IP packet into a ready-to-send tunnel datagram.

    Args:
        packet_bytes: Raw IP packet read from the TUN device.
        seq_num:      Per-sender monotonically increasing counter. MUST NOT be
                      reused with the same key.
        key:          32-byte pre-shared key.

    Returns:
        bytes laid out as [seq | nonce | ciphertext | tag].
    """
    _validate_key(key)
    if not 0 <= seq_num <= MAX_SEQ:
        raise ValueError("Sequence number out of uint64 range; re-key required")

    nonce = _make_nonce(seq_num)
    aad = _SEQ_STRUCT.pack(seq_num)          # authenticate the clear-text header
    ciphertext = _aead_for(bytes(key)).encrypt(nonce, bytes(packet_bytes), aad)
    return pack_packet(seq_num, nonce, ciphertext)


def decrypt(encrypted_packet: bytes, key: bytes) -> tuple[int, bytes]:
    """
    Authenticate and decrypt one tunnel datagram.

    Returns:
        (seq_num, plaintext_ip_packet)

    Raises:
        MalformedPacketError: datagram too short or header/nonce inconsistent.
        DecryptionError:      tag verification failed.

    NOTE: This does NOT perform replay checking. After a successful decrypt the
    caller must pass seq_num to AntiReplayFilter.accept() before using the data.
    """
    _validate_key(key)
    seq_num, nonce, ciphertext = unpack_packet(encrypted_packet)

    # The nonce must carry the same sequence number as the header. A mismatch
    # can only come from a buggy or malicious sender; reject before doing crypto.
    if nonce[NONCE_RANDOM_SIZE:] != _SEQ_STRUCT.pack(seq_num):
        raise MalformedPacketError("Nonce does not match header sequence number")

    aad = _SEQ_STRUCT.pack(seq_num)
    try:
        plaintext = _aead_for(bytes(key)).decrypt(nonce, ciphertext, aad)
    except InvalidTag as exc:
        raise DecryptionError("Authentication failed") from exc
    return seq_num, plaintext


# --------------------------------------------------------------------------- #
# Anti-replay sliding window
# --------------------------------------------------------------------------- #
class ReplayVerdict(enum.Enum):
    """Outcome of an anti-replay check (useful for telemetry / dashboard counters)."""
    ACCEPT = "accept"
    DUPLICATE = "duplicate"      # already seen inside the window
    TOO_OLD = "too_old"          # fell behind the window's left edge


class AntiReplayFilter:
    """
    64-packet bitmask sliding-window replay filter.

    State:
        highest  - largest sequence number accepted so far (-1 before the first packet)
        bitmap   - bit i is set if sequence number (highest - i) has been accepted

    Window covers [highest - 63, highest]:

        seq:     highest-63  ...  highest-2  highest-1  highest
        bit:          63     ...      2          1         0

    Rules:
        seq >  highest           -> ACCEPT, slide window right by (seq - highest)
        highest - seq >= 64      -> TOO_OLD (behind left edge)
        bit (highest - seq) set  -> DUPLICATE
        otherwise                -> ACCEPT, set bit (late but legitimate reordering)

    Usage (per peer / per session):
        seq, data = decrypt(datagram, key)       # authenticate FIRST
        if replay_filter.accept(seq) is ReplayVerdict.ACCEPT:
            tun.write(data)

    `check()` is side-effect free and can be used as a cheap pre-filter before
    decryption; `accept()` re-checks and commits atomically. The class is
    thread-safe so receive and stats threads can share one instance.
    """

    _MASK = (1 << REPLAY_WINDOW_SIZE) - 1

    def __init__(self, window_size: int = REPLAY_WINDOW_SIZE) -> None:
        if window_size != REPLAY_WINDOW_SIZE:
            # The bitmask width is fixed at 64 to match the protocol spec.
            raise ValueError("Only a 64-packet window is supported")
        self.window_size = window_size
        self.highest = -1
        self.bitmap = 0
        self._lock = threading.Lock()
        # Counters for telemetry.
        self.accepted = 0
        self.duplicates = 0
        self.too_old = 0

    def _evaluate(self, seq_num: int) -> ReplayVerdict:
        """Pure check against current state (caller holds the lock)."""
        if seq_num > self.highest:
            return ReplayVerdict.ACCEPT
        offset = self.highest - seq_num
        if offset >= self.window_size:
            return ReplayVerdict.TOO_OLD
        if self.bitmap & (1 << offset):
            return ReplayVerdict.DUPLICATE
        return ReplayVerdict.ACCEPT

    def check(self, seq_num: int) -> ReplayVerdict:
        """Return the verdict for `seq_num` WITHOUT modifying the window."""
        if not 0 <= seq_num <= MAX_SEQ:
            return ReplayVerdict.TOO_OLD
        with self._lock:
            return self._evaluate(seq_num)

    def accept(self, seq_num: int) -> ReplayVerdict:
        """
        Check `seq_num` and, if acceptable, record it in the window.
        Call only for packets that have already passed AEAD authentication.
        """
        if not 0 <= seq_num <= MAX_SEQ:
            with self._lock:
                self.too_old += 1
            return ReplayVerdict.TOO_OLD

        with self._lock:
            verdict = self._evaluate(seq_num)

            if verdict is ReplayVerdict.ACCEPT:
                if seq_num > self.highest:
                    shift = seq_num - self.highest
                    # A jump of >= 64 clears the whole history.
                    self.bitmap = ((self.bitmap << shift) | 1) & self._MASK \
                        if shift < self.window_size else 1
                    self.highest = seq_num
                else:
                    self.bitmap |= 1 << (self.highest - seq_num)
                self.accepted += 1
            elif verdict is ReplayVerdict.DUPLICATE:
                self.duplicates += 1
            else:
                self.too_old += 1
            return verdict

    def reset(self) -> None:
        """Clear all state (call on re-key / new session)."""
        with self._lock:
            self.highest = -1
            self.bitmap = 0

    def stats(self) -> dict[str, int]:
        """Snapshot of counters for the telemetry pipeline / dashboard."""
        with self._lock:
            return {
                "highest_seq": self.highest,
                "accepted": self.accepted,
                "replay_duplicates": self.duplicates,
                "replay_too_old": self.too_old,
            }

    def __repr__(self) -> str:
        return f"AntiReplayFilter(highest={self.highest}, bitmap=0x{self.bitmap:016x})"


# --------------------------------------------------------------------------- #
# Unit tests:  python crypto_utils.py
# --------------------------------------------------------------------------- #
if __name__ == "__main__":
    import unittest

    class TestWireFormat(unittest.TestCase):
        def test_header_size(self):
            self.assertEqual(HEADER_SIZE, 20)
            self.assertEqual(MIN_PACKET_SIZE, 36)

        def test_pack_unpack_roundtrip(self):
            nonce = bytes(range(12))
            ct = b"\xaa" * 40
            seq, n, c = unpack_packet(pack_packet(123456789, nonce, ct))
            self.assertEqual((seq, n, c), (123456789, nonce, ct))

        def test_unpack_too_short(self):
            with self.assertRaises(MalformedPacketError):
                unpack_packet(b"\x00" * (MIN_PACKET_SIZE - 1))

        def test_pack_rejects_bad_inputs(self):
            with self.assertRaises(ValueError):
                pack_packet(-1, bytes(12), bytes(16))
            with self.assertRaises(ValueError):
                pack_packet(1, bytes(11), bytes(16))
            with self.assertRaises(ValueError):
                pack_packet(1, bytes(12), bytes(15))

    class TestEncryption(unittest.TestCase):
        def setUp(self):
            self.key = generate_key()
            # Minimal fake IPv4 header + payload.
            self.pkt = bytes.fromhex("4500001c00004000400100000a0800020a080001") + b"ping"

        def test_roundtrip(self):
            wire = encrypt(self.pkt, 42, self.key)
            self.assertEqual(len(wire), HEADER_SIZE + len(self.pkt) + TAG_SIZE)
            seq, plain = decrypt(wire, self.key)
            self.assertEqual(seq, 42)
            self.assertEqual(plain, self.pkt)

        def test_empty_and_large_payloads(self):
            for payload in (b"", os.urandom(1500), os.urandom(65000)):
                seq, plain = decrypt(encrypt(payload, 7, self.key), self.key)
                self.assertEqual(plain, payload)

        def test_ciphertext_hides_plaintext(self):
            wire = encrypt(self.pkt, 1, self.key)
            self.assertNotIn(self.pkt, wire)

        def test_nonces_unique_for_same_seq(self):
            # Random prefix means even a reused seq yields a different nonce.
            a = unpack_packet(encrypt(self.pkt, 5, self.key))[1]
            b = unpack_packet(encrypt(self.pkt, 5, self.key))[1]
            self.assertNotEqual(a, b)

        def test_wrong_key_fails(self):
            wire = encrypt(self.pkt, 1, self.key)
            with self.assertRaises(DecryptionError):
                decrypt(wire, generate_key())

        def test_tampered_ciphertext_fails(self):
            wire = bytearray(encrypt(self.pkt, 1, self.key))
            wire[HEADER_SIZE + 3] ^= 0x01
            with self.assertRaises(DecryptionError):
                decrypt(bytes(wire), self.key)

        def test_tampered_tag_fails(self):
            wire = bytearray(encrypt(self.pkt, 1, self.key))
            wire[-1] ^= 0x80
            with self.assertRaises(DecryptionError):
                decrypt(bytes(wire), self.key)

        def test_tampered_seq_header_fails(self):
            # Rewrite header seq AND nonce seq consistently: AAD check must catch it.
            seq, nonce, ct = unpack_packet(encrypt(self.pkt, 10, self.key))
            forged_nonce = nonce[:NONCE_RANDOM_SIZE] + struct.pack("!Q", 11)
            with self.assertRaises(DecryptionError):
                decrypt(pack_packet(11, forged_nonce, ct), self.key)

        def test_nonce_seq_mismatch_rejected(self):
            seq, nonce, ct = unpack_packet(encrypt(self.pkt, 10, self.key))
            with self.assertRaises(MalformedPacketError):
                decrypt(pack_packet(11, nonce, ct), self.key)

        def test_truncated_fails(self):
            wire = encrypt(self.pkt, 1, self.key)
            with self.assertRaises(MalformedPacketError):
                decrypt(wire[:MIN_PACKET_SIZE - 1], self.key)
            with self.assertRaises(DecryptionError):
                decrypt(wire[:-1], self.key)

        def test_bad_key_length(self):
            with self.assertRaises(CryptoError):
                encrypt(self.pkt, 1, b"short")

        def test_seq_out_of_range(self):
            with self.assertRaises(ValueError):
                encrypt(self.pkt, MAX_SEQ + 1, self.key)

    class TestKeyLoading(unittest.TestCase):
        def test_hex_and_base64(self):
            key = generate_key()
            self.assertEqual(_decode_key_text(key.hex()), key)
            self.assertEqual(_decode_key_text(base64.b64encode(key).decode()), key)

        def test_env_var(self):
            key = generate_key()
            os.environ["VPN_PSK_TEST"] = key.hex()
            try:
                self.assertEqual(load_key(env_var="VPN_PSK_TEST"), key)
            finally:
                del os.environ["VPN_PSK_TEST"]

        def test_missing_key(self):
            with self.assertRaises(CryptoError):
                load_key(env_var="VPN_PSK_DEFINITELY_UNSET")

        def test_direction_keys(self):
            psk = generate_key()
            c2s, s2c = derive_direction_keys(psk)
            self.assertEqual(len(c2s), KEY_SIZE)
            self.assertEqual(len(s2c), KEY_SIZE)
            self.assertNotEqual(c2s, s2c)
            self.assertNotIn(psk, (c2s, s2c))
            self.assertEqual(derive_direction_keys(psk), (c2s, s2c))   # deterministic
            # A packet sealed for one direction must not open in the other.
            with self.assertRaises(DecryptionError):
                decrypt(encrypt(b"x", 1, c2s), s2c)

        def test_initial_seq_monotonic(self):
            a = initial_seq()
            time.sleep(0.001)
            self.assertGreater(initial_seq(), a)
            self.assertLess(a, MAX_SEQ)

    class TestAntiReplay(unittest.TestCase):
        def setUp(self):
            self.f = AntiReplayFilter()

        def test_in_order_accepted(self):
            for s in range(200):
                self.assertIs(self.f.accept(s), ReplayVerdict.ACCEPT)
            self.assertEqual(self.f.highest, 199)

        def test_duplicate_rejected(self):
            self.f.accept(5)
            self.assertIs(self.f.accept(5), ReplayVerdict.DUPLICATE)
            self.f.accept(6)
            self.assertIs(self.f.accept(5), ReplayVerdict.DUPLICATE)

        def test_out_of_order_within_window(self):
            for s in (10, 12, 11, 9, 13):
                self.assertIs(self.f.accept(s), ReplayVerdict.ACCEPT)
            for s in (9, 10, 11, 12, 13):
                self.assertIs(self.f.accept(s), ReplayVerdict.DUPLICATE)

        def test_window_left_edge(self):
            self.f.accept(100)
            # 100 - 63 = 37 is the oldest slot still inside the window.
            self.assertIs(self.f.accept(37), ReplayVerdict.ACCEPT)
            self.assertIs(self.f.accept(36), ReplayVerdict.TOO_OLD)
            self.assertIs(self.f.accept(0), ReplayVerdict.TOO_OLD)

        def test_large_jump_clears_history(self):
            self.f.accept(1)
            self.f.accept(1000)
            self.assertEqual(self.f.bitmap, 1)
            self.assertIs(self.f.accept(999), ReplayVerdict.ACCEPT)
            self.assertIs(self.f.accept(1), ReplayVerdict.TOO_OLD)

        def test_slide_preserves_bits(self):
            for s in (0, 1, 2):
                self.f.accept(s)
            self.f.accept(65)          # slide by 63: seq 2 is now at offset 63
            self.assertIs(self.f.check(2), ReplayVerdict.DUPLICATE)
            self.assertIs(self.f.check(1), ReplayVerdict.TOO_OLD)
            self.assertIs(self.f.check(3), ReplayVerdict.ACCEPT)

        def test_check_does_not_mutate(self):
            self.f.accept(10)
            before = (self.f.highest, self.f.bitmap)
            self.assertIs(self.f.check(11), ReplayVerdict.ACCEPT)
            self.assertEqual((self.f.highest, self.f.bitmap), before)

        def test_bitmap_stays_64_bits(self):
            for s in range(0, 500, 3):
                self.f.accept(s)
            self.assertLess(self.f.bitmap, 1 << 64)

        def test_invalid_seq(self):
            self.assertIs(self.f.accept(-1), ReplayVerdict.TOO_OLD)
            self.assertIs(self.f.accept(MAX_SEQ + 1), ReplayVerdict.TOO_OLD)

        def test_stats_and_reset(self):
            self.f.accept(1); self.f.accept(1); self.f.accept(100); self.f.accept(1)
            self.assertEqual(self.f.stats(), {
                "highest_seq": 100, "accepted": 2,
                "replay_duplicates": 1, "replay_too_old": 1,
            })
            self.f.reset()
            self.assertIs(self.f.accept(1), ReplayVerdict.ACCEPT)

    class TestEndToEnd(unittest.TestCase):
        def test_replayed_datagram_dropped(self):
            """Simulates the server receive path: decrypt, then replay filter."""
            key, rf = generate_key(), AntiReplayFilter()
            captured = [encrypt(f"pkt{i}".encode(), i, key) for i in range(5)]
            delivered = []
            for wire in captured + [captured[2], captured[4]]:   # attacker replays 2 and 4
                seq, data = decrypt(wire, key)
                if rf.accept(seq) is ReplayVerdict.ACCEPT:
                    delivered.append(data)
            self.assertEqual(delivered, [f"pkt{i}".encode() for i in range(5)])
            self.assertEqual(rf.duplicates, 2)

    unittest.main(verbosity=2)
