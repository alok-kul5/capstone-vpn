import os
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

_KEY_FILE = "log_encryption.key"

def _get_or_create_session_key():
    if os.path.exists(_KEY_FILE):
        return open(_KEY_FILE, "rb").read()
    vault_priv, app_priv = X25519PrivateKey.generate(), X25519PrivateKey.generate()
    shared_secret = app_priv.exchange(vault_priv.public_key())
    aes_key = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"log-encryption").derive(shared_secret)
    open(_KEY_FILE, "wb").write(aes_key)
    return aes_key

_AESGCM = AESGCM(_get_or_create_session_key())

def encrypt_text(plaintext):
    nonce = os.urandom(12)
    return (nonce + _AESGCM.encrypt(nonce, plaintext.encode(), None)).hex()

def decrypt_text(hex_blob):
    raw = bytes.fromhex(hex_blob)
    return _AESGCM.decrypt(raw[:12], raw[12:], None).decode()