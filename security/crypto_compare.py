import time
from cryptography.hazmat.primitives.asymmetric import rsa, dh, padding
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives import hashes

def benchmark_rsa(bits=2048):
    t0 = time.perf_counter(); priv = rsa.generate_private_key(65537, bits); kg = time.perf_counter() - t0
    pub = priv.public_key(); msg = b"32-byte-session-key-material...."
    t0 = time.perf_counter()
    ct = pub.encrypt(msg, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))
    priv.decrypt(ct, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))
    ex = time.perf_counter() - t0
    return {"algorithm": "RSA-2048", "security_bits": 112, "keygen_s": kg, "exchange_s": ex}

def benchmark_classic_dh(key_size=2048):
    t0 = time.perf_counter(); params = dh.generate_parameters(generator=2, key_size=key_size)
    a, b = params.generate_private_key(), params.generate_private_key()
    kg = time.perf_counter() - t0
    t0 = time.perf_counter(); a.exchange(b.public_key()); ex = time.perf_counter() - t0
    return {"algorithm": "Diffie-Hellman (2048-bit)", "security_bits": 112, "keygen_s": kg, "exchange_s": ex}

def benchmark_ecdh_x25519():
    t0 = time.perf_counter(); a, b = X25519PrivateKey.generate(), X25519PrivateKey.generate()
    kg = time.perf_counter() - t0
    t0 = time.perf_counter(); a.exchange(b.public_key()); ex = time.perf_counter() - t0
    return {"algorithm": "ECDH (X25519)", "security_bits": 128, "keygen_s": kg, "exchange_s": ex}

if __name__ == "__main__":
    import pandas as pd
    df = pd.DataFrame([benchmark_rsa(), benchmark_classic_dh(), benchmark_ecdh_x25519()])
    print(df.to_string(index=False))
    df.to_csv("crypto_comparison_results.csv", index=False)


