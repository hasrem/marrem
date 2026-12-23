"""AOUN file encryption: X25519 + AES-256-GCM.
Interface ready for ML-KEM: swap derive_shared_secret() later, file format stays."""
import os, json
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

MAGIC = b"AOUN1\x00\x00\x00"

def generate_keypair(priv_path, pub_path):
    priv = X25519PrivateKey.generate()
    pub = priv.public_key()
    Path(priv_path).write_bytes(priv.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()))
    Path(pub_path).write_bytes(pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw))
    return priv_path, pub_path

def encrypt_file(in_path, pub_path, out_path):
    pub = X25519PublicKey.from_public_bytes(Path(pub_path).read_bytes())
    eph = X25519PrivateKey.generate()
    shared = eph.exchange(pub)
    key = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"AOUN-file-v1").derive(shared)
    nonce = os.urandom(12)
    ct = AESGCM(key).encrypt(nonce, Path(in_path).read_bytes(), None)
    eph_pub = eph.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    Path(out_path).write_bytes(MAGIC + eph_pub + nonce + ct)
    return out_path

def decrypt_file(in_path, priv_path, out_path):
    data = Path(in_path).read_bytes()
    assert data[:8] == MAGIC, "Not an AOUN file"
    eph_pub, nonce, ct = data[8:40], data[40:52], data[52:]
    priv = X25519PrivateKey.from_private_bytes(Path(priv_path).read_bytes())
    shared = priv.exchange(X25519PublicKey.from_public_bytes(eph_pub))
    key = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"AOUN-file-v1").derive(shared)
    Path(out_path).write_bytes(AESGCM(key).decrypt(nonce, ct, None))
    return out_path

if __name__ == "__main__":
    print("file_crypto OK: X25519 + AES-256-GCM")
