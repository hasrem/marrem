import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag

def generate_key():
    return AESGCM.generate_key(bit_length=256)

def encrypt(key, plaintext, aad=None):
    nonce = os.urandom(12)
    ct = AESGCM(key).encrypt(nonce, plaintext, aad)
    return nonce, ct

def decrypt(key, nonce, ct, aad=None):
    return AESGCM(key).decrypt(nonce, ct, aad)

if __name__ == "__main__":
    print("=== AOUN Crypto GCM v2.1 ===")
    print("Algorithm: AES-256-GCM")
    key = generate_key()
    msg = b"AOUN Secret Test"
    nonce, ct = encrypt(key, msg, aad=b"aoun-v1")
    print("Original:", msg.decode())
    print("Decrypted:", decrypt(key, nonce, ct, aad=b"aoun-v1").decode())
    bad = bytearray(ct)
    bad[0] ^= 1
    try:
        decrypt(key, nonce, bytes(bad), aad=b"aoun-v1")
        print("Tamper: FAIL - not detected")
    except InvalidTag:
        print("Tamper: PASS - detected")
    try:
        decrypt(key, nonce, ct, aad=b"wrong")
        print("AAD: FAIL - not detected")
    except InvalidTag:
        print("AAD: PASS - detected")
