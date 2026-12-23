import os, json, base64
from hashlib import scrypt
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

PROFILES = {
    # للموبايل / التجربة
    "mobile":     {"n": 16384,  "r": 8, "p": 1, "maxmem": 134217728}, # 128 MB
    # مؤسسي - OWASP / NIST - للسيرفر والـ PC
    "enterprise": {"n": 131072, "r": 8, "p": 1, "maxmem": 268435456}, # 256 MB
}

def _derive(password: str, salt: bytes, profile: str = "enterprise") -> bytes:
    cfg = PROFILES[profile]
    return scrypt(password.encode(), salt=salt, dklen=32, **cfg)

def wrap_private_key(private_bytes: bytes, password: str, profile: str = "enterprise") -> str:
    salt = os.urandom(16)
    nonce = os.urandom(12)
    key = _derive(password, salt, profile)
    ct = AESGCM(key).encrypt(nonce, private_bytes, None)
    return json.dumps({
        "v": 2, "kdf": "scrypt", "profile": profile,
        "salt": base64.b64encode(salt).decode(),
        "nonce": base64.b64encode(nonce).decode(),
        "ct": base64.b64encode(ct).decode()
    })

def unwrap_private_key(wrapped_json: str, password: str) -> bytes:
    d = json.loads(wrapped_json)
    profile = d.get("profile", "enterprise")
    salt = base64.b64decode(d["salt"])
    nonce = base64.b64decode(d["nonce"])
    ct = base64.b64decode(d["ct"])
    key = _derive(password, salt, profile)
    return AESGCM(key).decrypt(nonce, ct, None)
