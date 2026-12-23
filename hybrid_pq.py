import hashlib
try:
    import oqs
    HAS_OQS = True
except ImportError:
    HAS_OQS = False

# المستويات المؤسسية
# level 1 = X25519 بس - للتجربة على الموبايل
# level 3 = X25519 + ML-KEM-1024 - مؤسسي، مقاوم للكمبيوتر الكمّي
LEVELS = {
    "level1": {"desc": "X25519-ONLY", "pq": None},
    "level3": {"desc": "HYBRID-X25519-MLKEM-1024", "pq": "ML-KEM-1024"},
}

def hybrid_shared_secret(x25519_shared: bytes, pq_shared: bytes | None, level: str = "level1") -> bytes:
    if pq_shared is None:
        return hashlib.sha256(b"HYBRID-L1-X25519-ONLY|" + x25519_shared).digest()
    return hashlib.sha256(b"HYBRID-L3-X25519-MLKEM-1024|" + x25519_shared + pq_shared).digest()

def get_pq_status() -> dict:
    return {
        "has_oqs": HAS_OQS,
        "pq_alg": "ML-KEM-1024" if HAS_OQS else None,
        "mode": "HYBRID-L3" if HAS_OQS else "HYBRID-L1-FALLBACK",
        "note": "OK - Post-Quantum active" if HAS_OQS else "Install liboqs-python for L3 - pip install liboqs-python"
    }

def mlkem_keypair():
    if not HAS_OQS:
        return None, None, "ML-KEM not installed - run: pip install liboqs-python"
    kem = oqs.KeyEncapsulation("ML-KEM-1024")
    return kem, kem.generate_keypair(), "OK"

def mlkem_encaps(kem, pk):
    if kem is None: return None, None
    return kem.encap_secret(pk)
