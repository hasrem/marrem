import hashlib
class VendorGuard:
    def verify(self, content: bytes, expected_hash: str, vendor: str):
        actual = hashlib.sha256(content).hexdigest()
        match = actual == expected_hash
        if not match:
            return {"safe": False, "vendor": vendor, "counter_action": "quarantine_update", "reason": f"Hash mismatch for {vendor} - update may be poisoned", "actual_hash": actual[:16], "expected_hash": expected_hash[:16]}
        return {"safe": True, "vendor": vendor, "counter_action": "allow", "reason": "Hash matches - update is clean"}
    def hash_of(self, content: bytes):
        return hashlib.sha256(content).hexdigest()
