import hashlib, json, time

class EvidenceChain:
    """Tamper-evident evidence chain. One change breaks the whole chain."""
    def __init__(self):
        self.chain = []
        self.prev_hash = "GENESIS"

    def add(self, user_id: str, file_id: str, event_type: str, risk: float, action: str) -> dict:
        record = {
            "index": len(self.chain),
            "ts": time.time(),
            "user_id": user_id,
            "file_id": file_id,
            "event": event_type,
            "risk": risk,
            "action": action,
            "prev_hash": self.prev_hash,
        }
        payload = json.dumps(record, sort_keys=True).encode()
        record["hash"] = hashlib.sha256(payload).hexdigest()
        self.prev_hash = record["hash"]
        self.chain.append(record)
        return record

    def verify(self) -> bool:
        """Return False if any record was modified."""
        prev = "GENESIS"
        for r in self.chain:
            check = dict(r)
            h = check.pop("hash")
            check["prev_hash"] = prev
            if hashlib.sha256(json.dumps(check, sort_keys=True).encode()).hexdigest() != h:
                return False
            prev = h
        return True
