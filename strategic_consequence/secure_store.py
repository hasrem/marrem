import json, os
from .evidence import EvidenceChain
from .crypto import EvidenceCrypto

class SecureStore:
    def __init__(self, path="evidence.enc", password=None):
        password = password or os.environ.get("AOUN_STORE_PASSWORD")
        if not password: raise ValueError("password required: pass it or set AOUN_STORE_PASSWORD")
        self.path = path
        self.crypto = EvidenceCrypto(password)
        self.chain = EvidenceChain()
        self.load()

    def add(self, *a, **kw):
        rec = self.chain.add(*a, **kw)
        self.save()
        return rec

    def save(self):
        data = json.dumps(self.chain.chain)
        enc = self.crypto.encrypt(data)
        with open(self.path, "w") as f:
            f.write(enc)

    def load(self):
        if not os.path.exists(self.path):
            return
        with open(self.path) as f:
            enc = f.read().strip()
        if not enc:
            return
        data = self.crypto.decrypt(enc)
        self.chain.chain = json.loads(data)
        if self.chain.chain:
            self.chain.prev_hash = self.chain.chain[-1]["hash"]

    def verify(self):
        return self.chain.verify()
