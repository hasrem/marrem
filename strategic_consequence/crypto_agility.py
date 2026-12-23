from typing import Dict, Any
class CryptoAgility:
    def __init__(self, default_algo: str = "AES-256-GCM"):
        self.default_algo = default_algo
        self.registry: Dict[str, str] = {"AES-256-GCM": "current", "ML-KEM-768": "future-pqc", "ML-DSA-65": "future-pqc-sig"}
        self.cbom = []
    def get_current(self):
        return self.default_algo
    def set_algo(self, algo: str):
        if algo not in self.registry:
            raise ValueError(f"Unsupported algo: {algo}")
        self.default_algo = algo
        self.cbom.append({"algo": algo, "status": self.registry[algo]})
        return algo
    def is_pqc_ready(self):
        return self.default_algo.startswith("ML-")
    def get_cbom(self):
        return {"current": self.default_algo, "supported": list(self.registry.keys()), "history": self.cbom}
