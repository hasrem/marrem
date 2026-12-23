import json, pathlib, time
class AutoLearner:
    def __init__(self, lib_dir="aoun_attack_library/attacks"):
        self.lib = pathlib.Path(lib_dir)
    def learn(self, attack_id: str, name: str, indicators: list, counter_action: str, weakness: str):
        data = {"attack_id": attack_id, "name": name, "mitre_attack": [], "cve": [], "severity": "HIGH", "confidence": 0.85, "indicators": indicators, "weakness": weakness, "counter_action": counter_action, "counter_rule": f"IF {indicators[0] if indicators else "unknown"} THEN {counter_action}", "use_attack_against_itself": f"Learned from live attack: {weakness}", "version": "1.0.0", "learned_at": time.time(), "learned_by": "AOUN AutoLearner"}
        p = self.lib / f"{attack_id.lower()}.json"
        p.write_text(json.dumps(data, indent=2))
        return {"learned": True, "attack_id": attack_id, "file": str(p), "message": f"AOUN learned new attack {name} and added it to library"}
    def is_known(self, indicators: list):
        for f in self.lib.glob("*.json"):
            d = json.loads(f.read_text())
            if set(indicators) & set(d.get("indicators", [])):
                return True
        return False
