import json, pathlib
class CounterDefense:
    def __init__(self, lib_path="aoun_attack_library/attacks"):
        self.lib = pathlib.Path(lib_path)
        self.attacks = {}
        for f in self.lib.glob("*.json"):
            d = json.loads(f.read_text())
            self.attacks[d["attack_id"]] = d
    def list_attacks(self):
        return list(self.attacks.keys())
    def match(self, indicators: list):
        best = None; best_score = 0
        for aid, atk in self.attacks.items():
            hits = len(set(indicators) & set(atk.get("indicators", [])))
            if hits > best_score:
                best_score = hits; best = atk
        if not best or best_score == 0:
            return None
        return {"matched_attack": best["attack_id"], "name": best["name"], "hits": best_score, "counter_action": best["counter_action"], "counter_rule": best["counter_rule"], "use_attack_against_itself": best["use_attack_against_itself"], "severity": best["severity"]}
    def get_counter(self, attack_id: str):
        a = self.attacks.get(attack_id)
        if not a: return None
        return {"action": a["counter_action"], "rule": a["counter_rule"], "philosophy": a["use_attack_against_itself"]}
