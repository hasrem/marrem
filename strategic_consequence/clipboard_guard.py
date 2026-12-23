import json, pathlib
class ClipboardGuard:
    def __init__(self, lib_path="aoun_attack_library/attacks/clickfix.json"):
        data = json.loads(pathlib.Path(lib_path).read_text())
        self.patterns = data.get("dangerous_patterns", [])
    def scan(self, pasted_text: str):
        text = pasted_text.lower()
        found = [p for p in self.patterns if p.lower() in text]
        if found:
            return {"is_clickfix": True, "found_patterns": found, "counter_action": "block_and_warn", "message": "STOP! This pasted command looks like ClickFix attack. Do NOT run it.", "safe": False}
        return {"is_clickfix": False, "found_patterns": [], "counter_action": "allow", "message": "Paste looks safe", "safe": True}
