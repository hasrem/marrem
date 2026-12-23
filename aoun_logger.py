import json, os, hashlib
from datetime import datetime, timezone

LOG_FILE = "aoun_logs.json"

def _load():
    if not os.path.exists(LOG_FILE):
        return []
    with open(LOG_FILE, encoding="utf-8") as f:
        return json.load(f)  # corrupt file raises, never wipes

def _hash(entry):
    data = {k: entry[k] for k in entry if k != "hash"}
    return hashlib.sha256(json.dumps(data, sort_keys=True).encode()).hexdigest()

def log_event(attack_type, defense_layer, result, details=""):
    logs = _load()
    entry = {
        "id": len(logs) + 1,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "attack_type": attack_type,
        "defense_layer": defense_layer,
        "result": result,
        "details": details,
        "prev_hash": logs[-1].get("hash", "GENESIS") if logs else "GENESIS",
    }
    entry["hash"] = _hash(entry)
    logs.append(entry)
    tmp = LOG_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(logs, f, indent=2)
    os.replace(tmp, LOG_FILE)
    return entry

def verify_logs():
    logs = _load()
    prev = "GENESIS"
    for e in logs:
        if "hash" not in e:
            continue  # legacy entries before chaining
        if e["prev_hash"] != prev and prev != "GENESIS":
            return False
        if _hash(e) != e["hash"]:
            return False
        prev = e["hash"]
    return True

def show_logs():
    for e in _load():
        print(e["id"], e["timestamp"], e["attack_type"], e["result"])

def get_stats():
    logs = _load()
    stats = {"total": len(logs), "blocked": 0, "allowed": 0}
    for e in logs:
        if e["result"] == "BLOCKED":
            stats["blocked"] += 1
        elif e["result"] == "ALLOWED":
            stats["allowed"] += 1
    return stats
