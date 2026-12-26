import json, os, sys, time
from stateful import StatefulGuard

LOG = os.environ.get("REQUEST_LOG", "")

def log_request(ip, method, path, body, verdict):
    if not LOG:
        return
    rec = {"ts": time.time(), "ip": ip, "method": method, "path": path,
           "body": body.decode("utf-8", "ignore") if isinstance(body, bytes) else body,
           "blocked": verdict["blocked"], "reason": verdict.get("reason", "")}
    with open(LOG, "a") as f:
        f.write(json.dumps(rec) + "\n")

def replay(path):
    guard = StatefulGuard()
    total = new_blocks = missed = 0
    for line in open(path):
        r = json.loads(line)
        total += 1
        v = guard.check_request(r["ip"], r["path"], r["path"] + " " + r["body"])
        if v["blocked"] and not r["blocked"]:
            new_blocks += 1
            print(f"NEW-BLOCK {v['reason']} {r['method']} {r['path']}")
        elif r["blocked"] and not v["blocked"]:
            missed += 1
            print(f"MISSED was={r['reason']} {r['method']} {r['path']}")
    print(f"total={total} new_blocks={new_blocks} missed={missed}")
    return total, new_blocks, missed

if __name__ == "__main__":
    replay(sys.argv[1])
