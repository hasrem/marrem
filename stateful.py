import time
from collections import defaultdict, deque
from waf import WAFGuard

class StatefulGuard:
    def __init__(self, rate_limit=20, window=60):
        self.waf = WAFGuard()
        self.rate_limit, self.window = rate_limit, window
        self.history = defaultdict(deque)   # ip -> (time, path, blocked)
    def check_request(self, ip, path, payload="", now=None):
        now = now if now is not None else time.time()
        h = self.history[ip]
        while h and now - h[0][0] > self.window: h.popleft()
        r = self.waf.check(payload) if payload else {"blocked": False, "score": 0, "category": "clean"}
        paths = [p for _, p, _ in h] + [path]
        strikes = sum(1 for _, _, b in h if b)
        h.append((now, path, r["blocked"]))
        if len(h) > self.rate_limit:
            return {"blocked": True, "reason": "rate_limit", "score": 100}
        if strikes >= 3:
            return {"blocked": True, "reason": "repeat_offender", "score": 100}
        seq = " ".join(paths)
        if "/.env" in seq and "/login" in seq and "/admin" in seq:
            return {"blocked": True, "reason": "attack_sequence", "score": 90}
        return {"blocked": r["blocked"], "reason": r.get("category"), "score": r.get("score", 0)}
