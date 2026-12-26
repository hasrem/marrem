import time
from collections import defaultdict, deque

SENSITIVE = {"/.env", "/.git", "/admin", "/login", "/wp-admin",
             "/phpmyadmin", "/config", "/backup", "/.aws"}

class CampaignGuard:
    """يجمع إشارات ضعيفة عبر نافذة زمنية ويطلع درجة خطورة مفسرة."""
    def __init__(self, window=300, threshold=6):
        self.window = window
        self.threshold = threshold
        self.events = defaultdict(deque)  # ip -> deque[(ts, path, status, ua)]

    def record(self, ip, path, status=200, ua="", now=None):
        now = time.time() if now is None else now
        q = self.events[ip]
        q.append((now, path, status, ua))
        while q and now - q[0][0] > self.window:
            q.popleft()
        paths = [p for _, p, _, _ in q]
        sensitive = {p for p in paths if any(p.startswith(s) for s in SENSITIVE)}
        not_found = sum(1 for _, _, s, _ in q if s == 404)
        agents = {u for _, _, _, u in q if u}
        score, reasons = 0, []
        if len(sensitive) >= 2:
            score += 2 * len(sensitive); reasons.append(f"sensitive_paths:{len(sensitive)}")
        if not_found >= 5:
            score += 3; reasons.append(f"not_found:{not_found}")
        if len(set(paths)) >= 10:
            score += 2; reasons.append(f"distinct_paths:{len(set(paths))}")
        if len(agents) >= 3:
            score += 2; reasons.append(f"ua_rotation:{len(agents)}")
        return {"blocked": score >= self.threshold, "score": score,
                "reason": "+".join(reasons) or "ok"}
