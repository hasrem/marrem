import math, statistics
def features(s):
    n = max(len(s), 1)
    special = sum(not c.isalnum() and not c.isspace() for c in s) / n
    digits = sum(c.isdigit() for c in s) / n
    spaces = sum(c.isspace() for c in s) / n
    freq = {c: s.count(c) / n for c in set(s)}
    entropy = -sum(p * math.log2(p) for p in freq.values()) if s else 0
    return [len(s), special, digits, spaces, entropy]
class AnomalyGuard:
    def train(self, samples):
        cols = list(zip(*[features(s) for s in samples]))
        self.mean = [statistics.mean(c) for c in cols]
        self.std = [statistics.pstdev(c) or 1.0 for c in cols]
        return self
    def score(self, s):
        z = [abs(f - m) / sd for f, m, sd in zip(features(s), self.mean, self.std)]
        return round(sum(z) / len(z), 2)
    def check(self, s, threshold=2.5):
        sc = self.score(s)
        return {"blocked": sc >= threshold, "anomaly_score": sc}
