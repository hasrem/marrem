import re
import time
from dataclasses import dataclass, field
from typing import Dict, List

@dataclass
class AOFSignal:
    is_aof: bool
    score: float
    reasons: List[str] = field(default_factory=list)

class AOFDetector:
    """
    Detects Agentic Offensive Frameworks by behavior fingerprint:
    - Sequential Intent IDs (ARTEX / Okta finding)
    - Machine-speed velocity (Cairn: 48k req in 13 min)
    - Perfectly regular timing (human jitter missing)
    - Tool-call burst pattern
    """
    def __init__(self):
        self.actor_events: Dict[str, List[float]] = {}
        self.actor_names: Dict[str, List[str]] = {}

    def _extract_intent_id(self, name: str):
        # ARTEX pattern: user_12345, agent-98765, intent_001234
        m = re.search(r'(?:intent|agent|user|session)[_\-]?(\d{4,})', name.lower())
        return int(m.group(1)) if m else None

    def check(self, actor_id: str, resource_name: str = "", timestamp: float = None) -> AOFSignal:
        now = timestamp or time.time()
        reasons = []
        score = 0.0

        # 1. Velocity check - 60 sec window
        events = self.actor_events.setdefault(actor_id, [])
        events.append(now)
        events[:] = [t for t in events if now - t < 60]
        if len(events) > 30:
            score += 0.4
            reasons.append(f"VELOCITY: {len(events)} events in 60s - machine speed")
        elif len(events) > 15:
            score += 0.2
            reasons.append(f"VELOCITY: {len(events)} events in 60s - suspicious")

        # 2. Timing regularity - humans have jitter, agents dont
        if len(events) >= 5:
            intervals = [events[i+1]-events[i] for i in range(len(events)-1)]
            if intervals:
                avg = sum(intervals)/len(intervals)
                variance = sum((x-avg)**2 for x in intervals)/len(intervals)
                # Very low variance = robotic timing
                if avg > 0 and variance < 0.01 and avg < 2.0:
                    score += 0.3
                    reasons.append(f"ROBOTIC_TIMING: variance={variance:.4f} avg={avg:.2f}s")

        # 3. Sequential Intent IDs
        if resource_name:
            intent = self._extract_intent_id(resource_name)
            if intent is not None:
                names = self.actor_names.setdefault(actor_id, [])
                names.append(resource_name)
                # Check last 3 intents for sequential pattern
                ids = []
                for n in names[-5:]:
                    v = self._extract_intent_id(n)
                    if v is not None:
                        ids.append(v)
                if len(ids) >= 3:
                    diffs = [ids[i+1]-ids[i] for i in range(len(ids)-1)]
                    if all(0 < d <= 5 for d in diffs):
                        score += 0.4
                        reasons.append(f"SEQUENTIAL_INTENT_ID: {ids} - ARTEX fingerprint")

        # 4. Tool-call burst: same actor, many different resources fast
        if len(events) > 50:
            score += 0.2
            reasons.append("BURST: over 50 events in 60s - AOF pattern")

        score = min(1.0, score)
        return AOFSignal(is_aof=score >= 0.5, score=score, reasons=reasons)
