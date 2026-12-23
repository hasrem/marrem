from dataclasses import dataclass, field
from typing import Dict
import time

@dataclass
class ActorTrust:
    actor_id: str
    score: float = 80.0
    total_actions: int = 0
    denied_actions: int = 0
    blocked_actions: int = 0
    last_seen: float = field(default_factory=time.time)
    risk_history: list = field(default_factory=list)

    def update(self, action: str, risk: float, denied: bool = False, blocked: bool = False):
        self.total_actions += 1
        self.last_seen = time.time()
        self.risk_history.append(risk)
        if len(self.risk_history) > 20:
            self.risk_history.pop(0)

        # Good behavior: low risk actions raise trust slowly
        if not denied and not blocked and risk < 0.3:
            self.score = min(100.0, self.score + 0.5)
        # Risky behavior: high risk lowers trust fast
        elif risk >= 0.85:
            self.score = max(0.0, self.score - 8.0)
        elif risk >= 0.6:
            self.score = max(0.0, self.score - 3.0)

        if denied:
            self.denied_actions += 1
            self.score = max(0.0, self.score - 10.0)
        if blocked:
            self.blocked_actions += 1
            self.score = max(0.0, self.score - 15.0)

        # Recovery: 10 clean actions in a row restore 5 points
        if self.total_actions % 10 == 0 and self.denied_actions == 0:
            self.score = min(100.0, self.score + 2.0)

    def level(self) -> str:
        if self.score >= 85: return "TRUSTED"
        if self.score >= 60: return "NORMAL"
        if self.score >= 35: return "SUSPICIOUS"
        return "UNTRUSTED"

class TrustEngine:
    def __init__(self):
        self.actors: Dict[str, ActorTrust] = {}

    def get(self, actor_id: str) -> ActorTrust:
        if actor_id not in self.actors:
            self.actors[actor_id] = ActorTrust(actor_id=actor_id)
        return self.actors[actor_id]

    def record(self, actor_id: str, action: str, risk: float, denied=False, blocked=False) -> ActorTrust:
        actor = self.get(actor_id)
        actor.update(action, risk, denied, blocked)
        return actor

    def adjusted_risk(self, actor_id: str, base_risk: float) -> float:
        actor = self.get(actor_id)
        # Untrusted actor: risk goes up. Trusted actor: risk goes down slightly
        # TRUSTED 90 -> -0.05, NORMAL 70 -> 0, SUSPICIOUS 40 -> +0.15, UNTRUSTED 10 -> +0.30
        trust_factor = (80.0 - actor.score) / 100.0 * 0.5
        adjusted = base_risk + trust_factor
        return max(0.0, min(1.0, adjusted))

    def should_require_extra_approval(self, actor_id: str) -> bool:
        return self.get(actor_id).score < 60.0
