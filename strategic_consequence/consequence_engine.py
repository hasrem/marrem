from dataclasses import dataclass, field
from typing import Dict, Any, Optional
import time
from pathlib import Path
from .safety.safety_brake import SafetyBrake
from .approval.approval_gate import ApprovalGate
from .evidence import EvidenceChain
from .rbac import RBAC
from .trust import TrustEngine
from .aof_detector import AOFDetector
from .counter_defense import CounterDefense
from .honeypot import Honeypot
from .clipboard_guard import ClipboardGuard
from .auto_learner import AutoLearner
from .voice_guard import VoiceGuard
from .vendor_guard import VendorGuard
from .phish_guard import PhishGuard

@dataclass
class ConsequenceEvent:
    event_type: str
    user_id: str
    file_id: str
    risk_score: float = 0.0
    metadata: Dict[str, Any] = field(default_factory=dict)
    timestamp: float = field(default_factory=time.time)
    actor_id: str = "system"

@dataclass
class ConsequenceDecision:
    action: str
    reason: str
    requires_approval: bool = False
    approved: bool = False
    dry_run: bool = True
    evidence_hash: str = ""
    blocked_by_safety: bool = False
    denied_by_rbac: bool = False
    blocked_by_aof: bool = False
    aof_score: float = 0.0
    trust_score: float = 80.0
    trust_level: str = "NORMAL"
    adjusted_risk: float = 0.0

class ConsequenceEngine:
    def __init__(self, dry_run: bool = True, enabled: bool = False, max_per_minute: int = 5, state_path: str = "brake_state.json", rbac: Optional[RBAC] = None, trust: Optional[TrustEngine] = None, aof: Optional[AOFDetector] = None):
        self.enabled = enabled
        self.dry_run = dry_run
        self.brake = SafetyBrake(Path(state_path), max_strong_actions_per_minute=max_per_minute)
        self.approval = ApprovalGate()
        self.evidence = EvidenceChain()
        self.rbac = rbac or RBAC()
        self.trust = trust or TrustEngine()
        self.aof = aof or AOFDetector()
        try:
            self.counter = CounterDefense()
            self.honeypot = Honeypot()
            self.clipboard = ClipboardGuard()
            self.learner = AutoLearner()
            self.voice = VoiceGuard()
            self.vendor = VendorGuard()
            self.phish = PhishGuard()
        except Exception:
            self.counter = None
        self._history = []

    def handle(self, event: ConsequenceEvent) -> ConsequenceDecision:
        if not self.enabled:
            return ConsequenceDecision(action="none", reason="module disabled", dry_run=self.dry_run)

        aof_sig = self.aof.check(event.actor_id, event.file_id, event.timestamp)
        if aof_sig.is_aof:
            actor = self.trust.get(event.actor_id)
            actor.score = max(0.0, actor.score - 40.0)
            rec = self.evidence.add(event.user_id, event.file_id, chr(65)+chr(79)+chr(70)+chr(95)+chr(68)+chr(69)+chr(84)+chr(69)+chr(67)+chr(84)+chr(69)+chr(68), 1.0, chr(113)+chr(117)+chr(97)+chr(114)+chr(97)+chr(110)+chr(116)+chr(105)+chr(110)+chr(101))
            return ConsequenceDecision(action=chr(113)+chr(117)+chr(97)+chr(114)+chr(97)+chr(110)+chr(116)+chr(105)+chr(110)+chr(101), reason=f"AOF_DETECTED: {chr(59).join(aof_sig.reasons)}", requires_approval=True, dry_run=self.dry_run, blocked_by_aof=True, aof_score=aof_sig.score, trust_score=actor.score, trust_level=actor.level(), adjusted_risk=1.0, evidence_hash=rec[chr(104)+chr(97)+chr(115)+chr(104)])
        # 1. RBAC check
        if event.actor_id != "system" and not self.rbac.can(event.actor_id, "create_event"):
            actor = self.trust.record(event.actor_id, "none", event.risk_score, denied=True)
            return ConsequenceDecision(action="none", reason=f"RBAC DENIED: {event.actor_id} cannot create_event", dry_run=self.dry_run, denied_by_rbac=True, trust_score=actor.score, trust_level=actor.level(), adjusted_risk=event.risk_score)

        # 2. Trust-adjusted risk - dynamic, like XSIAM
        adjusted = self.trust.adjusted_risk(event.actor_id, event.risk_score)
        action = self._decide_by_risk(adjusted)

        # 3. Safety brake
        if not self.brake.is_allowed(action):
            actor = self.trust.record(event.actor_id, action, adjusted, blocked=True)
            return ConsequenceDecision(action="none", reason="SAFETY_BRAKE", dry_run=self.dry_run, blocked_by_safety=True, trust_score=actor.score, trust_level=actor.level(), adjusted_risk=adjusted)
        self.brake.reserve(action)

        # 4. Approval - untrusted actors need extra approval
        appr = self.approval.check(action, dry_run=self.dry_run)
        requires = self.approval.needs_approval(action) or self.trust.should_require_extra_approval(event.actor_id)
        if self.trust.should_require_extra_approval(event.actor_id):
            appr = {"approved": False, "reason": "LOW_TRUST_EXTRA_APPROVAL"}

        rec = self.evidence.add(event.user_id, event.file_id, event.event_type, adjusted, action)
        actor = self.trust.record(event.actor_id, action, adjusted)

        d = ConsequenceDecision(
            action=action,
            reason=f"risk={event.risk_score} adjusted={adjusted:.2f} trust={actor.score:.1f} | {appr['reason']}",
            requires_approval=requires,
            approved=appr["approved"],
            dry_run=self.dry_run,
            evidence_hash=rec["hash"],
            trust_score=actor.score,
            trust_level=actor.level(),
            adjusted_risk=adjusted
        )
        self._history.append(d)
        return d

    def learn_new_attack(self, attack_id, name, indicators, counter_action, weakness):
        if not getattr(self, "learner", None): return None
        return self.learner.learn(attack_id, name, indicators, counter_action, weakness)
    def check_file(self, filepath: str):
        if not getattr(self, "honeypot", None): return {"honeypot_touch": False}
        return self.honeypot.check_touch(filepath)
    def get_counter(self, indicators: list):
        if not getattr(self, "counter", None): return None
        return self.counter.match(indicators)
    def _decide_by_risk(self, risk: float) -> str:
        if risk < 0.3: return "warn"
        if risk < 0.6: return "restrict"
        if risk < 0.85: return "revoke"
        return "quarantine"
