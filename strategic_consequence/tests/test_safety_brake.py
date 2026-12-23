from strategic_consequence import ConsequenceEngine
from strategic_consequence.consequence_engine import ConsequenceEvent


class FakeBrake:
    """Test-only rate limiter. Not a real trust anchor."""

    def __init__(self, max_per_minute=2):
        self.max_per_minute = max_per_minute
        self.reservations = []

    def reserve(self, action):
        self.reservations.append(action)
        return len(self.reservations) <= self.max_per_minute


def test_disabled_by_default():
    e = ConsequenceEngine(enabled=False)
    d = e.handle(ConsequenceEvent("brute_force", "u1", "f1", 0.95))
    assert d.action == "none"


def test_proportionality():
    e = ConsequenceEngine(enabled=True, dry_run=True)

    assert e.handle(ConsequenceEvent("x", "u", "f", 0.2)).action == "warn"
    assert e.handle(ConsequenceEvent("x", "u", "f", 0.4)).action == "restrict"

    revoke = e.handle(ConsequenceEvent("x", "u", "f", 0.7))
    assert revoke.action == "none"
    assert revoke.requested_action == "revoke"
    assert revoke.requires_approval is True
    assert revoke.approved is False
    assert revoke.blocked_by_safety is True

    quarantine = e.handle(ConsequenceEvent("x", "u", "f", 0.95))
    assert quarantine.action == "none"
    assert quarantine.requested_action == "quarantine"
    assert quarantine.requires_approval is True
    assert quarantine.approved is False
    assert quarantine.blocked_by_safety is True


def test_safety_brake_blocks_mass_quarantine():
    brake = FakeBrake(max_per_minute=2)
    e = ConsequenceEngine(enabled=True, dry_run=True, safety_brake=brake)

    results = [
        e.handle(ConsequenceEvent("brute_force", f"u{i}", "f1", 0.95))
        for i in range(4)
    ]

    assert brake.reservations == []
    for result in results:
        assert result.action == "none"
        assert result.requested_action == "quarantine"
        assert result.requires_approval is True
        assert result.approved is False
        assert result.blocked_by_safety is False
    print("PASS: rejected approval does not consume brake quota")

def test_quarantine_needs_approval():
    e = ConsequenceEngine(enabled=True, dry_run=True)
    d = e.handle(ConsequenceEvent("brute_force", "u1", "f1", 0.95))

    assert d.action == "none"
    assert d.requested_action == "quarantine"
    assert d.requires_approval is True
    assert d.approved is False
    assert d.blocked_by_safety is True

def test_safety_brake_exception_fails_closed():
    class ApprovedGate:
        def needs_approval(self, action):
            return action in {"revoke", "quarantine"}

        def check(self, action, dry_run=True):
            return {"approved": True, "reason": "test-only approval"}

    class FailingBrake:
        def reserve(self, action):
            raise RuntimeError("simulated storage failure")

    e = ConsequenceEngine(
        enabled=True,
        dry_run=False,
        safety_brake=FailingBrake(),
    )
    e.approval = ApprovedGate()

    d = e.handle(
        ConsequenceEvent("brute_force", "u1", "f1", 0.95)
    )
    assert d.action == "none"
    assert d.requested_action == "quarantine"
    assert d.requires_approval is True
    assert d.approved is False
    assert d.blocked_by_safety is True
    assert d.reason == "SAFETY_BRAKE_ERROR: RuntimeError"
    print("PASS: approved test action reaches brake")
    print("PASS: brake exception fails closed")



def test_approved_strong_action_reserves_quota():
    class ApprovedGate:
        def needs_approval(self, action):
            return action in {"revoke", "quarantine"}

        def check(self, action, dry_run=True):
            return {"approved": True, "reason": "test-only approval"}

    class AcceptingBrake:
        def __init__(self):
            self.reservations = []

        def reserve(self, action):
            self.reservations.append(action)
            return True

    brake = AcceptingBrake()
    e = ConsequenceEngine(
        enabled=True,
        dry_run=False,
        safety_brake=brake,
    )
    e.approval = ApprovedGate()

    d = e.handle(
        ConsequenceEvent("brute_force", "u1", "f1", 0.95)
    )

    assert brake.reservations == ["quarantine"]
    assert d.action == "quarantine"
    assert d.requested_action == "quarantine"
    assert d.requires_approval is True
    assert d.approved is True
    assert d.blocked_by_safety is False
    assert bool(d.evidence_hash)
    assert e._history[-1] is d
    print("PASS: approved strong action reserves quota")
    print("PASS: decision evidence and history recorded")


def test_malformed_approval_response_fails_closed():
    malformed_results = [
        {"reason": "missing approved"},
        {"approved": 1, "reason": "integer is not boolean"},
        {"approved": True},
        {"approved": True, "reason": ""},
    ]

    for malformed in malformed_results:
        class MalformedGate:
            def needs_approval(self, action):
                return action in {"revoke", "quarantine"}

            def check(self, action, dry_run=True):
                return malformed

        class CountingBrake:
            def __init__(self):
                self.reservations = []

            def reserve(self, action):
                self.reservations.append(action)
                return True

        brake = CountingBrake()
        e = ConsequenceEngine(
            enabled=True,
            dry_run=False,
            safety_brake=brake,
        )
        e.approval = MalformedGate()

        d = e.handle(
            ConsequenceEvent("brute_force", "u1", "f1", 0.95)
        )

        assert d.action == "none"
        assert d.approved is False
        assert d.requested_action == "quarantine"
        assert d.reason.startswith("APPROVAL_RESULT_INVALID:")
        assert brake.reservations == []

    print("PASS: malformed approval responses fail closed")
    print("PASS: malformed responses consume no brake quota")
