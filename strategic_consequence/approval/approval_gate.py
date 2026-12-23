
class ApprovalGate:
    REQUIRES_APPROVAL = {"quarantine", "revoke"}

    def needs_approval(self, action: str) -> bool:
        return action in self.REQUIRES_APPROVAL

    def check(self, action: str, dry_run: bool = True) -> dict:
        if not self.needs_approval(action):
            return {"approved": True, "reason": "light action, no approval needed"}
        if dry_run:
            return {"approved": False, "reason": "DRY-RUN: would require human approval, not executed"}
        return {"approved": False, "reason": "waiting for human approval"}
