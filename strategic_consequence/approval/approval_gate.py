class ApprovalGate:
    STRONG = frozenset({"revoke", "quarantine"})
    LIGHT = frozenset({"none", "warn", "restrict"})

    def needs_approval(self, action):
        return action not in self.LIGHT

    def check(self, action, dry_run=True):
        if action in self.LIGHT:
            return {"approved": True, "reason": "light action"}
        if action not in self.STRONG:
            return {"approved": False, "reason": f"UNKNOWN_ACTION: {action!r}"}
        if dry_run:
            return {"approved": False, "reason": "dry-run: strong action not approved"}
        return {"approved": False, "reason": "manual approval required"}
