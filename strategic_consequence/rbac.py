ROLES = {
    "operator":  ["create_event"],
    "analyst":   ["create_event", "view_evidence"],
    "approver":  ["approve_quarantine"],
    "executor":  ["execute"],
    "auditor":   ["view_evidence", "verify_chain"],
    "admin":     ["create_event", "view_evidence", "verify_chain"],
}

class RBAC:
    def __init__(self):
        self.users = {}  # user_id -> role

    def assign(self, user_id: str, role: str):
        if role not in ROLES:
            raise ValueError(f"unknown role {role}")
        self.users[user_id] = role

    def can(self, user_id: str, permission: str) -> bool:
        role = self.users.get(user_id)
        if not role:
            return False
        return permission in ROLES[role]

    def require(self, user_id: str, permission: str):
        if not self.can(user_id, permission):
            raise PermissionError(f"DENIED: {user_id} ({self.users.get(user_id)}) cannot {permission}")
        return True
