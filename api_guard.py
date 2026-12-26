class APIGuard:
    def __init__(self, schema):
        self.schema = schema  # {"/api/users": {"GET": {"id": int}, "POST": {"name": str, "age": int}}}
    def check(self, method, path, params):
        if path not in self.schema:
            return {"blocked": True, "reason": "unknown_endpoint"}
        if method not in self.schema[path]:
            return {"blocked": True, "reason": "method_not_allowed"}
        spec = self.schema[path][method]
        for k in params:
            if k not in spec:
                return {"blocked": True, "reason": f"unexpected_param:{k}"}
        for k, typ in spec.items():
            if k not in params:
                return {"blocked": True, "reason": f"missing_param:{k}"}
            v = params[k]
            if typ is int and not str(v).lstrip("-").isdigit():
                return {"blocked": True, "reason": f"type_error:{k}"}
            if typ is str and len(str(v)) > 200:
                return {"blocked": True, "reason": f"too_long:{k}"}
        return {"blocked": False, "reason": "ok"}
