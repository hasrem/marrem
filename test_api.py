from api_guard import APIGuard
g = APIGuard({"/api/users": {"GET": {"id": int}, "POST": {"name": str, "age": int}}})
assert not g.check("GET", "/api/users", {"id": "5"})["blocked"]
assert g.check("DELETE", "/api/users", {"id": "5"})["reason"] == "method_not_allowed"
assert g.check("GET", "/api/admin", {})["reason"] == "unknown_endpoint"
assert g.check("GET", "/api/users", {"id": "5 OR 1=1"})["reason"] == "type_error:id"
assert g.check("POST", "/api/users", {"name": "a", "age": "3", "role": "admin"})["reason"] == "unexpected_param:role"
assert g.check("POST", "/api/users", {"name": "a"})["reason"] == "missing_param:age"
print("api 6/6 PASS")
