from stateful import StatefulGuard
g = StatefulGuard(rate_limit=5)
for i in range(5): assert not g.check_request("1.1.1.1", "/home", now=i)["blocked"]
assert g.check_request("1.1.1.1", "/home", now=6)["reason"] == "rate_limit"
g = StatefulGuard()
g.check_request("2.2.2.2", "/.env", now=0)
g.check_request("2.2.2.2", "/login", now=1)
r = g.check_request("2.2.2.2", "/admin", now=2)
assert r["blocked"] and r["reason"] == "attack_sequence", r
g = StatefulGuard()
for i in range(3): g.check_request("3.3.3.3", "/q", "' OR 1=1 --", now=i)
assert g.check_request("3.3.3.3", "/home", now=9)["reason"] == "repeat_offender"
g = StatefulGuard()
assert not g.check_request("4.4.4.4", "/products", "shoes", now=0)["blocked"]
print("stateful 4/4 PASS")
