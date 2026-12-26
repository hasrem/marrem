from waf import WAFGuard
w = WAFGuard()
r = w.check("' OR 1=1 --"); assert r["blocked"] and r["score"] >= 50 and r["action"] == "block", r
r = w.check("hello world"); assert not r["blocked"] and r["score"] == 0 and r["action"] == "allow", r
r = w.check("<script>alert(1)</script>' OR 1=1 --"); assert len(r["matches"]) >= 2 and r["score"] > 80, r
print("scoring 3/3 PASS", r["score"], r["matches"])
