from waf import WAFGuard
w = WAFGuard()
print(w.check("hello normal"))
print(w.check("<script>alert(1)</script>"))
print(w.check("a" * 40000))
