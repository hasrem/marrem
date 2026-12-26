from waf import WAFGuard
import base64
w = WAFGuard()
cases = [
 "%2527%2520OR%25201%253D1--",
 "&lt;script&gt;alert(1)&lt;/script&gt;",
 "\\u003cscript\\u003ealert(1)",
 base64.b64encode(b"' OR 1=1 --").decode(),
 "<scr\u200bipt>alert(1)</script>",
]
for c in cases:
    r = w.check(c); assert r["blocked"], (c, r)
    print("BLOCK", r["score"], r["matches"], c[:40])
r = w.check("normal search for shoes"); assert not r["blocked"], r
print("normalize 6/6 PASS")
