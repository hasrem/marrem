import random, time
from waf import WAFGuard
random.seed(42)
w = WAFGuard()
alphabet = list("abcXYZ012 <>{}()[]'\"`=;/-_*%$#@!|&^~\\\n\t\x00\x1b") + ["é", "ا", "\u202e", "{{", "union", "script", "../", "%2e", "&#x"]
crashes = 0
blocked = 0
t = time.time()
for i in range(5000):
    n = random.randint(0, 200)
    p = "".join(random.choice(alphabet) for _ in range(n))
    try:
        r = w.check(p)
        if r["blocked"]:
            blocked += 1
    except Exception as e:
        crashes += 1
        print("CRASH", type(e).__name__, e, repr(p[:80]))
print(f"5000 cases, crashes={crashes}, blocked={blocked}, time={time.time()-t:.1f}s")
