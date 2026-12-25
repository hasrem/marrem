import time
from waf import WAFGuard
w = WAFGuard()
cases = [
 ("normal", "hello world, this is a normal request"),
 ("long plain", "a" * 100000),
 ("long ssti open", "{{" + "a" * 50000),
 ("long dollar", "${" + "a" * 50000),
 ("long script", "<script" + "a" * 50000),
 ("many unions", "union select " * 5000),
 ("many brackets", "(" * 50000),
 ("many quotes", "'" * 50000),
 ("long json", '{"a": "' + "x" * 50000 + '"}'),
 ("nested proto", "constructor." * 5000),
]
for name, p in cases:
    t = time.time()
    r = w.check(p)
    dt = (time.time() - t) * 1000
    print(f"{name:15} {len(p):7} chars  {dt:8.1f} ms  blocked={r['blocked']}")
