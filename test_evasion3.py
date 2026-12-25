from waf import WAFGuard
w = WAFGuard()
payloads = [
    "<img src=x onerror=alert(1)>",
    "<iframe srcdoc='<script>alert(1)</script>'>",
    "<body onload=alert(1)>",
    "<a href='JaVaScRiPt:alert(1)'>x</a>",
    "union all select password from users",
    "1 union select null,null--",
    "' and benchmark(1000000,md5(1))--",
    "'; waitfor delay '0:0:5'--",
    "admin'--",
    "$(id)",
    "`id`",
    "x && id",
    "x%0aid",
    "x%0d%0aSet-Cookie: evil=1",
    "..\\..\\windows\\win.ini",
    "..%c0%af..%c0%afetc/passwd",
    "http://[::1]/admin",
    "http://0.0.0.0/admin",
    "http://169.254.169.254/latest/meta-data/",
    "http://localhost/admin",
    "gopher://127.0.0.1:6379/_info",
    "<scr<script>ipt>alert(1)</script>",
    "' or sleep(5)#",
    "1; drop table users",
]
bypass = 0
for p in payloads:
    r = w.check(p)
    if not r["blocked"]:
        bypass += 1
        print("BYPASS:", repr(p))
print(f"blocked {len(payloads)-bypass}/{len(payloads)}, bypass {bypass}")
