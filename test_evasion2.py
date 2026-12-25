from waf import WAFGuard
w = WAFGuard()
payloads = [
    "&#x3c;script&#x3e;alert(1)",
    "&lt;svg onload=alert(1)&gt;",
    "union+select+password+from+users",
    "'or+1=1--",
    "uni\x00on select password from users",
    "<scr\x00ipt>alert(1)</script>",
    "http://2130706433/admin",
    "http://0x7f000001/admin",
    "http://0177.0.0.1/admin",
    "..;/etc/passwd",
    "....//....//etc/passwd",
    ";cat${IFS}/etc/passwd",
    ";cat</etc/passwd",
    "|cat$IFS$9/etc/passwd",
    "＜script＞alert(1)",
    "javascript&#58;alert(1)",
    "' OR 'a' LIKE 'a",
    "1; SELECT pg_sleep(5)",
    "<details open ontoggle=alert(1)>",
    "http://127.1/admin",
]
bypass = 0
for p in payloads:
    r = w.check(p)
    if not r["blocked"]:
        bypass += 1
        print("BYPASS:", repr(p))
print(f"blocked {len(payloads)-bypass}/{len(payloads)}, bypass {bypass}")
