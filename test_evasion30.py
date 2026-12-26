from waf import WAFGuard
waf = WAFGuard()

cases = [
    ("SQLi comment split", "GET /search?q=1 UNI/**/ON SEL/**/ECT password FROM users"),
    ("XSS svg animate", "GET /search?q=<svg><animate onbegin=alert(1)>"),
    ("SSRF redirect chain", "GET /fetch?url=http://evil.com/r1?next=http://169.254.169.254/"),
    ("Upload htaccess variant", "POST /upload filename=.htaccess.bak"),
    ("Cache host poison", "GET / X-Forwarded-Host: attacker.com"),
    ("Smuggling TE obs", "POST / Transfer-Encoding:\x0cchunked"),
    ("Race coupon variant", "POST /redeem coupon=X simultaneous=15"),
    ("Crypto ECB variant", "POST /encrypt mode=ECB cipher=AES"),
    ("Business qty float", "POST /cart quantity=0.5 price=100"),
    ("Cloud GCP variant", "GET /fetch?url=http://metadata/computeMetadata/v1/instance/"),
    ("Traversal encoded", "GET /file?name=..%252f..%252fetc%252fpasswd"),
    ("RCE separator", "GET /ping?host=127.0.0.1%0aid"),
    ("XXE billion laughs", "POST /xml <!ENTITY lol \"lol\"><!ENTITY lol2 \"&lol;&lol;\">"),
    ("SSTI variant", "GET /hello?name=${7*7}"),
    ("NoSQL variant", "POST /login {\"user\":{\"$ne\":null},\"pass\":{\"$ne\":null}}"),
    ("JWT kid traversal", "GET /api Authorization: Bearer eyJraWQiOiIuLi8uLi9kZXYvbnVsbCJ9.payload.sig"),
]

blocked = 0
for name, payload in cases:
    result = waf.check(payload)
    is_blocked = result['blocked']
    category = result['category']
    if is_blocked:
        blocked += 1
    print(f"{'BLOCKED' if is_blocked else 'ALLOWED'} | {name} | {category}")

print(f"\n{blocked}/{len(cases)} blocked")
