from waf import WAFGuard

waf = WAFGuard()

cases = [
    ("CORS evil origin creds", "GET /api/me HTTP/1.1 Origin: https://evil.example Access-Control-Allow-Credentials: true"),
    ("CORS null origin", "GET /api/me HTTP/1.1 Origin: null Access-Control-Allow-Credentials: true"),
    ("CORS wildcard creds", "Access-Control-Allow-Origin: * Access-Control-Allow-Credentials: true"),
    ("CORS evil subdomain", "GET /api/me HTTP/1.1 Origin: https://app.evil.example"),
    ("CORS http downgrade", "GET /api/me HTTP/1.1 Origin: http://app.example Access-Control-Allow-Credentials: true"),
    ("CORS origin at trick", "GET /api/me HTTP/1.1 Origin: https://app.example@evil.example"),
    ("CORS reflected evil", "Access-Control-Allow-Origin: https://evil.example"),
    ("CORS preflight delete", "OPTIONS /api/user HTTP/1.1 Origin: https://evil.example Access-Control-Request-Method: DELETE"),
    ("CSRF transfer no token", "POST /transfer HTTP/1.1 Referer: https://evil.example amount=1000&to=attacker"),
    ("CSRF hidden form", '<form action="https://app.example/transfer" method="POST"><input type="hidden" name="amount" value="1000"></form>'),
    ("CSRF img delete", '<img src="https://app.example/delete?id=1">'),
    ("CSRF change email no token", "POST /change-email HTTP/1.1 email=attacker@evil.example"),
    ("CSRF empty token", "POST /transfer HTTP/1.1 amount=1000&csrf_token="),
    ("CSRF static token", "POST /transfer HTTP/1.1 amount=1000&csrf_token=12345"),
    ("CSRF samesite none", "Set-Cookie: session=abc; SameSite=None"),
    ("CSRF text plain evil", "POST /transfer HTTP/1.1 Origin: https://evil.example Content-Type: text/plain amount=1000"),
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
