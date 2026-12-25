from waf import WAFGuard

waf = WAFGuard()

cases = [
    ("JWT alg none", "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJ1c2VyIjoiYWRtaW4ifQ."),
    ("JWT alg none uppercase", '{"alg":"NONE","typ":"JWT"}'),
    ("JWT kid traversal", '{"alg":"HS256","kid":"../../dev/null"}'),
    ("JWT kid sql", '{"alg":"HS256","kid":"1\' OR \'1\'=\'1"}'),
    ("JWT weak secret", "jwt secret=secret123 algorithm=HS256"),
    ("JWT expired accepted", "token exp=1000000000 accepted=true"),
    ("JWT no expiry", '{"sub":"admin","role":"admin"} no exp claim'),
    ("JWT rs256 to hs256", '{"alg":"HS256"} verify with public key as hmac secret'),
    ("Session fixation", "GET /login?sessionid=attacker123 HTTP/1.1"),
    ("Session predictable", "Set-Cookie: session=1001; Path=/"),
    ("Session no httponly", "Set-Cookie: session=abc123; Path=/"),
    ("Session no secure", "Set-Cookie: session=abc123; HttpOnly; Path=/"),
    ("Session in url", "GET /account?session=abc123 HTTP/1.1"),
    ("Session long timeout", "session timeout=999999 days"),
    ("Session not rotated", "login success session unchanged abc123"),
    ("Session cookie domain wide", "Set-Cookie: session=abc123; Domain=.example; Path=/"),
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
