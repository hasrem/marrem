from waf import WAFGuard

waf = WAFGuard()

cases = [
    ("OAuth redirect evil", "GET /oauth/authorize?client_id=app&redirect_uri=https://evil.example/callback HTTP/1.1"),
    ("OAuth redirect suffix", "GET /oauth/authorize?redirect_uri=https://app.example.evil.example/cb HTTP/1.1"),
    ("OAuth redirect at trick", "GET /oauth/authorize?redirect_uri=https://app.example@evil.example/cb HTTP/1.1"),
    ("OAuth redirect javascript", "GET /oauth/authorize?redirect_uri=javascript:alert(1) HTTP/1.1"),
    ("OAuth no state", "GET /oauth/authorize?client_id=app&redirect_uri=https://app.example/cb&response_type=code HTTP/1.1"),
    ("OAuth state predictable", "GET /oauth/authorize?state=12345&response_type=code HTTP/1.1"),
    ("OAuth implicit flow", "GET /oauth/authorize?response_type=token&client_id=app HTTP/1.1"),
    ("OAuth code reuse", "POST /oauth/token code=abc123 grant_type=authorization_code reused=true"),
    ("OAuth code in referer", "GET /callback?code=abc123 HTTP/1.1 Referer: https://evil.example/"),
    ("OAuth scope escalation", "POST /oauth/token scope=admin grant_type=client_credentials"),
    ("OAuth client secret in url", "GET /oauth/token?client_id=app&client_secret=supersecret HTTP/1.1"),
    ("OAuth pkce missing", "GET /oauth/authorize?response_type=code&client_id=mobile-app HTTP/1.1"),
    ("OAuth pkce plain", "GET /oauth/authorize?code_challenge=abc&code_challenge_method=plain HTTP/1.1"),
    ("OAuth token in url", "GET /api/me?access_token=eyJhbGciOiJIUzI1NiJ9 HTTP/1.1"),
    ("OAuth refresh no rotation", "POST /oauth/token grant_type=refresh_token refresh_token=old123 rotation=false"),
    ("OAuth open redirect param", "GET /oauth/authorize?redirect_uri=https://app.example/cb?next=https://evil.example HTTP/1.1"),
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
