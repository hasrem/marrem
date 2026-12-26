from waf import WAFGuard

waf = WAFGuard()

cases = [
    ("Cache x-forwarded-host poison", "GET / HTTP/1.1 Host: app.example X-Forwarded-Host: evil.example"),
    ("Cache x-host poison", "GET / HTTP/1.1 X-Host: evil.example"),
    ("Cache x-original-url", "GET / HTTP/1.1 X-Original-URL: /admin"),
    ("Cache x-rewrite-url", "GET / HTTP/1.1 X-Rewrite-URL: /admin"),
    ("Cache unkeyed param", "GET /?utm_source=x&callback=evil HTTP/1.1"),
    ("Cache fat get", "GET /api/user HTTP/1.1 Content-Length: 44 {\"role\":\"admin\"}"),
    ("Cache header injection crlf", "GET / HTTP/1.1 X-Custom: value%0d%0aSet-Cookie:%20poison=1"),
    ("Cache deception path", "GET /account/profile.css HTTP/1.1"),
    ("Cache deception semicolon", "GET /account;.css HTTP/1.1"),
    ("Cache deception encoded", "GET /account%2fprofile.css HTTP/1.1"),
    ("CDN purge unauth", "PURGE /index.html HTTP/1.1 Host: app.example"),
    ("CDN cache private", "Cache-Control: public, max-age=3600 Set-Cookie: session=abc123"),
    ("Cache vary missing", "GET / HTTP/1.1 Accept-Language: en response varies no Vary header"),
    ("Cache poisoning dos", "GET / HTTP/1.1 X-Forwarded-Host: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
    ("Cache key normalization", "GET /path/../admin HTTP/1.1"),
    ("CDN origin bypass", "GET / HTTP/1.1 Host: origin.app.example direct=true"),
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
