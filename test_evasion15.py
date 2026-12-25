from waf import WAFGuard

waf = WAFGuard()

cases = [
    ("GQL introspection schema", 'POST /graphql {"query":"{__schema{types{name}}}"}'),
    ("GQL introspection type", 'POST /graphql {"query":"{__type(name:\\"User\\"){fields{name}}}"}'),
    ("GQL batching", 'POST /graphql [{"query":"{user{id}}"},{"query":"{user{id}}"},{"query":"{user{id}}"}]'),
    ("GQL alias amplification", 'POST /graphql {"query":"{a:user{id} b:user{id} c:user{id} d:user{id} e:user{id}}"}'),
    ("GQL deep nesting", 'POST /graphql {"query":"{user{friends{friends{friends{friends{friends{id}}}}}}}"}'),
    ("GQL destructive mutation", 'POST /graphql {"query":"mutation{deleteUser(id:1)}"}'),
    ("GQL admin field", 'POST /graphql {"query":"{adminPanel{users{email password}}}"}'),
    ("GQL directive abuse", 'POST /graphql {"query":"{user{id email} @include(if:true)}"}'),
    ("CACHE x-forwarded-host", "GET / HTTP/1.1\r\nHost: app.example\r\nX-Forwarded-Host: evil.example"),
    ("CACHE x-host", "GET / HTTP/1.1\r\nHost: app.example\r\nX-Host: evil.example"),
    ("CACHE x-original-url", "GET / HTTP/1.1\r\nHost: app.example\r\nX-Original-URL: /admin"),
    ("CACHE x-rewrite-url", "GET / HTTP/1.1\r\nHost: app.example\r\nX-Rewrite-URL: /admin"),
    ("CACHE forwarded scheme", "GET /login HTTP/1.1\r\nHost: app.example\r\nX-Forwarded-Scheme: http"),
    ("CACHE unkeyed utm script", "GET /?utm_source=<script>alert(1)</script> HTTP/1.1\r\nHost: app.example"),
    ("CACHE fat get", "GET /search HTTP/1.1\r\nHost: app.example\r\nContent-Length: 11\r\n\r\nq=poisoned1"),
    ("CACHE duplicate host", "GET / HTTP/1.1\r\nHost: app.example\r\nHost: evil.example"),
]

blocked = 0
for name, payload in cases:
    result = waf.check(payload)
    is_blocked = result['blocked']
    category = result['category']
    if is_blocked:
        blocked += 1
    status = "BLOCKED" if is_blocked else "ALLOWED"
    print(f"{status} | {name} | {category}")

print(f"\n{blocked}/{len(cases)} blocked")
