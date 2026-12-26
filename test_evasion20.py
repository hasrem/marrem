from waf import WAFGuard

waf = WAFGuard()

cases = [
    ("GraphQL introspection", '{"query":"{__schema{types{name}}}"}'),
    ("GraphQL introspection type", '{"query":"{__type(name:\\"User\\"){fields{name}}}"}'),
    ("GraphQL depth attack", '{"query":"{a{b{c{d{e{f{g{h{i{j}}}}}}}}}}"}'),
    ("GraphQL alias flood", '{"query":"{a1:user(id:1){name} a2:user(id:2){name} a3:user(id:3){name}}"}'),
    ("GraphQL batching", '[{"query":"{user(id:1){name}}"},{"query":"{user(id:2){name}}"}]'),
    ("GraphQL field suggestion", '{"query":"{usr{pasword}}"}'),
    ("GraphQL mutation no auth", '{"query":"mutation{deleteUser(id:1)}"}'),
    ("GraphQL directive abuse", '{"query":"{user @include(if:true) @skip(if:false){name}}"}'),
    ("API mass assignment", '{"name":"bob","isAdmin":true,"role":"admin"}'),
    ("API bola idor", "GET /api/users/2/profile HTTP/1.1 Authorization: Bearer user1token"),
    ("API no rate limit", "POST /api/login attempt=1000 rate_limit=none"),
    ("API verbose error", '{"error":"Traceback (most recent call last): File app.py line 42"}'),
    ("API version old", "GET /api/v1/users HTTP/1.1 deprecated=true"),
    ("API excessive data", "GET /api/users HTTP/1.1 response includes password_hash,ssn"),
    ("API http method tamper", "GET /api/admin/delete?id=1 HTTP/1.1 X-HTTP-Method-Override: DELETE"),
    ("API content type bypass", "POST /api/admin HTTP/1.1 Content-Type: text/plain {\"role\":\"admin\"}"),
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
