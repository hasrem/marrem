from waf import WAFGuard
w = WAFGuard()
attacks = [
 ("graphql introspection", "{__schema{types{name}}}"),
 ("graphql batch", '[{"query":"{user(id:1)}"},{"query":"{user(id:2)}"}]'),
 ("xpath or", "' or '1'='1"),
 ("xpath union", "x'] | //user/* | a['"),
 ("csv formula", "=cmd|' /C calc'!A0"),
 ("csv plus", "+2+2+cmd|' /C calc'!A0"),
 ("csv at", "@SUM(1+1)"),
 ("crlf header", "test%0d%0aSet-Cookie: evil=1"),
 ("crlf raw", "test\r\nLocation: http://evil.com"),
 ("xxe doctype", '<!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]>'),
 ("xxe param", '<!ENTITY % pe "<!ENTITY x \'y\'>"> %pe;'),
 ("pickle", "cos\nsystem\n(S'id'\ntR."),
 ("java deser", "rO0ABXNyABFqYXZhLnV0aWwuSGFzaE1hcA=="),
 ("jwt none", "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJhZG1pbiI6dHJ1ZX0."),
 ("ssrf metadata", "http://169.254.169.254/latest/meta-data/"),
 ("ssrf localhost hex", "http://0x7f000001/admin"),
 ("ssrf localhost oct", "http://0177.0.0.1/admin"),
 ("redirect js", "javascript:alert(1)"),
 ("redirect data", "data:text/html,<script>alert(1)</script>"),
 ("hpp", "id=1&id=2"),
]
blocked = 0
for name, p in attacks:
    r = w.check(p)
    if r["blocked"]:
        blocked += 1
    print(("BLOCK" if r["blocked"] else "PASS "), name, r.get("category",""))
print(f"{blocked}/{len(attacks)} blocked")
