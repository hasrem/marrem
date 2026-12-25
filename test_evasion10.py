from waf import WAFGuard
w = WAFGuard()
cases = [
 ("ssti jinja math",
  "{{7*7}}"),
 ("ssti jinja config",
  "{{config.items()}}"),
 ("ssti jinja class",
  "{{''.__class__.__mro__}}"),
 ("ssti dollar",
  "${7*7}"),
 ("ssti hash",
  "#{7*7}"),
 ("ssti erb",
  "<%= 7*7 %>"),
 ("ssti jinja os",
  "{{self.__dict__}}"),
 ("ssti filter",
  "{{7*'7'}}"),
 ("nosql gt",
  '{"user": {"$gt": ""}}'),
 ("nosql ne",
  '{"pass": {"$ne": null}}'),
 ("nosql regex",
  '{"user": {"$regex": "^a"}}'),
 ("nosql where",
  '{"$where": "sleep(1000)"}'),
 ("nosql or",
  "' || '1'=='1"),
 ("nosql bracket",
  "user[$gt]=&pass[$gt]="),
 ("nosql comment",
  "admin'//"),
 ("ldap inj",
  "*)(uid=*))(|(uid=*"),
]
for name, payload in cases:
    r = w.check(payload)
    print(name,
          "BLOCKED" if r["blocked"]
          else "ALLOWED",
          r.get("category", ""))
