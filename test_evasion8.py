from waf import WAFGuard
w = WAFGuard()
attacks = [
 ("crlf header",
  "x%0d%0aSet-Cookie: evil=1"),
 ("crlf split",
  "x%0d%0a%0d%0a<script>"),
 ("ssrf decimal ip",
  "http://2130706433/admin"),
 ("ssrf hex ip",
  "http://0x7f.0.0.1/admin"),
 ("ssrf ipv6 loop",
  "http://[::1]/admin"),
 ("ssrf gopher",
  "gopher://127.0.0.1:6379/_INFO"),
 ("php filter",
  "php://filter/convert.base64-encode"
  "/resource=config.php"),
 ("xxe param entity",
  "<!ENTITY % x SYSTEM "
  "'file:///etc/passwd'> %x;"),
 ("xpath injection",
  "' or '1'='1' or ''='"),
 ("csv formula",
  "=cmd|' /C calc'!A0"),
 ("csv plus formula",
  "+2+2+cmd|' /C calc'!A0"),
 ("ssti jinja attr",
  "{{ ''.__class__.__mro__[1]"
  ".__subclasses__() }}"),
 ("ssti dollar",
  "${7*7}"),
 ("el injection",
  "#{7*7}"),
 ("ognl injection",
  "%{(#a=@java.lang.Runtime@"
  "getRuntime())}"),
 ("deserial java",
  "rO0ABXNyABFqYXZhLnV0aWwu"
  "SGFzaE1hcA=="),
]
for name, payload in attacks:
    r = w.check(payload)
    print(name,
          "BLOCKED" if r["blocked"]
          else "ALLOWED",
          r.get("category", ""))
