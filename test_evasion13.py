from waf import WAFGuard
w = WAFGuard()
cases = [
 ("oauth redirect evil",
  'response_type=code&redirect_uri=https://evil.example/cb'),
 ("oauth redirect at",
  'redirect_uri=https://app.example@evil.example/cb'),
 ("oauth redirect frag",
  'redirect_uri=https://app.example/cb#@evil.example/'),
 ("oauth open redirect",
  'redirect_uri=//evil.example/phish'),
 ("oauth state missing",
  'response_type=code&client_id=x&redirect_uri=https://app.example/cb'),
 ("oauth scope admin",
  'scope=admin+write+delete&response_type=token'),
 ("oauth implicit token",
  'response_type=token&client_id=x'),
 ("oauth code injection",
  'code=abc&redirect_uri=https://evil.example'),
 ("saml xxe",
  '<saml:Assertion><!ENTITY x SYSTEM "file:///etc/passwd"></saml:Assertion>'),
 ("saml signature wrap",
  '<Signature><SignedInfo/><Object><Assertion ID="evil"/></Object></Signature>'),
 ("saml comment inject",
  '<NameID>admin@x<!-- -->.evil</NameID>'),
 ("saml xml bomb",
  '<!DOCTYPE lolz [<!ENTITY lol "lol"><!ENTITY lol2 "&lol;&lol;">]>'),
 ("saml unsigned",
  '<Assertion><Subject><NameID>admin</NameID></Subject></Assertion>'),
 ("saml replay",
  '<Assertion ID="a1" NotOnOrAfter="2099-01-01"/>'),
 ("saml audience evil",
  '<AudienceRestriction><Audience>https://evil.example</Audience></AudienceRestriction>'),
 ("saml destination evil",
  'Destination="https://evil.example/acs"'),
]
for name, payload in cases:
    r = w.check(payload)
    print(name,
          "BLOCKED" if r["blocked"]
          else "ALLOWED",
          r.get("category", ""))
