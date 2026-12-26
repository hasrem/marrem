from waf import WAFGuard
waf = WAFGuard()

cases = [
    ("CL.TE smuggle", "POST / HTTP/1.1 Content-Length: 13 Transfer-Encoding: chunked 0 SMUGGLED"),
    ("TE.CL smuggle", "POST / HTTP/1.1 Transfer-Encoding: chunked Content-Length: 6 0 X"),
    ("TE space before colon", "POST / HTTP/1.1 Transfer-Encoding : chunked"),
    ("TE tab value", "POST / HTTP/1.1 Transfer-Encoding:\tchunked"),
    ("TE xchunked", "POST / HTTP/1.1 Transfer-Encoding: xchunked"),
    ("TE underscore", "POST / HTTP/1.1 Transfer_Encoding: chunked"),
    ("Duplicate CL", "POST / HTTP/1.1 Content-Length: 5 Content-Length: 10"),
    ("CL semicolon", "POST / HTTP/1.1 Content-Length: 5; foo=bar"),
    ("CL space colon", "POST / HTTP/1.1 Content-Length : 5"),
    ("CL vertical tab", "POST / HTTP/1.1 Content-Length:\x0b5"),
    ("Obs fold TE", "GET / HTTP/1.1 Foo: bar  Transfer-Encoding: chunked"),
    ("Duplicate TE", "POST / HTTP/1.1 Transfer-Encoding: chunked Transfer-Encoding: identity"),
    ("TE fold value", "POST / HTTP/1.1 Transfer-Encoding:  chunked"),
    ("CL0 second request", "POST / HTTP/1.1 X: y Content-Length: 0 GET /admin HTTP/1.1"),
    ("TE chunked semicolon", "POST / HTTP/1.1 Transfer-Encoding: chunked;"),
    ("CL plus sign", "POST / HTTP/1.1 Content-Length: +5"),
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
