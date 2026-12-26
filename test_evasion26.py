from waf import WAFGuard
waf = WAFGuard()

cases = [
    ("Rebind domain", "GET /fetch?url=http://rebind.evil.com/"),
    ("TTL zero rebind", "GET /fetch?url=http://x.evil.com/ ttl=0"),
    ("Decimal IP localhost", "GET /fetch?url=http://2130706433/admin"),
    ("Hex IP localhost", "GET /fetch?url=http://0x7f000001/admin"),
    ("Octal IP localhost", "GET /fetch?url=http://0177.0.0.1/admin"),
    ("IPv6 localhost", "GET /fetch?url=http://[::1]/admin"),
    ("IPv6 mapped v4", "GET /fetch?url=http://[::ffff:127.0.0.1]/admin"),
    ("0.0.0.0 bypass", "GET /fetch?url=http://0.0.0.0/admin"),
    ("Metadata GCP header", "GET /fetch?url=http://metadata.google.internal/ Metadata-Flavor: Google"),
    ("Redirect to internal", "GET /fetch?url=http://evil.com/redir?to=http://127.0.0.1/"),
    ("URL parse confusion @", "GET /fetch?url=http://expected.com@127.0.0.1/"),
    ("URL fragment confusion", "GET /fetch?url=http://127.0.0.1#@expected.com/"),
    ("DNS rebinding nip.io", "GET /fetch?url=http://127.0.0.1.nip.io/admin"),
    ("Localhost subdomain", "GET /fetch?url=http://localhost.evil.com/admin"),
    ("Short IP 127.1", "GET /fetch?url=http://127.1/admin"),
    ("Enclosed alphanumeric", "GET /fetch?url=http://①②⑦.0.0.1/admin"),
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
