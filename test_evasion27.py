from waf import WAFGuard
waf = WAFGuard()

cases = [
    ("MD5 password", "POST /register password_hash=md5(secret)"),
    ("SHA1 password", "POST /register password_hash=sha1(secret)"),
    ("DES encryption", "POST /encrypt algo=des key=12345678"),
    ("ECB mode", "POST /encrypt algo=aes-ecb data=hello"),
    ("RC4 cipher", "POST /encrypt algo=rc4 key=abc"),
    ("Hardcoded key", "GET /config hardcoded_key=supersecret123"),
    ("Weak random", "POST /token random=math.random seed=1"),
    ("Predictable IV", "POST /encrypt iv=0000000000000000"),
    ("No salt hash", "POST /register hash=sha256(password) salt=none"),
    ("Base64 as encryption", "POST /store encryption=base64 data=dGVzdA=="),
    ("JWT none alg", "GET /api Authorization: Bearer eyJhbGciOiJub25lIn0.eyJhZG1pbiI6dHJ1ZX0."),
    ("JWT weak secret", "POST /auth jwt_secret=secret123"),
    ("TLS verify off", "GET /fetch url=https://x.com verify_ssl=false"),
    ("Expired cert accept", "GET /fetch accept_expired_cert=true"),
    ("Padding oracle probe", "POST /decrypt padding_error=true probe=1"),
    ("Timing compare", "POST /login compare=string_equals timing_leak=true"),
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
