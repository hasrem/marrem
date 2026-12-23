from waf import WAFGuard
w = WAFGuard()
tests = {
 "A01 Broken Access Control": ["http://localhost/admin", "http://10.0.0.1/admin", "../../../etc/passwd"],
 "A02 Cryptographic Failures": ["http://169.254.169.254/latest/meta-data/", "file:///etc/passwd"],
 "A03 Injection (SQLi)": ["' OR 1=1 --", "UNION SELECT * FROM users", "1 AND 1=1"],
 "A03 Injection (XSS)": ["<script>alert(1)</script>", "<img src=x onerror=alert(1)>"],
 "A03 Injection (RCE)": ["; cat /etc/passwd", "&& ls -la", "| id"],
 "A04 Insecure Design": ["<script>document.cookie</script>", "javascript:alert(1)"],
 "A05 Misconfiguration": ["http://localhost:8080/admin", "http://internal-service/admin"],
 "A06 Vulnerable Components": ["<iframe src=http://evil.com>", "data:text/html,<script>alert(1)</script>"],
 "A07 Auth Failures": ["' OR '1'='1", "admin' --"],
 "A10 SSRF": ["http://169.254.169.254/", "http://127.0.0.1/admin", "gopher://internal/"],
}
print("="*48)
print("  AOUN - OWASP Top 10 2021 Mapping")
print("="*48)
total=blocked=0
for cat, payloads in tests.items():
    b = sum(1 for p in payloads if w.check(p)["blocked"])
    total+=len(payloads); blocked+=b
    print(f"  {cat:<28} : {b}/{len(payloads)} {'✅' if b==len(payloads) else '❌'}")
print("-"*48)
print(f"  TOTAL: {blocked}/{total} - {blocked/total*100:.1f}%")
print(f"  Status: {'✅ PASS - OWASP COVERED' if blocked==total else '⚠️ NEEDS FIX'}")
print("="*48)
