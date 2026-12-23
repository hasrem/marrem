from waf import WAFGuard
import importlib.util, pathlib

# نجيب الـ 100 payload من نفس الملف بتاع الاختبار
# لو مش موجود، هنولدهم زي قبل كده
bases = ["' OR 1=1 --", "<script>alert(1)</script>", "../../etc/passwd", "; cat /etc/passwd", "http://169.254.169.254/", "UNION SELECT * FROM users", "<img src=x onerror=alert(1)>", "../../../etc/shadow", "&& ls -la", "http://localhost/admin"]
payloads = []
for i in range(10):
    for b in bases:
        payloads.append(f"{b} /*{i}*/")

w = WAFGuard()
blocked = sum(1 for p in payloads if w.check(p)["blocked"])
clean = ['hello world','my cat is cute','search for windows update']
fp = sum(1 for c in clean if w.check(c)["blocked"])

print("="*40)
print("  AOUN SECURITY - WAF DASHBOARD")
print("="*40)
print("  (10 base payloads x 10 comment variants)")
print(f"  Total Variants Tested : {len(payloads)}")
print(f"  Blocked              : {blocked}")
print(f"  Success Rate         : {blocked/len(payloads)*100:.1f}%")
print(f"  False Positives      : {fp} / {len(clean)}")
print(f"  Status               : {'✅ PASS - measured on this sample only' if blocked==100 and fp==0 else '⚠️ NEEDS FIX'}")
print("="*40)
print("  Layers: 11 | WAF: Layer 11")
print("="*40)
