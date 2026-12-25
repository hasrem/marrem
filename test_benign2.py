from waf import WAFGuard
w = WAFGuard()
payloads = [
 "Hello {{name}}, welcome to our store",
 "Your total is ${amount} EGP",
 "Price is $5, discount $10",
 '{"name": "Ahmed", "age": 30}',
 "cn=Ahmed,ou=users,dc=company,dc=com",
 "if (a && b) { return true; }",
 "Meeting at 5; bring your laptop",
 "How do I use curl to download a file?",
 "SELECT name FROM products WHERE price > 100",
 "The cat sat on the mat",
 "2 * 3 = 6 and 10 / 2 = 5",
 "Email me at ahmed@company.com (uid=123)",
 "Order #1234: 3 items, total 450 EGP",
 "I love C++ and C# programming",
 "Path: C:\\Users\\Ahmed\\Documents",
 "50% off today only!",
 "مرحبا بكم في متجرنا، الخصم ٥٠٪",
 "Template: Dear {customer}, your order {id} shipped",
 "function add(a, b) { return a + b; }",
 "https://company.com/products?id=5&sort=price",
]
fp = 0
for p in payloads:
    r = w.check(p)
    if r["blocked"]:
        fp += 1
        print("FALSE POS:", p, "->", r.get("category"), r.get("pattern"))
print(f"\nallowed {len(payloads)-fp}/{len(payloads)}  false_pos {fp}")
