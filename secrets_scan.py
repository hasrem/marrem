import os, re
print("=== AOUN Secrets Scan ===")
patterns = ["password\\s*=", "api_key", "secret", "1234", "token\\s*="]
found = 0
for f in os.listdir("."):
    if f.endswith(".py"):
        with open(f, errors="ignore") as file:
            for i, line in enumerate(file, 1):
                for p in patterns:
                    if re.search(p, line, re.IGNORECASE):
                        print(f"WARNING {f}:{i} - {line.strip()[:60]}")
                        found += 1
if found == 0:
    print("SECRETS SCAN: PASS - No secrets found")
else:
    print(f"Found {found} warnings - Review them")
