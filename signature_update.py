import json, os
print("=== AOUN Signature Auto-Update v2.1 ===")
SIGN_FILE = "signatures.json"
if not os.path.exists(SIGN_FILE):
    sigs = ["' OR '1'='1", "<script>", "../", "UNION SELECT", "DROP TABLE"]
    json.dump(sigs, open(SIGN_FILE, "w"))
    print(f"Created {SIGN_FILE} with {len(sigs)} signatures")
else:
    sigs = json.load(open(SIGN_FILE))
print(f"Loaded: {len(sigs)} signatures")
# محاكاة هجمة جديدة مش معروفة
new_attack = "EXEC xp_cmdshell"
if new_attack.lower() not in [s.lower() for s in sigs]:
    sigs.append(new_attack)
    json.dump(sigs, open(SIGN_FILE, "w"))
    print(f"LEARNED NEW: {new_attack} -> Added to DB")
print(f"Total now: {len(sigs)} signatures")
print(f"Signatures: {sigs}")
print("Signature Update: PASS")
