from attack_library import detect_attack
from aoun_config import MODEL, ENVIRONMENT, WAF_LABEL, FOOTNOTE

ATTACKS = ["1 OR 1=1", "'; DROP TABLE users;--", "<script>alert(1)</script>",
           "../../etc/passwd", "admin'--", "UNION SELECT password FROM users"]
BENIGN = ["hello world", "select a gift for my mother", "price is 1=1 deal",
          "how to drop a table tennis ball", "internal meeting notes", "my password manager tips"]

def run(samples):
    return [(s, detect_attack(s)) for s in samples]

if __name__ == "__main__":
    atk, ben = run(ATTACKS), run(BENIGN)
    tp = sum(r["blocked"] for _, r in atk)
    fp = sum(r["blocked"] for _, r in ben)
    print("=" * 40)
    print("AOUN WAF Report - measured")
    print(MODEL); print(ENVIRONMENT); print(WAF_LABEL)
    print(f"Attacks blocked: {tp}/{len(atk)}")
    print(f"False positives: {fp}/{len(ben)}")
    for s, r in atk:
        if not r["blocked"]: print("MISSED:", s)
    for s, r in ben:
        if r["blocked"]: print("FALSE POS:", s, "->", r["category"], r["keyword"])
    print(FOOTNOTE)
