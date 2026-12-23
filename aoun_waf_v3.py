# AOUN - WAF V3
# Links Attack Library + Defense Library V2
# Independent file - Do not mix libraries

import datetime
from attack_library import detect_attack

try:
    from defense_library_v2 import HoneypotGuard
    honeypot = HoneypotGuard()
    DEFENSE_LINKED = True
except Exception as e:
    honeypot = None
    DEFENSE_LINKED = False
    print(f"Defense link note: {e}")

def log_attack(ip, query, status, category):
    time_now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    line = f"{time_now} | IP: {ip} | Query: {query} | Status: {status} | Category: {category}\n"
    with open("attacks.log", "a") as f:
        f.write(line)
    return line.strip()

def check_request(ip, path, query):
    # 1. Honeypot check from Defense Library
    if DEFENSE_LINKED and honeypot:
        try:
            result = honeypot.check_login(path.strip("/"), ip)
            # Support both object and dict results
            blocked = getattr(result, "blocked", None)
            if blocked is None and isinstance(result, dict):
                blocked = result.get("blocked")
            if blocked:
                log_attack(ip, path, "BLOCKED", "Honeypot")
                return "BLOCKED - Honeypot Trap"
        except Exception:
            pass

    # 2. Attack keywords check from Attack Library
    result = detect_attack(path + " " + query)
    if result["blocked"]:
        log_attack(ip, query, "BLOCKED", result["category"])
        return f"BLOCKED - {result['category']} - {result['keyword']}"

    # 3. Allowed
    log_attack(ip, query, "ALLOWED", "None")
    return f"ALLOWED - Received: {query}"

if __name__ == "__main__":
    print("=== AOUN WAF V3 - Linked Test ===")
    print(f"Defense Library Linked: {DEFENSE_LINKED}")
    tests = [
        ("127.0.0.1", "/test", "hello"),
        ("127.0.0.1", "/test", "or 1=1"),
        ("127.0.0.1", "/admin_old", "hello"),
        ("127.0.0.1", "/test", "<script>alert(1)</script>"),
        ("127.0.0.1", "/test", "union select password from users"),
    ]
    for ip, path, query in tests:
        print(check_request(ip, path, query))
    print("WAF V3 Complete: Attack + Defense linked")
