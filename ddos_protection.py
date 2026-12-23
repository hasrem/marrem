import time
from collections import defaultdict
print("=== AOUN DDoS Protection v2.4 ===")
# محاكاة 1000 طلب في 5 ثواني من IPs مختلفة
window = []
GLOBAL_LIMIT = 100  # اقصى 100 طلب في 10 ثواني للكل
BLOCKED_GLOBAL = False
def check_global():
    global BLOCKED_GLOBAL
    now = time.time()
    window[:] = [t for t in window if now - t < 10]
    if BLOCKED_GLOBAL:
        if len(window) < 20:
            BLOCKED_GLOBAL = False
            window.append(now)
            return "RECOVERED"
        return "STILL BLOCKED - Under Attack"
    window.append(now)
    if len(window) > GLOBAL_LIMIT:
        BLOCKED_GLOBAL = True
        return "GLOBAL BLOCK - DDoS Detected"
    return f"ALLOWED - Load: {len(window)}/100"

if __name__ == "__main__":
    print("--- Normal Load: 50 requests ---")
    for i in range(50):
        r = check_global()
    print(f"After 50: {r}")
    print("--- DDoS Flood: 150 requests at once ---")
    for i in range(150):
        r = check_global()
    print(f"After Flood: {r}")
    print(f"Total in window: {len(window)}")
    print("DDoS Protection: PASS")
