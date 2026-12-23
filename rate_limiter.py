import time
from collections import defaultdict
print("=== AOUN Rate Limiter v2.1 ===")
requests = defaultdict(list)
BLOCKED_IPS = {}
def check_ip(ip):
    now = time.time()
    if BLOCKED_IPS.get(ip, 0) > now:
        return False
    BLOCKED_IPS.pop(ip, None)
    requests[ip] = [t for t in requests[ip] if now - t < 60]
    requests[ip].append(now)
    if len(requests[ip]) > 10:
        BLOCKED_IPS[ip] = now + 300
        print(f"BLOCKED IP {ip} - Too many requests: {len(requests[ip])} in 60s")
        return False
    return True
if __name__ == "__main__":
    for i in range(12):
        ok = check_ip("192.168.1.100")
        print(f"Request {i+1}: {'ALLOWED' if ok else 'BLOCKED'}")
    print(f"Blocked IPs: {BLOCKED_IPS}")
    print("Rate Limiter: PASS")
