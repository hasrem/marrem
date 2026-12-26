from waf import WAFGuard
waf = WAFGuard()

cases = [
    ("Parallel coupon", "POST /redeem coupon=SAVE50 parallel=20"),
    ("Coupon reuse", "POST /redeem coupon=SAVE50 reuse=true"),
    ("Double withdraw", "POST /withdraw amount=100 double_spend=true"),
    ("Concurrent transfer", "POST /transfer amount=500 concurrent=10"),
    ("No lock transfer", "POST /transfer amount=500 lock=none"),
    ("Race window", "POST /checkout race_window=50ms"),
    ("TOCTOU file", "GET /file?path=/tmp/x toctou=true"),
    ("Limit bypass parallel", "POST /api/limit parallel_requests=100"),
    ("Gift card race", "POST /giftcard/redeem code=ABC race=true"),
    ("Balance negative race", "POST /withdraw amount=1000 balance_check=skip"),
    ("Idempotency missing", "POST /payment amount=99 idempotency_key=none"),
    ("Same token parallel", "POST /vote token=xyz parallel=50"),
    ("Stock oversell", "POST /buy item=1 stock=1 concurrent_buyers=20"),
    ("OTP race", "POST /otp/verify code=123456 parallel_attempts=30"),
    ("Password reset race", "POST /reset token=abc reuse_token=true"),
    ("Session race fixation", "POST /login session_race=true"),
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
