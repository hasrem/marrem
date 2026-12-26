from waf import WAFGuard
waf = WAFGuard()

cases = [
    ("Negative quantity", "POST /cart/add item=1 quantity=-5"),
    ("Negative price", "POST /checkout price=-100"),
    ("Zero price", "POST /checkout total=0.00 item=premium"),
    ("Price tamper", "POST /checkout item=iphone price=1"),
    ("Discount over 100", "POST /checkout discount=150%"),
    ("Coupon stacking", "POST /checkout coupon=A coupon=B coupon=C"),
    ("Skip payment step", "POST /order/confirm payment_status=skipped"),
    ("Workflow bypass", "POST /checkout step=3 skip_step=2"),
    ("Currency confusion", "POST /pay amount=100 currency=JPY rate=USD"),
    ("Integer overflow qty", "POST /cart/add quantity=9999999999"),
    ("Float rounding abuse", "POST /transfer amount=0.001 rounding=down"),
    ("Refund abuse", "POST /refund order=123 amount=9999 original=10"),
    ("Trial abuse", "POST /trial extend=true days=9999"),
    ("Referral self", "POST /referral referrer=self bonus=100"),
    ("Points negative redeem", "POST /points/redeem points=-1000"),
    ("Free shipping tamper", "POST /checkout shipping=-50 total=10"),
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
