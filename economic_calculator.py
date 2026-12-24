# AOUN - Economic Calculator
# بيحسب التوفير من الـ WAF

def calc(employees=50, avg_breach_cost=250000, prob_without=0.35, waf_block_rate=0.90):
    # تكلفة الاختراق المتوقعة من غير حماية
    expected_loss_without = avg_breach_cost * prob_without
    # Expected loss with WAF (assumed block rate, not measured)
    expected_loss_with = avg_breach_cost * prob_without * (1 - waf_block_rate)
    saved = expected_loss_without - expected_loss_with
    # تكلفة AOUN
    aoun_cost = 15000
    roi = ((saved - aoun_cost) / aoun_cost * 100) if aoun_cost else 0
    print("="*42)
    print("  AOUN - Economic Calculator")
    print("="*42)
    print(f"  Employees            : {employees}")
    print(f"  Avg Breach Cost      : ${avg_breach_cost:,}")
    print(f"  Breach Prob. (No WAF): {prob_without*100:.0f}%")
    print(f"  WAF Block Rate (assumed)       : {waf_block_rate*100:.0f}%")
    print("-"*42)
    print(f"  Expected Loss (No WAF): ${expected_loss_without:,.0f}")
    print(f"  Expected Loss (With)  : ${expected_loss_with:,.0f}")
    print(f"  Money Saved          : ${saved:,.0f}")
    print(f"  AOUN Cost            : ${aoun_cost:,}")
    print(f"  ROI                  : {roi:.0f}%")
    print("="*42)
    print("  Status: ✅ estimate only - inputs are assumptions")
    print("="*42)

if __name__ == "__main__":
    import sys
    # تقدر تغير الأرقام: python3 economic_calculator.py 100 500000
    emp = int(sys.argv[1]) if len(sys.argv)>1 else 50
    cost = int(sys.argv[2]) if len(sys.argv)>2 else 250000
    calc(employees=emp, avg_breach_cost=cost)
