from campaign import CampaignGuard

def test_slow_scan_detected():
    g = CampaignGuard()
    r = None
    for i, p in enumerate(["/.env", "/.git/config", "/admin"]):
        r = g.record("1.2.3.4", p, status=404, ua="curl", now=1000 + i * 60)
    assert r["blocked"] and "sensitive_paths:3" in r["reason"]

def test_normal_user_passes():
    g = CampaignGuard()
    r = None
    for i, p in enumerate(["/", "/about", "/products", "/contact"]):
        r = g.record("5.6.7.8", p, status=200, ua="Mozilla", now=1000 + i * 30)
    assert not r["blocked"] and r["score"] == 0

def test_old_events_expire():
    g = CampaignGuard(window=300)
    g.record("9.9.9.9", "/.env", 404, "curl", now=1000)
    g.record("9.9.9.9", "/admin", 404, "curl", now=1010)
    r = g.record("9.9.9.9", "/", 200, "Mozilla", now=2000)
    assert not r["blocked"]

if __name__ == "__main__":
    test_slow_scan_detected(); test_normal_user_passes(); test_old_events_expire()
    print("campaign 3/3 PASS")
