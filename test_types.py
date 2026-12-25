from waf import WAFGuard
w = WAFGuard()
for p in [None, 123, 4.5, True, b"<script>", ["<script>"], {"a": 1}, ""]:
    try:
        print(repr(p)[:30], w.check(p))
    except Exception as e:
        print(repr(p)[:30], "CRASH", type(e).__name__, e)
