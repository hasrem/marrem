from anomaly import AnomalyGuard
benign = ["red shoes size 42", "blue shirt cotton", "search laptop bag", "hello how are you",
          "price of phone case", "book about history", "green dress medium", "coffee mug white",
          "winter jacket large", "school bag black"]
g = AnomalyGuard().train(benign)
for b in benign[:3]:
    r = g.check(b); assert not r["blocked"], (b, r); print("ALLOW", r, b)
weird = "aGVsbG8=;|&$(){}[]<>\\^~`%#@!*+-_=/" * 3
r = g.check(weird); assert r["blocked"], r; print("BLOCK", r)
print("anomaly 4/4 PASS")
