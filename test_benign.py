from waf import WAFGuard
w = WAFGuard()
cases = [
 ("plain greeting",
  "hello world, how are you?"),
 ("book title",
  "select a book from the shelf"),
 ("union word",
  "the union jack flag history"),
 ("script word",
  "script writing class on monday"),
 ("alert word",
  "alert system maintenance tonight"),
 ("name apostrophe",
  "my name is O'Brien"),
 ("email address",
  "contact me at ahmed@example.com"),
 ("template greeting",
  "hello {{ name }}, welcome back"),
 ("price braces",
  "total price is ${50} only"),
 ("localhost docs",
  "open localhost in your browser"),
 ("relative link",
  "see ../images/logo.png please"),
 ("password field",
  "password = mysecret123"),
 ("cmd tutorial",
  "open cmd prompt and type dir"),
 ("java error",
  "java runtime error on startup"),
 ("cookie recipe",
  "set cookie timer for 10 minutes"),
 ("drop word",
  "drop by the office tomorrow"),
]
bad = 0
for name, payload in cases:
    r = w.check(payload)
    if r["blocked"]:
        bad += 1
    print(name,
          "BLOCKED" if r["blocked"]
          else "ALLOWED",
          r.get("category", ""))
print("false positives:",
      bad, "/", len(cases))
