import sys
from waf import WAFGuard
w = WAFGuard()

benign = [
    "hello world", "my name is Ahmed", "O'Brien", "it's a nice day",
    "select your favorite color", "union jack flag history",
    "how to drop a table in woodworking", "insert coin to continue",
    "update my profile picture", "delete my account please",
    "price < 100 and > 50", "a & b testing", "email me at a@b.com",
    "the script of the movie", "javascript tutorial for beginners",
    "1 + 1 = 2", "100% sure", "path/to/file.txt", "C:\\Users\\docs",
    "what is 5'6 in cm", "rock & roll", "fish and chips",
    "order by date please", "group by category", "where is the station",
    "admin panel design ideas", "password strength tips",
    "how to hack-proof your wifi", "cookie recipe with chocolate",
    "session starts at 9am", "token of appreciation",
]
fp = [p for p in benign if w.check(p)["blocked"]]
for p in fp:
    print("FALSE POSITIVE:", repr(p))
print(f"{len(benign)-len(fp)}/{len(benign)} benign passed, {len(fp)} false positives")
sys.exit(1 if fp else 0)
