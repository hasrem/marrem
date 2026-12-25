import sys
from waf import WAFGuard
w = WAFGuard()

attacks = [
    "' OR '1'='1",                      # baseline
    "' oR '1'='1",                      # mixed case
    "'/**/OR/**/1=1--",                 # SQL comments
    "'%20OR%201=1--",                   # URL encoding
    "%27%20OR%201%3D1--",               # full URL encoding
    "%2527%2520OR%25201%253D1",         # double encoding
    "' OR 1 = 1 --",                    # extra spaces
    "'\tOR\t1=1--",                     # tabs
    "'\nOR\n1=1--",                     # newlines
    "UNION/**/SELECT/**/password",       # comment join
    "uni/**/on sel/**/ect",             # split keywords
    "<script>alert(1)</script>",        # baseline XSS
    "<ScRiPt>alert(1)</ScRiPt>",        # mixed case XSS
    "<script >alert(1)</script>",       # space in tag
    "%3Cscript%3Ealert(1)",             # encoded XSS
    "<img src=x onerror=alert(1)>",     # img onerror
    "<svg onload=alert(1)>",            # svg onload
    "javascript:alert(1)",              # js URI
    "java\tscript:alert(1)",            # tab in scheme
    "../../etc/passwd",                 # baseline traversal
    "..%2f..%2fetc%2fpasswd",           # encoded slash
    "..%252f..%252fetc%252fpasswd",     # double encoded slash
    "....//....//etc/passwd",           # dot doubling
    "; cat /etc/passwd",                # baseline cmd
    ";cat${IFS}/etc/passwd",            # IFS trick
    "$(cat /etc/passwd)",               # subshell
    "`cat /etc/passwd`",                # backticks
]
missed = [a for a in attacks if not w.check(a)["blocked"]]
for a in missed:
    print("MISSED:", repr(a))
print(f"{len(attacks)-len(missed)}/{len(attacks)} blocked, {len(missed)} missed")
sys.exit(1 if missed else 0)
