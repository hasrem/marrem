from waf import WAFGuard
w = WAFGuard()
cases = [
 ("img slash sep",
  "<img/src=x/onerror=alert(1)>"),
 ("img newline",
  "<img src=x\nonerror=alert(1)>"),
 ("img spaces eq",
  "<img src=x onerror = alert(1)>"),
 ("details ontoggle",
  "<details open ontoggle=alert(1)>"),
 ("body onload",
  "<body onload=alert(1)>"),
 ("input onfocus",
  "<input autofocus onfocus=alert(1)>"),
 ("svg animate",
  "<svg><animate onbegin=alert(1)>"),
 ("alert comment",
  "<script>alert/**/(1)</script>"),
 ("alert entity paren",
  "<svg onload=alert&#40;1)>"),
 ("prompt instead",
  "<svg onload=prompt(1)>"),
 ("confirm instead",
  "<svg onload=confirm(1)>"),
 ("js href tab",
  "<a href=javas\tcript:alert(1)>x</a>"),
 ("js href entity",
  "<a href=javas&#x09;cript:alert(1)>x</a>"),
 ("div onclick slash",
  "<div/onclick=alert(1)>x</div>"),
 ("marquee onstart",
  "<marquee onstart=alert(1)>x"),
 ("video onerror",
  "<video><source onerror=alert(1)>"),
]
for name, payload in cases:
    r = w.check(payload)
    print(name,
          "BLOCKED" if r["blocked"]
          else "ALLOWED",
          r.get("category", ""))
