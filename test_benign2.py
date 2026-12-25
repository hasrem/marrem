from waf import WAFGuard
w = WAFGuard()
cases = [
 ("sql tutorial",
  "SELECT name, age FROM students"
  " WHERE age > 18"),
 ("sql join lesson",
  "how to use UNION in SQL queries?"),
 ("html lesson",
  "the <div> tag creates a section"),
 ("js lesson",
  "use alert() to show a message"),
 ("python code",
  "import os; print(os.getcwd())"),
 ("math braces",
  "solve {2x + 3 = 7} for x"),
 ("url with params",
  "example.com/search?q=shoes&page=2"),
 ("file path win",
  "open C:\\Users\\Ahmed\\Documents"),
 ("json data",
  '{"name": "ahmed", "age": 25}'),
 ("regex lesson",
  "pattern [a-z]+ matches letters"),
 ("shell lesson",
  "ls -la lists all files"),
 ("git lesson",
  "git commit -m 'first commit'"),
 ("css code",
  "body { color: red; margin: 0; }"),
 ("percent text",
  "discount is 50%25 today only"),
 ("quote sentence",
  'he said "hello" and left'),
 ("semicolon text",
  "bring pens; paper; and books"),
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
