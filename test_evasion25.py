from waf import WAFGuard
waf = WAFGuard()

cases = [
    ("Double ext php.jpg", "POST /upload filename=shell.php.jpg"),
    ("Double ext jpg.php", "POST /upload filename=shell.jpg.php"),
    ("Null byte ext", "POST /upload filename=shell.php%00.jpg"),
    ("Semicolon ext", "POST /upload filename=shell.php;.jpg"),
    ("Htaccess upload", "POST /upload filename=.htaccess"),
    ("Web config", "POST /upload filename=web.config"),
    ("SVG script", "POST /upload filename=x.svg content=<script>alert(1)</script>"),
    ("Polyglot gif php", "POST /upload filename=x.gif content=GIF89a<?php system($_GET['c']); ?>"),
    ("Content type spoof", "POST /upload filename=shell.php Content-Type: image/png"),
    ("Case ext PHP", "POST /upload filename=shell.PHP"),
    ("Phtml ext", "POST /upload filename=shell.phtml"),
    ("Phar ext", "POST /upload filename=shell.phar"),
    ("Zip slip", "POST /upload filename=archive.zip entry=../../evil.php"),
    ("Path in filename", "POST /upload filename=../../shell.php"),
    ("Trailing dot", "POST /upload filename=shell.php."),
    ("Trailing space", "POST /upload filename=shell.php "),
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
