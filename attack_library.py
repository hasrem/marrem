# AOUN - Attack Library V1
# Independent file - Attack forms and keywords only
# Defense is in defense_library_v2.py - Do not mix

ATTACK_LIBRARY = {
    "ScriptKiddie": [
        "or 1=1", "' or '1'='1", "admin' --", "' or 1=1 --",
        "<script>alert(1)</script>", "alert(1)",         
    ],
    "SQLInjection": [
        "union select", "union all select", "drop table",
        "insert into", "delete from", "update set",
        "select * from", "'--", "/*", "xp_cmdshell",
        "information_schema", "sleep(", "benchmark("
    ],
    "XSS": [
        "<script", "</script>", "javascript:", "onerror=",
        "onload=", "onclick=", "<img", "<svg", "document.cookie",
        "eval(", "alert("
    ],
    "PathTraversal": [
        "../", "..\\", "/etc/passwd", "/etc/shadow",
        "boot.ini", "win.ini", "....//"
    ],
    "CommandInjection": [
        "; ls", "; cat", "| cat", "&& ls", "&& cat",
        "`id`", "$(id)", "; id", "| id", "wget http",
        "curl http", "nc -e", "bash -i"
    ],
    "LFI_RFI": [
        "php://filter", "php://input", "data://",
        "file://", "expect://", "?file=http", "?page=http"
    ],
    "XXE": [
        "<!entity", "<!doctype", "system \"file:",
        "system 'file:"
    ],
    "SSRF": [
        "169.254.169.254", "localhost/admin",
        "127.0.0.1/admin", "metadata.google"
    ],
    "NoSQLInjection": [
        "$gt", "$ne", "$where", "{$gt:", "[$ne]"
    ],
    "ScannerTools": [
        "sqlmap", "nikto", "nmap", "dirbuster",
        "gobuster", "hydra", "metasploit"
    ]
}

def normalize(text):
    import re
    from urllib.parse import unquote_plus
    for _ in range(3):
        d = unquote_plus(text)
        if d == text: break
        text = d
    text = text.lower().replace('/**/', ' ')
    return re.sub(r'\s+', ' ', text)

def detect_attack(query):
    q = normalize(query)
    for category, keywords in sorted(ATTACK_LIBRARY.items(), key=lambda kv: kv[0] == "ScriptKiddie"):
        for keyword in keywords:
            if keyword.lower() in q:
                return {
                    "blocked": True,
                    "category": category,
                    "keyword": keyword,
                    "query": query
                }
    return {"blocked": False, "category": None, "keyword": None, "query": query}

if __name__ == "__main__":
    print("=== AOUN Attack Library V1 - Test ===")
    tests = [
        "hello",
        "or 1=1",
        "<script>alert(1)</script>",
        "union select password from users",
        "../../etc/passwd",
        "; cat /etc/passwd",
        "sqlmap"
    ]
    for t in tests:
        result = detect_attack(t)
        status = "BLOCKED" if result["blocked"] else "ALLOWED"
        print(f"{status} | {result['category']} | {t}")
    print("Attack Library Complete: 10 categories")
