# AOUN - Attack Library V1
# Independent file - Attack forms and keywords only
# Defense is in defense_library_v2.py - Do not mix

ATTACK_LIBRARY = {
    "ScriptKiddie": [
        "or 1=1", "' or '1'='1", "admin' --", "' or 1=1 --",
        "<script>alert(1)</script>", "alert(1)", "hacked by", "defaced",         
    ],
    "SQL Injection": [
        "union select", "union all select", "drop table",
        "insert into", "delete from", "update set",
        "select * from", "'--", "xp_cmdshell",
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
    if text is None: text=''
    elif not isinstance(text,str): text=str(text)
    import re
    from urllib.parse import unquote_plus
    for _ in range(3):
        d = unquote_plus(text)
        if d == text: break
        text = d
    import html as _html, unicodedata as _ud
    for _ in range(3):
        e=_html.unescape(d)
        if e==d: break
        d=e
    d=_ud.normalize('NFKC',d)
    d=''.join(c for c in d if c not in '\u200b\u200c\u200d\ufeff')
    text = d
    import base64 as _b64
    for _tok in [t[i:] for t in re.findall(r'[A-Za-z0-9+/=_\-]{12,}', text) for i in range(4)]:
        try:
            _raw = _b64.b64decode(_tok + '=' * (-len(_tok) % 4), validate=False)
            _dec = _raw.decode('utf-8', 'ignore')
            if len(_dec) >= 8 and sum(c.isprintable() for c in _dec) / max(len(_dec),1) > 0.9:
                text += ' ' + _dec
        except Exception:
            pass
    import html as _html
    text = _html.unescape(text)
    text = re.sub(r'&(tab|newline|colon);', '', text, flags=re.I)
    text = text.lower().replace('/**/', ' ')
    return re.sub(r'\s+', ' ', text)

def _detect_keywords(query):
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

# --- Regex layer (added 2026-12-24): covers tautology SQLi, RCE, SSRF ---
import re as _re
_REGEX_PATTERNS = [
    ("SQL Injection", r"'\s*(or|and)\s+'?\w+'?\s*=\s*'?\w+"),
    ("SQL Injection", r"\b(or|and)\s+\d+\s*=\s*\d+"),
    ("SQL Injection", r"\binto\s+(outfile|dumpfile)\b"),
    ("SQL Injection", r"\b(waitfor\s+delay|benchmark\s*\(|sleep\s*\()"),
    ("XSS", r"<\s*(object|embed|form|iframe)\b"),
    ("Path Traversal", r"%c0%(af|9c)|%c1%9c|\.\.%c0"),
    ("RCE", r"(;|\|\||&&|\|)\s*(cat|ls|id|whoami|uname|pwd|nc|bash|sh|wget|curl)\b"),
    ("RCE", r"\$\([^)]*\)|`[^`]*\b(cat|ls|id|whoami|uname|pwd|nc|bash|sh|wget|curl|ping)\b[^`]*`"),
    ("RCE", r"\b(wget|curl)\s+https?://"),
    ("SSRF", r"://(127\.\d+\.\d+\.\d+|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(1[6-9]|2\d|3[01])\.\d+\.\d+|169\.254\.\d+\.\d+|0\.0\.0\.0)(?=/|:|\s|$)|\b(127\.\d+\.\d+\.\d+|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(1[6-9]|2\d|3[01])\.\d+\.\d+|169\.254\.\d+\.\d+|0\.0\.0\.0)(:\d+|/)"),
    ("SSRF", r"(localhost|\[::1\]|metadata\.google)"),
]
def detect_attack(query):
    result = _detect_keywords(query)
    if result["blocked"] and result["category"] != "ScriptKiddie":
        return result
    q = normalize(query)
    raw = '' if query is None else str(query).lower()
    global _COMPILED
    try:
        compiled=_COMPILED
    except NameError:
        compiled=_COMPILED=[(c,_re.compile(p)) for c,p in _REGEX_PATTERNS]
    if len(q)>2000 and not any(c in q for c in "'<;%/:.{$(=_\\0123456789`") and not any(w in q for w in ('into','waitfor','benchmark','sleep','wget','curl','localhost','metadata','internal','latest','constructor','windows','extractvalue','updatexml','formaction','bash')):
        compiled=[]
    for category, pattern in compiled:
        if pattern.search(q) or pattern.search(raw):
            return {"blocked": True, "category": category, "keyword": pattern.pattern}
    return result
_REGEX_PATTERNS += [
    ("SQL Injection", r"\b(or|and)\s*\(?\s*'\w+'\s*=\s*'\w+"),
    ("SQL Injection", r"\b(or|and)\s*\(\s*select\b"),
    ("XSS", r"<\s*(isindex|keygen)\b|formaction\s*="),
    ("RCE", r"\b(system|exec|popen|passthru|shell_exec)\s*\("),
    ("RCE", r"(;|\|\||&&|\|)\s*(ping|nmap|netstat|env|printenv)\b"),
    ("RCE", r"\bbash\s+-i\b|/dev/tcp/"),
    ("SSRF", r"\b(ftp|gopher|dict|file)://"),
    ("SSRF", r"internal[-_.]"),
]
_REGEX_PATTERNS += [
    ("SQL Injection", r";\s*(select|insert|update|delete|drop)\b"),
]
_REGEX_PATTERNS += [
    ("XSS", r"data\s*:\s*text/html|data\s*:\s*image/svg"),
]
_REGEX_PATTERNS += [
    ("SSRF", r"https?://\d{8,10}(/|:|$)"),
    ("SSRF", r"https?://0x[0-9a-f]+(/|:|$)"),
    ("SSRF", r"https?://0\d+\.\d+\.\d+\.\d+"),
    ("SSRF", r"://127\.\d{1,3}(?=/|:|\s|$)|\b127\.\d{1,3}:\d+"),
    ("SSRF", r"latest/meta-data"),
]
_REGEX_PATTERNS += [
    ("SQLI", r"\b(extractvalue|updatexml)\s*\("),
    ("SQLI", r"""\b(or|and)\s+["']\d+["']\s*=\s*["']\d+["']?"""),
]
_REGEX_PATTERNS += [
    ("SSTI", r"\{\{\s*\d+\s*[*+\-/]\s*\d+"),
    ("SSTI", r"\$\{\s*\d+\s*[*+\-/]\s*\d+"),
    ("SSTI", r"<%[=]?\s*\d+\s*[*+\-/]\s*\d+"),
    ("LOG4SHELL", r"\$\{[^}]*jndi\s*:"),
    ("LOG4SHELL", r"\$\{\s*\$\{"),
    ("LDAP", r"\)\s*\(\s*[|&]\s*\("),
]
_REGEX_PATTERNS += [
    ("PROTO_POLLUTION", r"__proto__"),
    ("PROTO_POLLUTION", r"constructor\W{0,4}prototype"),
    ("CRLF", r"%0[da](%0[da])?(%20|\s)?[a-z][a-z-]{1,30}\s*:"),
    ("UPLOAD", r"\.(php|phtml|jsp|jspx|asp|aspx|exe|sh)(\.|%00|$)"),
    ("TRAVERSAL", r"[a-z]:\\(windows|system32)"),
    ("TRAVERSAL", r"windows\\win\.ini"),
]
_REGEX_PATTERNS += [
    ("ENCODING", r"%u[0-9a-f]{4}"),
    ("SQLI", r"un(/\*.*?\*/)+ion"),
    ("SQLI", r"sel(/\*.*?\*/)+ect"),
    ("SQLI", r"\b(fr|wh|an)(/\*.*?\*/)+(om|ere|d)\b"),
]
_REGEX_PATTERNS += [
    ("SQLI", r"\w(/\*\*/)+\w"),
]
_REGEX_PATTERNS.insert(0,("XXE",r"<!doctype[^>]*\[|<!entity\s+\w+\s+system"))
_REGEX_PATTERNS += [
 ("SQL Injection",r"\bunion\s*\(\s*select\b"),
 ("SQL Injection",r"\bhaving\s+\d+\s*=\s*\d+"),
 ("SSTI",r"#\{[^}]*[*+\-/][^}]*\}"),
 ("SSTI",r"\{\{[^}]*\*[^}]*\}\}"),
 ("XPathInjection",r"\bcount\s*\(\s*/\*?\s*\)\s*="),
]
_REGEX_PATTERNS += [
 ("SQL Injection",r"\bu[\s\u200b]*n[\s\u200b]*i[\s\u200b]*o[\s\u200b]*n\b.{0,20}\bs[\s\u200b]*e[\s\u200b]*l[\s\u200b]*e[\s\u200b]*c[\s\u200b]*t\b"),
 ("SQL Injection",r"/\*!\d*\s*(union|select|insert|update|delete|drop)\b"),
 ("SSRF",r"https?://0x7f(?:\.[0-9a-fx]+){1,3}\b"),
]
_REGEX_PATTERNS += [
    ("XSS", r"\bon(?!line\b|ce\b|ly\b)[a-z]{3,20}\s*="),
    ("RCE", r"(?<![-\w])(invoke|remove|get|set|new|start|stop|out|import|export|add|clear|copy|move|rename|test|write|read|enable|disable)-(item|expression|command|webrequest|restmethod|process|service|content|file|object|module|path|property|childitem|location|host|output|error|warning|verbose|debug|information|progress|transcript|session|pssession|credential|acl|executionpolicy|variable|alias|function|drive|provider|eventlog|hotfix|computerinfo|netadapter|firewallrule|scheduledtask|registrykey|certificate|random|date|history|job|member|unique|sort|group|measure|select|where|foreach|format|convertto|convertfrom|compare|tee|wait|receive|send|connect|disconnect|enter|exit|push|pop|join|split|resolve|search|show|hide|lock|unlock|mount|dismount|install|uninstall|update|repair|backup|restore|compress|expand|publish|register|unregister|grant|revoke|protect|unprotect|initialize|invoke)\b"),
    ("RCE", r"[;&|]\s*(iwr|irm|iex|iwmi|gwmi|gci|gc|ls|dir|findstr|attrib|icacls|whoami|hostname|ipconfig|systeminfo|tasklist|netstat|quser|reg|sc|schtasks|wmic|powershell|pwsh|cmd|rundll32|regsvr32|mshta|certutil|bitsadmin|forfiles|pcalua|mofcomp|installutil|msbuild|wscript|cscript)\b"),
]
_REGEX_PATTERNS += [
    ("SQLI", r"\bdeclare\s+@\w+"),
    ("SQLI", r"\bcollate\s+\w+"),
    ("SQLI", r"/\*\+"),
    ("SQLI", r"\bmsys\w+"),
    ("SQLI", r"\b(xor|insert|mid|substring|substr|char|ascii|ord|hex|unhex|extractvalue|updatexml|load_file|group_concat|concat_ws|database|version|user|schema|information_schema)\s*\("),
    ("SQLI", r"\b(xor|and|or)\s+\d+\s*[-+*/=<>]"),
    ("SQLI", r"['\"]\s*(--(\s|$)|#|/\*)"),
]

_REGEX_PATTERNS += [("SQLI", r"\b(left|right)\s*\(\s*['\"0-9@]")]
_REGEX_PATTERNS += [
    ("RCE", r"\$\{?\w*(shell|comspec|systemroot|windir)\}?"),
    ("RCE", r"%(errorlevel|comspec|systemroot|windir|programfiles|appdata|userprofile|pathext|processor_\w+|number_of_processors|cmdcmdline|cmdextversion)%"),
    ("RCE", r"\bif\s+(not\s+)?(exist|defined|errorlevel)\b"),
    ("RCE", r"\bfor\s+/[flrd]\b"),
    ("RCE", r"\b(sh|bash|zsh|dash|ksh|ash)\s+-c\b"),
    ("RCE", r"\b(nohup|ansible-pull|ansible|irb|c99|c89|r57shell|wso2?)\b"),
    ("RCE", r"[;&|]\s*cd\s+[/\\.\w]"),
    ("RCE", r"\bcolumn\s+(/|etc|passwd)"),
]
_REGEX_PATTERNS += [
    ("PHP", r"<\?(php|=)"),
    ("PHP", r"\b[oa]:\d+:\{?[\"']"),
    ("PHP", r"(?<!token=)(?<!token:)\bsess_[a-z0-9]{8,}"),
    ("PHP", r"\b(compress\.(bzip2|zlib)|php://(filter|input|expect|data|fd)|expect://|zip://|phar://|glob://|rar://)"),
    ("PHP", r"(x-)?file-?name[:=][^\s]*\.(php\d?|phtml|phar|jsp|jspx|asp|aspx|exe|sh|py|pl|cgi)\b"),
    ("PHP", r"\.(php\d?|phtml)\.{2,}"),
    ("PHP", r"\b(filegroup|fileowner|fileperms|strrev|array_diff|array_map|array_filter|call_user_func(_array)?|create_function|preg_replace_callback|mb_parse_str|get_defined_vars|zend_\w+|zlib_\w+|gz(inflate|deflate|decode|uncompress)\w*)\s*\("),
    ("PHP", r"\$\{\s*\w+\s*\("),
]
_REGEX_PATTERNS += [
    ("LFI", r"(0x(5c|2e|2f)){2,}"),
    ("LFI", r"/(etc|proc|sys|dev|root)/[\w.\-]{1,40}"),
    ("LFI", r"/(var/(log|www)|tmp|home/\w{1,30})/[\w.\-]{1,40}"),
    ("LFI", r"[\w\-]{1,40}\.(sql|dump|bak|backup|old|orig|swp)(\.(zip|gz|tar|bz2|7z))?\b"),
    ("LFI", r"/\.(git|svn|hg|env|aws|ssh|opencode|config)/"),
    ("LFI", r"(wp-content|uploads?)/[\w./\-]{1,80}\.(log|sql|bak|php\d?)\b"),
    ("LFI", r"/[\w\-]{1,40}\.log\b"),
]
_REGEX_PATTERNS += [
    ("RFI", r"(?:[?&#\s\"']|^)(?!(url|redirect|next|return|callback|continue|dest|destination|target|goto|link|ref|referer|image|img|avatar)=)[\w.\-\[\]]{1,40}=(https?|ftps?|jar|gopher|dict|ldap|tftp)[:?]"),
    ("RFI", r"[\w.\-]{1,30}=[\"']?https?://[^\s\"'&]{1,100}\.(php\d?|phtml|jsp|asp|aspx|txt|sh)\b"),
    ("RFI", r"[\w.\-]{1,30}=(jar:file:|file:/)"),
]
_REGEX_PATTERNS += [
    ("GENERIC", r"%(00|0[0-8bcef]|1[0-9a-f]|7f|f[5-9a-f]|ff)"),
    ("GENERIC", r"(file)?name=\"[^\"]{0,60}[;\\&][^\"]{0,60}\""),
    ("GENERIC", r"content-disposition:[^\n]{0,120}filename=[^\s;\"]{0,60}[;\\]"),
]
_REGEX_PATTERNS += [
    ("JAVA", r"\b(java\.lang|javax\.|processbuilder|runtime\.getruntime|scriptengine|classloader|forname|getclass\(\)|newinstance|defineclass|ognl|mvel|spel|jndi:|ldap://|rmi://|dns://)"),
    ("JAVA", r"\$\{jndi:"),
    ("JAVA", r"\b(instantiat\w+|whileclosure|groovy|freemarker|velocity|thymeleaf)\b"),
]
_REGEX_PATTERNS += [
    ("JAVA", r"\b(java|javax|com\.sun|org\.omg|com\.opensymphony|sun|jdk|oracle)\.[\w.]{1,60}"),
    ("JAVA", r"\b(runtime|prototypeserializ\w*|ro0ab|aced0005|serializ\w*)\b"),
]
_REGEX_PATTERNS += [
    ("SQLI", r"\b(rand|db_name|database|schema_name|concat_ws|group_concat|load_file|benchmark|pg_sleep|extractvalue|updatexml|unhex|substring|substr|information_schema|pg_catalog|northwind|xp_cmdshell)\s*\(?"),
    ("SQLI", r"\bunion\s+(all\s+)?(select|[a-z]\b)"),
    ("SQLI", r"::(int|integer|text|varchar|char|boolean|numeric|float|date|timestamp|bytea)\b"),
    ("SQLI", r"\b(or|and)\s+\d+\s*(#|--|=|;)"),
    ("SQLI", r"\bselect\s+[\w(]"),
    ("SQLI", r"\"\$(exists|ne|gt|lt|gte|lte|regex|where|or|and|in|nin|expr)\"\s*:"),
    ("SQLI", r"\blike\s+.{1,40}\bescape\b"),
    ("SQLI", r"['\"]\s*(#|;\s*--|\s--\s)"),
]
_REGEX_PATTERNS += [
    ("RCE", r":\(\)\s*\{"),
    ("RCE", r";\s*(top|set|env|id|whoami|uname|ls|cat|pwd|ps|netstat|ifconfig|ipconfig)\b"),
    ("RCE", r"/(bin|sbin|usr/bin|usr/sbin)/[\w.\-]{1,30}"),
    ("RCE", r"\$\{path[#%:]"),
    ("RCE", r"\bif\s+/i\s+(not\s+)?\w"),
    ("RCE", r"\bnc\s+[\d.]{7,15}\s+\d{1,5}\s+-e\b"),
    ("RCE", r"\bwatch\s+(-n|--interval)"),
    ("RCE", r";\s*\w{1,10}\$[a-z]\w{0,10}\b"),
]
_REGEX_PATTERNS += [
    ("PHP", r"\$_(server|cookie|get|post|request|files|env|session|globals)\b"),
    ("PHP", r"<\?\s+(php\b|echo\b|=)"),
    ("PHP", r"<\?php\s"),
    ("PHP", r"\b(mbstring\.[\w.]+|opcache\.[\w.]+|unserialize_max_depth|memory_limit|allow_url_\w+|disable_functions|open_basedir|auto_prepend_file|auto_append_file|error_reporting|display_errors|php_value|php_admin_value)\s*="),
    ("PHP", r"\$\{['\"]\w+['\"]\}"),
]
_REGEX_PATTERNS += [
    ("XSS", r"<\s*(meta\s+http-equiv|import|vmlframe|isindex|object|embed|form|button|details|math|svg|video|audio|body|frameset|frame|applet|base|link)\b"),
    ("XSS", r"url\(\s*['\"]?\s*(javascript|vbscript|data)\s*:"),
    ("XSS", r"<\s*input[^>]{0,80}\bpattern\s*="),
    ("XSS", r"\b(javascript|vbscript|livescript|mocha)\s*:"),
]
_REGEX_PATTERNS += [
    ("LFI", r"/\.(?!well-known)[a-z][\w.-]*/"),
    ("LFI", r"(^|[/=&])\.(env|git|ssh|aws|docker|claude|codex|cursor|vscode)\b"),
    ("LFI", r"\b(id_rsa|id_ed25519|authorized_keys|known_hosts)\b"),
    ("LFI", r"\bnode_modules/"),
    ("LFI", r"/@fs/"),
]
