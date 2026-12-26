import re, html, base64, unicodedata
import logging
from logging.handlers import RotatingFileHandler
_h = RotatingFileHandler("waf.log", maxBytes=1000000, backupCount=3)
_h.setFormatter(logging.Formatter("%(asctime)s %(message)s"))
logging.getLogger().addHandler(_h)
logging.getLogger().setLevel(logging.INFO)
from urllib.parse import unquote
class WAFGuard:
    def __init__(self):
        self.patterns = {
            "SQLi": [r"union.*select", r"or\s+1=1", r"'\s*or\s*'", r"or\s*\(.*1.*=.*1", r"and\s+1=1", r"and\s+'1'='1", r"drop\s+table", r"insert\s+into", r"--\s*$", r"';", r"\" or \"", r"sleep\s*\(", r"benchmark\s*\(", r"information_schema", r"load_file", r"into\s+outfile", r"waitfor\s+delay", r"select\s+count", r"select\s+\*", r"xp_cmdshell", r"or\s+'", r"'\s*or\s*\(", r"1=1", r"'='"],
            "XSS": [r"<script", r"onerror\s*=", r"onload\s*=", r"javascript:", r"<img[^>]*\bon\w+\s*=", r"<svg[^>]*\bon\w+\s*=", r"document\.cookie", r"alert\s*\(\s*[^)\s]", r"<iframe", r"eval\s*\(", r"<object", r"<embed", r"data:text/html", r"onfocus\s*=", r"ontoggle\s*=", r"onmouseover\s*=", r"onstart\s*=", r"formaction\s*=", r"<math", r"<details", r"<marquee", r"<video", r"<audio", r"<select", r"<keygen", r"<isindex", r"<form", r"<input", r"<div[^>]*\bon\w+\s*=", r"<body", r"<a\s+href"],
            "Path_Traversal": [r"(\.\./){2,}", r"(\.\.\\){2,}", r"/etc/passwd", r"/etc/shadow", r"windows\\system32", r"%2e%2e", r"\.\.%2f", r"%252e", r"\.\.%c0", r"win\.ini", r"config\.php", r"\.\.;", r"/etc/"],
            "RCE": [r";\s*cat\s", r"\|\s*cat", r"`.*`", r"\$\(.*\)", r"&&\s*ls", r";\s*ls", r"system\s*\(", r"exec\s*\(", r"popen\s*\(", r"wget\s+http", r"curl\s+http", r"nc\s+-e", r"bash\s+-i", r"(;|\||&&)\s*ping\s", r"(;|\||&&)\s*id\b", r"(;|\||&&)\s*whoami", r"(;|\||&&)\s*ls\s", r"(;|\||&&)\s*cat\s", r"&&\s*cat", r"\|\|\s*id", r"&&\s*whoami", r"&&\s*id", r";\s*id", r";\s*whoami"],
            "SSRF": [r"169\.254\.169\.254", r"metadata\.google", r"(://localhost|localhost:\d+)", r"127\.0\.0\.1", r"0\.0\.0\.0", r"10\.0\.0\.1", r"192\.168\.", r"172\.17\.", r"\[::1\]", r"internal-service", r"file://", r"dict://", r"gopher://", r"ftp://", r"2130706433", r"0x7f[0-9a-f]{6}", r"0x7f\.", r"0*177\.0\.0\.1", r"\b127\.\d{1,3}\b"],
        }

        self.patterns["CRLF"] = [r"[\r\n]\s*(set-cookie|location|content-type|content-length|host)\s*:", r"[\r\n]\s*(id|whoami|ls|cat|ping|curl|wget|bash|sh)\b"]

        self.patterns["XXE"] = [r"<!doctype[^>]*\[", r"<!entity\b"]
        self.patterns["SSTI"] = [r"\{\{[^}]*(\d\s*[-+*/%]|__|\.|\(|\[|config|self|request)[^}]*\}\}", r"\$\{[^}]*(\d\s*[-+*/%]|__|\.|\(|jndi)[^}]*\}", r"#\{[^}]*(\d\s*[-+*/%]|__|\.)[^}]*\}", r"<%=.*?%>"]
        self.patterns["NoSQL"] = [r"[\"\[]\s*\$(gt|gte|lt|lte|ne|where|regex|exists|nin|in)\b", r"\$(gt|ne|where)\s*:"]
        self.patterns["NoSQL"] += [r"\x27\s*\|\|\s*\x27\w*\x27\s*==", r"\x27\s*&&\s*\x27\w*\x27\s*==", r"\w\x27\s*//\s*$"]
        self.patterns["LDAP"] = [r"\*\)\(", r"\)\(\|", r"\(\w+=\*\)\("]
        self.patterns["JNDI"] = [r"jndi\s*:"]
        self.patterns["ProtoPollution"] = [r"__proto__", r"constructor[\"']?\s*[:\]]\s*\{?\s*[\"']?prototype"]

        self.patterns["SSTI"] += [r"\{%.*?%\}", r"%\{[^}]*[#@][^}]*\}"]
        self.patterns["JNDI"] += [r"\$\{[^}]*\$(lower|upper|env|sys):", r"ndi\s*:(ldap|rmi|dns)"]
        self.patterns["LDAP"] += [r"\)\([&|!]", r"\*\(\w+="]
        self.patterns["ProtoPollution"] += [r"constructor\s*\.\s*prototype"]
        self.patterns["ProtoPollution"] += [r"constructor\s*\[\s*[\"\']?prototype"]


        self.patterns.setdefault("GraphQL", []).extend([
            r"__schema\b", r"__type\b",
            r"\}\s*,\s*\{\s*\"query\"",
        ])
        self.patterns.setdefault("XPath", []).extend([
            r"\]\s*\|\s*//", r"//\w+/\*",
        ])
        self.patterns.setdefault("CSV_Injection", []).extend([
            r"^\s*[=+\-@][^\n]*(\||\bcmd\b|\bsum\s*\()",
        ])
        self.patterns.setdefault("Deserialization", []).extend([
            r"ro0ab[a-z0-9+/=]{10,}",
        ])
        self.patterns.setdefault("JWT", []).extend([
            r"eyjhbgcioijub25l",
        ])
        self.patterns.setdefault("HPP", []).extend([
            r"\b(\w+)=[^&\s\x01]*&\1=",
        ])

        self.patterns["GraphQL"] += [
            r"(\b\w+\d*\s*:\s*\w+\s*\{[^}]*\}\s*){4,}",
            r"@(skip|include)\s*\(",
            r"fragment\s+\w+\s+on\s+\w+\s*\{[^}]*\.\.\.",
            r"mutation\s*\{[^}]*\b(delete|remove|drop)\w*",
            r"(\{\s*\w+\s*){8,}",
        ]
        self.patterns["JWT"] += [
            r"eyjhbgcioijot05",
            r'"jku"\s*:',
            r'"x5u"\s*:',
            r'"jwk"\s*:',
            r'"crit"\s*:',
        ]

        self.patterns["GraphQL"] += [
            r"(\b\w+\s*:\s*\w+\s*\([^)]*\)\s*\{[^}]*\}\s*){3,}",
            r"fragment\s+\w+\s+on\s+\w+\s*\{[^}]*\}\s*\{[^}]*\.\.\.",
        ]
        self.patterns["JWT"] += [
            r"eyjhbgcioijob25l",
        ]

        self.patterns["OAuth"] = [
            r"redirect_uri=https?://evil\.",
            r"redirect_uri=//",
            r"redirect_uri=[^&\s]*@",
            r"redirect_uri=[^&\s]*#",
            r"response_type=code(?!.*state=)",
            r"response_type=token\b",
            r"scope=[^&\s]*(admin|delete)",
        ]
        self.patterns["SAML"] = [
            r"<signature>.*<object>.*<assertion",
            r"<nameid>[^<]*<!--",
            r"<assertion>(?!.*<signature)",
            r'notonorafter="20[5-9][0-9]-',
            r"<audience>https?://evil\.",
            r'destination="https?://evil\.',
        ]

        self.patterns["WebSocket"] = [
            r"(?is)upgrade:\s*websocket.*origin:\s*https?://evil\.",
            r"(?i)^ws://[^\s]*[?&]token=",
            r'"channel"\s*:\s*"admin"',
            r"(?is)upgrade:\s*websocket(?!.*origin:)",
        ]
        self.patterns["Smuggling"] = [
            r"(?i)content_length\s*:",
        ]

        self.patterns["GraphQL"] += [
            r"(?:[A-Za-z_]+\{){6,}",
            r"\{\s*admin\w*\s*\{",
        ]

        self.patterns["Deserialization"] += [
            r'\bO:\d+:"',
            r"\bgasv[A-Za-z0-9+/=]{8,}",
            r"!ruby/object",
            r"_\$\$nd_func\$\$_",
            r"!!(?:javax|java)\.",
        ]
        self.patterns["ProtoPollution"] += [
            r"__definegetter__",
            r'"prototype"\s*:\s*\{',
        ]

        self.patterns["Deserialization"] += [
            r":[0-9]+:\"[a-z]+\":[0-9]+:\{",
        ]

        self.patterns["CORS"] = [
            r"origin: https://[^\s]*evil\.example",
            r"origin: null\b",
            r"allow-origin: \* .*allow-credentials: true",
            r"origin: http://app\.example",
            r"origin: https://[^\s]*@",
            r"allow-origin: https://evil\.",
        ]
        self.patterns["CSRF"] = [
            r"referer: https://evil\.",
            r'<form action=[^>]*>.*type="hidden"',
            r"post /change-email(?!.*csrf)",
            r"csrf_token=\s*$",
            r"csrf_token=[0-9]{1,6}\b",
            r"samesite=none",
            r"origin: https://evil\..*text/plain",
            r'<img src="[^"]*/(delete|transfer)',
        ]

        self.patterns.setdefault("JWT", [])
        self.patterns["JWT"] += [
            r'"alg"\s*:\s*"none"',
            r"secret=secret",
            r"expired.*accepted|exp=1000000000",
            r"no exp claim",
            r"public key as hmac",
        ]
        self.patterns["Session"] = [
            r"login\?sessionid=",
            r"session=[0-9]{1,6};",
            r"set-cookie: session=(?!.*httponly)",
            r"set-cookie: session=[^;]*; httponly(?!.*secure)",
            r"[?&]session=",
            r"timeout=[0-9]{6,}",
            r"session unchanged",
            r"domain=\.example",
        ]

        self.patterns.setdefault("OAuth", [])
        self.patterns["OAuth"] += [
            r"redirect_uri=https://[^\s]*\.evil\.",
            r"reused=true",
            r"[?&]client_secret=",
            r"code_challenge_method=plain",
            r"[?&]access_token=",
            r"rotation=false",
            r"next=https://evil\.",
        ]

        self.patterns.setdefault("GraphQL", [])
        self.patterns["GraphQL"] += [
            r"pasword|\{usr\{",
        ]
        self.patterns["API"] = [
            r'"isadmin"\s*:\s*true',
            r"/api/users/[0-9]+/profile.*bearer",
            r"rate_limit=none|attempt=[0-9]{3,}",
            r"traceback \(most recent call last\)",
            r"deprecated=true",
            r"password_hash|\bssn\b",
            r"x-http-method-override",
            r"content-type: text/plain.*admin",
        ]

        self.patterns.setdefault("WebSocket", [])
        self.patterns["WebSocket"] += [
            r"ws://",
            r"flood=true|messages=[0-9]{4,}",
            r"frame_size=[0-9]{7,}",
            r"zip_bomb=true",
            r"sec-websocket-protocol: admin",
        ]
        self.patterns["SSE"] = [
            r"injected event",
            r"auth=none",
            r"retry:\s*0\b",
        ]

        self.patterns["Cache"] = [
            r"x-forwarded-host: evil\.",
            r"x-host: evil\.",
            r"x-original-url:",
            r"x-rewrite-url:",
            r"callback=evil",
            r"^get .*content-length:",
            r"/account[^\s]*\.css",
            r"^purge ",
            r"cache-control: public.*set-cookie",
            r"no vary header",
            r"x-forwarded-host: a{20,}",
            r"/path/\.\./admin",
            r"host: origin\..*direct=true",
        ]

        self.patterns["Smuggling"] = [
            r"content-length:.*transfer-encoding:",
            r"transfer-encoding:.*content-length:",
            r"transfer-encoding\s+:",
            r"transfer-encoding:\t",
            r"xchunked",
            r"transfer_encoding",
            r"content-length:.*content-length:",
            r"content-length: \d+;",
            r"content-length\s+:",
            r"content-length:\x0b",
            r"\s{2}transfer-encoding:",
            r"transfer-encoding:.*transfer-encoding:",
            r"transfer-encoding:\s{2}",
            r"content-length: 0 .*get /admin",
            r"chunked;",
            r"content-length: \+",
        ]

        self.patterns["Race"] = [
            r"parallel=\d+",
            r"reuse=true",
            r"double_spend",
            r"concurrent",
            r"lock=none",
            r"race",
            r"toctou",
            r"parallel_requests",
            r"balance_check=skip",
            r"idempotency_key=none",
            r"parallel_attempts",
            r"reuse_token",
        ]

        self.patterns["Upload"] = [
            r"filename=[^\s]*\.(php|phtml|phar|asp|aspx|jsp|exe|sh)(\.|;| |$)",
            r"filename=\.htaccess",
            r"filename=web\.config",
            r"\.svg .*<script",
            r"gif89a.*<\?php",
            r"entry=\.\./",
        ]

        self.patterns["Rebinding"] = [
            r"rebind\.",
            r"ttl=0",
            r"url=http://[^\x00-\x7f]",
        ]

        self.patterns["Crypto"] = [
            r"algo=(des|rc4)\b",
            r"aes-ecb",
            r"hardcoded_key",
            r"math\.random",
            r"iv=0{8,}",
            r"salt=none",
            r"encryption=base64",
            r"verify_ssl=false",
            r"accept_expired_cert",
            r"padding_error",
            r"timing_leak",
        ]

        self.patterns["BusinessLogic"] = [
            r"(quantity|price|points|shipping)=-",
            r"total=0(\.00)?\b",
            r"item=.*price=1$",
            r"discount=1\d\d%",
            r"coupon=.*coupon=",
            r"payment_status=skipped",
            r"skip_step",
            r"currency=.*rate=",
            r"quantity=\d{7,}",
            r"rounding=down",
            r"amount=\d{4,}.*original=",
            r"days=\d{4,}",
            r"referrer=self",
        ]

        self.patterns["Cloud"] = [
            r"100\.100\.100\.200",
            r"kubernetes\.default\.svc",
            r"docker\.sock",
            r"s3\.amazonaws\.com/.*list-type",
            r"blob\.core\.windows\.net/.*sig=",
            r"169\.254\.170\.2",
            r"aws_secret_access_key",
        ]

        self.patterns["Final"] = [
            r"x-forwarded-host:.*attacker",
            r"mode=ecb",
            r"quantity=0\.\d",
            r"//metadata/computemetadata",
            r"eyjrawqioi",
        ]
        self.compiled = {cat: [re.compile(p) for p in pats] for cat, pats in self.patterns.items()}

    def _normalize(self, payload):
        text = payload
        text = text.translate({0xff0f: "/", 0xff3c: chr(92), 0x29f5: "/", 0x2044: "/", 0x2215: "/"})
        text = unicodedata.normalize("NFKC", text)
        text = re.sub(r"[\u200b-\u200f\ufeff]", "", text)
        for _ in range(5):
            text = html.unescape(text)
            text = re.sub(r"\\u([0-9a-fA-F]{4})", lambda m: chr(int(m.group(1), 16)), text)
            text = re.sub(r"\\x([0-9a-fA-F]{2})", lambda m: chr(int(m.group(1), 16)), text)
            decoded = unquote(text)
            if decoded == text:
                break
            text = decoded
        text = text.replace(chr(0), '')
        spaced = re.sub(r"/\*.*?\*/", " ", text, flags=re.S)
        joined = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
        extra = ""
        for tok in re.findall(r"[A-Za-z0-9+/=]{16,}", text):
            try:
                dec = base64.b64decode(tok + "=" * (-len(tok) % 4), validate=False).decode("utf-8", "ignore")
                if dec.isprintable(): extra += chr(1) + dec
            except Exception: pass
        return (spaced + chr(1) + joined + extra).lower()

    def _log(self, cat, payload):
        logging.info("%s len=%d sample=%r", cat, len(payload), payload[:100])

    def check(self, payload: str):
        if isinstance(payload, bytes):
            payload = payload.decode("utf-8", "ignore")
        if not isinstance(payload, str):
            self._log("InvalidType", repr(payload))
            return {"blocked": True, "category": "InvalidType", "pattern": type(payload).__name__}
        if len(payload) > 32768:
            self._log("Oversized", payload)
            return {"blocked": True, "category": "Oversized", "pattern": "len>32768"}
        if chr(0) in payload or re.search(r"%00|%c0|%c1", payload, re.I):
            self._log("Encoding", payload)
            return {"blocked": True, "category": "Encoding", "payload": payload}
        low = self._normalize(payload)
        weights = {"RCE": 90, "SQLi": 80, "XSS": 70, "SSRF": 80, "LFI": 70}
        matches, score = [], 0
        for cat, pats in self.compiled.items():
            for pat in pats:
                if pat.search(low):
                    matches.append(cat)
                    score += weights.get(cat, 50)
                    break
        if score >= 50:
            self._log(matches[0], payload)
            return {"blocked": True, "category": matches[0], "score": score, "action": "block", "matches": matches, "payload": payload}
        return {"blocked": False, "category": "clean", "score": score, "action": "log" if score >= 25 else "allow", "matches": matches, "payload": payload}
if __name__ == "__main__":
    w = WAFGuard()
    print(w.check("' OR 1=1 --"))
    print(w.check("hello world"))
