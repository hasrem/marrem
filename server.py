import html, hmac
from flask import Flask, request
from aoun_waf_v3 import check_request
from attack_library import detect_attack
from rate_limiter import check_ip
from ddos_protection import check_global

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 64 * 1024
API_KEY = open(".api_key").read().strip()

@app.before_request
def protection():
    if request.path != "/" and not hmac.compare_digest(request.headers.get("X-API-Key") or "", API_KEY):
        return "BLOCKED - Auth", 401
    result = check_global()
    if "BLOCK" in result:
        return result, 503
    if request.path != "/floodtest":
        if not check_ip(request.remote_addr):
            return "تم الحظر - BLOCKED - RateLimit - Too many requests", 429
    payload = request.query_string.decode(errors="ignore")
    payload += " " + request.get_data(as_text=True)
    inspected = request.path + " " + payload
    payload += " " + " ".join(v for k, v in request.headers.items() if k != "X-API-Key")
    waf = check_request(request.remote_addr or "unknown", request.path, inspected)
    if waf.startswith("BLOCKED"):
        return "Blocked", 403
    atk = detect_attack(inspected)
    if atk["blocked"]:
        return "Blocked - " + str(atk["category"]), 403

@app.route("/")
def home():
    return "OK"

@app.route("/floodtest")
def floodtest():
    return "OK"

@app.route("/test")
def test():
    q = request.args.get("q", "")
    return f"امان - وصل: {html.escape(q)}"

@app.after_request
def add_headers(r):
    r.headers["X-Content-Type-Options"] = "nosniff"
    r.headers["X-Frame-Options"] = "DENY"
    r.headers["Cache-Control"] = "no-store"
    r.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'"
    r.headers["Referrer-Policy"] = "no-referrer"
    return r


@app.errorhandler(404)
@app.errorhandler(405)
@app.errorhandler(413)
@app.errorhandler(500)
def generic_error(e):
    return "Error", e.code

@app.route("/health")
def health():
    return {"status": "ok", "service": "AOUN"}

@app.route("/stats")
def stats():
    from collections import Counter
    cats, total, blocked = Counter(), 0, 0
    try:
        with open("attacks.log") as f:
         for line in f:
            total += 1
            if "Status: BLOCKED" in line:
                blocked += 1
            if "Category:" in line:
                cats[line.rsplit("Category:", 1)[1].strip()] += 1
            else:
                cats["Unknown" if "Status: BLOCKED" in line else "None"] += 1
    except FileNotFoundError:
        pass
    return {"total": total, "blocked": blocked, "allowed": total - blocked, "categories": dict(cats)}

if __name__ == "__main__":
    from waitress import serve
    serve(app, host="0.0.0.0", port=5000)
