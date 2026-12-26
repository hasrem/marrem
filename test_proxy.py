import threading, urllib.request, urllib.error, urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
class Backend(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200); self.end_headers(); self.wfile.write(b"backend ok")
    def log_message(self, *a): pass
threading.Thread(target=ThreadingHTTPServer(("127.0.0.1", 8001), Backend).serve_forever, daemon=True).start()
import proxy
threading.Thread(target=ThreadingHTTPServer(("127.0.0.1", 8080), proxy.Proxy).serve_forever, daemon=True).start()
ok = urllib.request.urlopen("http://127.0.0.1:8080/products?q=shoes").read()
assert ok == b"backend ok", ok; print("ALLOW ->", ok)
bad = "http://127.0.0.1:8080/search?q=" + urllib.parse.quote("' OR 1=1 --")
try:
    urllib.request.urlopen(bad); raise SystemExit("attack passed!")
except urllib.error.HTTPError as e:
    assert e.code == 403; print("BLOCK ->", e.code, e.read().decode())
print("proxy 2/2 PASS")
