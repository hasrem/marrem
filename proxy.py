import os, urllib.request, urllib.error
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from stateful import StatefulGuard
BACKEND = "http://127.0.0.1:8001"
guard = StatefulGuard()
class Proxy(BaseHTTPRequestHandler):
    def _handle(self):
        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length) if length else b""
        payload = self.path + " " + body.decode("utf-8", "ignore")
        r = guard.check_request(self.client_address[0], self.path.split("?")[0], payload)
        if r["blocked"]:
            self.send_response(403); self.end_headers()
            self.wfile.write(f"Blocked by AOUN Shield: {r['reason']}".encode()); return
        req = urllib.request.Request(BACKEND + self.path, data=body or None, method=self.command)
        try:
            with urllib.request.urlopen(req) as resp:  # nosec B310 - fixed localhost backend
                data = resp.read()
                self.send_response(resp.status); self.end_headers(); self.wfile.write(data)
        except urllib.error.URLError as e:
            self.send_response(502); self.end_headers(); self.wfile.write(str(e).encode())
    do_GET = do_POST = _handle
    def log_message(self, *a): pass
if __name__ == "__main__":
    print("AOUN Shield proxy on :8080 -> backend :8001")
    ThreadingHTTPServer((os.environ.get("HOST", "127.0.0.1"), 8080), Proxy).serve_forever()
