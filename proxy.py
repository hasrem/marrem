import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.request import Request, urlopen
from urllib.error import HTTPError, URLError
from stateful import StatefulGuard
from campaign import CampaignGuard
from replay import log_request

BACKEND = os.environ.get("BACKEND", "http://127.0.0.1:8001")
MODE = os.environ.get("CAMPAIGN_MODE", "shadow")
WAF_MODE = os.environ.get("WAF_MODE", "enforce")  # shadow | enforce
guard = StatefulGuard()
campaign = CampaignGuard()

class Proxy(BaseHTTPRequestHandler):
    def _handle(self):
        ip = self.client_address[0]
        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length) if length else b""
        verdict = guard.check_request(ip, self.path, self.path + " " + body.decode("utf-8", "ignore"))
        log_request(ip, self.command, self.path, body, verdict)
        if verdict["blocked"] and WAF_MODE == "enforce":
            campaign.record(ip, self.path, 403, self.headers.get("User-Agent", ""))
            return self._reply(403, f"Blocked: {verdict['reason']}".encode())
        elif verdict["blocked"]:
            print(f"SHADOW would-block reason={verdict['reason']} path={self.path}", flush=True)
        headers = {k: v for k, v in self.headers.items()
                   if k.lower() not in ("host", "content-length", "connection")}
        req = Request(BACKEND + self.path, data=body or None,
                      headers=headers, method=self.command)
        try:
            with urlopen(req, timeout=10) as r:  # nosec B310
                status, payload = r.status, r.read()
        except HTTPError as e:
            status, payload = e.code, e.read()
        except URLError:
            status, payload = 502, b"Bad Gateway"
        c = campaign.record(ip, self.path, status, self.headers.get("User-Agent", ""))
        if c["blocked"]:
            print(f"[campaign:{MODE}] {ip} score={c['score']} {c['reason']}", flush=True)
            if MODE == "enforce":
                return self._reply(403, f"Blocked: campaign {c['reason']}".encode())
        self._reply(status, payload)

    def _reply(self, status, payload):
        self.send_response(status)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = _handle
    def log_message(self, *a):
        pass

if __name__ == "__main__":
    port = int(os.environ.get("PORT", "8080"))
    print(f"AOUN proxy on :{port} -> {BACKEND} (campaign={MODE})", flush=True)
    ThreadingHTTPServer(("0.0.0.0", port), Proxy).serve_forever()  # nosec B104
