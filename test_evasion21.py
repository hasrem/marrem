from waf import WAFGuard

waf = WAFGuard()

cases = [
    ("WS cross origin hijack", "GET /ws HTTP/1.1 Upgrade: websocket Origin: https://evil.example"),
    ("WS no origin check", "GET /ws HTTP/1.1 Upgrade: websocket Origin: null"),
    ("WS token in url", "GET /ws?token=abc123 HTTP/1.1 Upgrade: websocket"),
    ("WS plain ws downgrade", "ws://app.example/ws insecure=true"),
    ("WS message xss", '{"type":"chat","msg":"<script>alert(1)</script>"} via websocket'),
    ("WS message sqli", '{"type":"query","sql":"1 OR 1=1"} via websocket'),
    ("WS flood", "websocket messages=10000 per second flood=true"),
    ("WS huge frame", "websocket frame_size=999999999"),
    ("SSE cross origin", "GET /events HTTP/1.1 Accept: text/event-stream Origin: https://evil.example"),
    ("SSE token in url", "GET /events?access_token=abc123 HTTP/1.1 Accept: text/event-stream"),
    ("SSE injection", "data: hello\\n\\ndata: injected event\\n\\n"),
    ("SSE no auth", "GET /events HTTP/1.1 Accept: text/event-stream auth=none"),
    ("WS compression bomb", "websocket permessage-deflate zip_bomb=true"),
    ("WS subprotocol abuse", "GET /ws HTTP/1.1 Sec-WebSocket-Protocol: admin"),
    ("WS origin suffix", "GET /ws HTTP/1.1 Upgrade: websocket Origin: https://app.example.evil.example"),
    ("SSE retry flood", "retry: 0\\ndata: reconnect flood"),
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
