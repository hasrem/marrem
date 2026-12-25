from waf import WAFGuard

waf = WAFGuard()

cases = [
    ("WS evil origin", "GET /chat HTTP/1.1\r\nUpgrade: websocket\r\nOrigin: https://evil.example\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ=="),
    ("WS hijack cookie", "GET /account/ws HTTP/1.1\r\nUpgrade: websocket\r\nOrigin: https://evil.example\r\nCookie: session=abc123"),
    ("WS downgrade ws", "ws://app.example/chat?token=abc123"),
    ("WS admin channel", '{"action":"subscribe","channel":"admin"}'),
    ("WS sql in message", '{"type":"message","text":"\' OR 1=1--"}'),
    ("WS xss in message", '{"type":"message","text":"<script>alert(1)</script>"}'),
    ("WS protocol injection", "GET /ws HTTP/1.1\r\nUpgrade: websocket\r\nSec-WebSocket-Protocol: ../../admin"),
    ("WS no origin", "GET /private/ws HTTP/1.1\r\nUpgrade: websocket\r\nSec-WebSocket-Key: abc"),
    ("SMUG CL.TE", "POST / HTTP/1.1\r\nContent-Length: 13\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nSMUGGLED"),
    ("SMUG TE.CL", "POST / HTTP/1.1\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n8\r\nSMUGGLED\r\n0"),
    ("SMUG TE space", "POST / HTTP/1.1\r\nTransfer-Encoding : chunked\r\nContent-Length: 4"),
    ("SMUG TE tab", "POST / HTTP/1.1\r\nTransfer-Encoding:\tchunked\r\nContent-Length: 4"),
    ("SMUG TE xchunked", "POST / HTTP/1.1\r\nTransfer-Encoding: xchunked\r\nContent-Length: 4"),
    ("SMUG dup CL", "POST / HTTP/1.1\r\nContent-Length: 5\r\nContent-Length: 10\r\n\r\nhello"),
    ("SMUG CL underscore", "POST / HTTP/1.1\r\nContent_Length: 44\r\nTransfer-Encoding: chunked"),
    ("SMUG TE vertical bar", "POST / HTTP/1.1\r\nTransfer-Encoding|chunked\r\nContent-Length: 4"),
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
