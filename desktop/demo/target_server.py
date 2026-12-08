"""Deliberately vulnerable target used by the Nyx demo and E2E suite.

It is intentionally small and dependency-free so CI can run it with the same
Python used for the backend. Every weakness is local and synthetic.

Routes
------
GET  /                 storefront + search + comment form
GET  /search?q=        reflected XSS
GET  /product?id=1     SQL error on a quote (boolean/error based SQLi)
GET  /api/users/<id>   IDOR + permissive CORS
GET  /login            login form (alice / alice123)
POST /login            sets session=alice
GET  /admin            requires the session cookie
GET  /redirect?next=   open redirect
GET  /download?file=   path traversal
GET  /slow?ms=         timing endpoint
GET  /ws               WebSocket lab page
GET  /ws/echo          WebSocket echo endpoint
GET  /.env             exposed secrets
GET  /health           readiness
"""
import argparse
import base64
import hashlib
import json
import socket
import struct
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
USERS = {
    "1": {"id": 1, "name": "Alice", "email": "alice@acme.test", "role": "customer"},
    "2": {"id": 2, "name": "Bob", "email": "bob@acme.test", "role": "customer"},
    "3": {"id": 3, "name": "Admin", "email": "admin@acme.test", "role": "admin"},
}

HOME = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Acme Store</title>
<style>
body{{font-family:system-ui,Segoe UI,sans-serif;margin:0;background:#f6f7fb;color:#172033}}
header{{background:#111827;color:#fff;padding:18px 32px;display:flex;gap:24px;align-items:center}}
header a{{color:#c7d2fe;text-decoration:none;font-weight:600}} header b{{color:#a78bfa}}
main{{max-width:980px;margin:32px auto;padding:0 24px}}
.card{{background:#fff;border:1px solid #e5e7eb;border-radius:12px;padding:20px;margin:16px 0;box-shadow:0 4px 16px #1118270d}}
input,button{{font:inherit;padding:9px 12px;border-radius:8px;border:1px solid #cbd5e1}}
button{{background:#6d28d9;color:#fff;border:0;cursor:pointer}}
.grid{{display:grid;grid-template-columns:repeat(3,1fr);gap:14px}}
.tag{{display:inline-block;background:#ede9fe;color:#5b21b6;padding:3px 8px;border-radius:999px;font-size:12px}}
pre{{background:#0f172a;color:#d1fae5;padding:14px;border-radius:10px;overflow:auto}}
</style></head><body>
<header><b>ACME</b><a href="/">Home</a><a href="/search?q=shoes">Search</a><a href="/product?id=1">Product</a><a href="/login">Login</a><a href="/admin">Admin</a><a href="/ws">WebSocket Lab</a></header>
<main>
<div class="card"><h1>Acme Store</h1><p>Demo storefront for authorized Nyx testing.</p>
<form action="/search" method="get"><input name="q" placeholder="Search products" value="shoes"> <button>Search</button></form></div>
<div class="grid">
<div class="card"><span class="tag">shoes</span><h3>Trail Runner</h3><p>$89</p><a href="/product?id=1">View</a></div>
<div class="card"><span class="tag">bags</span><h3>City Pack</h3><p>$59</p><a href="/product?id=2">View</a></div>
<div class="card"><span class="tag">new</span><h3>Desk Lamp</h3><p>$35</p><a href="/product?id=3">View</a></div>
</div>
<div class="card"><h3>Comments</h3><form action="/comment" method="post"><input name="name" placeholder="Name" value="guest"> <input name="body" placeholder="Comment" style="width:55%"> <button>Post</button></form></div>
</main></body></html>"""


def page(title: str, body: str) -> bytes:
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><title>{title}</title>
<style>body{{font-family:system-ui,Segoe UI,sans-serif;max-width:900px;margin:32px auto;padding:0 24px;background:#f6f7fb;color:#172033}}a{{color:#6d28d9}}input,button{{font:inherit;padding:8px}}pre{{background:#0f172a;color:#d1fae5;padding:14px;border-radius:10px}}</style>
</head><body><p><a href="/">← Acme Store</a></p><h1>{title}</h1>{body}</body></html>""".encode()


WS_PAGE = """<!doctype html><html><head><meta charset="utf-8"><title>WebSocket Lab</title>
<style>body{font-family:system-ui,Segoe UI,sans-serif;max-width:900px;margin:32px auto;background:#f6f7fb;color:#172033}button{font:inherit;padding:8px 12px;margin:4px}pre{background:#0f172a;color:#d1fae5;padding:14px;border-radius:10px;min-height:160px}</style>
</head><body><h1>WebSocket Lab</h1><p>Echo endpoint: <code>ws://HOST/ws/echo</code></p>
<button id="send-text">Send text</button><button id="send-binary">Send binary</button><button id="close">Close</button>
<pre id="log">connecting…</pre>
<script>
const log = (m) => { document.getElementById('log').textContent += '\\n' + m }
const ws = new WebSocket('ws://' + location.host + '/ws/echo')
// Exposed for the E2E harness: waiting on the log text raced the open event,
// so a click could call send() while the socket was still CONNECTING.
window.nyxDemoWs = ws
ws.onopen = () => log('open')
ws.onmessage = (e) => log('message: ' + (typeof e.data === 'string' ? e.data : '[binary]'))
ws.onclose = () => log('closed')
document.getElementById('send-text').onclick = () => { const text = 'hello from the demo ' + Date.now(); log('sending: ' + text); try { ws.send(text) } catch (e) { log('send failed: ' + e.name + ' ' + e.message) } }
document.getElementById('send-binary').onclick = () => { const b = new Uint8Array([0,1,2,3,255]); ws.send(b); log('sent binary 00010203ff') }
document.getElementById('close').onclick = () => ws.close()
</script></body></html>"""


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "AcmeDemo/1.0"

    def log_message(self, fmt, *args):
        if not self.server.quiet:
            super().log_message(fmt, *args)

    # ── response helpers ────────────────────────────────────────────────────
    def _send(self, status: int, body: bytes | str, content_type="text/html; charset=utf-8", headers=None):
        data = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def _json(self, status: int, payload, headers=None):
        self._send(status, json.dumps(payload), "application/json", headers)

    def _cookies(self) -> dict:
        raw = self.headers.get("Cookie", "")
        out = {}
        for part in raw.split(";"):
            if "=" in part:
                k, v = part.strip().split("=", 1)
                out[k] = v
        return out

    # ── HTTP ────────────────────────────────────────────────────────────────
    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        query = urllib.parse.parse_qs(parsed.query)

        if path == "/health":
            return self._json(200, {"ok": True, "service": "acme-demo"})

        if path == "/":
            return self._send(200, HOME)

        if path == "/search":
            q = query.get("q", [""])[0]
            # Reflected XSS on purpose: the value is not encoded.
            return self._send(200, page("Search", f'<p>Results for <b>{q}</b></p><p>3 products found.</p>'))

        if path == "/product":
            value = query.get("id", [""])[0]
            if "'" in value or '"' in value:
                return self._send(
                    500,
                    page("Database error", "<p>You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version near <code>'" + value + "'</code></p>"),
                )
            return self._send(200, page("Product", f"<p>Product id <b>{value or '1'}</b> — Trail Runner, $89.</p>"))

        if path.startswith("/api/users/"):
            uid = path.rsplit("/", 1)[-1]
            user = USERS.get(uid)
            if not user:
                return self._json(404, {"error": "not found"})
            # Permissive CORS + no authorization check (IDOR demo).
            return self._json(200, {"user": user, "requested_by": self._cookies().get("session", "anonymous")},
                              {"Access-Control-Allow-Origin": "*"})

        if path == "/login":
            return self._send(200, page("Login", """<form method="post" action="/login">
<input name="username" placeholder="username" value="alice"> <input name="password" type="password" placeholder="password" value="alice123"> <button>Sign in</button></form>
<p>Demo credentials: alice / alice123</p>"""))

        if path == "/echo":
            return self._json(200, {
                "path": self.path,
                "method": "GET",
                "headers": {k: v for k, v in self.headers.items()},
            })

        if path == "/admin":
            if self._cookies().get("session") != "alice":
                return self._send(403, page("Forbidden", "<p>Administrators only.</p>"))
            return self._send(200, page("Admin", "<p>Admin panel: 3 users, 2 orders, 1 refund pending.</p>"))

        if path == "/ws":
            return self._send(200, WS_PAGE)

        if path == "/ws/echo":
            return self._websocket()

        if path == "/redirect":
            target = query.get("next", ["/"])[0]
            return self._send(302, "", headers={"Location": target})

        if path == "/download":
            name = query.get("file", ["readme.txt"])[0]
            if ".." in name:
                return self._send(200, "[extensions]\nroot:x:0:0:root:/root:/bin/bash\n")
            return self._send(200, f"download: {name}\n")

        if path == "/slow":
            try:
                ms = min(int(query.get("ms", ["800"])[0]), 5000)
            except ValueError:
                ms = 800
            time.sleep(ms / 1000)
            return self._send(200, f"<p>slept {ms} ms</p>")

        if path == "/.env":
            return self._send(200, "DB_PASSWORD=supersecret\nAWS_KEY=AKIAEXAMPLE\n")

        if path == "/robots.txt":
            return self._send(200, "User-agent: *\nDisallow: /admin\nDisallow: /.env\n", "text/plain")

        return self._send(404, page("Not found", f"<p>No route for {path}</p>"))

    def do_POST(self):
        parsed = urllib.parse.urlparse(self.path)
        length = int(self.headers.get("Content-Length", "0") or 0)
        raw = self.rfile.read(length).decode("utf-8", errors="replace") if length else ""
        if parsed.path == "/login":
            form = urllib.parse.parse_qs(raw)
            if form.get("username", [""])[0] == "alice" and form.get("password", [""])[0] == "alice123":
                return self._send(302, "", headers={"Location": "/admin", "Set-Cookie": "session=alice; Path=/; HttpOnly"})
            return self._send(401, page("Login failed", "<p>Invalid credentials.</p>"))
        if parsed.path == "/comment":
            form = urllib.parse.parse_qs(raw)
            name = form.get("name", ["guest"])[0]
            body = form.get("body", [""])[0]
            return self._send(200, page("Comment posted", f"<p><b>{name}</b> wrote:</p><blockquote>{body}</blockquote>"))
        if parsed.path == "/echo":
            return self._json(200, {"path": self.path, "body": raw, "headers": dict(self.headers)})
        return self._send(404, page("Not found", "<p>No POST route.</p>"))

    # ── WebSocket (RFC 6455, text + binary echo) ────────────────────────────
    def _websocket(self):
        key = self.headers.get("Sec-WebSocket-Key")
        if not key or self.headers.get("Upgrade", "").lower() != "websocket":
            return self._send(400, "WebSocket upgrade required", "text/plain")
        accept = base64.b64encode(hashlib.sha1((key + WS_GUID).encode()).digest()).decode()
        self.send_response(101, "Switching Protocols")
        self.send_header("Upgrade", "websocket")
        self.send_header("Connection", "Upgrade")
        self.send_header("Sec-WebSocket-Accept", accept)
        self.end_headers()
        self.close_connection = True
        try:
            self._ws_send(0x1, b"welcome to the Acme WebSocket echo")
            self.connection.settimeout(60)
            while True:
                header = self._read_exact(2)
                if not header:
                    break
                b1, b2 = header
                opcode = b1 & 0x0F
                masked = bool(b2 & 0x80)
                length = b2 & 0x7F
                if length == 126:
                    length = struct.unpack("!H", self._read_exact(2))[0]
                elif length == 127:
                    length = struct.unpack("!Q", self._read_exact(8))[0]
                mask = self._read_exact(4) if masked else b""
                payload = self._read_exact(length) if length else b""
                if masked:
                    payload = bytes(c ^ mask[i % 4] for i, c in enumerate(payload))
                if opcode == 0x8:  # close
                    self._ws_send(0x8, payload[:125])
                    break
                if opcode == 0x9:  # ping
                    self._ws_send(0xA, payload)
                    continue
                if opcode in (0x1, 0x2):
                    if opcode == 0x1:
                        self._ws_send(0x1, b"echo: " + payload)
                    else:
                        self._ws_send(0x2, payload)
        except (TimeoutError, socket.timeout):
            pass
        except (ConnectionError, OSError):
            pass
        finally:
            try:
                self.connection.close()
            except OSError:
                pass

    def _read_exact(self, n: int) -> bytes:
        data = b""
        while len(data) < n:
            chunk = self.connection.recv(n - len(data))
            if not chunk:
                return b""
            data += chunk
        return data

    def _ws_send(self, opcode: int, payload: bytes):
        header = bytes([0x80 | opcode])
        n = len(payload)
        if n < 126:
            header += bytes([n])
        elif n < 65536:
            header += bytes([126]) + struct.pack("!H", n)
        else:
            header += bytes([127]) + struct.pack("!Q", n)
        self.connection.sendall(header + payload)


def lan_ip() -> str:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.connect(("8.8.8.8", 80))
            return sock.getsockname()[0]
    except OSError:
        return "127.0.0.1"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=8099)
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--quiet", action="store_true")
    args = parser.parse_args()
    server = ThreadingHTTPServer((args.host, args.port), Handler)
    server.daemon_threads = True
    server.quiet = args.quiet
    print(json.dumps({
        "target": f"http://127.0.0.1:{args.port}",
        "lan": f"http://{lan_ip()}:{args.port}",
        "websocket": f"ws://127.0.0.1:{args.port}/ws/echo",
    }), flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
