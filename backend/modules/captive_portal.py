"""Captive portal hosted on the AP gateway.

Why this exists: a device that joins a new SSID does not open any page. The OS
only probes a fixed set of HTTP URLs after association (Android
``generate_204``, Apple ``hotspot-detect.html``, Windows ``connecttest.txt``,
Firefox ``detectportal.firefox.com``). Answering those probes with a redirect
makes the "Sign in to this network" sheet appear. The sheet then opens this
page, where the operator installs the Nyx CA in two taps and sees the traffic
path that is being used.

Only the probe URLs and the portal's own paths are answered here. Every other
HTTP/HTTPS connection from an AP client still goes to the transparent proxy:
the portal listens on the AP gateway address, and the AP rules accept traffic
to that address before the DNAT to the proxy.
"""
import html
import json
import logging
import os
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

logger = logging.getLogger(__name__)

# Hostnames the operating systems use to detect a captive portal. dnsmasq
# resolves these to the AP gateway, so the probe request reaches this server.
PROBE_HOSTS = frozenset(
    {
        "connectivitycheck.gstatic.com",
        "connectivitycheck.android.com",
        "captive.apple.com",
        "www.msftconnecttest.com",
        "www.msftncsi.com",
        "detectportal.firefox.com",
    }
)

# Some clients use a plain path on a host that is not in the list above.
PROBE_PATHS = frozenset(
    {
        "/generate_204",
        "/gen_204",
        "/hotspot-detect.html",
        "/connecttest.txt",
        "/ncsi.txt",
        "/success.txt",
        "/canonical.html",
        "/redirect",
    }
)

_PAGE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Nyx — Test Network</title>
<style>
*{box-sizing:border-box}
body{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;background:#030712;color:#e2e8f0;min-height:100vh;display:flex;align-items:center;justify-content:center;margin:0}
.card{background:#1e293b;border:1px solid #334155;border-radius:12px;padding:32px;max-width:560px;width:92%;margin:20px;text-align:center}
h1{font-size:22px;font-weight:700;margin:0 0 8px}
.ssid{font-family:monospace;color:#a78bfa;word-break:break-all}
p{line-height:1.6;font-size:14px}
.btn{display:inline-block;background:#7c3aed;color:#fff;text-decoration:none;padding:12px 22px;border-radius:8px;font-size:15px;font-weight:600;margin:10px 4px}
.btn:hover{background:#6d28d9}
.muted{font-size:12px;color:#94a3b8}
.note{font-size:12px;color:#94a3b8;line-height:1.7;text-align:left;border-top:1px solid #334155;margin-top:20px;padding-top:16px}
code{background:#0f172a;padding:2px 6px;border-radius:4px;font-size:12px}
</style>
</head>
<body>
<div class="card">
<h1>Nyx test network</h1>
<p>You are connected to <span class="ssid">%SSID%</span>.</p>
<p>This is an authorized security test. Install the Nyx certificate to let the
operator inspect HTTPS traffic from this device.</p>
%CA_BUTTON%
<div class="note">
<strong>Android:</strong> tap Download, open the <code>.pem</code> file and
follow the system prompt.<br>
<strong>iOS:</strong> download the certificate, then enable it in
<code>Settings → General → About → Certificate Trust Settings</code>.<br>
<strong>Done testing:</strong> remove the Nyx certificate and forget this
network.
</div>
<p class="muted" style="margin-top:16px">Only devices on this test network are
authorized. Nyx keeps no traffic of its own outside the engagement.</p>
</div>
</body>
</html>
"""


def _portal_html(ssid: str, has_cert: bool) -> str:
    button = (
        '<a class="btn" href="/ca">Download Certificate</a>'
        if has_cert
        else '<p class="muted">CA certificate not ready — start the Nyx proxy first.</p>'
    )
    return (
        _PAGE.replace("%SSID%", html.escape(ssid or "Nyx"))
        .replace("%CA_BUTTON%", button)
    )


class _PortalHandler(BaseHTTPRequestHandler):
    server_version = "NyxCaptivePortal/1.0"

    def log_message(self, fmt, *args):
        # No client addresses in the log: the portal must not become a
        # connection record.
        logger.debug("[captive-portal] " + fmt % args)

    def _send(self, code, body: bytes, content_type: str, extra=None):
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Connection", "close")
        for key, value in (extra or {}).items():
            self.send_header(key, value)
        self.end_headers()
        if self.command != "HEAD" and body:
            self.wfile.write(body)

    def _redirect(self, location: str):
        self._send(302, b"", "text/plain", {"Location": location})

    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        portal = getattr(self.server, "portal", None)
        if portal is None:
            self._send(503, b"portal offline", "text/plain")
            return
        path = self.path.split("?", 1)[0]
        host = (self.headers.get("Host") or "").split(":")[0].strip().lower()
        if host in PROBE_HOSTS or path in PROBE_PATHS:
            # A redirect (not a 204) is what makes the OS show its sign-in
            # sheet. It also works for Apple's Success-page check.
            self._redirect(portal.url)
            return
        if path in ("/", "/portal", "/index.html"):
            page = _portal_html(portal.ssid, portal.read_cert() is not None)
            self._send(200, page.encode("utf-8"), "text/html; charset=utf-8")
            return
        if path in ("/ca", "/ca.pem", "/api/ca-certificate"):
            pem = portal.read_cert()
            if pem is None:
                self._send(404, b"CA certificate not found", "text/plain")
                return
            self._send(
                200,
                pem,
                "application/x-pem-file",
                {"Content-Disposition": "attachment; filename=mitmproxy-ca-cert.pem"},
            )
            return
        if path == "/api/health":
            self._send(200, json.dumps({"ok": True}).encode(), "application/json")
            return
        # Any other path on the gateway belongs to the portal flow.
        self._redirect(portal.url)


class _PortalServer(ThreadingHTTPServer):
    """Never silently share port 80 with another local web server."""

    daemon_threads = True
    allow_reuse_address = False

    def server_bind(self):
        if os.name == "nt" and hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()


class CaptivePortal:
    """Small HTTP server bound to the AP gateway address."""

    def __init__(
        self,
        gateway: str,
        ssid: str = "Nyx",
        cert_path=None,
        port: int = 80,
        host: str | None = None,
    ):
        self.gateway = gateway
        self.ssid = ssid
        self.cert_path = (
            Path(cert_path)
            if cert_path
            else Path.home() / ".mitmproxy" / "mitmproxy-ca-cert.pem"
        )
        self.port = int(port)
        self.host = host or gateway
        self._httpd = None
        self._thread = None

    @property
    def running(self) -> bool:
        return self._httpd is not None

    @property
    def url(self) -> str:
        host = self.gateway
        if self.port == 80:
            return f"http://{host}/"
        return f"http://{host}:{self.port}/"

    def read_cert(self) -> bytes | None:
        try:
            if self.cert_path.exists():
                return self.cert_path.read_bytes()
        except OSError as e:
            logger.debug("Could not read CA certificate: %s", e)
        return None

    def start(self) -> bool:
        """Bind and serve. Returns False when port 80 is not available."""
        if self._httpd is not None:
            return True
        try:
            httpd = _PortalServer((self.host, self.port), _PortalHandler)
        except OSError as e:
            # Another web server owns the port: keep the AP running, but do
            # not claim that the sign-in sheet will appear.
            logger.warning(
                "Captive portal could not bind %s:%s: %s", self.host, self.port, e
            )
            return False
        httpd.portal = self
        self.port = httpd.server_address[1]
        self._httpd = httpd
        self._thread = threading.Thread(
            target=httpd.serve_forever, name="captive-portal", daemon=True
        )
        self._thread.start()
        logger.info("Captive portal listening on %s:%s", self.host, self.port)
        return True

    def stop(self) -> None:
        httpd = self._httpd
        self._httpd = None
        self._thread = None
        if httpd is None:
            return
        try:
            httpd.shutdown()
            httpd.server_close()
        except Exception as e:
            logger.debug("Captive portal shutdown: %s", e)
