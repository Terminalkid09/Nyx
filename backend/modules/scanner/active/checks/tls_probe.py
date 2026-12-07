"""Blocking TLS handshake shared by the TLS checks.

``socket.create_connection`` and ``SSLContext.wrap_socket`` are synchronous.
Calling them directly from an async check blocks the event loop: the per-check
deadline cannot fire and every other coroutine in the process stalls (health
endpoint, WebSocket, proxy). Always run :func:`probe_tls` through
``asyncio.to_thread`` so a hung handshake consumes a worker thread, not the
loop.
"""
import socket
import ssl
from dataclasses import dataclass
from urllib.parse import urlparse


@dataclass
class TlsProbe:
    version: str | None = None
    cipher: str | None = None
    cert: dict | None = None
    der_cert: bytes | None = None


def probe_tls(target_url: str, timeout: float = 10.0) -> TlsProbe | None:
    """Open a TLS connection and return the negotiated parameters.

    Returns ``None`` for non-HTTPS or malformed URLs. Connection and handshake
    errors propagate to the caller, which treats them as "not detected".
    """
    parsed = urlparse(target_url)
    if parsed.scheme != "https" or not parsed.hostname:
        return None

    port = parsed.port or 443
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    with socket.create_connection((parsed.hostname, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=parsed.hostname) as ssock:
            cipher = ssock.cipher()
            return TlsProbe(
                version=ssock.version(),
                cipher=cipher[0] if cipher else None,
                cert=ssock.getpeercert(),
                der_cert=ssock.getpeercert(True),
            )
