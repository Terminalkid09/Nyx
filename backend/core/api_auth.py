import hmac
import ipaddress
import logging
import os
import time
import threading
from collections import defaultdict
from urllib.parse import urlparse

from fastapi import Request, WebSocket
from fastapi.responses import JSONResponse

from core.secrets_store import SECRET_FILE as KEY_FILE
from core.secrets_store import api_key as _stored_api_key

logger = logging.getLogger(__name__)


# ── Rate Limiting (token bucket per client IP) ──────────────────────────────
# Protects the local API from accidental or malicious DoS (buggy frontend loop,
# malware on the same machine). In a localhost-only desktop app the risk is low
# but non-zero: a runaway React effect can hammer /api/proxy/requests at 1 kHz
# and starve the proxy engine. 100 req/s with bursts of 50 is generous enough
# for the UI polling loop (~10 req/s) while blocking abuse.
_RATE_LIMIT_RPS = 100.0           # sustained requests per second per IP
_RATE_LIMIT_BURST = 50            # instantaneous burst allowance
_RATE_LIMIT_BUCKETS: dict[str, tuple[float, float]] = {}  # ip -> (tokens, last_refill)
_RATE_LIMIT_LOCK = threading.Lock()


def _check_rate_limit(ip: str) -> bool:
    """Return True if the request is allowed, False if rate-limited."""
    now = time.monotonic()
    with _RATE_LIMIT_LOCK:
        tokens, last = _RATE_LIMIT_BUCKETS.get(ip, (_RATE_LIMIT_BURST, now))
        elapsed = now - last
        tokens = min(_RATE_LIMIT_BURST, tokens + elapsed * _RATE_LIMIT_RPS)
        if tokens < 1.0:
            return False
        _RATE_LIMIT_BUCKETS[ip] = (tokens - 1.0, now)
        # Periodic cleanup of stale entries (every 10 min)
        if len(_RATE_LIMIT_BUCKETS) > 1000:
            stale = [k for k, (_, t) in _RATE_LIMIT_BUCKETS.items() if now - t > 600]
            for k in stale:
                del _RATE_LIMIT_BUCKETS[k]
        return True


def _load_or_generate_key() -> str:
    return _stored_api_key()


API_KEY = _load_or_generate_key()


# ── Request-origin hardening (DNS rebinding / cross-site) ───────────────────
# request.client.host is only the TCP peer, so every web page open in a
# browser on this machine reaches the API as 127.0.0.1. Two independent checks
# keep foreign pages out:
#   * Host must name this API (loopback hostname). After a DNS rebind the
#     browser keeps sending the attacker's hostname, which is rejected.
#   * Origin / Sec-Fetch-Site must describe a local UI, blocking plain
#     cross-site fetches and form posts (including POST /api/shutdown).
_ALLOWED_HOSTNAMES = frozenset({"127.0.0.1", "localhost", "::1"})
_LOOPBACK_PEERS = _ALLOWED_HOSTNAMES
# Backend default port + Vite dev server port.
_UI_ORIGIN_PORTS = frozenset({8000, 5173})


# ── Reverse-proxy trust (Docker / custom deployments) ──────────────────────
# Behind nginx every browser request reaches the API from the proxy's address.
# Treating that peer as "local" would disable the checks above; refusing it
# breaks the UI (401 everywhere, and the browser has no way to obtain the
# key). NYX_TRUSTED_PROXIES names the proxies explicitly: for those peers
# Host, Origin and Sec-Fetch-Site are still validated and the API key is still
# required. Trust decides *where* the checks run, never *whether* they run.
def _trusted_proxy_networks() -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]:
    raw = os.environ.get("NYX_TRUSTED_PROXIES", "")
    networks = []
    for entry in raw.split(","):
        entry = entry.strip()
        if not entry:
            continue
        try:
            networks.append(ipaddress.ip_network(entry, strict=False))
        except ValueError:
            logger.warning("Ignoring invalid NYX_TRUSTED_PROXIES entry %r", entry)
    return tuple(networks)


def _is_trusted_proxy(peer: str) -> bool:
    """True when ``peer`` is a reverse proxy configured to front this API."""
    networks = _trusted_proxy_networks()
    if not networks:
        return False
    try:
        address = ipaddress.ip_address(peer)
    except ValueError:
        return False
    return any(address in network for network in networks)


def _allowed_hostnames() -> frozenset[str]:
    """Loopback names plus optional ``NYX_ALLOWED_HOSTS`` extras.

    The extras exist for test clients with synthetic Host headers ("test",
    "testserver") and for custom reverse proxies. Production defaults never
    set the variable, so there only loopback names are accepted.
    """
    extra = os.environ.get("NYX_ALLOWED_HOSTS", "")
    if not extra.strip():
        return _ALLOWED_HOSTNAMES
    return _ALLOWED_HOSTNAMES | {
        name.strip().lower().rstrip(".") for name in extra.split(",") if name.strip()
    }


def _parse_port(text: str) -> int | None:
    if not (text.isascii() and text.isdigit()):
        return None
    port = int(text)
    return port if 0 < port <= 65535 else None


def _parse_host(value: str | None) -> tuple[str, int | None] | None:
    """Split a Host header into ``(lowercase hostname, port or None)``.

    Returns None for anything that is not a plain ``host[:port]`` value:
    userinfo (``a@b``), comma-separated lists, whitespace/control characters,
    unbracketed IPv6, non-numeric/out-of-range ports and empty names are all
    rejected.
    """
    if value is None:
        return None
    value = value.strip()
    if not value or len(value) > 255:
        return None
    if any(c in value for c in "@/\\,; \t\r\n") or any(ord(c) < 0x20 for c in value):
        return None
    port: int | None = None
    if value.startswith("["):
        end = value.find("]")
        if end < 0:
            return None
        name = value[1:end]
        rest = value[end + 1:]
        if rest:
            if not rest.startswith(":"):
                return None
            port = _parse_port(rest[1:])
            if port is None:
                return None
    else:
        if value.count(":") > 1:
            return None
        name, sep, port_text = value.partition(":")
        if sep:
            port = _parse_port(port_text)
            if port is None:
                return None
    name = name.lower()
    if name.endswith("."):
        name = name[:-1]
    if not name or "%" in name:
        return None
    return name, port


def host_allowed(host_header: str | None) -> bool:
    """True when the Host header names a host this API is served under."""
    parsed = _parse_host(host_header)
    return parsed is not None and parsed[0] in _allowed_hostnames()


def origin_allowed(origin: str, host_header: str | None, scheme: str = "http") -> bool:
    """True when a browser ``Origin`` belongs to the local UI.

    Accepts loopback origins on the UI ports (the backend itself and the Vite
    dev server) and exact same-origin matches with the request's Host header,
    so custom API ports keep working. ``Origin: null`` (sandboxed iframes,
    file:// pages) and every foreign hostname are rejected.
    """
    origin = origin.strip()
    if not origin or origin == "null":
        return False
    try:
        parsed = urlparse(origin)
        o_scheme = (parsed.scheme or "").lower()
        o_host = parsed.hostname
        o_port = parsed.port
    except ValueError:
        return False
    if o_scheme not in ("http", "https") or not o_host:
        return False
    o_host = o_host.lower()
    if o_host.endswith("."):
        o_host = o_host[:-1]
    if o_host not in _allowed_hostnames():
        return False
    if o_port is None:
        o_port = 443 if o_scheme == "https" else 80
    if o_port in _UI_ORIGIN_PORTS:
        return True
    parsed_host = _parse_host(host_header)
    if parsed_host is None:
        return False
    h_name, h_port = parsed_host
    if h_port is None:
        h_port = 443 if scheme == "https" else 80
    return h_name == o_host and h_port == o_port


async def verify_api_key(request: Request, call_next):
    if request.method == "OPTIONS":
        return await call_next(request)
    path = request.url.path
    client_host = request.client.host if request.client else "unknown"
    is_loopback = client_host in _LOOPBACK_PEERS
    # A trusted proxy is not a local client: its requests keep every browser
    # check and still need the key. Peer-based logic would otherwise skip the
    # checks because the peer is the proxy, not loopback.
    is_proxied = not is_loopback and _is_trusted_proxy(client_host)

    # ── DNS rebinding / cross-site protection ──────────────────────────────
    # Runs for the loopback UI and for configured reverse proxies. Other LAN
    # clients are authenticated by the API key and must keep reaching the
    # public CA portal/check-in through a non-loopback Host.
    if is_loopback or is_proxied:
        host_header = request.headers.get("host")
        if not host_allowed(host_header):
            logger.warning(
                "Rejected request with invalid Host header %r (%s %s)",
                host_header, request.method, path,
            )
            return JSONResponse(status_code=400, content={"detail": "Invalid Host header"})
        origin = request.headers.get("origin")
        if origin is not None and not origin_allowed(origin, host_header, request.url.scheme):
            logger.warning(
                "Rejected cross-origin request from %r (%s %s)",
                origin, request.method, path,
            )
            return JSONResponse(status_code=403, content={"detail": "Cross-origin request rejected"})
        fetch_site = (request.headers.get("sec-fetch-site") or "").lower()
        if fetch_site and fetch_site not in ("same-origin", "none"):
            logger.warning(
                "Rejected %s request (%s %s)", fetch_site, request.method, path,
            )
            return JSONResponse(status_code=403, content={"detail": "Cross-site request rejected"})

    # Only protect /api/ paths; everything else (SPA, assets, health, WS) is public
    if not path.startswith("/api/"):
        return await call_next(request)

    # Rate limit ALL /api/ requests (including localhost). Rejected cross-site
    # requests never reach this point, so they cannot drain the bucket shared
    # by the legitimate UI.
    if not _check_rate_limit(client_host):
        return JSONResponse(status_code=429, content={"detail": "Rate limit exceeded. Slow down."})

    # Allow requests from localhost to pass without key
    # (the desktop app always connects to 127.0.0.1:8000). Trusted proxies do
    # NOT get this exemption: they authenticate with their injected key.
    if is_loopback:
        return await call_next(request)

    # Certain API paths need no key
    safe_paths = {
        "/api/ca-certificate", "/api/ca-qr",
        "/api/ca-uninstall", "/api/ca-uninstall-qr",
        "/api/mitm/portal", "/api/mitm/portal/checkin",
    }
    if path in safe_paths or path.startswith("/api/mitm/portal"):
        return await call_next(request)

    given = request.headers.get("x-api-key", "")
    if not given:
        return JSONResponse(status_code=401, content={"detail": "Missing X-API-Key header"})
    if not hmac.compare_digest(given, API_KEY):
        return JSONResponse(status_code=401, content={"detail": "Invalid API key"})
    return await call_next(request)


# Origins allowed to open a WebSocket to the local API: the UI served by this
# backend itself, plus the Vite dev server used during frontend development.
# Deployments behind a reverse proxy add their public origin explicitly via
# NYX_WS_ALLOWED_ORIGINS (exact scheme/host/port matches, no wildcards).
_WS_ALLOWED_HOSTS = ("127.0.0.1", "localhost", "::1")
_WS_ALLOWED_PORTS = (8000, 5173)


def _ws_env_origins() -> frozenset[tuple[str, str, int]]:
    origins: set[tuple[str, str, int]] = set()
    for entry in os.environ.get("NYX_WS_ALLOWED_ORIGINS", "").split(","):
        entry = entry.strip()
        if not entry:
            continue
        try:
            parsed = urlparse(entry)
            scheme = (parsed.scheme or "").lower()
            host = (parsed.hostname or "").lower()
            port = parsed.port or (443 if scheme == "https" else 80)
        except ValueError:
            logger.warning("Ignoring invalid NYX_WS_ALLOWED_ORIGINS entry %r", entry)
            continue
        if scheme not in ("http", "https") or not host:
            logger.warning("Ignoring invalid NYX_WS_ALLOWED_ORIGINS entry %r", entry)
            continue
        origins.add((scheme, host, port))
    return frozenset(origins)


def validate_ws_origin(ws: WebSocket) -> bool:
    """Reject browser-initiated WebSockets from foreign origins.

    Any web page open in a browser on this machine can script a WebSocket
    connection to ``ws://127.0.0.1:<port>/ws/traffic`` and stream every
    intercepted request/response (credentials included). Browsers always send
    an ``Origin`` header on cross-site WebSocket upgrades, so checking it
    closes that exfiltration vector. Non-browser clients (curl, scripts, the
    Electron main process) send no Origin and are still allowed — consistent
    with the localhost trust model of the REST API.

    ``NYX_WS_ALLOWED_ORIGINS`` adds exact origins for reverse-proxy
    deployments; entries are matched by scheme/host/port and wildcards are not
    accepted.
    """
    origin = ws.headers.get("origin", "")
    if not origin:
        return True
    try:
        parsed = urlparse(origin)
        scheme = (parsed.scheme or "").lower()
        host = (parsed.hostname or "").lower()
        port = parsed.port or (443 if scheme == "https" else 80)
    except ValueError:
        return False
    if scheme not in ("http", "https") or not host:
        return False
    if (scheme, host, port) in _ws_env_origins():
        return True
    if host not in _WS_ALLOWED_HOSTS:
        return False
    return port in _WS_ALLOWED_PORTS
