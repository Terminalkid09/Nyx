import asyncio
import hmac
import time
import uuid
import logging
from typing import TYPE_CHECKING
from urllib.parse import urlsplit

from mitmproxy import http

from core.config import settings
from core.utils.text import safe_decode

if TYPE_CHECKING:
    from core.proxy.engine import ProxyEngine

logger = logging.getLogger(__name__)

NOISE_DOMAINS = {
    "api.github.com", "github.com", "githubusercontent.com",
    "ocsp.int-x3.letsencrypt.org", "ocsp.digicert.com",
    "ctldl.windowsupdate.com", "download.windowsupdate.com",
    "www.msftconnecttest.com", "ipv6.msftconnecttest.com",
    "msftncsi.com", "www.msftncsi.com",
    "crl.microsoft.com", "crl3.digicert.com", "crl4.digicert.com",
}

def noise_domains() -> set[str]:
    """Noise hosts, overridable with PROXY_NOISE_DOMAINS."""
    configured = {
        d.strip().lower()
        for d in (settings.PROXY_NOISE_DOMAINS or "").split(",")
        if d.strip()
    }
    return configured or NOISE_DOMAINS


# Logged once per domain: the old code dropped github.com and friends in total
# silence, which looks like "the proxy missed the request" (BUG-10).
_NOISE_LOGGED: set[str] = set()

NOISE_PATHS = {
    "/success.txt", "/connecttest.txt", "/ncsi.txt", "/generate_204",
}

# Header names that contain authentication material. The values are replaced
# with ``[REDACTED]`` before being written to persistent storage (DB) or
# broadcast over WebSocket — both of which outlive the process.
_SENSITIVE_HEADERS = {
    "authorization", "cookie", "set-cookie", "x-api-key",
    "proxy-authorization", "x-auth-token", "x-csrf-token",
    "x-xsrf-token", "session", "x-session-id",
}

# Injected by the Electron browser partition only. Never forwarded upstream and
# never stored: it is a provenance marker, not application data.
BROWSER_SOURCE_HEADER = "x-nyx-browser-token"


def _proxy_mode_name(flow: http.HTTPFlow) -> str:
    """Return mitmproxy's listener mode for this connection (best effort)."""
    conn = getattr(flow, "client_conn", None)
    mode = getattr(conn, "proxy_mode", None)
    name = getattr(mode, "type_name", None) or getattr(mode, "name", None)
    return str(name or mode or "").lower()


def _is_transparent_flow(flow: http.HTTPFlow) -> bool:
    """True when the flow arrived through the transparent listener.

    The manual capture toggle must not silence ARP/DHCP/NDP MITM traffic:
    that traffic is the whole point of the network tool and is not produced by
    the browser's explicit proxy.
    """
    return _proxy_mode_name(flow) in ("transparent", "transparent_udp")


def _header_value(headers, name: str):
    """Case-insensitive lookup that also works with a plain dict in tests."""
    value = headers.get(name)
    if value is not None:
        return value
    lowered = name.lower()
    for key in list(headers.keys()):
        if str(key).lower() == lowered:
            return headers[key]
    return None


def _header_remove(headers, name: str) -> None:
    """Remove a header regardless of the mapping's case sensitivity."""
    headers.pop(name, None)
    lowered = name.lower()
    for key in list(headers.keys()):
        if str(key).lower() == lowered:
            headers.pop(key, None)


def _redact_headers(headers: dict) -> dict:
    """Return a copy of *headers* with sensitive values replaced."""
    if not headers:
        return headers
    return {
        k: ("[REDACTED]" if k.lower() in _SENSITIVE_HEADERS else v)
        for k, v in headers.items()
    }


class LoggerAddon:
    def __init__(self, engine: "ProxyEngine", max_body_size: int = 10 * 1024 * 1024):
        self.engine = engine
        self.max_body_size = max_body_size
        self._request_start_times: dict[int, float] = {}

    def _is_self_traffic(self, flow: http.HTTPFlow) -> bool:
        """True only for a request aimed at the proxy listener itself.

        A local target on another port (a dev server on 127.0.0.1:3000, the
        local API on :8000) is exactly what the integrated browser is used
        for. Treating every localhost request as self-traffic made those pages
        load directly and left the Proxy history empty. The real loop risk is
        a request to the proxy's own listening port, so only that is dropped.
        """
        host = flow.request.pretty_host
        port = flow.request.port
        return (
            port == self.engine.port
            and host in (self.engine.host, "localhost", "127.0.0.1", "::1", "0.0.0.0")
        )

    def _is_noise(self, flow: http.HTTPFlow) -> bool:
        host = flow.request.pretty_host.lower()
        reason = None
        for noise in noise_domains():
            if noise in host:
                reason = noise
                if noise not in _NOISE_LOGGED:
                    _NOISE_LOGGED.add(noise)
                    logger.info(
                        "Proxy: dropping traffic for noise domain %s "
                        "(override with PROXY_NOISE_DOMAINS)", noise,
                    )
                break
        if reason is None:
            for p in NOISE_PATHS:
                if flow.request.path.rstrip("/") == p or flow.request.path.startswith(p + "?"):
                    reason = p
                    break
        if reason is None:
            return False
        from core.metrics import registry as _metrics
        _metrics.inc("proxy_noise_dropped_total")
        return True

    def request(self, flow: http.HTTPFlow):
        # A WebSocket upgrade can reach ``websocket_start`` before mitmproxy
        # calls this hook. ``websocket_start`` then captures the upgrade itself;
        # this guard keeps a later request hook from emitting the same flow twice.
        if flow.metadata.get("nyx_request_captured"):
            return
        if self._is_self_traffic(flow):
            return
        if self._is_noise(flow):
            return
        # "Pause capture" means the explicit proxy/browser path stops writing
        # history. Transparent MITM target traffic keeps flowing: the operator
        # paused the browser capture button, not the engagement's interception.
        if not getattr(self.engine, "capture_active", True) and not _is_transparent_flow(flow):
            return

        # Provenance: the shell injects a per-boot secret into the browser
        # partition. Only a matching value marks the flow as browser traffic;
        # the header is removed before the request is stored or forwarded so
        # the target and the evidence never see it. A page cannot forge this
        # because it does not know the secret.
        token = getattr(settings, "BROWSER_PROXY_TOKEN", "") or ""
        marker = _header_value(flow.request.headers, BROWSER_SOURCE_HEADER)
        is_browser = bool(token and marker and hmac.compare_digest(str(marker), token))
        if marker is not None:
            _header_remove(flow.request.headers, BROWSER_SOURCE_HEADER)
        source = "browser" if is_browser else "proxy"
        flow.metadata["nyx_source"] = source

        self._request_start_times[id(flow)] = time.monotonic()
        # Bound memory if responses/errors are missed: drop stale keys.
        if len(self._request_start_times) > 10_000:
            cutoff = time.monotonic() - 300.0
            self._request_start_times = {
                k: v for k, v in self._request_start_times.items() if v >= cutoff
            }
        existing_id = flow.metadata.get("nyx_request_id")
        try:
            request_id = uuid.UUID(str(existing_id)) if existing_id else uuid.uuid4()
        except (TypeError, ValueError):
            request_id = uuid.uuid4()
        flow.metadata["nyx_request_id"] = str(request_id)
        flow.metadata["nyx_session_id"] = self.engine.current_session_id

        # Prometheus metrics
        from core.metrics import registry as _metrics
        _metrics.inc("proxy_requests_total")
        if flow.request.scheme == "https":
            _metrics.inc("proxy_requests_https_total")

        body = safe_decode(flow.request.content, flow.request.headers.get("content-type", ""))
        truncated = False
        if body and len(body) > self.max_body_size:
            body = body[:self.max_body_size]
            truncated = True

        parsed = urlsplit(flow.request.pretty_url)
        event = {
            "type": "request.captured",
            "request_id": request_id,
            "session_id": self.engine.current_session_id,
            "source": source,
            "method": flow.request.method,
            "url": flow.request.pretty_url,
            "host": flow.request.pretty_host,
            "path": parsed.path or "/",
            "query": parsed.query or None,
            "scheme": flow.request.scheme,
            "port": flow.request.port,
            "http_version": flow.request.http_version,
            "request_headers": _redact_headers(dict(flow.request.headers)),
            "request_body": body,
            "is_body_truncated": truncated,
            **_tls_metadata(flow),
        }
        flow.metadata["nyx_request_captured"] = True
        self.engine.emit_event(event)

    def websocket_start(self, flow: http.HTTPFlow) -> None:
        """Guarantee a parent request for the WebSocket upgrade.

        mitmproxy can hand the upgrade to the WebSocket layer without the
        regular ``request`` hook having run (the exact ordering depends on the
        version). Assigning only an id was not enough: the frame insert has a
        foreign key to ``requests``, so on a slower machine the first frames
        were silently dropped. Capture the upgrade through the same path as a
        normal request; a later request hook is a no-op.
        """
        if not flow.metadata.get("nyx_request_id"):
            self.request(flow)

    def websocket_message(self, flow: http.HTTPFlow) -> None:
        """Persist every WebSocket frame, independently of interception.

        The viewer used to have a REST endpoint but no producer, so it always
        showed an empty list. Capture happens before the interceptor pauses the
        frame: dropping it in the UI is an action on captured evidence, not a
        reason to lose it.
        """
        if not flow.websocket or not flow.websocket.messages:
            return
        raw_id = flow.metadata.get("nyx_request_id")
        if not raw_id:
            return
        try:
            request_id = uuid.UUID(str(raw_id))
        except (TypeError, ValueError):
            return

        session_id = flow.metadata.get("nyx_session_id") or self.engine.current_session_id
        message = flow.websocket.messages[-1]
        content = message.content or b""
        size = len(content)
        payload = content[: self.max_body_size]
        if message.is_text:
            rendered = safe_decode(payload, "text/plain")
        else:
            rendered = payload.hex()

        if self.engine.fastapi_loop is None:
            return
        try:
            asyncio.run_coroutine_threadsafe(
                self._save_websocket_message(
                    request_id=request_id,
                    session_id=session_id,
                    direction="sent" if message.from_client else "received",
                    payload=rendered or "",
                    is_binary=not message.is_text,
                    payload_size=size,
                    timestamp=message.timestamp,
                ),
                self.engine.fastapi_loop,
            )
        except Exception as exc:  # noqa: BLE001 — capture must not break the socket
            logger.debug("Could not schedule WebSocket message capture: %s", exc)

    async def _save_websocket_message(
        self,
        *,
        request_id: uuid.UUID,
        session_id: str | None,
        direction: str,
        payload: str,
        is_binary: bool,
        payload_size: int,
        timestamp: float,
    ) -> None:
        from datetime import datetime, timezone

        from core.storage.database import AsyncSessionLocal
        from core.storage.models import WebSocketMessage

        parsed_session = None
        if session_id:
            try:
                parsed_session = uuid.UUID(str(session_id))
            except (TypeError, ValueError):
                parsed_session = None
        if parsed_session is None:
            return
        try:
            from core.storage.models import Request

            async with AsyncSessionLocal() as db:
                # The request hook persists the parent asynchronously. A frame
                # can reach this coroutine first; inserting immediately used to
                # fail the foreign key and lose the frame for good.
                parent = None
                for _ in range(40):
                    parent = await db.get(Request, request_id)
                    if parent is not None:
                        break
                    await asyncio.sleep(0.05)
                if parent is None:
                    logger.warning(
                        "WebSocket frame dropped: parent request %s was not stored within 2s",
                        request_id,
                    )
                    return
                db.add(
                    WebSocketMessage(
                        session_id=parsed_session,
                        request_id=request_id,
                        direction=direction,
                        timestamp=datetime.fromtimestamp(timestamp, tz=timezone.utc),
                        payload=payload,
                        is_binary=is_binary,
                        payload_size=payload_size,
                    )
                )
                await db.commit()
        except Exception as exc:  # noqa: BLE001 — a missing parent row is not fatal
            logger.debug("WebSocket message not stored: %s", exc)

    def response(self, flow: http.HTTPFlow):
        if self._is_self_traffic(flow):
            return
        elapsed_ms = int(
            (time.monotonic() - self._request_start_times.pop(id(flow), time.monotonic())) * 1000
        )
        raw_id = flow.metadata.get("nyx_request_id")
        if not raw_id:
            return
        request_id = uuid.UUID(raw_id)
        source = flow.metadata.get("nyx_source", "proxy")

        # Prometheus metrics
        from core.metrics import registry as _metrics
        _metrics.inc("proxy_responses_total")
        if flow.response.status_code:
            if 200 <= flow.response.status_code < 300:
                _metrics.inc("proxy_responses_2xx_total")
            elif 400 <= flow.response.status_code < 500:
                _metrics.inc("proxy_responses_4xx_total")
            elif 500 <= flow.response.status_code < 600:
                _metrics.inc("proxy_responses_5xx_total")
        # This is a gauge holding the *last* response time (not a moving
        # average). The name "_last" avoids misleading Prometheus users.
        _metrics.set("proxy_response_time_ms_last", elapsed_ms)

        body = safe_decode(flow.response.content, flow.response.headers.get("content-type", ""))
        truncated = False
        if body and len(body) > self.max_body_size:
            body = body[:self.max_body_size]
            truncated = True

        parsed = urlsplit(flow.request.pretty_url)
        event = {
            "type": "response.received",
            "request_id": request_id,
            "session_id": flow.metadata.get("nyx_session_id"),
            "source": source,
            "status": flow.response.status_code,
            "reason": flow.response.reason,
            "headers": _redact_headers(dict(flow.response.headers)),
            "body": body,
            "content_type": flow.response.headers.get("content-type"),
            "size_bytes": len(flow.response.content),
            "response_time_ms": elapsed_ms,
            "is_body_truncated": truncated,
            "http_version": flow.response.http_version,
            "method": flow.request.method,
            "url": flow.request.pretty_url,
            "host": flow.request.pretty_host,
            "path": parsed.path or "/",
            "query": parsed.query or None,
            "scheme": flow.request.scheme,
            "port": flow.request.port,
            "request_headers": _redact_headers(dict(flow.request.headers)),
            "request_body": safe_decode(
                flow.request.content,
                flow.request.headers.get("content-type", ""),
            ),
            **_tls_metadata(flow),
        }
        self.engine.emit_event(event)

    def error(self, flow: http.HTTPFlow):
        """A flow that ends without a response must not leak a start-time key."""
        self._request_start_times.pop(id(flow), None)


def _tls_metadata(flow: http.HTTPFlow) -> dict:
    """TLS fields the proxy already knows; missing on plain HTTP or when the
    connection object is absent in a test double."""
    conn = getattr(flow, "client_conn", None)
    if conn is None:
        return {}
    return {
        "tls_version": getattr(conn, "tls_version", None),
        "tls_cipher": getattr(conn, "cipher", None),
        "tls_sni": getattr(conn, "sni", None),
        "tls_alpn": getattr(conn, "alpn", None),
    }
