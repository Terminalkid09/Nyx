import time
import uuid
import logging
from typing import TYPE_CHECKING
from mitmproxy import http

from core.utils.text import safe_decode

if TYPE_CHECKING:
    from core.proxy.engine import ProxyEngine

logger = logging.getLogger(__name__)

SELF_HOSTS = {"localhost", "127.0.0.1", "::1", "0.0.0.0"}

# Only OS/vendor telemetry that is safe to skip at capture time. Developer
# services (GitHub above all) are deliberately absent: their traffic can carry
# target data, credentials and exfiltration payloads, and dropping it silently
# blinds every downstream consumer (traffic DB, passive scanner, AuthKeeper,
# Live Audit, automations).
#
# Hosts are matched EXACTLY. Substring matching used to make
# `github.com.attacker.test` look like GitHub; a look-alike host must be
# captured like any other target. Trailing dots are normalised away.
NOISE_HOSTS = frozenset({
    "ocsp.int-x3.letsencrypt.org", "ocsp.digicert.com",
    "ctldl.windowsupdate.com", "download.windowsupdate.com",
    "crl.microsoft.com", "crl3.digicert.com", "crl4.digicert.com",
})

# Probe paths are noise only on the host that actually serves them. A bare
# `/generate_204` (or `/success.txt`) on an arbitrary target is a normal
# request and must be captured.
NOISE_PATHS_BY_HOST = {
    "www.msftconnecttest.com": frozenset({"/connecttest.txt"}),
    "ipv6.msftconnecttest.com": frozenset({"/connecttest.txt"}),
    "msftncsi.com": frozenset({"/ncsi.txt"}),
    "www.msftncsi.com": frozenset({"/ncsi.txt"}),
    "connectivitycheck.gstatic.com": frozenset({"/generate_204"}),
    "connectivitycheck.android.com": frozenset({"/generate_204"}),
    "clients3.google.com": frozenset({"/generate_204"}),
    "captive.apple.com": frozenset({"/success.txt"}),
}

# Header names that contain authentication material. The values are replaced
# with ``[REDACTED]`` before being written to persistent storage (DB) or
# broadcast over WebSocket — both of which outlive the process.
_SENSITIVE_HEADERS = {
    "authorization", "cookie", "set-cookie", "x-api-key",
    "proxy-authorization", "x-auth-token", "x-csrf-token",
    "x-xsrf-token", "session", "x-session-id",
}


def _redact_headers(headers: dict) -> dict:
    """Return a copy of *headers* with sensitive values replaced."""
    if not headers:
        return headers
    return {
        k: ("[REDACTED]" if k.lower() in _SENSITIVE_HEADERS else v)
        for k, v in headers.items()
    }


class LoggerAddon:
    def __init__(
        self,
        engine: "ProxyEngine",
        max_body_size: int = 10 * 1024 * 1024,
        noise_filter_enabled: bool = True,
    ):
        self.engine = engine
        self.max_body_size = max_body_size
        self.noise_filter_enabled = noise_filter_enabled
        self.filtered_noise_count = 0
        self._request_start_times: dict[int, float] = {}

    def _is_self_traffic(self, flow: http.HTTPFlow) -> bool:
        host = flow.request.pretty_host
        if host in SELF_HOSTS:
            return True
        port = flow.request.port
        if port == self.engine.port and host in (self.engine.host, "localhost", "127.0.0.1"):
            return True
        return False

    @staticmethod
    def _normalize_host(host: str) -> str:
        return (host or "").strip().lower().rstrip(".")

    @staticmethod
    def _normalize_path(path: str) -> str:
        path = (path or "/").split("?", 1)[0]
        return path.rstrip("/") or "/"

    def _is_noise(self, flow: http.HTTPFlow) -> bool:
        """True only for known OS/vendor telemetry.

        Never use substring checks here: the filter is a capture hole, and a
        target can choose a host/path that contains a noise string. Hosts are
        exact, paths are scoped to their host.
        """
        if not self.noise_filter_enabled:
            return False
        host = self._normalize_host(flow.request.pretty_host)
        if host in NOISE_HOSTS:
            return True
        path = self._normalize_path(flow.request.path)
        return path in NOISE_PATHS_BY_HOST.get(host, ())

    def request(self, flow: http.HTTPFlow):
        if self._is_self_traffic(flow):
            return
        if self._is_noise(flow):
            self.filtered_noise_count += 1
            from core.metrics import registry as _metrics
            _metrics.inc("proxy_requests_noise_filtered_total")
            # Log only the host: paths and query strings can contain tokens.
            logger.debug(
                "Noise filter skipped request to %s", flow.request.pretty_host
            )
            return
        # NOTE: We intentionally do NOT gate on capture_active here.
        # During transparent MITM (ARP/DHCP/NDP spoofing), the browser-based
        # capture toggle is irrelevant — target traffic flows through the proxy
        # at the OS level and MUST be logged for the MITM to be useful.
        # The toggle only affects the UI's "Pause capture" button for manual
        # proxy mode; transparent mode always captures.
        self._request_start_times[id(flow)] = time.monotonic()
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

        event = {
            "type": "request.captured",
            "request_id": request_id,
            "session_id": self.engine.current_session_id,
            "method": flow.request.method,
            "url": flow.request.pretty_url,
            "host": flow.request.pretty_host,
            "path": flow.request.path,
            "request_headers": _redact_headers(dict(flow.request.headers)),
            "request_body": body,
            "is_body_truncated": truncated,
        }
        self.engine.emit_event(event)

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

        event = {
            "type": "response.received",
            "request_id": request_id,
            "session_id": flow.metadata.get("nyx_session_id"),
            "status": flow.response.status_code,
            "reason": flow.response.reason,
            "headers": _redact_headers(dict(flow.response.headers)),
            "body": body,
            "content_type": flow.response.headers.get("content-type"),
            "size_bytes": len(flow.response.content),
            "response_time_ms": elapsed_ms,
            "is_body_truncated": truncated,
            "method": flow.request.method,
            "url": flow.request.pretty_url,
            "host": flow.request.pretty_host,
            "path": flow.request.path,
            "request_headers": _redact_headers(dict(flow.request.headers)),
            "request_body": safe_decode(
                flow.request.content,
                flow.request.headers.get("content-type", ""),
            ),
        }
        self.engine.emit_event(event)
