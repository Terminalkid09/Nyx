"""One HTTP execution contract for Repeater, Intruder, Scanner and browser.

The old Repeater opened a fresh ``httpx.AsyncClient`` per send, which meant no
cookie continuity, no HTTP/2 toggle, no redirect control and no uniform record
for history. This module centralizes those choices. ``httpx`` is the default
backend; ``curl_cffi`` is an optional accelerator/impersonation backend that is
imported lazily so the core install stays small and MIT-only.
"""

from __future__ import annotations

import ssl
import time
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from http.cookies import SimpleCookie
from typing import Any, Literal
from urllib.parse import urlsplit

import httpx

from core.utils.text import safe_decode

try:  # Optional dependency, see requirements-stealth.txt.
    from curl_cffi.requests import AsyncSession as _CurlAsyncSession
except ImportError:  # pragma: no cover - exercised by the optional-install path
    _CurlAsyncSession = None
    CURL_CFFI_AVAILABLE = False
else:  # pragma: no cover - depends on the optional dependency
    CURL_CFFI_AVAILABLE = True


HttpVersion = Literal["auto", "1.1", "2"]
MAX_BODY_BYTES = 10 * 1024 * 1024
_RAW_BODY_LIMIT = 256 * 1024
_TEXTUAL_HINTS = (
    "text/",
    "json",
    "xml",
    "javascript",
    "ecmascript",
    "x-www-form-urlencoded",
    "graphql",
    "html",
    "css",
    "yaml",
    "csv",
)


class ExecutorConfigError(ValueError):
    """The request cannot be sent (bad URL, size, proxy or backend)."""


@dataclass(slots=True)
class RequestSpec:
    """A request as the operator edited it, before it is put on the wire."""

    method: str
    url: str
    headers: dict[str, str] = field(default_factory=dict)
    body: str | bytes | None = None
    http_version: HttpVersion = "auto"
    follow_redirects: bool = False
    max_redirects: int = 10
    verify_tls: bool = False
    timeout: float = 30.0
    proxy: str | None = None
    client_cert: str | tuple[str, str] | None = None
    cookies: dict[str, str] | None = None
    impersonate: str | None = None
    # Fill missing browser headers from core.stealth. Off by default so a
    # Repeater replay stays byte-for-byte what the operator edited.
    stealth: bool = False
    source: str = "workbench"
    parent_id: str | None = None

    def normalized(self) -> "RequestSpec":
        parsed = urlsplit((self.url or "").strip())
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            raise ExecutorConfigError("URL must be an absolute http:// or https:// URL")
        method = (self.method or "GET").strip().upper()
        if not method or not method.isascii() or not method.isalnum():
            raise ExecutorConfigError("Invalid HTTP method")
        body = self.body
        if isinstance(body, str):
            body_size = len(body.encode("utf-8"))
        elif isinstance(body, bytes):
            body_size = len(body)
        else:
            body_size = 0
        if body_size > MAX_BODY_BYTES:
            raise ExecutorConfigError(
                f"Request body exceeds the {MAX_BODY_BYTES // (1024 * 1024)} MB limit"
            )
        timeout = float(self.timeout or 30.0)
        if not (0.1 <= timeout <= 600):
            raise ExecutorConfigError("Timeout must be between 0.1 and 600 seconds")
        max_redirects = max(0, min(int(self.max_redirects or 0), 50))
        proxy = (self.proxy or "").strip() or None
        if proxy and "://" not in proxy:
            proxy = f"http://{proxy}"
        headers = {
            str(k): str(v)
            for k, v in (self.headers or {}).items()
            if str(k).strip()
        }
        return RequestSpec(
            method=method,
            url=self.url.strip(),
            headers=headers,
            body=body,
            http_version=self.http_version if self.http_version in {"auto", "1.1", "2"} else "auto",
            follow_redirects=bool(self.follow_redirects),
            max_redirects=max_redirects,
            verify_tls=bool(self.verify_tls),
            timeout=timeout,
            proxy=proxy,
            client_cert=self.client_cert,
            cookies=dict(self.cookies or {}),
            impersonate=(self.impersonate or "").strip() or None,
            stealth=bool(getattr(self, "stealth", False)),
            source=(self.source or "workbench").strip()[:16] or "workbench",
            parent_id=self.parent_id,
        )


@dataclass(slots=True)
class ResponseData:
    status: int | None
    reason: str = ""
    headers: dict[str, str] = field(default_factory=dict)
    body_bytes: bytes = b""
    body_text: str = ""
    body_encoding: str = "text"
    content_type: str = ""
    size_bytes: int = 0
    http_version: str = ""
    elapsed_ms: int = 0
    redirect_chain: list[dict[str, Any]] = field(default_factory=list)
    set_cookie: list[str] = field(default_factory=list)
    cookies: dict[str, str] = field(default_factory=dict)
    tls_version: str | None = None
    tls_cipher: str | None = None
    tls_alpn: str | None = None
    body_truncated: bool = False


@dataclass(slots=True)
class ExecutionResult:
    request: RequestSpec
    response: ResponseData | None
    raw_request: str = ""
    raw_response: str = ""
    error: str | None = None
    error_kind: str | None = None
    backend: str = "httpx"
    timing: dict[str, Any] = field(default_factory=dict)

    @property
    def ok(self) -> bool:
        return self.error is None and self.response is not None


def _header_value(headers: dict[str, str], name: str) -> str | None:
    lowered = name.lower()
    for key, value in headers.items():
        if key.lower() == lowered:
            return value
    return None


def _body_for_raw(body: str | bytes | None) -> str:
    if body is None:
        return ""
    if isinstance(body, bytes):
        return body[:_RAW_BODY_LIMIT].decode("utf-8", errors="replace")
    return body[:_RAW_BODY_LIMIT]


def build_raw_request(spec: RequestSpec, http_version: str | None = None) -> str:
    """Readable HTTP representation stored with every record.

    HTTP/2 has no textual request line, so the UI renders the equivalent HTTP/1
    view and labels the real negotiated version separately.
    """
    parsed = urlsplit(spec.url)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    headers = dict(spec.headers)
    if _header_value(headers, "host") is None:
        headers["Host"] = parsed.netloc
    lines = [f"{spec.method} {path} {http_version or 'HTTP/1.1'}"]
    lines.extend(f"{key}: {value}" for key, value in headers.items())
    body = _body_for_raw(spec.body)
    return "\r\n".join(lines) + "\r\n\r\n" + body


def build_raw_response(response: ResponseData) -> str:
    version = response.http_version or "HTTP/1.1"
    reason = f" {response.reason}" if response.reason else ""
    lines = [f"{version} {response.status if response.status is not None else 0}{reason}"]
    lines.extend(f"{key}: {value}" for key, value in response.headers.items())
    body = response.body_text
    if len(body) > _RAW_BODY_LIMIT:
        body = body[:_RAW_BODY_LIMIT] + "\n… [truncated]"
    return "\r\n".join(lines) + "\r\n\r\n" + body


def _is_textual(content_type: str, body: bytes) -> bool:
    lowered = (content_type or "").lower()
    if any(hint in lowered for hint in _TEXTUAL_HINTS):
        return True
    if not body:
        return True
    try:
        body[:4096].decode("utf-8")
        return True
    except UnicodeDecodeError:
        return False


def is_textual_content_type(content_type: str, body: bytes = b"") -> bool:
    """Public helper so history storage and the UI agree on text vs binary."""
    return _is_textual(content_type, body)


def _parse_cookies(header_values: list[str]) -> dict[str, str]:
    cookies: dict[str, str] = {}
    for value in header_values:
        jar: SimpleCookie = SimpleCookie()
        try:
            jar.load(value)
        except Exception:
            continue
        cookies.update({name: morsel.value for name, morsel in jar.items()})
    return cookies


def _tls_details(response: httpx.Response) -> tuple[str | None, str | None, str | None]:
    try:
        stream = response.extensions.get("network_stream")
        ssl_object = stream.get_extra_info("ssl_object") if stream is not None else None
        if ssl_object is None:
            return None, None, None
        cipher = ssl_object.cipher()
        return (
            ssl_object.version(),
            cipher[0] if cipher else None,
            ssl_object.selected_alpn_protocol(),
        )
    except Exception:
        return None, None, None


def _httpx_version(requested: str, negotiated: str | None) -> str:
    if negotiated:
        return negotiated
    return "HTTP/2" if requested == "2" else "HTTP/1.1"


class HttpExecutor:
    """Execute a :class:`RequestSpec` with a consistent result shape."""

    def __init__(
        self,
        backend: str | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
    ):
        self.backend = backend
        # Tests and the Electron bridge can inject a transport; production
        # leaves this None and httpx builds its own connection pool.
        self.transport = transport

    @staticmethod
    def capabilities() -> dict[str, Any]:
        return {
            "httpx": True,
            "curl_cffi": CURL_CFFI_AVAILABLE,
            "http2": True,
            "tls_impersonation": CURL_CFFI_AVAILABLE,
            "max_body_bytes": MAX_BODY_BYTES,
        }

    def _select_backend(self, spec: RequestSpec) -> str:
        if self.backend:
            if self.backend not in {"httpx", "curl_cffi"}:
                raise ExecutorConfigError(f"Unknown HTTP backend: {self.backend}")
            if self.backend == "curl_cffi" and not CURL_CFFI_AVAILABLE:
                raise ExecutorConfigError(
                    "curl_cffi is not installed; install requirements-stealth.txt"
                )
            return self.backend
        # Impersonation is the only reason to prefer curl_cffi automatically.
        if spec.impersonate and CURL_CFFI_AVAILABLE:
            return "curl_cffi"
        return "httpx"

    async def execute(self, spec: RequestSpec) -> ExecutionResult:
        normalized = spec.normalized()
        if normalized.stealth:
            from core.stealth import stealth
            normalized = replace(normalized, headers=stealth.headers(normalized.headers))
        backend = self._select_backend(normalized)
        started = datetime.now(timezone.utc)
        t0 = time.perf_counter()
        if backend == "curl_cffi":
            result = await self._execute_curl(normalized)
        else:
            result = await self._execute_httpx(normalized)
        elapsed_ms = int((time.perf_counter() - t0) * 1000)
        result.timing = {
            "total_ms": elapsed_ms,
            "started_at": started.isoformat(),
            "finished_at": datetime.now(timezone.utc).isoformat(),
        }
        if result.response is not None:
            result.response.elapsed_ms = elapsed_ms
        return result

    async def _execute_httpx(self, spec: RequestSpec) -> ExecutionResult:
        raw_request = build_raw_request(spec)
        timeout = httpx.Timeout(spec.timeout, connect=min(spec.timeout, 10.0))
        try:
            async with httpx.AsyncClient(
                http2=spec.http_version in {"auto", "2"},
                verify=spec.verify_tls,
                cert=spec.client_cert,
                proxy=spec.proxy,
                timeout=timeout,
                follow_redirects=False,
                max_redirects=spec.max_redirects,
                trust_env=False,
                limits=httpx.Limits(max_connections=20, max_keepalive_connections=10),
                transport=self.transport,
            ) as client:
                request = client.build_request(
                    spec.method,
                    spec.url,
                    headers=spec.headers,
                    content=spec.body,
                    cookies=spec.cookies or None,
                )
                response = await client.send(
                    request,
                    follow_redirects=spec.follow_redirects,
                )
                return self._from_httpx(spec, response, raw_request)
        except httpx.TimeoutException as exc:
            return self._error(spec, raw_request, "timeout", exc)
        except httpx.ConnectError as exc:
            return self._error(spec, raw_request, "connect", exc)
        except httpx.TooManyRedirects as exc:
            return self._error(spec, raw_request, "redirect", exc)
        except httpx.UnsupportedProtocol as exc:
            return self._error(spec, raw_request, "protocol", exc)
        except httpx.HTTPError as exc:
            return self._error(spec, raw_request, "http", exc)
        except ssl.SSLError as exc:
            return self._error(spec, raw_request, "tls", exc)
        except OSError as exc:
            return self._error(spec, raw_request, "network", exc)
        except Exception as exc:  # keep a bad target from crashing the worker
            return self._error(spec, raw_request, "unexpected", exc)

    def _from_httpx(
        self, spec: RequestSpec, response: httpx.Response, raw_request: str
    ) -> ExecutionResult:
        content = response.content or b""
        truncated = len(content) > MAX_BODY_BYTES
        if truncated:
            content = content[:MAX_BODY_BYTES]
        content_type = response.headers.get("content-type", "")
        textual = _is_textual(content_type, content)
        body_text = safe_decode(content, content_type) if textual else content.hex()
        set_cookie = response.headers.get_list("set-cookie")
        cookies = _parse_cookies(set_cookie)
        tls_version, tls_cipher, tls_alpn = _tls_details(response)
        chain = [
            {
                "url": str(item.url),
                "status": item.status_code,
                "location": item.headers.get("location"),
            }
            for item in response.history
        ]
        chain.append(
            {
                "url": str(response.url),
                "status": response.status_code,
                "location": response.headers.get("location"),
            }
        )
        data = ResponseData(
            status=response.status_code,
            reason=response.reason_phrase or "",
            headers=dict(response.headers),
            body_bytes=content,
            body_text=body_text,
            body_encoding="text" if textual else "hex",
            content_type=content_type,
            size_bytes=len(response.content or b""),
            http_version=_httpx_version(spec.http_version, response.http_version),
            redirect_chain=chain,
            set_cookie=set_cookie,
            cookies=cookies,
            tls_version=tls_version,
            tls_cipher=tls_cipher,
            tls_alpn=tls_alpn,
            body_truncated=truncated,
        )
        return ExecutionResult(
            request=spec,
            response=data,
            raw_request=raw_request,
            raw_response=build_raw_response(data),
            backend="httpx",
        )

    async def _execute_curl(self, spec: RequestSpec) -> ExecutionResult:
        if _CurlAsyncSession is None:
            raise ExecutorConfigError(
                "curl_cffi is not installed; install requirements-stealth.txt"
            )
        raw_request = build_raw_request(spec, "HTTP/2" if spec.http_version != "1.1" else "HTTP/1.1")
        try:
            session = _CurlAsyncSession(
                impersonate=spec.impersonate,
                verify=spec.verify_tls,
                timeout=spec.timeout,
                proxy=spec.proxy,
            )
        except Exception as exc:
            raise ExecutorConfigError(f"Could not start curl_cffi: {exc}") from exc
        try:
            async with session:
                response = await session.request(
                    spec.method,
                    spec.url,
                    headers=spec.headers,
                    data=spec.body,
                    allow_redirects=spec.follow_redirects,
                    timeout=spec.timeout,
                )
                return self._from_curl(spec, response, raw_request)
        except Exception as exc:
            kind = "timeout" if "timeout" in type(exc).__name__.lower() else "network"
            return self._error(spec, raw_request, kind, exc)

    def _from_curl(self, spec: RequestSpec, response: Any, raw_request: str) -> ExecutionResult:
        content = bytes(getattr(response, "content", b"") or b"")
        truncated = len(content) > MAX_BODY_BYTES
        if truncated:
            content = content[:MAX_BODY_BYTES]
        headers = dict(getattr(response, "headers", {}) or {})
        content_type = headers.get("content-type") or headers.get("Content-Type") or ""
        textual = _is_textual(content_type, content)
        body_text = safe_decode(content, content_type) if textual else content.hex()
        get_list = getattr(response, "headers", None)
        set_cookie = []
        if get_list is not None and hasattr(get_list, "get_list"):
            set_cookie = list(get_list.get_list("set-cookie"))
        version = getattr(response, "http_version", "") or ""
        if isinstance(version, int):
            version = "HTTP/2" if version == 2 else "HTTP/1.1"
        elapsed = getattr(response, "elapsed", None)
        elapsed_ms = 0
        if elapsed is not None:
            try:
                elapsed_ms = int(elapsed.total_seconds() * 1000)
            except Exception:
                elapsed_ms = 0
        history = list(getattr(response, "history", []) or [])
        chain = []
        for item in history:
            chain.append(
                {
                    "url": str(getattr(item, "url", "")),
                    "status": getattr(item, "status_code", None),
                    "location": (getattr(item, "headers", {}) or {}).get("location"),
                }
            )
        chain.append(
            {
                "url": str(getattr(response, "url", spec.url)),
                "status": getattr(response, "status_code", None),
                "location": headers.get("location"),
            }
        )
        data = ResponseData(
            status=getattr(response, "status_code", None),
            reason=getattr(response, "reason", "") or "",
            headers=headers,
            body_bytes=content,
            body_text=body_text,
            body_encoding="text" if textual else "hex",
            content_type=content_type,
            size_bytes=len(bytes(getattr(response, "content", b"") or b"")),
            http_version=version or ("HTTP/2" if spec.http_version != "1.1" else "HTTP/1.1"),
            elapsed_ms=elapsed_ms,
            redirect_chain=chain,
            set_cookie=set_cookie,
            cookies=_parse_cookies(set_cookie),
            body_truncated=truncated,
        )
        return ExecutionResult(
            request=spec,
            response=data,
            raw_request=raw_request,
            raw_response=build_raw_response(data),
            backend="curl_cffi",
        )

    @staticmethod
    def _error(
        spec: RequestSpec, raw_request: str, kind: str, exc: Exception
    ) -> ExecutionResult:
        message = str(exc) or type(exc).__name__
        return ExecutionResult(
            request=spec,
            response=None,
            raw_request=raw_request,
            raw_response=f"ERROR ({kind}): {message}",
            error=message,
            error_kind=kind,
        )
