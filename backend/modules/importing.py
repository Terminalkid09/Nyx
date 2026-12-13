"""§11.5 — import Burp XML, ZAP/HAR JSON and OpenAPI/Swagger.

Parsers are pure and defensive: size limits live in the route, XML DTDs are
rejected before parsing (no entity expansion), and every imported URL must be
http(s) with a host. Imported captures are normal ``Request`` rows, so the
existing proxy history, evidence and Repeater paths work unchanged.
"""
import base64
import json
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from urllib.parse import urlparse

MAX_BODY_BYTES = 2 * 1024 * 1024
MAX_ITEMS = 5000
MAX_OPENAPI_PATHS = 2000

_HTTP_METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "TRACE"})


class ImportParseError(ValueError):
    """The uploaded document is not a supported/valid import."""


@dataclass
class Exchange:
    method: str
    url: str
    request_headers: dict
    request_body: str | None
    response_status: int | None
    response_reason: str | None
    response_headers: dict
    response_body: str | None
    request_body_truncated: bool = False


def _text(data: bytes) -> tuple[str | None, bool]:
    if not data:
        return None, False
    truncated = len(data) > MAX_BODY_BYTES
    return data[:MAX_BODY_BYTES].decode("utf-8", errors="replace"), truncated


def _valid_url(url: str) -> str:
    parsed = urlparse((url or "").strip())
    if (parsed.scheme or "").lower() not in ("http", "https") or not parsed.hostname:
        raise ImportParseError(f"unsupported URL in import: {url!r}")
    return url.strip()


def _split_http(data: bytes) -> tuple[str, dict[str, str], bytes]:
    """Split a raw HTTP message into start line, headers and body."""
    if b"\r\n\r\n" in data:
        head, body = data.split(b"\r\n\r\n", 1)
    elif b"\n\n" in data:
        head, body = data.split(b"\n\n", 1)
    else:
        head, body = data, b""
    lines = head.replace(b"\r\n", b"\n").split(b"\n")
    start = lines[0].decode("latin-1").strip() if lines else ""
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if b":" not in line:
            continue
        key, value = line.split(b":", 1)
        headers[key.decode("latin-1").strip()] = value.decode("latin-1").strip()
    return start, headers, body


def _header_lines(value) -> dict[str, str]:
    if isinstance(value, dict):
        return {str(k): str(v) for k, v in value.items()}
    if isinstance(value, list):
        return {
            str(item.get("name", "")): str(item.get("value", ""))
            for item in value
            if isinstance(item, dict) and item.get("name")
        }
    if isinstance(value, str):
        headers: dict[str, str] = {}
        for line in value.replace("\r\n", "\n").split("\n"):
            if ":" in line:
                key, val = line.split(":", 1)
                headers[key.strip()] = val.strip()
        return headers
    return {}


def _parse_status(value) -> int | None:
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None


def _decode_base64(raw: str) -> bytes:
    try:
        return base64.b64decode(re.sub(r"\s+", "", raw), validate=False)
    except (ValueError, TypeError) as exc:
        raise ImportParseError(f"invalid base64 payload: {exc}")


def _element_bytes(element) -> bytes:
    if element is None or element.text is None:
        return b""
    if str(element.get("base64", "")).lower() == "true":
        return _decode_base64(element.text)
    return element.text.encode("utf-8", errors="replace")


def _build_url(protocol: str, host: str, port: str, path: str) -> str:
    scheme = (protocol or "https").strip().lower()
    if scheme not in ("http", "https") or not host:
        raise ImportParseError("Burp item has no usable host/protocol")
    default_port = "443" if scheme == "https" else "80"
    netloc = host if not port or port == default_port else f"{host}:{port}"
    return _valid_url(f"{scheme}://{netloc}{path or '/'}")


def parse_burp_xml(text: str) -> tuple[list[Exchange], int]:
    if "<!DOCTYPE" in text.upper() or "<!ENTITY" in text.upper():
        raise ImportParseError("Burp XML with DTD/entities is not accepted")
    try:
        root = ET.fromstring(text)
    except ET.ParseError as exc:
        raise ImportParseError(f"invalid Burp XML: {exc}")

    items = root.findall(".//item")
    exchanges: list[Exchange] = []
    skipped = 0
    for item in items[:MAX_ITEMS]:
        try:
            url = (item.findtext("url") or "").strip()
            if not url:
                url = _build_url(
                    item.findtext("protocol") or "",
                    (item.findtext("host") or "").strip(),
                    (item.findtext("port") or "").strip(),
                    (item.findtext("path") or "/").strip(),
                )
            url = _valid_url(url)

            request = item.find("request")
            req_start, req_headers, req_body = _split_http(_element_bytes(request))
            parts = req_start.split()
            method = (item.findtext("method") or (parts[0] if parts else "GET")).upper()
            if method not in _HTTP_METHODS:
                raise ImportParseError(f"unsupported method {method!r}")

            response = item.find("response")
            resp_start, resp_headers, resp_body = _split_http(_element_bytes(response))
            resp_parts = resp_start.split()
            status = _parse_status(item.findtext("status"))
            reason = None
            if len(resp_parts) >= 2:
                status = status or _parse_status(resp_parts[1])
                reason = " ".join(resp_parts[2:]) or None

            req_text, req_truncated = _text(req_body)
            resp_text, _ = _text(resp_body)
            exchanges.append(
                Exchange(
                    method=method,
                    url=url,
                    request_headers=req_headers,
                    request_body=req_text,
                    response_status=status,
                    response_reason=reason,
                    response_headers=resp_headers,
                    response_body=resp_text,
                    request_body_truncated=req_truncated,
                )
            )
        except ImportParseError:
            skipped += 1
    return exchanges, skipped


def _zap_raw_exchange(message: dict) -> Exchange | None:
    """Parse a ZAP message whose request/response are raw HTTP strings.

    ZAP's JSON export writes both sides as complete HTTP messages, while the
    in-app fixtures used objects. Accept both shapes: the request line of a
    raw message carries the absolute URL, and an optional ``url`` field is
    used when it only carries the path.
    """
    request_text = message.get("request")
    if not isinstance(request_text, str) or not request_text.strip():
        return None

    req_start, req_headers, req_body = _split_http(
        request_text.encode("utf-8", errors="replace")
    )
    parts = req_start.split()
    method = (parts[0] if parts else "GET").upper()
    if method not in _HTTP_METHODS:
        return None

    raw_url = parts[1] if len(parts) > 1 else ""
    if raw_url.lower().startswith(("http://", "https://")):
        url = raw_url
    else:
        # ZAP's ``url`` field is the authoritative full URL of the message;
        # the request line only carries the path.
        hint = message.get("url")
        if not isinstance(hint, str) or not hint.strip():
            return None
        url = hint
    url = _valid_url(url)

    status = None
    reason = None
    resp_headers: dict[str, str] = {}
    resp_body: str | None = None
    response_text = message.get("response")
    if isinstance(response_text, str) and response_text.strip():
        resp_start, resp_headers, resp_bytes = _split_http(
            response_text.encode("utf-8", errors="replace")
        )
        resp_parts = resp_start.split()
        if resp_parts and resp_parts[0].upper().startswith("HTTP/"):
            status = _parse_status(resp_parts[1]) if len(resp_parts) > 1 else None
            reason = " ".join(resp_parts[2:]) or None
        resp_body, _ = _text(resp_bytes)

    req_body_text, req_truncated = _text(req_body)
    return Exchange(
        method=method,
        url=url,
        request_headers=req_headers,
        request_body=req_body_text,
        response_status=status,
        response_reason=reason,
        response_headers=resp_headers,
        response_body=resp_body,
        request_body_truncated=req_truncated,
    )


def _zap_message(message: dict) -> Exchange | None:
    request = message.get("request")
    response = message.get("response")
    if isinstance(request, str) or isinstance(response, str):
        return _zap_raw_exchange(message)
    request = request or {}
    response = response or {}
    url = request.get("url") or message.get("url")
    if not url:
        return None
    url = _valid_url(str(url))
    method = str(request.get("method") or "GET").upper()
    if method not in _HTTP_METHODS:
        return None
    req_body, req_truncated = _text(
        str(request.get("body") or "").encode("utf-8", errors="replace")
    )
    resp_body, _ = _text(
        str(response.get("body") or "").encode("utf-8", errors="replace")
    )
    return Exchange(
        method=method,
        url=url,
        request_headers=_header_lines(request.get("headers")),
        request_body=req_body,
        response_status=_parse_status(response.get("statusCode") or response.get("status")),
        response_reason=response.get("statusReason") or response.get("reason"),
        response_headers=_header_lines(response.get("headers")),
        response_body=resp_body,
        request_body_truncated=req_truncated,
    )


def _har_entry(entry: dict) -> Exchange | None:
    request = entry.get("request") or {}
    response = entry.get("response") or {}
    url = request.get("url")
    if not url:
        return None
    url = _valid_url(str(url))
    method = str(request.get("method") or "GET").upper()
    if method not in _HTTP_METHODS:
        return None
    post_data = request.get("postData") or {}
    req_body, req_truncated = _text(
        str(post_data.get("text") or "").encode("utf-8", errors="replace")
    )
    content = response.get("content") or {}
    raw = content.get("text") or ""
    if content.get("encoding") == "base64":
        resp_bytes = _decode_base64(str(raw))
    else:
        resp_bytes = str(raw).encode("utf-8", errors="replace")
    resp_body, _ = _text(resp_bytes)
    return Exchange(
        method=method,
        url=url,
        request_headers=_header_lines(request.get("headers")),
        request_body=req_body,
        response_status=_parse_status(response.get("status")),
        response_reason=response.get("statusText"),
        response_headers=_header_lines(response.get("headers")),
        response_body=resp_body,
        request_body_truncated=req_truncated,
    )


def parse_zap_json(text: str) -> tuple[list[Exchange], int]:
    """Accept ZAP's JSON session export and HAR (``log.entries``)."""
    try:
        doc = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ImportParseError(f"invalid ZAP/HAR JSON: {exc}")
    if not isinstance(doc, dict):
        raise ImportParseError("ZAP/HAR root must be an object")

    messages = doc.get("messages")
    if isinstance(messages, list):
        entries = messages
        parser = _zap_message
    else:
        log = doc.get("log") or {}
        entries = log.get("entries") if isinstance(log, dict) else None
        parser = _har_entry
    if not isinstance(entries, list):
        raise ImportParseError("no ZAP messages or HAR entries found")

    exchanges: list[Exchange] = []
    skipped = 0
    for entry in entries[:MAX_ITEMS]:
        try:
            parsed = parser(entry) if isinstance(entry, dict) else None
        except (ImportParseError, AttributeError, TypeError, ValueError):
            # One malformed message is skipped; it must not abort the import
            # or surface as a 500.
            parsed = None
        if parsed is None:
            skipped += 1
        else:
            exchanges.append(parsed)
    return exchanges, skipped


def _openapi_document(text: str, content_type: str | None):
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        if content_type and "yaml" not in content_type.lower():
            # Still try YAML: many tools serve YAML as text/plain.
            pass
    try:
        import yaml
    except ImportError as exc:  # pragma: no cover - required by requirements.txt
        raise ImportParseError("YAML support requires PyYAML") from exc
    try:
        doc = yaml.safe_load(text)
    except Exception as exc:
        raise ImportParseError(f"invalid OpenAPI document: {exc}")
    if not isinstance(doc, dict):
        raise ImportParseError("OpenAPI root must be an object")
    return doc


def parse_openapi(
    text: str, content_type: str | None = None, target_url: str | None = None
) -> dict:
    doc = _openapi_document(text, content_type)
    if not isinstance(doc, dict) or not (doc.get("openapi") or doc.get("swagger")):
        raise ImportParseError("document is not an OpenAPI/Swagger definition")

    servers = doc.get("servers") or []
    base_url = ""
    if isinstance(servers, list) and servers and isinstance(servers[0], dict):
        base_url = str(servers[0].get("url") or "")
    elif doc.get("host"):
        scheme = (doc.get("schemes") or ["https"])[0]
        base_url = f"{scheme}://{doc['host']}{doc.get('basePath') or ''}"
    if base_url.startswith("/") and target_url:
        base_url = target_url.rstrip("/") + base_url
    if base_url and not base_url.startswith(("http://", "https://")):
        base_url = target_url.rstrip("/") + "/" + base_url.lstrip("/") if target_url else ""
    if base_url:
        base_url = _valid_url(base_url)

    paths = doc.get("paths")
    if not isinstance(paths, dict):
        raise ImportParseError("OpenAPI document has no paths")

    endpoints: list[dict] = []
    for path, path_item in list(paths.items())[:MAX_OPENAPI_PATHS]:
        if not isinstance(path_item, dict):
            continue
        shared_params = path_item.get("parameters") or []
        for method, operation in path_item.items():
            verb = str(method).lower()
            if verb not in {m.lower() for m in _HTTP_METHODS} or not isinstance(operation, dict):
                continue
            params = []
            for param in list(shared_params) + list(operation.get("parameters") or []):
                if isinstance(param, dict) and param.get("name"):
                    params.append({
                        "name": str(param["name"]),
                        "in": param.get("in"),
                        "required": bool(param.get("required", False)),
                    })
            endpoints.append({
                "method": verb.upper(),
                "path": str(path),
                "url": base_url.rstrip("/") + str(path) if base_url else str(path),
                "operation_id": operation.get("operationId"),
                "summary": operation.get("summary"),
                "tags": operation.get("tags") or [],
                "parameters": params,
                "security": bool(operation.get("security") or doc.get("security")),
            })

    if not endpoints:
        raise ImportParseError("OpenAPI document defines no operations")
    return {
        "title": (doc.get("info") or {}).get("title") if isinstance(doc.get("info"), dict) else None,
        "version": (doc.get("info") or {}).get("version") if isinstance(doc.get("info"), dict) else None,
        "base_url": base_url or None,
        "endpoints": endpoints,
    }
