"""Import a ZAP JSON message export into an endpoint inventory.

ZAP's JSON export writes ``messages[].request`` and ``messages[].response`` as
complete HTTP messages (raw strings), while older fixtures used objects. Both
shapes are accepted: raw strings are split into start line, headers and body,
and the ``url`` field is used when the request line only carries the path. One
malformed message is skipped; it must not abort the whole import (#8).
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

MAX_DOCUMENT_BYTES = 64 * 1024 * 1024
MAX_ITEMS = 20_000
_HTTP_METHODS = frozenset(
    {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "TRACE"}
)


class ZapImportError(ValueError):
    """The document is not a ZAP message export we can read."""


@dataclass
class ZapEndpoint:
    method: str
    path: str
    url: str
    host: str
    status: int | None
    mimetype: str | None
    query_parameters: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "method": self.method.lower(),
            "path": self.path,
            "url": self.url,
            "operation_id": None,
            "summary": None,
            "parameters": [
                {"name": name, "in": "query", "required": False, "type": None}
                for name in self.query_parameters
            ],
            "content_types": [self.mimetype] if self.mimetype else [],
            "security": [],
            "authenticated": False,
            "status": self.status,
        }


@dataclass
class ZapDocument:
    endpoints: list[ZapEndpoint]
    hosts: list[str]
    item_count: int
    truncated: bool
    skipped: int


def _split_http(text: str) -> tuple[str, dict[str, str], str]:
    """Split a raw HTTP message into start line, headers and body."""
    normalized = text.replace("\r\n", "\n")
    if "\n\n" in normalized:
        head, body = normalized.split("\n\n", 1)
    else:
        head, body = normalized, ""
    lines = head.split("\n")
    start = lines[0].strip() if lines else ""
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if ":" not in line:
            continue
        name, value = line.split(":", 1)
        key = name.strip()
        if key:
            headers[key] = value.strip()
    return start, headers, body


def _parse_status(value) -> int | None:
    try:
        status = int(str(value).strip())
    except (TypeError, ValueError):
        return None
    return status if 100 <= status <= 599 else None


def _valid_url(url: str) -> str:
    candidate = (url or "").strip()
    parsed = urlsplit(candidate)
    if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
        raise ZapImportError(f"unsupported URL in ZAP export: {url!r}")
    return candidate


def _header_items(value) -> dict[str, str]:
    if isinstance(value, dict):
        return {str(k): str(v) for k, v in value.items()}
    if isinstance(value, list):
        return {
            str(item.get("name", "")): str(item.get("value", ""))
            for item in value
            if isinstance(item, dict) and item.get("name")
        }
    return {}


def _content_type(headers: dict[str, str]) -> str | None:
    for key, value in headers.items():
        if key.lower() == "content-type":
            mime = value.split(";", 1)[0].strip()
            return mime or None
    return None


def _raw_entry(message: dict) -> tuple[str, str, int | None, str | None] | None:
    request_text = message.get("request")
    if not isinstance(request_text, str) or not request_text.strip():
        return None
    req_start, _req_headers, _req_body = _split_http(request_text)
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
    mimetype = None
    response_text = message.get("response")
    if isinstance(response_text, str) and response_text.strip():
        resp_start, resp_headers, _resp_body = _split_http(response_text)
        resp_parts = resp_start.split()
        if resp_parts and resp_parts[0].upper().startswith("HTTP/"):
            status = _parse_status(resp_parts[1]) if len(resp_parts) > 1 else None
        mimetype = _content_type(resp_headers)
    return method, url, status, mimetype


def _object_entry(message: dict) -> tuple[str, str, int | None, str | None] | None:
    request = message.get("request")
    response = message.get("response")
    request = request if isinstance(request, dict) else {}
    response = response if isinstance(response, dict) else {}
    url = request.get("url") or message.get("url")
    if not url:
        return None
    url = _valid_url(str(url))
    method = str(request.get("method") or "GET").upper()
    if method not in _HTTP_METHODS:
        return None
    status = _parse_status(response.get("statusCode") or response.get("status"))
    mimetype = _content_type(_header_items(response.get("headers")))
    return method, url, status, mimetype


def _entry(message: dict) -> tuple[str, str, int | None, str | None] | None:
    request = message.get("request")
    response = message.get("response")
    if isinstance(request, str) or isinstance(response, str):
        return _raw_entry(message)
    return _object_entry(message)


def parse_document(text: str, *, max_items: int = MAX_ITEMS) -> ZapDocument:
    if len(text.encode("utf-8", errors="ignore")) > MAX_DOCUMENT_BYTES:
        raise ZapImportError(
            f"The document is larger than {MAX_DOCUMENT_BYTES // (1024 * 1024)} MB."
        )
    try:
        doc = json.loads(text)
    except (json.JSONDecodeError, ValueError) as exc:
        raise ZapImportError(f"Malformed ZAP JSON: {exc}") from exc
    if not isinstance(doc, dict):
        raise ZapImportError("The ZAP export must be a JSON object.")
    messages = doc.get("messages")
    if not isinstance(messages, list):
        raise ZapImportError(
            "This is not a ZAP message export (expected a top-level 'messages' list)."
        )
    if not messages:
        raise ZapImportError("The export contains no messages.")

    seen: dict[tuple[str, str], ZapEndpoint] = {}
    hosts: list[str] = []
    truncated = False
    skipped = 0

    for index, message in enumerate(messages):
        if index >= max_items:
            truncated = True
            break
        if not isinstance(message, dict):
            skipped += 1
            continue
        try:
            parsed = _entry(message)
        except (ZapImportError, AttributeError, TypeError, ValueError):
            parsed = None
        if parsed is None:
            skipped += 1
            continue
        method, url, status, mimetype = parsed
        split = urlsplit(url)
        host = split.hostname or ""
        path = split.path or "/"
        if host and host not in hosts:
            hosts.append(host)
        key = (method, path)
        if key in seen:
            continue
        query_parameters: list[str] = []
        for name, _value in parse_qsl(split.query, keep_blank_values=True):
            if name not in query_parameters:
                query_parameters.append(name)
        seen[key] = ZapEndpoint(
            method=method,
            path=path,
            url=url,
            host=host,
            status=status,
            mimetype=mimetype,
            query_parameters=query_parameters,
        )

    if not seen:
        raise ZapImportError("No message in the export had a usable URL.")

    return ZapDocument(
        endpoints=list(seen.values()),
        hosts=hosts,
        item_count=len(messages),
        truncated=truncated,
        skipped=skipped,
    )


def inventory(doc: ZapDocument, filename: str | None = None) -> dict:
    """Same JSON shape as the OpenAPI and Burp inventories."""
    method_counts: dict[str, int] = {}
    for endpoint in doc.endpoints:
        key = endpoint.method.lower()
        method_counts[key] = method_counts.get(key, 0) + 1

    warnings: list[dict] = []
    if doc.truncated:
        warnings.append(
            {
                "severity": "low",
                "code": "items_truncated",
                "message": f"Only the first {MAX_ITEMS} messages of {doc.item_count} were imported.",
                "method": None,
                "path": None,
            }
        )
    if doc.skipped:
        warnings.append(
            {
                "severity": "low",
                "code": "messages_skipped",
                "message": f"{doc.skipped} malformed message(s) were skipped.",
                "method": None,
                "path": None,
            }
        )
    for endpoint in doc.endpoints:
        if endpoint.url.startswith("http://"):
            warnings.append(
                {
                    "severity": "medium",
                    "code": "plaintext_server",
                    "message": f"{endpoint.method} {endpoint.path} was captured over plain HTTP.",
                    "method": endpoint.method.lower(),
                    "path": endpoint.path,
                }
            )

    title = Path(filename).stem if filename else "ZAP export"
    return {
        "spec": {"version": "zap-json", "title": title, "api_version": ""},
        "servers": list(doc.hosts),
        "endpoint_count": len(doc.endpoints),
        "method_counts": method_counts,
        "endpoints": [endpoint.to_dict() for endpoint in doc.endpoints],
        "warnings": warnings,
        "filename": Path(filename).name if filename else None,
        "item_count": doc.item_count,
        "skipped": doc.skipped,
    }
