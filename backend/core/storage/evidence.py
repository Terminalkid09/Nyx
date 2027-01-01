"""Reproducible evidence for findings.

A finding points at the captured request that produced it. That row already
contains everything Burp-style evidence needs: method/URL, request headers and
body, response status/headers/body. This module turns it into bounded
snapshots, a copy-pasteable ``curl`` command and a Repeater payload.

Bodies are capped so a multi-megabyte response cannot bloat the findings API.
The cap is marked explicitly: evidence must never silently look complete.

Evidence is exported, attached to reports and shared with clients, so live
credentials are redacted by default. The replay command keeps the request
shape but not the secret: the tester must add their own token before running
it.
"""
import shlex

_MAX_BODY = 4096
MAX_BODY_CHARS = 64 * 1024
MAX_HEADER_VALUE_CHARS = 8 * 1024
MAX_HEADERS = 100
_TRUNCATED = "\n...[truncated]"
REDACTED = "[REDACTED]"

_SENSITIVE_HEADERS = frozenset({
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "x-auth-token",
    "x-access-token",
    "x-session-token",
    "x-csrf-token",
    "x-xsrf-token",
})

# curl builds these itself: a copied Host can point the replay at another
# server, and a copied Content-Length silently truncates the body.
_CURL_OMIT_HEADERS = frozenset({"host", "content-length"})


def _clip(value: str | None, limit: int = MAX_BODY_CHARS) -> tuple[str | None, bool]:
    if value is None:
        return None, False
    if len(value) <= limit:
        return value, False
    return value[:limit] + _TRUNCATED, True


def _headers(raw) -> dict[str, str]:
    """Return bounded headers with credential values replaced.

    Redaction is the default and has no opt-out: every caller (snapshot,
    repeater payload, curl command) exports the headers to places the capture
    owner does not control.
    """
    if not isinstance(raw, dict):
        return {}
    out: dict[str, str] = {}
    for index, (key, value) in enumerate(raw.items()):
        if index >= MAX_HEADERS:
            break
        if key is None:
            continue
        name = str(key)[:512]
        if name.lower() in _SENSITIVE_HEADERS:
            value = REDACTED
        safe_value = str(value).replace("\r", " ").replace("\n", " ")
        out[name] = safe_value[:MAX_HEADER_VALUE_CHARS]
    return out


def _binary_marker(data: bytes | None) -> str | None:
    if not data:
        return None
    return f"<binary body, {len(data)} bytes>"


def request_fields(event: dict) -> tuple[str, str, dict, str | None]:
    """Normalise the two event shapes used by passive and active scanners."""
    event = event or {}
    method = str(event.get("method") or "GET")
    url = str(event.get("url") or "")
    headers = event.get("request_headers") or event.get("headers") or {}
    if "request_body" in event:
        body = event.get("request_body")
    else:
        body = event.get("body")
    if not isinstance(headers, dict):
        headers = {}
    return method, url, headers, body


def _captured_fields(source) -> tuple[str, str, dict, str | None]:
    """Read request fields from a dict event or a captured Request object."""
    if isinstance(source, dict):
        return request_fields(source)
    method = str(getattr(source, "method", None) or "GET")
    url = str(getattr(source, "url", None) or "")
    headers = getattr(source, "request_headers", None)
    if headers is None:
        headers = getattr(source, "headers", None)
    if not isinstance(headers, dict):
        headers = {}
    if hasattr(source, "request_body"):
        body = getattr(source, "request_body", None)
    else:
        body = getattr(source, "body", None)
    return method, url, headers, body


def build_curl(source) -> str | None:
    """Return a POSIX curl command reproducing the request, or None.

    Accepts both the scanner event dict and a captured Request/snapshot object.
    Sensitive headers are redacted and Host/Content-Length are omitted; the
    tester must replace ``[REDACTED]`` with their own token before replaying.
    """
    method, url, headers, body = _captured_fields(source)
    if not url.startswith(("http://", "https://")):
        return None
    parts = ["curl -i", "-X", shlex.quote(method), shlex.quote(url)]
    for key, value in _headers(headers).items():
        if key.lower() in _CURL_OMIT_HEADERS:
            continue
        parts.extend(["-H", shlex.quote(f"{key}: {value}")])
    if body:
        text = str(body)
        if len(text) > _MAX_BODY:
            text = text[:_MAX_BODY]
        parts.extend(["--data-raw", shlex.quote(text)])
    return " ".join(parts)


def build_response_excerpt(event: dict) -> str | None:
    event = event or {}
    status = event.get("status") or event.get("response_status")
    body = event.get("body") if "status" in event else event.get("response_body")
    if status is None and not body:
        return None
    lines = []
    if status is not None:
        lines.append(f"# response: {status}")
    if body:
        text = str(body)
        if len(text) > _MAX_BODY:
            text = text[:_MAX_BODY] + "\n… (truncated)"
        lines.append(text)
    return "\n".join(lines) if lines else None


def build_evidence(result, event: dict) -> str | None:
    """Combine the check's own evidence with the replayable request."""
    parts = []
    existing = getattr(result, "evidence", None)
    if existing:
        parts.append(str(existing))
    curl = build_curl(event)
    if curl:
        parts.append("Reproduce:\n" + curl)
    excerpt = build_response_excerpt(event)
    if excerpt:
        parts.append(excerpt)
    return "\n\n".join(parts) if parts else None


def request_snapshot(captured) -> dict:
    """Bounded, redacted request snapshot for the evidence API."""
    body, truncated = _clip(getattr(captured, "request_body", None))
    if body is None:
        body = _binary_marker(getattr(captured, "request_body_binary", None))
    return {
        "method": getattr(captured, "method", None),
        "url": getattr(captured, "url", None),
        "http_version": getattr(captured, "http_version", None),
        "headers": _headers(getattr(captured, "request_headers", None)),
        "body": body,
        "body_truncated": truncated,
    }


def response_snapshot(captured) -> dict | None:
    """Bounded, redacted response snapshot; None when no response exists."""
    status = getattr(captured, "response_status", None)
    raw_headers = getattr(captured, "response_headers", None)
    if status is None and not raw_headers:
        return None
    body, truncated = _clip(getattr(captured, "response_body", None))
    if body is None:
        body = _binary_marker(getattr(captured, "response_body_binary", None))
    return {
        "status": status,
        "reason": getattr(captured, "response_reason", None),
        "headers": _headers(raw_headers),
        "body": body,
        "body_truncated": truncated,
        "content_type": getattr(captured, "response_content_type", None),
        "size_bytes": getattr(captured, "response_size_bytes", None),
        "time_ms": getattr(captured, "response_time_ms", None),
    }


def build_finding_evidence(finding, captured) -> dict:
    """Return the finding's captured request/response snapshot and replay data."""
    base = {
        "finding_id": finding.id,
        "request_id": finding.request_id,
        "evidence": finding.evidence,
        "request": None,
        "response": None,
        "curl": None,
        "repeater": None,
    }
    if captured is None:
        return base

    request = request_snapshot(captured)
    base.update(
        request=request,
        response=response_snapshot(captured),
        curl=build_curl(captured),
        repeater={
            "method": captured.method,
            "url": captured.url,
            "headers": request["headers"],
            "body": request["body"],
        },
    )
    return base
