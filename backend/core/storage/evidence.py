"""Reproducible evidence for findings.

A finding points at the captured request that produced it. That row already
contains everything Burp-style evidence needs: method/URL, request headers and
body, response status/headers/body. This module turns it into bounded
snapshots, a copy-pasteable ``curl`` command and a Repeater payload.

Bodies are capped so a multi-megabyte response cannot bloat the findings API.
The cap is marked explicitly: evidence must never silently look complete.
"""
import shlex

MAX_BODY_CHARS = 64 * 1024
MAX_HEADER_VALUE_CHARS = 8 * 1024
MAX_HEADERS = 100
_TRUNCATED = "\n...[truncated]"


def _clip(value: str | None, limit: int = MAX_BODY_CHARS) -> tuple[str | None, bool]:
    if value is None:
        return None, False
    if len(value) <= limit:
        return value, False
    return value[:limit] + _TRUNCATED, True


def _headers(raw) -> dict[str, str]:
    if not isinstance(raw, dict):
        return {}
    out: dict[str, str] = {}
    for index, (key, value) in enumerate(raw.items()):
        if index >= MAX_HEADERS:
            break
        if key is None:
            continue
        safe_value = str(value).replace("\r", " ").replace("\n", " ")
        out[str(key)[:512]] = safe_value[:MAX_HEADER_VALUE_CHARS]
    return out


def _binary_marker(data: bytes | None) -> str | None:
    if not data:
        return None
    return f"<binary body, {len(data)} bytes>"


def request_snapshot(captured) -> dict:
    body, truncated = _clip(captured.request_body)
    if body is None:
        body = _binary_marker(captured.request_body_binary)
    return {
        "method": captured.method,
        "url": captured.url,
        "http_version": captured.http_version,
        "headers": _headers(captured.request_headers),
        "body": body,
        "body_truncated": truncated,
    }


def response_snapshot(captured) -> dict | None:
    if captured.response_status is None and not captured.response_headers:
        return None
    body, truncated = _clip(captured.response_body)
    if body is None:
        body = _binary_marker(captured.response_body_binary)
    return {
        "status": captured.response_status,
        "reason": captured.response_reason,
        "headers": _headers(captured.response_headers),
        "body": body,
        "body_truncated": truncated,
        "content_type": captured.response_content_type,
        "size_bytes": captured.response_size_bytes,
        "time_ms": captured.response_time_ms,
    }


def build_curl(captured) -> str:
    """Build a shell command that replays the captured request.

    The command is display-only; it is never executed by Nyx. Newlines in
    header values are flattened so a hostile captured header cannot turn the
    copied command into multiple shell commands.
    """
    parts = ["curl", "-sS", "-i", "-X", shlex.quote(captured.method), shlex.quote(captured.url)]
    for key, value in _headers(captured.request_headers).items():
        parts += ["-H", shlex.quote(f"{key}: {value}")]
    body = captured.request_body
    if body:
        parts += ["--data-raw", shlex.quote(body)]
    return " ".join(parts)


def build_finding_evidence(finding, captured) -> dict:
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
            "body": captured.request_body,
        },
    )
    return base
