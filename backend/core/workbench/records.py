"""Persist one executed request/response as a workbench traffic record.

Proxy capture already writes ``Request`` rows. Active tools used to keep their
own history, so the same host had two unrelated timelines and Repeater sends
never appeared in history. ``save_execution`` fills that gap: every executor
result becomes the same row shape, with ``source`` and ``parent_id`` linking it
back to the captured request it was built from.
"""

from __future__ import annotations

import logging
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlsplit

from sqlalchemy.ext.asyncio import AsyncSession

from core.http.executor import ExecutionResult, RequestSpec, is_textual_content_type
from core.storage.database import AsyncSessionLocal
from core.storage.models import Request

logger = logging.getLogger(__name__)

MAX_STORED_BODY_BYTES = 2 * 1024 * 1024
MAX_STORED_RAW_CHARS = 1024 * 1024
KNOWN_SOURCES = {"proxy", "repeater", "intruder", "scanner", "browser", "workbench"}


@dataclass(slots=True)
class SavedRecord:
    id: str
    source: str
    parent_id: str | None


def _truncate_text(value: str | None, limit: int = MAX_STORED_RAW_CHARS) -> tuple[str | None, bool]:
    if value is None:
        return None, False
    if len(value) <= limit:
        return value, False
    return value[:limit] + "\n… [truncated]", True


def _split_body(
    body: str | bytes | None, content_type: str
) -> tuple[str | None, bytes | None, bool]:
    if body is None:
        return None, None, False
    if isinstance(body, str):
        truncated = len(body) > MAX_STORED_BODY_BYTES
        return body[:MAX_STORED_BODY_BYTES], None, truncated
    truncated = len(body) > MAX_STORED_BODY_BYTES
    raw = body[:MAX_STORED_BODY_BYTES]
    if is_textual_content_type(content_type, raw):
        return raw.decode("utf-8", errors="replace"), None, truncated
    return None, raw, truncated


def _safe_uuid(value: str | uuid.UUID | None) -> uuid.UUID | None:
    if value is None:
        return None
    try:
        return uuid.UUID(str(value))
    except (ValueError, AttributeError, TypeError):
        return None


async def save_execution(
    db: AsyncSession | None,
    session_id: str | uuid.UUID,
    spec: RequestSpec,
    result: ExecutionResult,
    source: str = "workbench",
    parent_id: str | uuid.UUID | None = None,
    notes: str | None = None,
) -> SavedRecord | None:
    """Store a result and return its record id, or ``None`` if persistence failed.

    A failed history write must not turn a successful HTTP response into an API
    error: the operator still needs the bytes they just received.
    """
    sid = _safe_uuid(session_id)
    if sid is None:
        logger.warning("Workbench record skipped: invalid session id %r", session_id)
        return None
    source = source if source in KNOWN_SOURCES else "workbench"
    parsed = urlsplit(spec.url)
    request_body, request_binary, request_truncated = _split_body(
        spec.body, _header(spec.headers, "content-type") or ""
    )
    response = result.response
    response_body: str | None = None
    response_binary: bytes | None = None
    response_truncated = False
    if response is not None:
        if response.body_encoding == "hex":
            raw = response.body_bytes[:MAX_STORED_BODY_BYTES]
            response_binary = raw
            response_truncated = len(response.body_bytes) > MAX_STORED_BODY_BYTES
        else:
            response_body, response_truncated = _truncate_text(
                response.body_text, MAX_STORED_BODY_BYTES
            )
    else:
        response_body, _ = _truncate_text(
            f"[{result.error_kind or 'error'}] {result.error or 'Request failed'}"
        )
    raw_request, raw_request_truncated = _truncate_text(result.raw_request)
    raw_response, raw_response_truncated = _truncate_text(result.raw_response)

    row = Request(
        session_id=sid,
        timestamp=datetime.now(timezone.utc),
        method=spec.method,
        url=spec.url,
        host=(parsed.hostname or "").lower(),
        path=parsed.path or "/",
        query=parsed.query or None,
        scheme=parsed.scheme or None,
        port=parsed.port,
        http_version=(response.http_version if response is not None else None)
        or ("HTTP/2" if spec.http_version == "2" else "HTTP/1.1"),
        response_http_version=(response.http_version if response is not None else None),
        request_headers=spec.headers,
        request_body=request_body,
        request_body_binary=request_binary,
        is_body_truncated=request_truncated
        or response_truncated
        or raw_request_truncated
        or raw_response_truncated,
        response_status=response.status if response is not None else None,
        response_reason=response.reason if response is not None else None,
        response_headers=response.headers if response is not None else None,
        response_body=response_body,
        response_body_binary=response_binary,
        response_content_type=(
            response.content_type if response is not None else "text/plain"
        ),
        response_size_bytes=response.size_bytes if response is not None else 0,
        response_time_ms=result.timing.get("total_ms"),
        source=source,
        parent_id=_safe_uuid(parent_id),
        raw_request=raw_request,
        raw_response=raw_response,
        proxy_used=spec.proxy,
        tls_sni=(parsed.hostname or None),
        tls_version=(response.tls_version if response is not None else None),
        tls_cipher=(response.tls_cipher if response is not None else None),
        tls_alpn=(response.tls_alpn if response is not None else None),
        timing=result.timing,
        redirect_chain=(response.redirect_chain if response is not None else []),
        set_cookie=(response.set_cookie if response is not None else []),
        notes=notes,
    )

    async def _write(session: AsyncSession) -> SavedRecord:
        session.add(row)
        await session.commit()
        await session.refresh(row)
        return SavedRecord(
            id=str(row.id),
            source=row.source,
            parent_id=str(row.parent_id) if row.parent_id else None,
        )

    try:
        if db is not None:
            return await _write(db)
        async with AsyncSessionLocal() as session:
            return await _write(session)
    except Exception as exc:
        logger.exception("Workbench record write failed: %s", exc)
        return None


def _header(headers: dict[str, str], name: str) -> str | None:
    lowered = name.lower()
    for key, value in headers.items():
        if key.lower() == lowered:
            return value
    return None


async def list_records(
    db: AsyncSession,
    *,
    session_id: uuid.UUID | None = None,
    source: str | None = None,
    host: str | None = None,
    method: str | None = None,
    status: int | None = None,
    search: str | None = None,
    page: int = 1,
    per_page: int = 50,
) -> tuple[list[Request], int]:
    from core.storage.crud.requests import list_requests

    return await list_requests(
        db,
        session_id=session_id,
        source=source,
        host=host,
        method=method,
        status=status,
        search=search,
        page=page,
        per_page=per_page,
    )
