import uuid
from datetime import datetime, timezone
from urllib.parse import urlparse

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession

from api.deps import get_db
from core.storage.models import ContentDiscoveryJob, Request as CapturedRequest, Session
from core.storage.traffic import DEFAULT_SESSION_ID
from modules.importing import (
    Exchange,
    ImportParseError,
    parse_burp_xml,
    parse_openapi,
    parse_zap_json,
)

router = APIRouter(prefix="/api/import", tags=["import"])

MAX_IMPORT_BYTES = 50 * 1024 * 1024


class ImportResult(BaseModel):
    format: str
    imported: int
    skipped: int = 0
    session_id: uuid.UUID
    job_id: uuid.UUID | None = None
    base_url: str | None = None
    endpoints: list[dict] = []
    title: str | None = None


async def _read_body(request: Request) -> bytes:
    declared = request.headers.get("content-length")
    if declared:
        try:
            if int(declared) > MAX_IMPORT_BYTES:
                raise HTTPException(413, detail="Import exceeds the 50 MB limit")
        except ValueError:
            raise HTTPException(400, detail="Invalid Content-Length")
    raw = await request.body()
    if len(raw) > MAX_IMPORT_BYTES:
        raise HTTPException(413, detail="Import exceeds the 50 MB limit")
    return raw


async def _session_id(requested, db: AsyncSession) -> uuid.UUID:
    sid = requested or DEFAULT_SESSION_ID
    if await db.get(Session, sid) is None:
        raise HTTPException(404, detail="Session not found")
    return sid


async def _store_exchanges(
    db: AsyncSession, exchanges: list[Exchange], sid: uuid.UUID, source: str
) -> None:
    now = datetime.now(timezone.utc)
    for exchange in exchanges:
        parsed = urlparse(exchange.url)
        db.add(
            CapturedRequest(
                session_id=sid,
                timestamp=now,
                method=exchange.method,
                url=exchange.url,
                host=(parsed.hostname or "").lower(),
                path=parsed.path or "/",
                http_version="HTTP/1.1",
                request_headers=exchange.request_headers,
                request_body=exchange.request_body,
                is_body_truncated=exchange.request_body_truncated,
                response_status=exchange.response_status,
                response_reason=exchange.response_reason,
                response_headers=exchange.response_headers,
                response_body=exchange.response_body,
                response_content_type=(exchange.response_headers or {}).get("Content-Type"),
                response_size_bytes=(
                    len(exchange.response_body.encode("utf-8"))
                    if exchange.response_body
                    else None
                ),
                tags=[f"import:{source}"],
                notes=f"Imported from {source}",
            )
        )
    await db.commit()


@router.post("/burp", response_model=ImportResult)
async def import_burp(
    request: Request,
    session_id: uuid.UUID | None = Query(None),
    db: AsyncSession = Depends(get_db),
):
    """Import a Burp Suite XML export into the capture history (raw body)."""
    sid = await _session_id(session_id, db)
    raw = await _read_body(request)
    try:
        exchanges, skipped = parse_burp_xml(raw.decode("utf-8", errors="replace"))
    except ImportParseError as exc:
        raise HTTPException(422, detail=str(exc))
    await _store_exchanges(db, exchanges, sid, "burp")
    return ImportResult(
        format="burp", imported=len(exchanges), skipped=skipped, session_id=sid
    )


@router.post("/zap", response_model=ImportResult)
async def import_zap(
    request: Request,
    session_id: uuid.UUID | None = Query(None),
    db: AsyncSession = Depends(get_db),
):
    """Import a ZAP JSON session export or a HAR file (raw body)."""
    sid = await _session_id(session_id, db)
    raw = await _read_body(request)
    try:
        exchanges, skipped = parse_zap_json(raw.decode("utf-8", errors="replace"))
    except ImportParseError as exc:
        raise HTTPException(422, detail=str(exc))
    await _store_exchanges(db, exchanges, sid, "zap")
    return ImportResult(
        format="zap", imported=len(exchanges), skipped=skipped, session_id=sid
    )


@router.post("/openapi", response_model=ImportResult)
async def import_openapi(
    request: Request,
    session_id: uuid.UUID | None = Query(None),
    target_url: str | None = Query(None, max_length=2048),
    db: AsyncSession = Depends(get_db),
):
    """Import an OpenAPI/Swagger document as an endpoint inventory."""
    sid = await _session_id(session_id, db)
    raw = await _read_body(request)
    try:
        parsed = parse_openapi(
            raw.decode("utf-8", errors="replace"),
            request.headers.get("content-type"),
            target_url,
        )
    except ImportParseError as exc:
        raise HTTPException(422, detail=str(exc))

    endpoints = parsed["endpoints"]
    now = datetime.now(timezone.utc)
    job = ContentDiscoveryJob(
        session_id=sid,
        target_url=parsed["base_url"] or target_url or "",
        status="completed",
        discovered_items=endpoints,
        total_requests=len(endpoints),
        completed_requests=len(endpoints),
        started_at=now,
        completed_at=now,
        config={
            "source": "openapi",
            "title": parsed.get("title"),
            "version": parsed.get("version"),
        },
    )
    db.add(job)
    await db.commit()
    await db.refresh(job)
    return ImportResult(
        format="openapi",
        imported=len(endpoints),
        session_id=sid,
        job_id=job.id,
        base_url=parsed["base_url"],
        endpoints=endpoints[:100],
        title=parsed.get("title"),
    )
