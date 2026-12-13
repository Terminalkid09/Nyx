"""Unified workbench API: history, capabilities, replay and HAR/site-map export.

``/api/requests`` was removed; this router is the only history surface. The
``source`` column makes proxy capture and active-tool traffic distinguishable
in one timeline, and ``parent_id`` preserves the send-to chain.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from urllib.parse import urlsplit

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import JSONResponse
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from api.deps import ensure_authorized, get_db
from api.schemas.requests import RequestListResponse, RequestResponse
from api.schemas.workbench import ExecuteRequest, ExecuteResponse
from core.authorization import authorize
from core.http.executor import (
    CURL_CFFI_AVAILABLE,
    ExecutionResult,
    ExecutorConfigError,
    HttpExecutor,
    RequestSpec,
)
from core.storage.crud.requests import get_request, list_requests
from core.storage.models import Request
from core.workbench.records import list_records, save_execution

router = APIRouter(prefix="/api/workbench", tags=["workbench"])
executor = HttpExecutor()


def _result_payload(result: ExecutionResult, record_id: str | None) -> dict:
    response = result.response
    return {
        "record_id": record_id,
        "status": response.status if response is not None else None,
        "reason": response.reason if response is not None else None,
        "headers": response.headers if response is not None else {},
        "body": response.body_text if response is not None else None,
        "body_encoding": response.body_encoding if response is not None else "text",
        "content_type": response.content_type if response is not None else None,
        "size_bytes": response.size_bytes if response is not None else 0,
        "http_version": (
            response.http_version
            if response is not None
            else ("HTTP/2" if result.request.http_version == "2" else "HTTP/1.1")
        ),
        "time_ms": result.timing.get("total_ms", 0),
        "redirect_chain": response.redirect_chain if response is not None else [],
        "set_cookie": response.set_cookie if response is not None else [],
        "cookies": response.cookies if response is not None else {},
        "tls": {
            "version": response.tls_version if response is not None else None,
            "cipher": response.tls_cipher if response is not None else None,
            "alpn": response.tls_alpn if response is not None else None,
        },
        "timing": result.timing,
        "error": result.error,
        "error_kind": result.error_kind,
        "backend": result.backend,
        "raw_request": result.raw_request,
        "raw_response": result.raw_response,
    }


@router.get("/capabilities")
async def capabilities():
    return {
        **HttpExecutor.capabilities(),
        "sources": ["proxy", "repeater", "intruder", "scanner", "browser", "workbench"],
        "response_fields": [
            "status",
            "headers",
            "body",
            "http_version",
            "redirect_chain",
            "set_cookie",
            "timing",
            "tls",
            "raw_request",
            "raw_response",
        ],
    }


@router.get("/history", response_model=RequestListResponse)
async def history(
    session_id: uuid.UUID | None = Query(None),
    source: str | None = Query(None),
    host: str | None = Query(None),
    method: str | None = Query(None),
    status: int | None = Query(None),
    search: str | None = Query(None),
    page: int = Query(1, ge=1),
    per_page: int = Query(100, ge=1, le=500),
    db: AsyncSession = Depends(get_db),
):
    items, total = await list_records(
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
    return RequestListResponse(
        items=[RequestResponse.model_validate(item) for item in items],
        total=total,
        page=page,
        per_page=per_page,
    )


def _har_headers(headers: dict | None) -> list[dict]:
    return [{"name": str(k), "value": str(v)} for k, v in (headers or {}).items()]


def _har_entry(row: Request) -> dict:
    """Convert a stored Request row into a HAR 1.2 entry."""
    body = row.request_body if row.request_body is not None else (
        row.request_body_binary.decode("utf-8", errors="replace")
        if row.request_body_binary else ""
    )
    response_body = row.response_body if row.response_body is not None else (
        row.response_body_binary.decode("utf-8", errors="replace")
        if row.response_body_binary else ""
    )
    started = row.timestamp.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
    return {
        "startedDateTime": started,
        "time": row.response_time_ms or 0,
        "request": {
            "method": row.method,
            "url": row.url,
            "httpVersion": row.http_version or "HTTP/1.1",
            "headers": _har_headers(row.request_headers),
            "queryString": [],
            "cookies": [],
            "headersSize": -1,
            "bodySize": len(body.encode("utf-8")) if body else 0,
            "postData": (
                {
                    "mimeType": (row.request_headers or {}).get("Content-Type")
                    or (row.request_headers or {}).get("content-type")
                    or "application/octet-stream",
                    "text": body,
                }
                if body else None
            ),
        },
        "response": {
            "status": row.response_status or 0,
            "statusText": row.response_reason or "",
            "httpVersion": row.response_http_version or row.http_version or "HTTP/1.1",
            "headers": _har_headers(row.response_headers),
            "cookies": [],
            "content": {
                "size": (
                    row.response_size_bytes
                    if row.response_size_bytes is not None
                    else len(response_body.encode("utf-8"))
                ),
                "mimeType": row.response_content_type or "application/octet-stream",
                "text": response_body,
                **(
                    {"encoding": "base64"}
                    if row.response_body is None and row.response_body_binary is not None
                    else {}
                ),
            },
            "redirectURL": "",
            "headersSize": -1,
            "bodySize": row.response_size_bytes or 0,
        },
        "cache": {},
        "timings": {"send": 0, "wait": row.response_time_ms or 0, "receive": 0},
    }


@router.get("/export/har")
async def export_har(
    session_id: uuid.UUID | None = Query(None),
    limit: int = Query(5000, ge=1, le=50000),
    db: AsyncSession = Depends(get_db),
):
    """Export the unified traffic history as a HAR 1.2 archive."""
    items, _total = await list_requests(db, session_id=session_id, page=1, per_page=limit)
    har = {
        "log": {
            "version": "1.2",
            "creator": {"name": "Nyx Web Security Testing Suite", "version": "2.0"},
            "entries": [_har_entry(row) for row in items],
        }
    }
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    filename = f"nyx-session-{stamp}.har"
    return JSONResponse(
        content=har,
        media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.get("/sitemap")
async def get_sitemap(
    session_id: uuid.UUID | None = Query(None),
    limit: int = Query(2000, ge=1, le=10000),
    db: AsyncSession = Depends(get_db),
):
    """Aggregated target map: hosts -> paths -> methods/statuses.

    Aggregated in SQL so it stays usable on a large engagement; ``limit``
    bounds the distinct groups and ``truncated`` says when the map is partial.
    """
    query = select(
        Request.host,
        Request.path,
        Request.method,
        Request.response_status,
        func.count(Request.id).label("hits"),
        func.max(Request.timestamp).label("last_seen"),
        func.min(Request.url).label("sample_url"),
    )
    if session_id is not None:
        query = query.where(Request.session_id == session_id)
    query = (
        query.group_by(Request.host, Request.path, Request.method, Request.response_status)
        .order_by(func.max(Request.timestamp).desc())
        .limit(limit)
    )
    rows = (await db.execute(query)).all()

    hosts: dict[str, dict] = {}
    total_paths = 0
    for host, path, method, status, hits, last_seen, sample_url in rows:
        node = hosts.setdefault(host, {"host": host, "hits": 0, "paths": {}})
        node["hits"] += hits
        # Site Map groups by host without the port. Keep one full origin so
        # "Directory discovery" can prefill the real target instead of port 80.
        if "origin" not in node and sample_url:
            parsed = urlsplit(sample_url)
            if parsed.scheme and parsed.netloc:
                node["origin"] = f"{parsed.scheme}://{parsed.netloc}"
        path_node = node["paths"].setdefault(
            path,
            {"path": path, "hits": 0, "methods": [], "statuses": [], "last_seen": None},
        )
        path_node["hits"] += hits
        if method and method not in path_node["methods"]:
            path_node["methods"].append(method)
        if status is not None and status not in path_node["statuses"]:
            path_node["statuses"].append(status)
        if last_seen is not None and (
            path_node["last_seen"] is None or last_seen > path_node["last_seen"]
        ):
            path_node["last_seen"] = last_seen

    payload_hosts = []
    for host in sorted(hosts.values(), key=lambda item: item["hits"], reverse=True):
        paths = sorted(host["paths"].values(), key=lambda item: item["hits"], reverse=True)
        total_paths += len(paths)
        payload_hosts.append({
            "host": host["host"],
            "origin": host.get("origin", ""),
            "hits": host["hits"],
            "paths": [
                {
                    "path": path["path"],
                    "hits": path["hits"],
                    "methods": sorted(path["methods"]),
                    "statuses": sorted(path["statuses"]),
                    "last_seen": (
                        path["last_seen"].isoformat()
                        if path["last_seen"] is not None else None
                    ),
                }
                for path in paths
            ],
        })

    return {
        "hosts": payload_hosts,
        "total_hosts": len(payload_hosts),
        "total_paths": total_paths,
        "truncated": len(rows) >= limit,
    }


@router.get("/records/{record_id}", response_model=RequestResponse)
async def record_detail(record_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    record = await get_request(db, record_id)
    if record is None:
        raise HTTPException(404, detail="Traffic record not found")
    return RequestResponse.model_validate(record)


@router.post("/execute", response_model=ExecuteResponse)
async def execute(req: ExecuteRequest):
    decision = await authorize(req.session_id, req.url, require_session=True)
    ensure_authorized(*decision)
    spec = RequestSpec(
        method=req.method,
        url=req.url,
        headers=req.headers,
        body=req.body,
        http_version=req.http_version,
        follow_redirects=req.follow_redirects,
        max_redirects=req.max_redirects,
        verify_tls=req.verify_tls,
        timeout=req.timeout,
        proxy=req.proxy,
        cookies=req.cookies,
        impersonate=req.impersonate,
        stealth=req.stealth,
        source=req.source,
        parent_id=str(req.parent_id) if req.parent_id else None,
    )
    try:
        result = await executor.execute(spec)
    except ExecutorConfigError as exc:
        raise HTTPException(400, detail=str(exc)) from exc
    saved = await save_execution(
        None,
        req.session_id,
        spec.normalized(),
        result,
        source=req.source,
        parent_id=req.parent_id,
    )
    return ExecuteResponse(**_result_payload(result, saved.id if saved else None))


@router.post("/records/{record_id}/replay", response_model=ExecuteResponse)
async def replay_record(record_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    record = await get_request(db, record_id)
    if record is None:
        raise HTTPException(404, detail="Traffic record not found")
    decision = await authorize(record.session_id, record.url, require_session=True)
    ensure_authorized(*decision)
    spec = RequestSpec(
        method=record.method,
        url=record.url,
        headers=dict(record.request_headers or {}),
        body=record.request_body,
        http_version="auto",
        follow_redirects=False,
        verify_tls=False,
        source="workbench",
        parent_id=str(record.id),
    )
    try:
        result = await executor.execute(spec)
    except ExecutorConfigError as exc:
        raise HTTPException(400, detail=str(exc)) from exc
    saved = await save_execution(
        db,
        record.session_id,
        spec.normalized(),
        result,
        source="workbench",
        parent_id=record.id,
    )
    return ExecuteResponse(**_result_payload(result, saved.id if saved else None))


@router.get("/executor")
async def executor_info():
    """Small operator-facing summary; the full capabilities live above."""
    return {
        "default_backend": "curl_cffi" if CURL_CFFI_AVAILABLE else "httpx",
        "curl_cffi_installed": CURL_CFFI_AVAILABLE,
        "http2": True,
        "note": (
            "curl_cffi is optional and licensed MIT; install requirements-stealth.txt "
            "to enable TLS impersonation."
        ),
    }
