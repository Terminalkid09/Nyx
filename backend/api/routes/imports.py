"""Import endpoint inventories from external API descriptions.

The import itself sends no traffic, so it is not gated by the authorization
engine. Applying the declared servers to a session scope is a separate,
explicit opt-in: it writes ``include`` rules that every later probe honours.
"""
from __future__ import annotations

import uuid
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from api.deps import get_db
from core.storage.models import Session, TargetScopeRule
from modules.importer import burp as burp_import
from modules.importer import zap as zap_import
from modules.importer.openapi import (
    MAX_DOCUMENT_BYTES,
    OpenAPIImportError,
    inventory,
    parse_document,
    server_hosts,
)

router = APIRouter(prefix="/api/import", tags=["import"])


class OpenAPIImportRequest(BaseModel):
    # The document is the payload: JSON or YAML, as text.
    document: str = Field(min_length=2, max_length=MAX_DOCUMENT_BYTES)
    filename: str | None = None
    session_id: uuid.UUID | None = None
    apply_scope: bool = False


class BurpImportRequest(BaseModel):
    # A Burp Suite item export, as XML text.
    document: str = Field(min_length=2, max_length=burp_import.MAX_DOCUMENT_BYTES)
    filename: str | None = None
    session_id: uuid.UUID | None = None
    apply_scope: bool = False


class ZapImportRequest(BaseModel):
    # A ZAP JSON message export (messages[].request/response).
    document: str = Field(min_length=2, max_length=zap_import.MAX_DOCUMENT_BYTES)
    filename: str | None = None
    session_id: uuid.UUID | None = None
    apply_scope: bool = False


async def _apply_scope(db: AsyncSession, session_id: uuid.UUID, servers: tuple[str, ...]) -> dict:
    if await db.get(Session, session_id) is None:
        raise HTTPException(404, detail="Session not found")

    existing = (
        await db.execute(select(TargetScopeRule).where(TargetScopeRule.session_id == session_id))
    ).scalars().all()
    seen = {(rule.rule_type, rule.pattern) for rule in existing}
    order = max((rule.order for rule in existing), default=-1) + 1

    added: list[str] = []
    skipped: list[str] = []
    for host in server_hosts(servers):
        if ("include", host) in seen:
            skipped.append(host)
            continue
        db.add(
            TargetScopeRule(
                session_id=session_id,
                name=f"OpenAPI: {host}",
                rule_type="include",
                pattern=host,
                is_regex=False,
                match_domain=True,
                protocols=[],
                order=order,
            )
        )
        order += 1
        seen.add(("include", host))
        added.append(host)

    if added:
        await db.commit()
    return {"added": added, "skipped": skipped}


@router.post("/openapi")
async def import_openapi(
    body: OpenAPIImportRequest,
    db: AsyncSession = Depends(get_db),
) -> dict:
    try:
        document = parse_document(body.document)
    except OpenAPIImportError as exc:
        raise HTTPException(400, detail=str(exc))

    result = inventory(document)
    if body.filename:
        result["filename"] = Path(body.filename).name
    if body.apply_scope:
        if body.session_id is None:
            raise HTTPException(
                400, detail="session_id is required when apply_scope is true"
            )
        result["scope"] = await _apply_scope(db, body.session_id, document.servers)
    return result


@router.post("/burp")
async def import_burp(
    body: BurpImportRequest,
    db: AsyncSession = Depends(get_db),
) -> dict:
    """Turn a Burp XML export into the same inventory shape as ``/openapi``."""
    try:
        document = burp_import.parse_document(body.document)
    except burp_import.BurpImportError as exc:
        raise HTTPException(400, detail=str(exc))

    result = burp_import.inventory(document, body.filename)
    if body.apply_scope:
        if body.session_id is None:
            raise HTTPException(
                400, detail="session_id is required when apply_scope is true"
            )
        # ``_apply_scope`` expects URLs because it reuses the OpenAPI server
        # parsing; Burp only records the host, so give it a scheme to split.
        result["scope"] = await _apply_scope(
            db, body.session_id, tuple(f"https://{host}" for host in document.hosts)
        )
    return result


@router.post("/zap")
async def import_zap(
    body: ZapImportRequest,
    db: AsyncSession = Depends(get_db),
) -> dict:
    """Turn a ZAP JSON message export into the same inventory shape."""
    try:
        document = zap_import.parse_document(body.document)
    except zap_import.ZapImportError as exc:
        raise HTTPException(400, detail=str(exc))

    result = zap_import.inventory(document, body.filename)
    if body.apply_scope:
        if body.session_id is None:
            raise HTTPException(
                400, detail="session_id is required when apply_scope is true"
            )
        # Same trick as Burp: ZAP records the full URL, but ``_apply_scope``
        # only needs the host list.
        result["scope"] = await _apply_scope(
            db, body.session_id, tuple(f"https://{host}" for host in document.hosts)
        )
    return result
