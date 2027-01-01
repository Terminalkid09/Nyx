import re
import uuid
import json
from datetime import datetime
from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import JSONResponse
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import delete, func, or_, select
from api.deps import get_db
from core.config import settings
from core.storage.models import MatchReplaceRule, MatchReplaceTrace
from pydantic import BaseModel

router = APIRouter(prefix="/api/match-replace", tags=["match_replace"])


class RuleCreate(BaseModel):
    session_id: uuid.UUID | None = None
    enabled: bool = True
    name: str
    scope: str = "request"
    match_type: str = "string"
    match_pattern: str
    is_regex: bool = False
    replacement: str = ""
    order: int = 0


class RuleUpdate(BaseModel):
    enabled: bool | None = None
    name: str | None = None
    scope: str | None = None
    match_type: str | None = None
    match_pattern: str | None = None
    is_regex: bool | None = None
    replacement: str | None = None
    order: int | None = None


class RuleResponse(BaseModel):
    id: uuid.UUID
    session_id: uuid.UUID | None
    enabled: bool
    name: str
    scope: str
    match_type: str
    match_pattern: str
    is_regex: bool
    replacement: str
    order: int

    model_config = {"from_attributes": True}


class ReorderItem(BaseModel):
    id: uuid.UUID
    order: int


class TestInput(BaseModel):
    input_text: str


class PreviewInput(BaseModel):
    match_pattern: str
    replacement: str = ""
    is_regex: bool = False
    input_text: str


def _trace_entry(row: MatchReplaceTrace) -> dict:
    created = row.created_at
    if created is not None and created.tzinfo is None:
        # SQLite drops the timezone even for DateTime(timezone=True).
        from datetime import timezone

        created = created.replace(tzinfo=timezone.utc)
    return {
        "id": str(row.id),
        "ts": created.timestamp() if created else 0.0,
        "created_at": created.isoformat() if created else None,
        "rule_id": str(row.rule_id) if row.rule_id else None,
        "rule": row.rule_name,
        "scope": row.scope,
        "direction": row.direction,
        "method": row.method,
        "url": row.url,
        "changes": row.changes or [],
    }


class TestResult(BaseModel):
    replaced_text: str
    match_count: int
    error: str | None = None


import logging

logger = logging.getLogger(__name__)


async def _refresh_match_replace(request: Request):
    """Reload in-memory rules before returning from a mutation.

    Fire-and-forget left a window where the API had accepted a rule but the
    proxy had not seen it yet; an E2E request sent immediately after the POST
    was not rewritten. Awaiting also surfaces a broken rule now, not later.
    """
    try:
        engine = request.app.state.match_replace_engine
        await engine.refresh_rules()
    except Exception:
        logger.warning("Failed to refresh match-replace rules", exc_info=True)


@router.get("/", response_model=list[RuleResponse])
async def list_rules(
    session_id: uuid.UUID | None = Query(None),
    db: AsyncSession = Depends(get_db),
):
    stmt = select(MatchReplaceRule).order_by(MatchReplaceRule.order)
    if session_id:
        stmt = stmt.where(MatchReplaceRule.session_id == session_id)
    result = await db.execute(stmt)
    return list(result.scalars().all())


@router.post("/", response_model=RuleResponse, status_code=201)
async def create_rule(body: RuleCreate, request: Request, db: AsyncSession = Depends(get_db)):
    rule = MatchReplaceRule(**body.model_dump())
    db.add(rule)
    await db.commit()
    await db.refresh(rule)
    await _refresh_match_replace(request)
    return rule


@router.put("/{rule_id}", response_model=RuleResponse)
async def update_rule(
    rule_id: uuid.UUID,
    body: RuleUpdate,
    request: Request,
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(
        select(MatchReplaceRule).where(MatchReplaceRule.id == rule_id)
    )
    rule = result.scalar_one_or_none()
    if not rule:
        raise HTTPException(404, detail="Rule not found")
    for key, value in body.model_dump(exclude_none=True).items():
        setattr(rule, key, value)
    await db.commit()
    await db.refresh(rule)
    await _refresh_match_replace(request)
    return rule


@router.delete("/{rule_id}", status_code=204)
async def delete_rule(rule_id: uuid.UUID, request: Request, db: AsyncSession = Depends(get_db)):
    result = await db.execute(
        select(MatchReplaceRule).where(MatchReplaceRule.id == rule_id)
    )
    rule = result.scalar_one_or_none()
    if not rule:
        raise HTTPException(404, detail="Rule not found")
    await db.delete(rule)
    await db.commit()
    await _refresh_match_replace(request)


@router.patch("/{rule_id}/toggle", response_model=RuleResponse)
async def toggle_rule(rule_id: uuid.UUID, request: Request, db: AsyncSession = Depends(get_db)):
    result = await db.execute(
        select(MatchReplaceRule).where(MatchReplaceRule.id == rule_id)
    )
    rule = result.scalar_one_or_none()
    if not rule:
        raise HTTPException(404, detail="Rule not found")
    rule.enabled = not rule.enabled
    await db.commit()
    await db.refresh(rule)
    await _refresh_match_replace(request)
    return rule


@router.patch("/reorder", response_model=list[RuleResponse])
async def reorder_rules(
    items: list[ReorderItem],
    request: Request,
    db: AsyncSession = Depends(get_db),
):
    updated = []
    for item in items:
        result = await db.execute(
            select(MatchReplaceRule).where(MatchReplaceRule.id == item.id)
        )
        rule = result.scalar_one_or_none()
        if rule:
            rule.order = item.order
            updated.append(rule)
    await db.commit()
    for rule in updated:
        await db.refresh(rule)
    await _refresh_match_replace(request)
    return updated


@router.get("/trace")
async def rule_trace(
    limit: int = Query(200, ge=1, le=1000),
    offset: int = Query(0, ge=0),
    direction: str | None = Query(None, pattern="^(request|response)?$"),
    rule_id: uuid.UUID | None = Query(None),
    q: str | None = Query(None, max_length=512),
    db: AsyncSession = Depends(get_db),
):
    """Persisted rule applications, newest first, with before/after values."""
    filters = []
    if direction:
        filters.append(MatchReplaceTrace.direction == direction)
    if rule_id:
        filters.append(MatchReplaceTrace.rule_id == rule_id)
    if q:
        needle = f"%{q}%"
        filters.append(
            or_(
                MatchReplaceTrace.rule_name.ilike(needle),
                MatchReplaceTrace.url.ilike(needle),
                MatchReplaceTrace.method.ilike(needle),
            )
        )

    count_stmt = select(func.count()).select_from(MatchReplaceTrace)
    rows_stmt = select(MatchReplaceTrace)
    if filters:
        count_stmt = count_stmt.where(*filters)
        rows_stmt = rows_stmt.where(*filters)
    total = int((await db.execute(count_stmt)).scalar_one())
    rows = (
        await db.execute(
            rows_stmt.order_by(MatchReplaceTrace.created_at.desc()).offset(offset).limit(limit)
        )
    ).scalars().all()
    return {
        "items": [_trace_entry(row) for row in rows],
        "total": total,
        "limit": settings.MATCH_REPLACE_TRACE_LIMIT,
        "retention_days": settings.MATCH_REPLACE_TRACE_RETENTION_DAYS,
    }


@router.get("/trace/export")
async def export_trace(
    limit: int = Query(1000, ge=1, le=10_000),
    db: AsyncSession = Depends(get_db),
):
    """Download the trace as JSON before clearing it or moving the database."""
    rows = (
        await db.execute(
            select(MatchReplaceTrace)
            .order_by(MatchReplaceTrace.created_at.desc())
            .limit(limit)
        )
    ).scalars().all()
    payload = {
        "exported_at": datetime.now().astimezone().isoformat(),
        "count": len(rows),
        "items": [_trace_entry(row) for row in rows],
    }
    return JSONResponse(
        content=json.loads(json.dumps(payload, default=str)),
        headers={
            "Content-Disposition": 'attachment; filename="nyx-match-replace-trace.json"'
        },
    )


@router.delete("/trace", status_code=204)
async def clear_trace(db: AsyncSession = Depends(get_db)):
    await db.execute(delete(MatchReplaceTrace))
    await db.commit()


@router.post("/preview", response_model=TestResult)
async def preview_rule(body: PreviewInput):
    from modules.match_replace.engine import MatchReplaceEngine

    result = MatchReplaceEngine.preview(
        body.match_pattern, body.replacement, body.is_regex, body.input_text
    )
    return TestResult(**result)


@router.put("/{rule_id}/test", response_model=TestResult)
async def test_rule(
    rule_id: uuid.UUID,
    body: TestInput,
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(
        select(MatchReplaceRule).where(MatchReplaceRule.id == rule_id)
    )
    rule = result.scalar_one_or_none()
    if not rule:
        raise HTTPException(404, detail="Rule not found")

    text = body.input_text
    if rule.is_regex:
        try:
            replaced, count = re.subn(rule.match_pattern, rule.replacement, text)
        except re.error as e:
            raise HTTPException(400, detail=f"Regex error: {e}")
    else:
        count = text.count(rule.match_pattern)
        replaced = text.replace(rule.match_pattern, rule.replacement)

    return TestResult(replaced_text=replaced, match_count=count)
