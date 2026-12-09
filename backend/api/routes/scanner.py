from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.ext.asyncio import AsyncSession
from api.deps import get_db
from api.schemas.findings import (
    FindingEvidenceResponse,
    FindingListResponse,
    FindingResponse,
)
from core.storage.crud.findings import get_finding, list_findings
from core.storage.evidence import build_finding_evidence
from core.storage.models import Request
import uuid

router = APIRouter(prefix="/api/findings", tags=["scanner"])


@router.get("", response_model=FindingListResponse)
async def list_all_findings(
    session_id: uuid.UUID | None = Query(None),
    severity: str | None = Query(None),
    module: str | None = Query(None),
    page: int = Query(1, ge=1),
    per_page: int = Query(50, ge=1, le=500),
    db: AsyncSession = Depends(get_db),
):
    items, total = await list_findings(
        db,
        session_id=session_id,
        severity=severity,
        module=module,
        page=page,
        per_page=per_page,
    )
    return FindingListResponse(
        items=[FindingResponse.model_validate(f) for f in items],
        total=total,
        page=page,
        per_page=per_page,
    )


@router.get("/{finding_id}/evidence", response_model=FindingEvidenceResponse)
async def get_finding_evidence(
    finding_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
):
    """Return the captured request/response snapshot and a replay command."""
    finding = await get_finding(db, finding_id)
    if not finding:
        raise HTTPException(404, detail="Finding not found")

    captured = None
    if finding.request_id:
        captured = await db.get(Request, finding.request_id)
    return build_finding_evidence(finding, captured)
