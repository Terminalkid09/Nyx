from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.ext.asyncio import AsyncSession
from api.deps import get_db
from api.schemas.findings import (
    FindingEvidenceResponse,
    FindingListResponse,
    FindingResponse,
    FindingRetestRequest,
    FindingUpdate,
)
from core.storage.crud.findings import get_finding, list_findings
from core.storage.evidence import build_finding_evidence
from core.storage.models import Request, SeverityEnum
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


@router.patch("/{finding_id}", response_model=FindingResponse)
async def update_finding(
    finding_id: uuid.UUID,
    body: FindingUpdate,
    db: AsyncSession = Depends(get_db),
):
    """Edit triage metadata: severity, CVSS or false-positive state."""
    finding = await get_finding(db, finding_id)
    if not finding:
        raise HTTPException(404, detail="Finding not found")
    changes = body.model_dump(exclude_unset=True)
    if changes.get("severity") is not None:
        finding.severity = SeverityEnum(changes["severity"])
    if "cvss_score" in changes:
        finding.cvss_score = changes["cvss_score"]
    if "cvss_vector" in changes:
        finding.cvss_vector = changes["cvss_vector"]
    if changes.get("is_false_positive") is not None:
        finding.is_false_positive = changes["is_false_positive"]
    await db.commit()
    await db.refresh(finding)
    return FindingResponse.model_validate(finding)


@router.post("/{finding_id}/retest", response_model=FindingResponse)
async def record_retest(
    finding_id: uuid.UUID,
    body: FindingRetestRequest,
    db: AsyncSession = Depends(get_db),
):
    """Record a retest outcome and when it happened."""
    finding = await get_finding(db, finding_id)
    if not finding:
        raise HTTPException(404, detail="Finding not found")
    finding.retest_status = body.status
    finding.retested_at = datetime.now(timezone.utc)
    if body.status == "false_positive":
        finding.is_false_positive = True
    elif finding.is_false_positive:
        finding.is_false_positive = False
    if body.evidence:
        suffix = f"\nRetest: {body.evidence}"
        finding.evidence = ((finding.evidence or "") + suffix)[:20000]
    await db.commit()
    await db.refresh(finding)
    return FindingResponse.model_validate(finding)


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
