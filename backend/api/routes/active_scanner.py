import uuid

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from api.deps import get_db
from core.scope import ScopeViolation, make_scope_checker
from core.storage.models import Session
from modules.scanner.active.scanner import ActiveScanner
from modules.scanner.scan_depth import list_depths

router = APIRouter(prefix="/api/active-scanner", tags=["active-scanner"])
scanner = ActiveScanner()


class ActiveScanRequest(BaseModel):
    base_request: dict
    target_params: list[str]
    checks: list[str] | None = None
    depth: str | None = None
    # Active session whose scope rules apply. Omitted means global rules only.
    session_id: uuid.UUID | None = None
    # Optional tightening of the depth profile's safety limits.
    check_timeout: float | None = Field(default=None, gt=0, le=3600)
    total_budget: float | None = Field(default=None, gt=0, le=86400)
    # Bounded parallel checks for this host. 1 = previous sequential engine.
    max_concurrent_checks: int = Field(default=4, ge=1, le=16)
    # Shared launch-rate cap for the scan (0 = unlimited).
    rate_limit_per_second: float = Field(default=0.0, ge=0.0, le=100.0)
    # Resume support: checks already completed by a previous run are skipped.
    completed_checks: list[str] | None = None


class ActiveScanResponse(BaseModel):
    results: list[dict]
    total: int
    # Safety-limit telemetry: a hung check was cancelled, and/or the whole-scan
    # budget ran out before every check could run (partial result set).
    timed_out: bool = False
    truncated: bool = False
    checks_run: int = 0
    checks_total: int = 0
    elapsed_seconds: float = 0.0
    completed_checks: list[str] = []
    skipped_checks: int = 0


@router.post("/run", response_model=ActiveScanResponse)
async def run_active_scan(
    body: ActiveScanRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
):
    # Use the app-wide scanner (which has the EventBus and persists findings)
    # instead of a second, detached instance.
    if body.session_id is not None and await db.get(Session, body.session_id) is None:
        raise HTTPException(404, detail="Session not found")
    active_scanner = getattr(request.app.state, "active_scanner", None) or scanner
    scope_checker = make_scope_checker(body.session_id)
    # Carries the session (and the captured request, when the caller has one)
    # into finding persistence. Without it the scanner falls back to the
    # default session and the finding disappears from the caller's session.
    event: dict = {}
    if body.session_id:
        event["session_id"] = str(body.session_id)
    request_id = body.base_request.get("request_id") or body.base_request.get("id")
    if request_id:
        event["request_id"] = str(request_id)
    try:
        outcome = await active_scanner.scan(
            body.base_request,
            body.target_params,
            event=event or None,
            checks_filter=body.checks,
            depth=body.depth,
            scope_checker=scope_checker,
            check_timeout=body.check_timeout,
            total_budget=body.total_budget,
            completed_checks=body.completed_checks,
            max_concurrent_checks=body.max_concurrent_checks,
            rate_limit_per_second=body.rate_limit_per_second,
        )
        return ActiveScanResponse(
            results=outcome.results,
            total=len(outcome.results),
            timed_out=outcome.timed_out,
            truncated=outcome.truncated,
            checks_run=outcome.checks_run,
            checks_total=outcome.checks_total,
            elapsed_seconds=outcome.elapsed_seconds,
            completed_checks=outcome.completed_checks,
            skipped_checks=outcome.skipped_checks,
        )
    except ScopeViolation as e:
        raise HTTPException(403, detail=str(e))
    except ValueError as e:
        raise HTTPException(422, detail=str(e))
    except Exception as e:
        raise HTTPException(500, detail=str(e))


@router.get("/depths")
async def get_scan_depths():
    """Return the available scan depth profiles (fast/balanced/deep)."""
    return {"depths": list_depths(), "default": "balanced"}
