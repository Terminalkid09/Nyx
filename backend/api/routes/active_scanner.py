import uuid

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel
from core.scope import ScopeViolation, make_scope_checker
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


class ActiveScanResponse(BaseModel):
    results: list[dict]
    total: int


@router.post("/run", response_model=ActiveScanResponse)
async def run_active_scan(body: ActiveScanRequest, request: Request):
    # Use the app-wide scanner (which has the EventBus and persists findings)
    # instead of a second, detached instance.
    active_scanner = getattr(request.app.state, "active_scanner", None) or scanner
    scope_checker = make_scope_checker(body.session_id)
    try:
        results = await active_scanner.run_checks(
            body.base_request,
            body.target_params,
            checks_filter=body.checks,
            depth=body.depth,
            scope_checker=scope_checker,
        )
        return ActiveScanResponse(results=results, total=len(results))
    except ScopeViolation as e:
        raise HTTPException(403, detail=str(e))
    except Exception as e:
        raise HTTPException(500, detail=str(e))


@router.get("/depths")
async def get_scan_depths():
    """Return the available scan depth profiles (fast/balanced/deep)."""
    return {"depths": list_depths(), "default": "balanced"}
