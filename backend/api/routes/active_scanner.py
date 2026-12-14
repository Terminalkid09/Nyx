import uuid

from fastapi import APIRouter, HTTPException, Query, Request
from pydantic import BaseModel
from api.deps import ensure_authorized
from core.authorization import authorize
from modules.scanner.active.scanner import ActiveScanner
from modules.scanner.queue import ScanQueue
from modules.scanner.scan_depth import list_depths

router = APIRouter(prefix="/api/active-scanner", tags=["active-scanner"])
scanner = ActiveScanner()


class ActiveScanRequest(BaseModel):
    base_request: dict
    target_params: list[str]
    checks: list[str] | None = None
    depth: str | None = None
    # Mandatory: the scan must be attributed to an engagement so its scope
    # rules (and the findings) cannot escape to an unscoped default session.
    session_id: str
    request_id: str | None = None


class ActiveScanResponse(BaseModel):
    results: list[dict]
    total: int


class QueueJobResponse(BaseModel):
    id: uuid.UUID
    session_id: uuid.UUID
    scan_type: str
    target_url: str | None = None
    status: str
    progress: int = 0
    total_tasks: int = 0
    completed_tasks: int = 0
    results: list[dict] = []
    result_count: int = 0
    error: str | None = None
    created_at: str = ""
    started_at: str | None = None
    completed_at: str | None = None


def get_scanner(request: Request) -> ActiveScanner:
    """Return the application scanner (EventBus wired, findings persisted).

    The module-level instance is only a fallback for unit tests that call the
    route without the full application; using it in production silently
    dropped every finding this endpoint produced.
    """
    return getattr(request.app.state, "active_scanner", None) or scanner


def get_queue(request: Request) -> ScanQueue:
    queue = getattr(request.app.state, "scan_queue", None)
    if queue is None:
        queue = ScanQueue(get_scanner(request))
        request.app.state.scan_queue = queue
    return queue


@router.post("/run", response_model=ActiveScanResponse)
async def run_active_scan(body: ActiveScanRequest, request: Request):
    # The scanner also re-checks every probe, but the route must reject a
    # missing/out-of-scope session before any background work or findings
    # are created. ``require_session`` closes the "omit session_id to skip
    # scope" bypass that the live review reproduced.
    decision = await authorize(
        body.session_id, body.base_request.get("url", ""), require_session=True
    )
    ensure_authorized(*decision)

    try:
        # The evidence builder and the scope gate both read the event shape, so
        # the captured request fields travel with the session identifiers.
        event = {
            **body.base_request,
            "session_id": body.session_id,
            "request_id": body.request_id,
        }
        results = await get_scanner(request).run_checks(
            body.base_request,
            body.target_params,
            event=event,
            checks_filter=body.checks,
            depth=body.depth,
        )
        return ActiveScanResponse(results=results, total=len(results))
    except Exception as e:
        raise HTTPException(500, detail=str(e))


@router.post("/queue", response_model=QueueJobResponse, status_code=201)
async def enqueue_active_scan(body: ActiveScanRequest, request: Request):
    """Queue a scan and return immediately; poll the queue item for progress."""
    decision = await authorize(
        body.session_id, body.base_request.get("url", ""), require_session=True
    )
    ensure_authorized(*decision)
    queue = get_queue(request)
    await queue.start()
    return await queue.enqueue(
        session_id=uuid.UUID(str(body.session_id)),
        base_request=body.base_request,
        target_params=body.target_params,
        checks=body.checks,
        depth=body.depth,
        request_id=body.request_id,
    )


@router.get("/queue", response_model=list[QueueJobResponse])
async def list_queue(
    request: Request,
    session_id: uuid.UUID | None = Query(None),
    status: str | None = Query(None),
    limit: int = Query(50, ge=1, le=200),
):
    return await get_queue(request).list_jobs(
        session_id=session_id, status=status, limit=limit
    )


@router.get("/queue/active", response_model=QueueJobResponse | None)
async def active_queue_job(
    request: Request,
    session_id: uuid.UUID | None = Query(None),
):
    return await get_queue(request).active_job(session_id)


@router.get("/queue/{job_id}", response_model=QueueJobResponse)
async def get_queue_job(job_id: uuid.UUID, request: Request):
    job = await get_queue(request).get_job(job_id)
    if job is None:
        raise HTTPException(404, detail="Scan job not found")
    return job


@router.post("/queue/{job_id}/cancel", response_model=QueueJobResponse)
async def cancel_queue_job(job_id: uuid.UUID, request: Request):
    queue = get_queue(request)
    if not await queue.cancel(job_id):
        raise HTTPException(404, detail="Scan job not found")
    job = await queue.get_job(job_id)
    if job is None:
        raise HTTPException(404, detail="Scan job not found")
    return job


@router.get("/depths")
async def get_scan_depths():
    """Return the available scan depth profiles (fast/balanced/deep)."""
    return {"depths": list_depths(), "default": "balanced"}
