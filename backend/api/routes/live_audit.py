from fastapi import APIRouter, Request, HTTPException
from pydantic import BaseModel, ConfigDict

router = APIRouter(prefix="/api/live-audit", tags=["live_audit"])


class LiveAuditConfigUpdate(BaseModel):
    # Removed controls are rejected instead of silently ignored: a client that
    # sends active_scan must learn that Live Audit cannot enable it.
    model_config = ConfigDict(extra="forbid")

    log_all: bool | None = None


def get_service(request: Request):
    service = getattr(request.app.state, "live_audit_service", None)
    if not service:
        raise HTTPException(503, detail="LiveAuditService not available")
    return service


@router.get("/status")
async def get_status(request: Request):
    return get_service(request).get_status()


@router.post("/start")
async def start(request: Request):
    await get_service(request).start()
    return {"status": "started"}


@router.post("/stop")
async def stop(request: Request):
    await get_service(request).stop()
    return {"status": "stopped"}


@router.put("/config")
async def update_config(body: LiveAuditConfigUpdate, request: Request):
    service = get_service(request)
    service.update_config(body.model_dump(exclude_none=True))
    return service.get_config()


@router.get("/config")
async def get_config(request: Request):
    return get_service(request).get_config()


@router.post("/clear-stats")
async def clear_stats(request: Request):
    get_service(request).clear_stats()
    return {"status": "cleared"}


@router.post("/clear-log")
async def clear_log(request: Request):
    get_service(request).clear_log()
    return {"status": "cleared"}
