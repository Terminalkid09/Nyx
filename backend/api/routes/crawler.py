import uuid
import asyncio
from datetime import datetime, timezone
from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel
from typing import Optional

from modules.crawler import checkpoints
from modules.crawler.service import CrawlerService
from api.deps import ensure_authorized
from core.authorization import authorize
from core.events.bus import EventBus

event_bus = EventBus()

router = APIRouter(prefix="/api/crawler", tags=["crawler"])

_crawl_jobs: dict[str, dict] = {}


class LoginMacroStep(BaseModel):
    url: str
    method: str = "GET"
    body: Optional[str] = None
    headers: dict[str, str] = {}


class CrawlStartRequest(BaseModel):
    start_url: str
    max_depth: int = 3
    max_pages: int = 50
    scope_include: list[str] = []
    scope_exclude: list[str] = []
    form_fill_config: dict[str, str] = {}
    login_macro: list[LoginMacroStep] = []
    headers: dict[str, str] = {}
    respect_robots_txt: bool = True
    # Required: the crawler issues requests on its own and must stay inside the
    # session that authorized the target.
    session_id: str


class CrawlJobResponse(BaseModel):
    id: str
    start_url: str
    status: str
    progress: int
    max_pages: int
    discovered_urls: list[str]
    discovered_forms: list[dict]
    created_at: str


class CrawlStatusResponse(BaseModel):
    job_id: str
    status: str
    discovered_urls: list[str] = []
    forms_found: list[dict] = []
    endpoints: list[dict] = []
    pages_visited: int = 0
    can_resume: bool = False
    message: str = ""


class SiteMapScanRequest(BaseModel):
    urls: list[str]
    checks: list[str] | None = None
    depth: str | None = None


class CrawlFormResponse(BaseModel):
    job_id: str
    forms: list[dict] = []


def _checkpoint_payload(job_id: str, body: CrawlStartRequest, state: dict, status: str) -> dict:
    return {
        "job_id": job_id,
        "session_id": body.session_id,
        "start_url": body.start_url,
        "config": body.model_dump(),
        "state": state,
        "status": status,
        "updated_at": datetime.now(timezone.utc).isoformat(),
    }


def _run_crawl_in_background(
    job_id: str,
    body: CrawlStartRequest,
    proxy_port: int = 8080,
    resume_state: Optional[dict] = None,
):
    async def crawl_task():
        try:
            # The proxy port is not always 8080: the engine moves when the
            # default is busy. A crawler pointed at the wrong port hangs on
            # every navigation until its timeout.
            crawler = CrawlerService(event_bus, proxy_port=proxy_port)
            _crawl_jobs[job_id]["crawler_service"] = crawler

            # Subscribe to real-time progress updates. Every fifth page is
            # checkpointed so a backend restart can resume instead of starting
            # the whole crawl again.
            async def on_progress(evt: dict):
                if evt.get("job_id") != job_id:
                    return
                _crawl_jobs[job_id]["progress"] = evt.get("pages_visited", 0)
                _crawl_jobs[job_id]["discovered_urls"] = evt.get("discovered_urls", [])
                _crawl_jobs[job_id]["discovered_forms"] = evt.get("forms_found", [])
                _crawl_jobs[job_id]["endpoints"] = evt.get("endpoints", [])
                state = {
                    "visited": evt.get("visited", []),
                    "queue": evt.get("queue", []),
                    "discovered_urls": evt.get("discovered_urls", []),
                    "forms_found": evt.get("forms_found", []),
                    "endpoints": evt.get("endpoints", []),
                    "pages_visited": evt.get("pages_visited", 0),
                }
                if state["pages_visited"] and state["pages_visited"] % 5 == 0:
                    checkpoints.save(job_id, _checkpoint_payload(job_id, body, state, "running"))
            event_bus.subscribe("crawl.progress", on_progress)

            result = await crawler.crawl(
                start_url=body.start_url,
                max_depth=body.max_depth,
                max_pages=body.max_pages,
                scope_include=body.scope_include,
                scope_exclude=body.scope_exclude,
                form_fill_config=body.form_fill_config,
                login_macro=[s.model_dump() for s in body.login_macro],
                headers=body.headers,
                respect_robots_txt=body.respect_robots_txt,
                job_id=job_id,
                session_id=body.session_id,
                resume_state=resume_state,
            )
            _crawl_jobs[job_id] = {
                "id": job_id,
                "start_url": body.start_url,
                "status": result["status"],
                "progress": result["pages_visited"],
                "max_pages": body.max_pages,
                "discovered_urls": result["discovered_urls"],
                "discovered_forms": result["forms_found"],
                "endpoints": result.get("endpoints", []),
                "created_at": _crawl_jobs[job_id].get("created_at", datetime.now(timezone.utc).isoformat()),
            }
            checkpoints.save(job_id, _checkpoint_payload(job_id, body, {
                "visited": result.get("visited", []),
                "queue": result.get("queue", []),
                "discovered_urls": result["discovered_urls"],
                "forms_found": result["forms_found"],
                "endpoints": result.get("endpoints", []),
                "pages_visited": result["pages_visited"],
            }, result["status"]))
        except Exception as e:
            _crawl_jobs[job_id] = {
                "id": job_id,
                "start_url": body.start_url,
                "status": "failed",
                "progress": _crawl_jobs[job_id].get("progress", 0),
                "max_pages": body.max_pages,
                "discovered_urls": _crawl_jobs[job_id].get("discovered_urls", []),
                "discovered_forms": _crawl_jobs[job_id].get("discovered_forms", []),
                "endpoints": _crawl_jobs[job_id].get("endpoints", []),
                "created_at": _crawl_jobs[job_id].get("created_at", datetime.now(timezone.utc).isoformat()),
                "error": str(e),
            }

    asyncio.create_task(crawl_task())


@router.post("/start")
async def start_crawl(body: CrawlStartRequest, request: Request):
    decision = await authorize(
        body.session_id, body.start_url, require_session=True
    )
    ensure_authorized(*decision)
    engine = getattr(request.app.state, "proxy_engine", None)
    proxy_port = int(getattr(engine, "port", 8080) or 8080)
    job_id = str(uuid.uuid4())
    now = datetime.now(timezone.utc).isoformat()
    _crawl_jobs[job_id] = {
        "id": job_id,
        "start_url": body.start_url,
        "status": "running",
        "progress": 0,
        "max_pages": body.max_pages,
        "discovered_urls": [],
        "discovered_forms": [],
        "endpoints": [],
        "created_at": now,
    }
    checkpoints.save(job_id, _checkpoint_payload(job_id, body, {
        "visited": [], "queue": [[body.start_url, 0]], "discovered_urls": [],
        "forms_found": [], "endpoints": [], "pages_visited": 0,
    }, "running"))

    _run_crawl_in_background(job_id, body, proxy_port=proxy_port)

    return CrawlJobResponse(
        id=job_id,
        start_url=body.start_url,
        status="running",
        progress=0,
        max_pages=body.max_pages,
        discovered_urls=[],
        discovered_forms=[],
        created_at=now,
    )


@router.get("/status/{job_id}")
async def crawl_status(job_id: str):
    job = _crawl_jobs.get(job_id)
    if not job:
        raise HTTPException(404, detail="Job not found")
    discovered_urls = job.get("discovered_urls", [])
    forms_found = job.get("discovered_forms", [])
    pages_visited = job.get("progress", 0)
    return CrawlStatusResponse(
        job_id=job_id,
        status=job.get("status", "unknown"),
        discovered_urls=discovered_urls,
        forms_found=forms_found,
        endpoints=job.get("endpoints", []),
        pages_visited=pages_visited,
        can_resume=job.get("status") in ("stopped", "failed"),
        message=f"Discovered {len(discovered_urls)} URLs, {len(forms_found)} forms, {pages_visited} pages crawled",
    )


@router.post("/stop/{job_id}")
async def stop_crawl(job_id: str):
    job = _crawl_jobs.get(job_id)
    if not job:
        raise HTTPException(404, detail="Job not found")
    if job.get("status") not in ("running", "pending"):
        raise HTTPException(400, detail=f"Job is {job.get('status')}, not running")

    job["crawler_service"].stop(job_id)
    job["status"] = "stopped"
    return {"job_id": job_id, "status": "stopped"}


@router.get("/jobs")
async def list_crawl_jobs():
    result = []
    for jid in _crawl_jobs:
        job = {k: v for k, v in _crawl_jobs[jid].items() if not isinstance(v, CrawlerService)}
        result.append(job)
    return result


@router.get("/checkpoints")
async def list_checkpoints():
    """Crawls that can be resumed after a restart, newest first."""
    items = []
    for item in checkpoints.list_all():
        state = item.get("state") or {}
        items.append({
            "job_id": item.get("job_id"),
            "start_url": item.get("start_url"),
            "status": item.get("status"),
            "pages_visited": state.get("pages_visited", 0),
            "updated_at": item.get("updated_at"),
            "can_resume": item.get("status") in ("running", "stopped", "failed"),
        })
    return items


@router.post("/resume/{job_id}")
async def resume_crawl(job_id: str, request: Request):
    """Resume a stopped/failed crawl from its last checkpoint."""
    data = checkpoints.load(job_id)
    if not data or not data.get("config"):
        raise HTTPException(404, detail="Crawl checkpoint not found")
    body = CrawlStartRequest(**data["config"])
    decision = await authorize(body.session_id, body.start_url, require_session=True)
    ensure_authorized(*decision)
    state = data.get("state") or {}
    engine = getattr(request.app.state, "proxy_engine", None)
    proxy_port = int(getattr(engine, "port", 8080) or 8080)
    now = datetime.now(timezone.utc).isoformat()
    _crawl_jobs[job_id] = {
        "id": job_id,
        "start_url": body.start_url,
        "status": "running",
        "progress": state.get("pages_visited", 0),
        "max_pages": body.max_pages,
        "discovered_urls": state.get("discovered_urls", []),
        "discovered_forms": state.get("forms_found", []),
        "endpoints": state.get("endpoints", []),
        "created_at": data.get("created_at") or now,
    }
    _run_crawl_in_background(job_id, body, proxy_port=proxy_port, resume_state=state)
    return {"job_id": job_id, "status": "running", "resumed_from": state.get("pages_visited", 0)}


@router.get("/site-map/{job_id}")
async def crawl_site_map(job_id: str):
    job = _crawl_jobs.get(job_id)
    if not job:
        data = checkpoints.load(job_id)
        if not data:
            raise HTTPException(404, detail="Job not found")
        job = {**data, **(data.get("state") or {})}
    endpoints = job.get("endpoints", [])
    pages: dict[str, list[dict]] = {}
    for endpoint in endpoints:
        pages.setdefault(endpoint.get("page_url") or job.get("start_url") or "", []).append(endpoint)
    return {
        "job_id": job_id,
        "start_url": job.get("start_url"),
        "total": len(endpoints),
        "endpoints": endpoints,
        "pages": pages,
    }


@router.post("/site-map/{job_id}/scan")
async def scan_site_map(job_id: str, body: SiteMapScanRequest, request: Request):
    """Queue active scans for selected Site Map endpoints."""
    job = _crawl_jobs.get(job_id)
    checkpoint = checkpoints.load(job_id)
    if not job and not checkpoint:
        raise HTTPException(404, detail="Job not found")
    data = checkpoint or {}
    config = data.get("config") or {}
    session_id = config.get("session_id")
    if not session_id:
        raise HTTPException(400, detail="Crawl has no session to scan")
    if not body.urls:
        raise HTTPException(400, detail="Select at least one URL")
    queue = getattr(request.app.state, "scan_queue", None)
    if queue is None:
        raise HTTPException(503, detail="Active scan queue not available")
    jobs = []
    for url in body.urls:
        job_payload = await queue.enqueue(
            session_id=uuid.UUID(str(session_id)),
            base_request={
                "method": "GET",
                "url": url,
                "headers": config.get("headers") or {},
            },
            target_params=[],
            checks=body.checks,
            depth=body.depth,
            request_id=None,
        )
        jobs.append(job_payload["id"])
    return {"queued": len(jobs), "job_ids": [str(item) for item in jobs]}


@router.get("/forms/{job_id}")
async def get_crawl_forms(job_id: str):
    job = _crawl_jobs.get(job_id)
    if not job:
        raise HTTPException(404, detail="Job not found")
    return CrawlFormResponse(
        job_id=job_id,
        forms=job.get("discovered_forms", []),
    )
