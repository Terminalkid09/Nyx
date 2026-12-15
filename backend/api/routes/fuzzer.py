import asyncio
import uuid
from pathlib import Path
from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from api.deps import get_db
from core.storage.models import FuzzJob, FuzzResult
from core.events.bus import EventBus
from modules.fuzzer.service import FuzzerService
from pydantic import BaseModel

router = APIRouter(prefix="/api/fuzzer", tags=["fuzzer"])


class PositionConfig(BaseModel):
    name: str
    wordlist_path: str
    processors: list[str] = []


class GrepMatchConfig(BaseModel):
    name: str
    pattern: str
    is_regex: bool = False


class ExtractorConfig(BaseModel):
    name: str
    pattern: str
    is_regex: bool = False
    group: int = 0


class FuzzOptions(BaseModel):
    follow_redirects: bool = False
    verify_tls: bool = False
    http_version: str = "auto"
    timeout: float = 15.0
    proxy: str | None = None
    stealth: bool = True
    use_cookies: bool = True
    concurrency: int = 20
    jitter_ms: int = 0
    stop_on_match: bool = False


class FuzzCreateRequest(BaseModel):
    session_id: uuid.UUID
    base_request_id: uuid.UUID
    request_template: str
    attack_type: str = "sniper"
    positions: list[PositionConfig] = []
    grep_matches: list[GrepMatchConfig] = []
    extractors: list[ExtractorConfig] = []
    rate_limit_rps: int = 10
    options: FuzzOptions = FuzzOptions()


class PreviewRequest(BaseModel):
    request_template: str
    attack_type: str = "sniper"
    positions: list[PositionConfig] = []


class JobResponse(BaseModel):
    id: uuid.UUID
    session_id: uuid.UUID
    # None once retention purged the request the job was based on.
    base_request_id: uuid.UUID | None
    status: str
    total_requests: int
    completed_requests: int
    attack_type: str
    wordlist_name: str
    rate_limit_rps: int
    positions: list[dict] = []
    grep_matches: list[dict] = []
    extractors: list[dict] = []
    options: dict | None = None
    request_template: str = ""
    results: list[dict] = []

    model_config = {"from_attributes": True}


_fuzzer_service_instance: FuzzerService | None = None


def get_fuzzer_service(request: Request) -> FuzzerService:
    global _fuzzer_service_instance
    existing = getattr(request.app.state, "fuzzer_service", None)
    if existing is not None:
        return existing
    if _fuzzer_service_instance is None:
        event_bus = getattr(request.app.state, 'event_bus', None)
        if not event_bus:
            raise HTTPException(503, detail="Backend not fully initialized")
        # __file__ = backend/api/routes/fuzzer.py → parent.parent.parent = backend/
        backend_dir = Path(__file__).parent.parent.parent
        wordlists_dir = backend_dir / "wordlists"
        _fuzzer_service_instance = FuzzerService(event_bus=event_bus, wordlists_dir=wordlists_dir)
    return _fuzzer_service_instance


@router.get("/jobs", response_model=list[JobResponse])
async def list_jobs(session_id: uuid.UUID | None = None, db: AsyncSession = Depends(get_db)):
    query = select(FuzzJob)
    if session_id:
        query = query.where(FuzzJob.session_id == session_id)
    query = query.order_by(FuzzJob.created_at.desc())
    result = await db.execute(query)
    return [JobResponse.model_validate(j) for j in result.scalars().all()]


@router.post("/jobs", response_model=JobResponse, status_code=201)
async def create_job(body: FuzzCreateRequest, request: Request, db: AsyncSession = Depends(get_db)):
    service = get_fuzzer_service(request)

    positions_data = [p.model_dump() for p in body.positions]
    grep_data = [g.model_dump() for g in body.grep_matches]
    ext_data = [e.model_dump() for e in body.extractors]

    wordlists: dict[str, list[str]] = {}
    for pos in body.positions:
        wl = service.expand_wordlist(pos.wordlist_path)
        if not wl:
            raise HTTPException(400, detail=f"Wordlist '{pos.wordlist_path}' not found or empty for position '{pos.name}'")
        wordlists[pos.name] = wl

    payload_mappings = service.generate_payloads(positions_data, wordlists, body.attack_type)
    total = len(payload_mappings)

    wordlist_name = body.positions[0].wordlist_path if body.positions else ""
    options_data = body.options.model_dump()

    job = FuzzJob(
        session_id=body.session_id,
        base_request_id=body.base_request_id,
        request_template=body.request_template,
        attack_type=body.attack_type,
        wordlist_name=wordlist_name,
        positions=positions_data,
        grep_matches=grep_data,
        extractors=ext_data,
        options=options_data,
        status="pending",
        total_requests=total,
        rate_limit_rps=body.rate_limit_rps,
    )
    db.add(job)
    await db.commit()
    await db.refresh(job)

    asyncio.create_task(service.run_job(
        job_id=job.id,
        template=body.request_template,
        positions=positions_data,
        wordlists=wordlists,
        attack_type=body.attack_type,
        processors=[],
        grep_matches=grep_data,
        extractors=ext_data,
        rate_limit_rps=body.rate_limit_rps,
        options=options_data,
    ))

    return JobResponse.model_validate(job)


@router.get("/jobs/{job_id}", response_model=JobResponse)
async def get_job(job_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(FuzzJob).where(FuzzJob.id == job_id))
    job = result.scalar_one_or_none()
    if not job:
        raise HTTPException(404, detail="Job not found")
    return JobResponse.model_validate(job)


def _result_dict(row: FuzzResult) -> dict:
    """Serialise a ``fuzz_results`` row in the shape the UI already uses."""
    return {
        "id": str(row.id),
        "seq": row.seq,
        "payload": row.payload or {},
        "status": row.status,
        "size": row.size,
        "time_ms": row.time_ms,
        "error": row.error,
        "waf_detected": row.waf_detected,
        "grep_results": row.grep_results or {},
        "extracted": row.extracted or {},
        "request": row.request,
        "response": row.response,
        "truncated": row.truncated,
    }


@router.get("/jobs/{job_id}/results")
async def get_job_results(
    job_id: uuid.UUID,
    status_filter: int | None = None,
    limit: int = Query(2000, ge=1, le=10000),
    offset: int = Query(0, ge=0),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(select(FuzzJob).where(FuzzJob.id == job_id))
    job = result.scalar_one_or_none()
    if not job:
        raise HTTPException(404, detail="Job not found")

    query = select(FuzzResult).where(FuzzResult.job_id == job_id).order_by(FuzzResult.seq)
    if status_filter is not None:
        query = query.where(FuzzResult.status == status_filter)
    rows = (await db.execute(query.offset(offset).limit(limit))).scalars().all()
    if rows:
        return [_result_dict(r) for r in rows]

    # Jobs created before BUG-04 fase B kept every result in the job's JSON
    # column; keep serving them from there so old runs stay readable.
    legacy = job.results or []
    if status_filter is not None:
        legacy = [r for r in legacy if r.get("status") == status_filter]
    return legacy[offset:offset + limit]


@router.post("/jobs/{job_id}/cancel")
async def cancel_job(job_id: uuid.UUID, request: Request, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(FuzzJob).where(FuzzJob.id == job_id))
    job = result.scalar_one_or_none()
    if not job:
        raise HTTPException(404, detail="Job not found")
    service = get_fuzzer_service(request)
    service.cancel_job(job_id)
    if job.status == "running" or job.status == "pending":
        job.status = "cancelled"
        await db.commit()
    return {"detail": "Job cancelled"}


@router.post("/jobs/{job_id}/pause")
async def pause_job(job_id: uuid.UUID, request: Request, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(FuzzJob).where(FuzzJob.id == job_id))
    job = result.scalar_one_or_none()
    if not job:
        raise HTTPException(404, detail="Job not found")
    service = get_fuzzer_service(request)
    if not service.pause_job(job_id):
        raise HTTPException(409, detail="Job is not running")
    job.status = "paused"
    await db.commit()
    return {"detail": "Job paused", "status": "paused"}


@router.post("/jobs/{job_id}/resume")
async def resume_job(job_id: uuid.UUID, request: Request, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(FuzzJob).where(FuzzJob.id == job_id))
    job = result.scalar_one_or_none()
    if not job:
        raise HTTPException(404, detail="Job not found")
    service = get_fuzzer_service(request)
    if service.resume_job(job_id):
        job.status = "running"
        await db.commit()
        return {"detail": "Job resumed", "status": "running"}

    # No in-memory pause event: the backend restarted or the job never had a
    # task in this process. Resume from the persisted cursor instead.
    try:
        await service.start_job_from_db(job_id)
    except ValueError as exc:
        raise HTTPException(409, detail=str(exc)) from exc
    await db.refresh(job)
    return {"detail": "Job resumed", "status": job.status}


@router.get("/wordlists")
async def list_wordlists(request: Request):
    service = get_fuzzer_service(request)
    return service.list_wordlists()


@router.post("/preview")
async def preview_job(body: PreviewRequest, request: Request):
    service = get_fuzzer_service(request)
    positions_data = [p.model_dump() for p in body.positions]
    wordlists: dict[str, list[str]] = {}
    for pos in body.positions:
        wl = service.expand_wordlist(pos.wordlist_path)
        if not wl:
            raise HTTPException(400, detail=f"Wordlist '{pos.wordlist_path}' not found for position '{pos.name}'")
        wordlists[pos.name] = wl
    payloads = service.generate_payloads(positions_data, wordlists, body.attack_type)
    return {"total_requests": len(payloads)}


@router.get("/attack-types")
async def list_attack_types():
    return ["sniper", "batteringram", "pitchfork", "clusterbomb"]


@router.get("/processors")
async def list_processors():
    return [
        "add_prefix:",
        "add_suffix:",
        "url_encode",
        "double_url_encode",
        "base64_encode",
        "hex_encode",
        "hex_decode",
        "unicode_encode",
        "reverse",
        "md5_hash",
        "sha1_hash",
        "sha256_hash",
        "to_upper",
        "to_lower",
    ]
