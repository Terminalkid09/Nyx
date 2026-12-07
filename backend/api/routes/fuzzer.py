import asyncio
import re
import uuid
from pathlib import Path
from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import func, select
from api.deps import get_db
from core.storage.models import FuzzJob, FuzzResult
from core.events.bus import EventBus
from modules.fuzzer.service import FuzzerService, MAX_PAYLOADS_PER_JOB
from pydantic import BaseModel, Field, model_validator

router = APIRouter(prefix="/api/fuzzer", tags=["fuzzer"])


class PositionConfig(BaseModel):
    name: str
    wordlist_path: str
    processors: list[str] = []


class GrepMatchConfig(BaseModel):
    name: str
    pattern: str
    is_regex: bool = False

    @model_validator(mode="after")
    def _validate_regex(self):
        """Reject an invalid regex at creation instead of on every response.

        These patterns run against target-controlled bodies; a bad one used
        to abort the whole result loop and turn every request into an error.
        """
        if self.is_regex:
            try:
                re.compile(self.pattern)
            except re.error as exc:
                raise ValueError(f"Invalid grep regex: {exc}") from exc
        return self


class ExtractorConfig(BaseModel):
    name: str
    pattern: str
    is_regex: bool = False
    # Group 0 is the full match. Negative values reached m.group(-1) and
    # raised IndexError; groups beyond the pattern silently returned the
    # whole match (BUG-12).
    group: int = Field(default=0, ge=0)

    @model_validator(mode="after")
    def _validate_group(self):
        if not self.is_regex:
            return self
        try:
            compiled = re.compile(self.pattern)
        except re.error as exc:
            raise ValueError(f"Invalid extractor regex: {exc}") from exc
        if self.group > compiled.groups:
            raise ValueError(
                f"Group {self.group} does not exist in a pattern with "
                f"{compiled.groups} group(s)"
            )
        return self


class FuzzCreateRequest(BaseModel):
    session_id: uuid.UUID
    base_request_id: uuid.UUID
    request_template: str
    attack_type: str = "sniper"
    positions: list[PositionConfig] = Field(default_factory=list, max_length=20)
    grep_matches: list[GrepMatchConfig] = Field(default_factory=list, max_length=100)
    extractors: list[ExtractorConfig] = Field(default_factory=list, max_length=100)
    # A positive, bounded rate prevents a single job from opening unbounded
    # concurrent requests or stalling on a zero-rate token bucket.
    rate_limit_rps: int = Field(default=10, ge=1, le=100)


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
    request_template: str = ""
    result_count: int = 0

    model_config = {"from_attributes": True}


_fuzzer_service_instance: FuzzerService | None = None


def get_fuzzer_service(request: Request) -> FuzzerService:
    global _fuzzer_service_instance
    if _fuzzer_service_instance is None:
        event_bus = getattr(request.app.state, 'event_bus', None)
        if not event_bus:
            raise HTTPException(503, detail="Backend not fully initialized")
        # __file__ = backend/api/routes/fuzzer.py → parent.parent.parent = backend/
        backend_dir = Path(__file__).parent.parent.parent
        wordlists_dir = backend_dir / "wordlists"
        _fuzzer_service_instance = FuzzerService(event_bus=event_bus, wordlists_dir=wordlists_dir)
    return _fuzzer_service_instance


async def _result_count(db: AsyncSession, job: FuzzJob) -> int:
    count = await db.scalar(
        select(func.count(FuzzResult.id)).where(FuzzResult.job_id == job.id)
    )
    if count:
        return int(count)
    return len(job.results or [])


def _serialize_result(result: FuzzResult) -> dict:
    return {
        "payload": result.payload,
        "status": result.status,
        "size": result.size,
        "time_ms": result.time_ms,
        "error": result.error,
        "waf_detected": result.waf_detected,
        "grep_results": result.grep_results,
        "extracted": result.extracted,
        "request": result.request_preview,
        "response": result.response_preview,
        "body_truncated": result.body_truncated,
        "body_sha256": result.body_sha256,
    }


@router.get("/jobs", response_model=list[JobResponse])
async def list_jobs(session_id: uuid.UUID | None = None, db: AsyncSession = Depends(get_db)):
    query = select(FuzzJob)
    if session_id:
        query = query.where(FuzzJob.session_id == session_id)
    query = query.order_by(FuzzJob.created_at.desc())
    result = await db.execute(query)
    jobs = list(result.scalars().all())

    counts: dict[uuid.UUID, int] = {}
    if jobs:
        rows = await db.execute(
            select(FuzzResult.job_id, func.count(FuzzResult.id))
            .where(FuzzResult.job_id.in_([job.id for job in jobs]))
            .group_by(FuzzResult.job_id)
        )
        counts = {job_id: count for job_id, count in rows.all()}

    responses = []
    for job in jobs:
        response = JobResponse.model_validate(job)
        response.result_count = counts.get(job.id, 0) or len(job.results or [])
        responses.append(response)
    return responses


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
    if total > MAX_PAYLOADS_PER_JOB:
        raise HTTPException(
            400,
            detail=(
                f"Job would send {total} requests; the limit is "
                f"{MAX_PAYLOADS_PER_JOB}. Reduce wordlists or positions."
            ),
        )

    wordlist_name = body.positions[0].wordlist_path if body.positions else ""

    job = FuzzJob(
        session_id=body.session_id,
        base_request_id=body.base_request_id,
        request_template=body.request_template,
        attack_type=body.attack_type,
        wordlist_name=wordlist_name,
        positions=positions_data,
        grep_matches=grep_data,
        extractors=ext_data,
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
    ))

    return JobResponse.model_validate(job)


@router.get("/jobs/{job_id}", response_model=JobResponse)
async def get_job(job_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(FuzzJob).where(FuzzJob.id == job_id))
    job = result.scalar_one_or_none()
    if not job:
        raise HTTPException(404, detail="Job not found")
    response = JobResponse.model_validate(job)
    response.result_count = await _result_count(db, job)
    return response


@router.get("/jobs/{job_id}/results")
async def get_job_results(
    job_id: uuid.UUID,
    status_filter: int | None = None,
    limit: int = Query(100, ge=1, le=1000),
    offset: int = Query(0, ge=0),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(select(FuzzJob).where(FuzzJob.id == job_id))
    job = result.scalar_one_or_none()
    if not job:
        raise HTTPException(404, detail="Job not found")

    count = await db.scalar(
        select(func.count(FuzzResult.id)).where(FuzzResult.job_id == job_id)
    )
    if count:
        query = select(FuzzResult).where(FuzzResult.job_id == job_id)
        if status_filter is not None:
            query = query.where(FuzzResult.status == status_filter)
        query = (
            query.order_by(FuzzResult.created_at, FuzzResult.id)
            .offset(offset)
            .limit(limit)
        )
        rows = await db.execute(query)
        return [_serialize_result(row) for row in rows.scalars().all()]

    # Legacy jobs stored all results in the fuzz_jobs JSON column.
    results_list = job.results or []
    if status_filter is not None:
        results_list = [r for r in results_list if r.get("status") == status_filter]
    return results_list[offset:offset + limit]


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
