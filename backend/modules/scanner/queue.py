"""Sequential active-scan queue backed by ``scan_jobs``.

Active scans used to run in the HTTP request that started them: closing the
tool cancelled the work, two scans fought for the same concurrency budget, and
there was no progress to show. This queue owns one worker, persists every job
and its configuration, exposes progress, and resumes pending work after a
restart. Finding deduplication lives in ``finding_events.persist_results`` so
it also applies to scans that do not use the queue.
"""

from __future__ import annotations

import asyncio
import logging
import uuid
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from core.storage.database import AsyncSessionLocal
from core.storage.models import ScanJob
from modules.scanner.active.scanner import ActiveScanner

logger = logging.getLogger(__name__)

MAX_STORED_RESULTS = 200


def _payload(job: ScanJob) -> dict:
    config = job.config if isinstance(job.config, dict) else {}
    results = config.get("results") or []
    return {
        "id": job.id,
        "session_id": job.session_id,
        "scan_type": job.scan_type,
        "target_url": job.target_url,
        "status": job.status,
        "progress": job.progress,
        "total_tasks": job.total_tasks,
        "completed_tasks": job.completed_tasks,
        "results": results,
        "result_count": config.get("result_count", len(results)),
        "error": config.get("error"),
        "created_at": job.created_at.isoformat() if job.created_at else "",
        "started_at": job.started_at.isoformat() if job.started_at else None,
        "completed_at": job.completed_at.isoformat() if job.completed_at else None,
    }


class ScanQueue:
    def __init__(self, scanner: ActiveScanner):
        self.scanner = scanner
        self._task: asyncio.Task | None = None
        self._wake = asyncio.Event()
        self._cancel_events: dict[uuid.UUID, asyncio.Event] = {}

    async def start(self) -> None:
        if self._task is None or self._task.done():
            self._task = asyncio.create_task(self._loop(), name="nyx-scan-queue")
            logger.info("Active scan queue worker started")

    async def stop(self) -> None:
        for event in self._cancel_events.values():
            event.set()
        if self._task is not None:
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
            self._task = None

    async def recover(self) -> int:
        """Return interrupted jobs to the pending queue."""
        async with AsyncSessionLocal() as db:
            rows = (await db.execute(
                select(ScanJob).where(
                    ScanJob.scan_type == "active",
                    ScanJob.status == "running",
                )
            )).scalars().all()
            for job in rows:
                job.status = "pending"
                job.progress = 0
                job.completed_tasks = 0
                job.started_at = None
            if rows:
                await db.commit()
            return len(rows)

    async def enqueue(
        self,
        *,
        session_id: uuid.UUID,
        base_request: dict,
        target_params: list[str],
        checks: list[str] | None,
        depth: str | None,
        request_id: str | None,
    ) -> dict:
        config = {
            "base_request": base_request,
            "target_params": target_params,
            "checks": checks,
            "depth": depth,
            "request_id": request_id,
            "session_id": str(session_id),
        }
        job = ScanJob(
            session_id=session_id,
            scan_type="active",
            target_url=base_request.get("url"),
            config=config,
            status="pending",
            total_tasks=len(checks or []) or 1,
        )
        async with AsyncSessionLocal() as db:
            db.add(job)
            await db.commit()
            await db.refresh(job)
            payload = _payload(job)
        await self.start()
        self._wake.set()
        return payload

    async def cancel(self, job_id: uuid.UUID) -> bool:
        event = self._cancel_events.get(job_id)
        if event is not None:
            event.set()
        async with AsyncSessionLocal() as db:
            job = await db.get(ScanJob, job_id)
            if job is None:
                return False
            if job.status in ("pending", "running"):
                if event is None:
                    # The worker has not claimed it yet; no scanner task will
                    # observe the flag, so close it here.
                    job.status = "cancelled"
                    job.completed_at = datetime.now(timezone.utc)
                await db.commit()
            return True

    async def _claim_next(self) -> ScanJob | None:
        async with AsyncSessionLocal() as db:
            job = (await db.execute(
                select(ScanJob)
                .where(ScanJob.scan_type == "active", ScanJob.status == "pending")
                .order_by(ScanJob.created_at.asc())
                .limit(1)
            )).scalar_one_or_none()
            if job is None:
                return None
            job.status = "running"
            job.started_at = datetime.now(timezone.utc)
            job.progress = 0
            job.completed_tasks = 0
            await db.commit()
            await db.refresh(job)
            return job

    async def _loop(self) -> None:
        while True:
            job = await self._claim_next()
            if job is None:
                self._wake.clear()
                await self._wake.wait()
                continue
            await self._run(job.id)

    async def _update_progress(self, job_id: uuid.UUID, done: int, total: int) -> None:
        async with AsyncSessionLocal() as db:
            job = await db.get(ScanJob, job_id)
            if job is None:
                return
            if job.status == "cancelled":
                return
            job.total_tasks = max(1, total)
            job.completed_tasks = min(done, job.total_tasks)
            job.progress = int(job.completed_tasks * 100 / job.total_tasks)
            await db.commit()

    async def _run(self, job_id: uuid.UUID) -> None:
        async with AsyncSessionLocal() as db:
            job = await db.get(ScanJob, job_id)
            if job is None:
                return
            config = dict(job.config or {})
            session_id = job.session_id
            base_request = dict(config.get("base_request") or {})
            target_params = list(config.get("target_params") or [])
            checks = config.get("checks")
            depth = config.get("depth")
            request_id = config.get("request_id")

        event = asyncio.Event()
        self._cancel_events[job_id] = event
        try:
            results = await self.scanner.run_checks(
                base_request,
                target_params,
                event={
                    **base_request,
                    "session_id": str(session_id),
                    "request_id": request_id,
                },
                checks_filter=checks,
                depth=depth,
                progress_callback=lambda done, total: self._update_progress(
                    job_id, done, total
                ),
                cancel_event=event,
            )
            async with AsyncSessionLocal() as db:
                job = await db.get(ScanJob, job_id)
                if job is None:
                    return
                config = dict(job.config or {})
                config["results"] = results[:MAX_STORED_RESULTS]
                config["result_count"] = len(results)
                if len(results) > MAX_STORED_RESULTS:
                    config["results_truncated"] = True
                job.config = config
                if event.is_set() or job.status == "cancelled":
                    job.status = "cancelled"
                else:
                    job.status = "done"
                    job.progress = 100
                    job.completed_tasks = job.total_tasks
                job.completed_at = datetime.now(timezone.utc)
                await db.commit()
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            logger.exception("Active scan job %s failed", job_id)
            async with AsyncSessionLocal() as db:
                job = await db.get(ScanJob, job_id)
                if job is not None:
                    config = dict(job.config or {})
                    config["error"] = str(exc)[:1000]
                    job.config = config
                    job.status = "failed"
                    job.completed_at = datetime.now(timezone.utc)
                    await db.commit()
        finally:
            self._cancel_events.pop(job_id, None)

    async def list_jobs(
        self,
        *,
        session_id: uuid.UUID | None = None,
        status: str | None = None,
        limit: int = 50,
    ) -> list[dict]:
        async with AsyncSessionLocal() as db:
            query = select(ScanJob).where(ScanJob.scan_type == "active")
            if session_id is not None:
                query = query.where(ScanJob.session_id == session_id)
            if status:
                query = query.where(ScanJob.status == status)
            query = query.order_by(ScanJob.created_at.desc()).limit(limit)
            rows = (await db.execute(query)).scalars().all()
            return [_payload(row) for row in rows]

    async def get_job(self, job_id: uuid.UUID) -> dict | None:
        async with AsyncSessionLocal() as db:
            job = await db.get(ScanJob, job_id)
            if job is None or job.scan_type != "active":
                return None
            return _payload(job)

    async def active_job(self, session_id: uuid.UUID | None = None) -> dict | None:
        async with AsyncSessionLocal() as db:
            query = select(ScanJob).where(
                ScanJob.scan_type == "active",
                ScanJob.status.in_(("pending", "running")),
            )
            if session_id is not None:
                query = query.where(ScanJob.session_id == session_id)
            job = (await db.execute(
                query.order_by(ScanJob.created_at.asc()).limit(1)
            )).scalar_one_or_none()
            return _payload(job) if job else None
