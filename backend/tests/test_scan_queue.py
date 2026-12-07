import asyncio
import uuid

import pytest
from sqlalchemy import delete

from core.storage.database import AsyncSessionLocal
from core.storage.models import ScanJob, Session
from modules.scanner.queue import ScanQueue


class FakeScanner:
    def __init__(self):
        self.calls = 0

    async def run_checks(
        self,
        base_request,
        target_params,
        *,
        event=None,
        checks_filter=None,
        depth=None,
        progress_callback=None,
        cancel_event=None,
        **kwargs,
    ):
        self.calls += 1
        assert base_request["url"] == "https://target.test/search?q=1"
        assert target_params == ["q"]
        assert event["session_id"]
        if progress_callback:
            await progress_callback(1, 2)
            await progress_callback(2, 2)
        return [{
            "check": "active_xss",
            "severity": "high",
            "title": "Reflected XSS",
            "description": "q is reflected",
            "evidence": "<script>",
            "remediation": "encode",
            "cwe": "CWE-79",
            "param": "q",
        }]


async def _cleanup(session_id: uuid.UUID):
    async with AsyncSessionLocal() as db:
        await db.execute(delete(ScanJob).where(ScanJob.session_id == session_id))
        await db.execute(delete(Session).where(Session.id == session_id))
        await db.commit()


@pytest.mark.asyncio
async def test_queue_runs_to_completion_and_exposes_progress():
    sid = uuid.uuid4()
    async with AsyncSessionLocal() as db:
        db.add(Session(id=sid, name=f"scan-queue-{sid}"))
        await db.commit()

    scanner = FakeScanner()
    queue = ScanQueue(scanner)
    try:
        job = await queue.enqueue(
            session_id=sid,
            base_request={
                "method": "GET",
                "url": "https://target.test/search?q=1",
                "headers": {},
                "body": "",
            },
            target_params=["q"],
            checks=["active_xss"],
            depth="balanced",
            request_id=None,
        )
        job_id = job["id"]
        for _ in range(100):
            current = await queue.get_job(job_id)
            if current and current["status"] == "done":
                break
            await asyncio.sleep(0.05)

        current = await queue.get_job(job_id)
        assert current is not None
        assert current["status"] == "done"
        assert current["progress"] == 100
        assert current["total_tasks"] == 2
        assert current["completed_tasks"] == 2
        assert current["result_count"] == 1
        assert current["results"][0]["cwe"] == "CWE-79"
        assert scanner.calls == 1
    finally:
        await queue.stop()
        await _cleanup(sid)


@pytest.mark.asyncio
async def test_recover_returns_running_jobs_to_pending():
    sid = uuid.uuid4()
    async with AsyncSessionLocal() as db:
        db.add(Session(id=sid, name=f"scan-recover-{sid}"))
        await db.flush()
        job = ScanJob(
            session_id=sid,
            scan_type="active",
            target_url="https://target.test/",
            config={},
            status="running",
            progress=40,
            total_tasks=2,
            completed_tasks=1,
        )
        db.add(job)
        await db.commit()
        job_id = job.id

    queue = ScanQueue(FakeScanner())
    try:
        assert await queue.recover() == 1
        async with AsyncSessionLocal() as db:
            recovered = await db.get(ScanJob, job_id)
            assert recovered.status == "pending"
            assert recovered.progress == 0
            assert recovered.completed_tasks == 0
    finally:
        await _cleanup(sid)
