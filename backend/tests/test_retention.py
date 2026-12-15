"""BUG-01: retention must order by timestamp, not by uuid4."""
import uuid
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import delete, select

from core.storage.database import AsyncSessionLocal
from core.storage.models import FuzzJob, Request, Session
from core.storage.traffic import TrafficStorageService


@pytest.mark.asyncio
async def test_retention_keeps_newest_by_timestamp():
    sid = uuid.uuid4()
    now = datetime.now(timezone.utc)
    async with AsyncSessionLocal() as db:
        # The retention cap is global (MAX_STORED_REQUESTS counts the whole
        # table, not one session), so the test must own the table: rows left
        # behind by other tests would be the newest ones and move the cutoff.
        await db.execute(delete(Request))
        db.add(Session(id=sid, name=f"retention-{sid}"))
        await db.flush()
        for i in range(10):
            db.add(Request(
                id=uuid.uuid4(),
                session_id=sid,
                timestamp=now - timedelta(minutes=10 - i),
                method="GET",
                url=f"http://example.com/{i}",
                host="example.com",
                path=f"/{i}",
                request_headers={},
            ))
        await db.commit()

    try:
        await TrafficStorageService._purge_old_requests(max_req=5, max_hours=0)

        async with AsyncSessionLocal() as db:
            rows = (
                await db.execute(
                    select(Request.path)
                    .where(Request.session_id == sid)
                    .order_by(Request.timestamp)
                )
            ).scalars().all()
        assert rows == ["/5", "/6", "/7", "/8", "/9"]
    finally:
        async with AsyncSessionLocal() as db:
            await db.execute(delete(Request).where(Request.session_id == sid))
            await db.execute(delete(Session).where(Session.id == sid))
            await db.commit()


@pytest.mark.asyncio
async def test_retention_noop_below_cap():
    sid = uuid.uuid4()
    now = datetime.now(timezone.utc)
    async with AsyncSessionLocal() as db:
        # Same reason as above: an unrelated backlog would exceed the cap and
        # make the purge delete this session's rows.
        await db.execute(delete(Request))
        db.add(Session(id=sid, name=f"retention-noop-{sid}"))
        await db.flush()
        for i in range(3):
            db.add(Request(
                id=uuid.uuid4(), session_id=sid,
                timestamp=now - timedelta(minutes=i),
                method="GET", url=f"http://example.com/{i}",
                host="example.com", path=f"/{i}", request_headers={},
            ))
        await db.commit()

    try:
        await TrafficStorageService._purge_old_requests(max_req=10, max_hours=0)
        async with AsyncSessionLocal() as db:
            count = len((
                await db.execute(select(Request.id).where(Request.session_id == sid))
            ).scalars().all())
        assert count == 3
    finally:
        async with AsyncSessionLocal() as db:
            await db.execute(delete(Request).where(Request.session_id == sid))
            await db.execute(delete(Session).where(Session.id == sid))
            await db.commit()


@pytest.mark.asyncio
async def test_retention_cap_clears_fuzz_job_pointer():
    """Issue #5: the cap must not abort on fuzz_jobs.base_request_id."""
    sid = uuid.uuid4()
    now = datetime.now(timezone.utc)
    async with AsyncSessionLocal() as db:
        await db.execute(delete(Request))
        db.add(Session(id=sid, name=f"retention-fuzz-{sid}"))
        await db.flush()
        old = Request(
            id=uuid.uuid4(), session_id=sid,
            timestamp=now - timedelta(minutes=20),
            method="GET", url="http://example.com/old",
            host="example.com", path="/old", request_headers={},
        )
        db.add(old)
        await db.flush()
        job = FuzzJob(
            session_id=sid, base_request_id=old.id,
            request_template="GET /old HTTP/1.1", wordlist_name="params.txt",
        )
        db.add(job)
        await db.flush()
        for i in range(6):
            db.add(Request(
                id=uuid.uuid4(), session_id=sid,
                timestamp=now - timedelta(minutes=6 - i),
                method="GET", url=f"http://example.com/{i}",
                host="example.com", path=f"/{i}", request_headers={},
            ))
        await db.commit()
        old_id, job_id = old.id, job.id

    try:
        await TrafficStorageService._purge_old_requests(max_req=5, max_hours=0)
        async with AsyncSessionLocal() as db:
            assert await db.get(Request, old_id) is None
            job = await db.get(FuzzJob, job_id)
            assert job is not None
            assert job.base_request_id is None
            assert job.request_template == "GET /old HTTP/1.1"
    finally:
        async with AsyncSessionLocal() as db:
            await db.execute(delete(FuzzJob).where(FuzzJob.session_id == sid))
            await db.execute(delete(Request).where(Request.session_id == sid))
            await db.execute(delete(Session).where(Session.id == sid))
            await db.commit()


@pytest.mark.asyncio
async def test_ttl_purge_clears_fuzz_job_pointer():
    """Issue #5: the TTL path must clear the pointer too."""
    sid = uuid.uuid4()
    now = datetime.now(timezone.utc)
    async with AsyncSessionLocal() as db:
        db.add(Session(id=sid, name=f"retention-ttl-{sid}"))
        await db.flush()
        old = Request(
            id=uuid.uuid4(), session_id=sid,
            timestamp=now - timedelta(days=30),
            method="GET", url="http://example.com/old",
            host="example.com", path="/old", request_headers={},
        )
        fresh = Request(
            id=uuid.uuid4(), session_id=sid,
            timestamp=now - timedelta(minutes=1),
            method="GET", url="http://example.com/new",
            host="example.com", path="/new", request_headers={},
        )
        db.add_all([old, fresh])
        await db.flush()
        job = FuzzJob(
            session_id=sid, base_request_id=old.id,
            request_template="GET /old HTTP/1.1", wordlist_name="params.txt",
        )
        db.add(job)
        await db.commit()
        old_id, fresh_id, job_id = old.id, fresh.id, job.id

    try:
        await TrafficStorageService._purge_old_requests(max_req=0, max_hours=1)
        async with AsyncSessionLocal() as db:
            assert await db.get(Request, old_id) is None
            assert await db.get(Request, fresh_id) is not None
            job = await db.get(FuzzJob, job_id)
            assert job is not None
            assert job.base_request_id is None
            assert job.request_template == "GET /old HTTP/1.1"
    finally:
        async with AsyncSessionLocal() as db:
            await db.execute(delete(FuzzJob).where(FuzzJob.session_id == sid))
            await db.execute(delete(Request).where(Request.session_id == sid))
            await db.execute(delete(Session).where(Session.id == sid))
            await db.commit()
