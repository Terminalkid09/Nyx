"""Issue #5: retention on a real PostgreSQL server.

These tests run when ``TEST_POSTGRES_URL`` points at a disposable PostgreSQL
database. CI starts a ``postgres:16`` service and sets this variable. The
schema is rebuilt for every test, so a leftover row cannot hide a foreign-key
failure.

The engine is real (asyncpg), not a mock or SQLite: PostgreSQL itself must
reject a direct delete of a referenced request until the janitor clears the
fuzz-job pointer. Then both retention limits must be enforced while the fuzz
job keeps its template and results.
"""
import os
import uuid
from datetime import datetime, timedelta, timezone

import pytest
import pytest_asyncio
from sqlalchemy import delete, func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

import core.storage.traffic as traffic
from core.storage.models import Base, FuzzJob, Request, Session
from core.storage.traffic import TrafficStorageService


def _postgres_url() -> str:
    url = os.environ.get("TEST_POSTGRES_URL", "").strip()
    if not url:
        pytest.skip("TEST_POSTGRES_URL is not set")
    if url.startswith("postgresql://"):
        url = "postgresql+asyncpg://" + url[len("postgresql://"):]
    elif url.startswith("postgres://"):
        url = "postgresql+asyncpg://" + url[len("postgres://"):]
    if not url.startswith("postgresql+asyncpg://"):
        raise AssertionError(
            "TEST_POSTGRES_URL must be a postgresql+asyncpg:// URL, got "
            f"{url.split(':', 1)[0]!r}"
        )
    return url


@pytest_asyncio.fixture
async def pg_db(monkeypatch):
    """Fresh PostgreSQL schema and a sessionmaker wired into the janitor."""
    engine = create_async_engine(_postgres_url(), poolclass=NullPool)
    try:
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.drop_all)
            await conn.run_sync(Base.metadata.create_all)
        maker = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
        monkeypatch.setattr(traffic, "AsyncSessionLocal", maker)
        yield maker
    finally:
        await engine.dispose()


async def _seed_old_and_fresh(maker):
    """Create one expired request referenced by a job and one fresh request."""
    sid = uuid.uuid4()
    now = datetime.now(timezone.utc)
    async with maker() as db:
        db.add(Session(id=sid, name=f"pg-retention-{sid}"))
        await db.flush()
        old = Request(
            id=uuid.uuid4(),
            session_id=sid,
            timestamp=now - timedelta(days=30),
            method="GET",
            url="http://example.test/old",
            host="example.test",
            path="/old",
            request_headers={},
        )
        fresh = Request(
            id=uuid.uuid4(),
            session_id=sid,
            timestamp=now - timedelta(minutes=1),
            method="GET",
            url="http://example.test/new",
            host="example.test",
            path="/new",
            request_headers={},
        )
        db.add_all([old, fresh])
        await db.flush()
        job = FuzzJob(
            session_id=sid,
            base_request_id=old.id,
            request_template="GET /old HTTP/1.1",
            wordlist_name="params.txt",
        )
        db.add(job)
        await db.commit()
        return sid, old.id, fresh.id, job.id


@pytest.mark.asyncio
async def test_postgres_fk_rejects_deleting_a_referenced_request(pg_db):
    """The real PostgreSQL FK is enforced until the pointer is cleared."""
    sid, old_id, _fresh_id, job_id = await _seed_old_and_fresh(pg_db)

    async with pg_db() as db:
        with pytest.raises(IntegrityError):
            await db.execute(delete(Request).where(Request.id == old_id))
            await db.commit()
        await db.rollback()

    async with pg_db() as db:
        assert await db.get(Request, old_id) is not None
        job = await db.get(FuzzJob, job_id)
        assert job is not None
        assert job.base_request_id == old_id


@pytest.mark.asyncio
async def test_postgres_ttl_purge_clears_pointer_and_keeps_the_job(pg_db):
    sid, old_id, fresh_id, job_id = await _seed_old_and_fresh(pg_db)

    await TrafficStorageService._purge_old_requests(max_req=0, max_hours=1)

    async with pg_db() as db:
        assert await db.get(Request, old_id) is None
        assert await db.get(Request, fresh_id) is not None
        job = await db.get(FuzzJob, job_id)
        assert job is not None
        assert job.base_request_id is None
        assert job.request_template == "GET /old HTTP/1.1"
        assert job.wordlist_name == "params.txt"


@pytest.mark.asyncio
async def test_postgres_cap_purge_batches_clear_only_removed_pointers(
    pg_db, monkeypatch
):
    """Row-cap purge works in batches and leaves fresh job pointers intact."""
    monkeypatch.setattr(traffic, "_PURGE_BATCH_SIZE", 2)
    sid = uuid.uuid4()
    now = datetime.now(timezone.utc)
    async with pg_db() as db:
        db.add(Session(id=sid, name=f"pg-retention-cap-{sid}"))
        await db.flush()
        requests = []
        for i in range(8):
            request = Request(
                id=uuid.uuid4(),
                session_id=sid,
                timestamp=now - timedelta(minutes=30) + timedelta(minutes=i),
                method="GET",
                url=f"http://example.test/{i:02d}",
                host="example.test",
                path=f"/{i:02d}",
                request_headers={},
            )
            requests.append(request)
            db.add(request)
        await db.flush()
        removed_job = FuzzJob(
            session_id=sid,
            base_request_id=requests[0].id,
            request_template="GET /00 HTTP/1.1",
            wordlist_name="old.txt",
        )
        kept_job = FuzzJob(
            session_id=sid,
            base_request_id=requests[7].id,
            request_template="GET /07 HTTP/1.1",
            wordlist_name="new.txt",
        )
        db.add_all([removed_job, kept_job])
        await db.commit()
        removed_job_id, kept_job_id = removed_job.id, kept_job.id
        kept_request_id = requests[7].id

    await TrafficStorageService._purge_old_requests(max_req=5, max_hours=0)

    async with pg_db() as db:
        assert (
            await db.execute(select(func.count(Request.id)))
        ).scalar() == 5
        remaining = (
            await db.execute(
                select(Request.path).order_by(Request.timestamp.asc())
            )
        ).scalars().all()
        assert remaining == ["/03", "/04", "/05", "/06", "/07"]

        removed_job = await db.get(FuzzJob, removed_job_id)
        assert removed_job is not None
        assert removed_job.base_request_id is None
        assert removed_job.request_template == "GET /00 HTTP/1.1"

        kept_job = await db.get(FuzzJob, kept_job_id)
        assert kept_job is not None
        assert kept_job.base_request_id == kept_request_id
        assert kept_job.request_template == "GET /07 HTTP/1.1"


@pytest.mark.asyncio
async def test_postgres_both_cap_and_ttl_are_enforced_in_one_call(pg_db):
    """A single janitor run must apply both the age limit and the row cap."""
    sid = uuid.uuid4()
    now = datetime.now(timezone.utc)
    async with pg_db() as db:
        db.add(Session(id=sid, name=f"pg-retention-both-{sid}"))
        await db.flush()
        old = Request(
            id=uuid.uuid4(),
            session_id=sid,
            timestamp=now - timedelta(days=2),
            method="GET",
            url="http://example.test/expired",
            host="example.test",
            path="/expired",
            request_headers={},
        )
        db.add(old)
        await db.flush()
        job = FuzzJob(
            session_id=sid,
            base_request_id=old.id,
            request_template="GET /expired HTTP/1.1",
            wordlist_name="params.txt",
        )
        db.add(job)
        for i in range(5):
            db.add(
                Request(
                    id=uuid.uuid4(),
                    session_id=sid,
                    timestamp=now - timedelta(minutes=10) + timedelta(minutes=i),
                    method="GET",
                    url=f"http://example.test/fresh-{i}",
                    host="example.test",
                    path=f"/fresh-{i}",
                    request_headers={},
                )
            )
        await db.commit()
        job_id = job.id

    await TrafficStorageService._purge_old_requests(max_req=2, max_hours=1)

    async with pg_db() as db:
        assert (
            await db.execute(select(func.count(Request.id)))
        ).scalar() == 2
        paths = (
            await db.execute(select(Request.path).order_by(Request.timestamp.asc()))
        ).scalars().all()
        assert paths == ["/fresh-3", "/fresh-4"]
        job = await db.get(FuzzJob, job_id)
        assert job is not None
        assert job.base_request_id is None
        assert job.request_template == "GET /expired HTTP/1.1"
