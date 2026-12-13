"""BUG-01 regression: retention must delete the oldest requests, not random ones.

The janitor ordered ``requests`` by ``Request.id`` — a UUIDv4 — so the "oldest"
selection was arbitrary and could delete the newest captures while keeping old
ones. These tests pin the time-ordered behaviour, the exact row count, foreign
key handling for fuzz jobs, and the FK pragma on every SQLite connection.
"""
import os
import uuid
from datetime import datetime, timedelta, timezone

import pytest
import pytest_asyncio
from sqlalchemy import event, func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

import core.storage.traffic as traffic
from core.storage.database import _enable_sqlite_foreign_keys
from core.storage.models import (
    Base,
    Finding,
    FuzzJob,
    Request,
    Session,
    SeverityEnum,
    WebSocketMessage,
)
from core.storage.traffic import TrafficStorageService


@pytest_asyncio.fixture
async def db(tmp_path, monkeypatch):
    engine = create_async_engine(
        f"sqlite+aiosqlite:///{(tmp_path / 'retention.db').as_posix()}",
        connect_args={"check_same_thread": False},
    )
    event.listen(engine.sync_engine, "connect", _enable_sqlite_foreign_keys)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    session_maker = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    monkeypatch.setattr(traffic, "AsyncSessionLocal", session_maker)
    try:
        yield session_maker
    finally:
        await engine.dispose()


async def _seed_requests(db, count=10, step_minutes=1):
    """Insert requests with shuffled UUIDs and strictly increasing timestamps."""
    session_id = uuid.uuid4()
    start = datetime.now(timezone.utc) - timedelta(minutes=count * max(step_minutes, 1))
    async with db() as session:
        session.add(Session(id=session_id, name="retention"))
        await session.flush()
        for i in range(count):
            session.add(
                Request(
                    id=uuid.uuid4(),
                    session_id=session_id,
                    timestamp=start + timedelta(minutes=i * step_minutes),
                    method="GET",
                    url=f"http://example.test/{i:02d}",
                    host="example.test",
                    path=f"/{i:02d}",
                )
            )
        await session.commit()
    return session_id


async def _remaining_urls(db):
    async with db() as session:
        rows = (
            await session.execute(select(Request).order_by(Request.timestamp))
        ).scalars().all()
    return [r.url.rsplit("/", 1)[-1] for r in rows]


@pytest.mark.asyncio
async def test_cap_keeps_the_newest_requests(db):
    await _seed_requests(db, count=10)
    await TrafficStorageService._purge_old_requests(5, 0)
    assert await _remaining_urls(db) == ["05", "06", "07", "08", "09"]


@pytest.mark.asyncio
async def test_cap_deletes_exactly_the_excess(db):
    await _seed_requests(db, count=10)
    await TrafficStorageService._purge_old_requests(7, 0)
    remaining = await _remaining_urls(db)
    assert len(remaining) == 7
    assert remaining == ["03", "04", "05", "06", "07", "08", "09"]


@pytest.mark.asyncio
async def test_identical_timestamps_keep_exact_count(db):
    await _seed_requests(db, count=10, step_minutes=0)
    await TrafficStorageService._purge_old_requests(4, 0)
    assert len(await _remaining_urls(db)) == 4


@pytest.mark.asyncio
async def test_purge_runs_in_batches(db, monkeypatch):
    monkeypatch.setattr(traffic, "_PURGE_BATCH_SIZE", 2)
    await _seed_requests(db, count=10)
    await TrafficStorageService._purge_old_requests(5, 0)
    assert await _remaining_urls(db) == ["05", "06", "07", "08", "09"]


@pytest.mark.asyncio
async def test_fuzz_job_survives_with_null_base_request(db):
    session_id = await _seed_requests(db, count=10)
    async with db() as session:
        target = (
            await session.execute(select(Request).order_by(Request.timestamp))
        ).scalars().first()
        job = FuzzJob(
            session_id=session_id,
            base_request_id=target.id,
            request_template="GET / HTTP/1.1",
            wordlist_name="params.txt",
        )
        session.add(job)
        await session.commit()
        job_id, target_id = job.id, target.id

    await TrafficStorageService._purge_old_requests(5, 0)

    async with db() as session:
        assert await session.get(Request, target_id) is None
        job = await session.get(FuzzJob, job_id)
        assert job is not None
        assert job.base_request_id is None
        assert job.request_template == "GET / HTTP/1.1"


@pytest.mark.asyncio
async def test_ttl_purge_keeps_the_fuzz_job_it_referenced(db):
    """The age limit must clear the pointer too, not only the row cap."""
    session_id = uuid.uuid4()
    now = datetime.now(timezone.utc)
    async with db() as session:
        session.add(Session(id=session_id, name="retention"))
        await session.flush()
        old = Request(
            id=uuid.uuid4(),
            session_id=session_id,
            timestamp=now - timedelta(days=30),
            method="GET",
            url="http://example.test/old",
            host="example.test",
            path="/old",
        )
        fresh = Request(
            id=uuid.uuid4(),
            session_id=session_id,
            timestamp=now - timedelta(minutes=1),
            method="GET",
            url="http://example.test/new",
            host="example.test",
            path="/new",
        )
        session.add_all([old, fresh])
        await session.flush()
        job = FuzzJob(
            session_id=session_id,
            base_request_id=old.id,
            request_template="GET /old HTTP/1.1",
            wordlist_name="params.txt",
        )
        session.add(job)
        await session.commit()
        old_id, fresh_id, job_id = old.id, fresh.id, job.id

    await TrafficStorageService._purge_old_requests(0, 1)

    async with db() as session:
        assert await session.get(Request, old_id) is None
        assert await session.get(Request, fresh_id) is not None
        job = await session.get(FuzzJob, job_id)
        assert job is not None
        assert job.base_request_id is None
        assert job.request_template == "GET /old HTTP/1.1"


@pytest.mark.asyncio
async def test_websocket_messages_cascade_with_their_request(db):
    session_id = await _seed_requests(db, count=10)
    async with db() as session:
        target = (
            await session.execute(select(Request).order_by(Request.timestamp))
        ).scalars().first()
        message = WebSocketMessage(
            session_id=session_id,
            request_id=target.id,
            direction="in",
            payload="hello",
        )
        session.add(message)
        await session.commit()
        message_id = message.id

    await TrafficStorageService._purge_old_requests(5, 0)

    async with db() as session:
        assert await session.get(WebSocketMessage, message_id) is None


@pytest.mark.asyncio
async def test_finding_keeps_row_and_loses_request_reference(db):
    session_id = await _seed_requests(db, count=10)
    async with db() as session:
        target = (
            await session.execute(select(Request).order_by(Request.timestamp))
        ).scalars().first()
        finding = Finding(
            session_id=session_id,
            request_id=target.id,
            module="test_module",
            severity=SeverityEnum.LOW,
            title="test finding",
            description="d",
        )
        session.add(finding)
        await session.commit()
        finding_id = finding.id

    await TrafficStorageService._purge_old_requests(5, 0)

    async with db() as session:
        finding = await session.get(Finding, finding_id)
        assert finding is not None
        assert finding.request_id is None


@pytest.mark.asyncio
async def test_cap_failure_does_not_skip_ttl_purge(db, monkeypatch):
    session_id = uuid.uuid4()
    now = datetime.now(timezone.utc)
    async with db() as session:
        session.add(Session(id=session_id, name="retention"))
        await session.flush()
        session.add_all([
            Request(id=uuid.uuid4(), session_id=session_id,
                    timestamp=now - timedelta(hours=48),
                    method="GET", url="http://example.test/old",
                    host="example.test", path="/old"),
            Request(id=uuid.uuid4(), session_id=session_id,
                    timestamp=now - timedelta(minutes=1),
                    method="GET", url="http://example.test/new",
                    host="example.test", path="/new"),
        ])
        await session.commit()

    async def _fail(_max_req):
        raise RuntimeError("simulated FK failure")

    monkeypatch.setattr(
        TrafficStorageService, "_purge_excess_requests", staticmethod(_fail)
    )

    await TrafficStorageService._purge_old_requests(100, 1)

    assert await _remaining_urls(db) == ["new"]


@pytest.mark.asyncio
async def test_foreign_keys_are_enabled_on_every_pooled_connection():
    from core.storage.database import engine

    if engine.dialect.name != "sqlite":
        pytest.skip("SQLite-specific pragma")

    first = await engine.connect()
    second = await engine.connect()
    try:
        assert (await first.exec_driver_sql("PRAGMA foreign_keys")).scalar() == 1
        assert (await second.exec_driver_sql("PRAGMA foreign_keys")).scalar() == 1
    finally:
        await first.close()
        await second.close()


@pytest.mark.asyncio
async def test_delete_session_with_fuzz_job_succeeds(db):
    from core.storage.crud.sessions import delete_session

    session_id = await _seed_requests(db, count=2)
    async with db() as session:
        target = (
            await session.execute(select(Request).order_by(Request.timestamp))
        ).scalars().first()
        session.add(FuzzJob(
            session_id=session_id,
            base_request_id=target.id,
            request_template="GET / HTTP/1.1",
            wordlist_name="params.txt",
        ))
        await session.commit()

    async with db() as session:
        assert await delete_session(session, session_id) is True

    async with db() as session:
        assert await session.get(Session, session_id) is None
        assert (await session.execute(select(func.count(Request.id)))).scalar() == 0
        assert (await session.execute(select(func.count(FuzzJob.id)))).scalar() == 0


@pytest.mark.asyncio
async def test_reset_session_data_with_fuzz_job_succeeds(db):
    from core.storage.crud.sessions import reset_session_data

    session_id = await _seed_requests(db, count=2)
    async with db() as session:
        target = (
            await session.execute(select(Request).order_by(Request.timestamp))
        ).scalars().first()
        session.add(FuzzJob(
            session_id=session_id,
            base_request_id=target.id,
            request_template="GET / HTTP/1.1",
            wordlist_name="params.txt",
        ))
        await session.commit()

    async with db() as session:
        assert await reset_session_data(session, session_id) is True

    async with db() as session:
        assert await session.get(Session, session_id) is not None
        assert (await session.execute(select(func.count(Request.id)))).scalar() == 0
        assert (await session.execute(select(func.count(FuzzJob.id)))).scalar() == 0


@pytest.mark.asyncio
async def test_lightweight_migration_repairs_legacy_not_null_column(tmp_path):
    """Frozen builds never run Alembic: an old DB must be rebuilt in place."""
    from core.storage.database import _ensure_fuzz_jobs_base_request_nullable

    engine = create_async_engine(
        f"sqlite+aiosqlite:///{(tmp_path / 'legacy.db').as_posix()}",
        connect_args={"check_same_thread": False},
    )
    event.listen(engine.sync_engine, "connect", _enable_sqlite_foreign_keys)
    maker = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    try:
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
            ddl = (await conn.exec_driver_sql(
                "SELECT sql FROM sqlite_master WHERE type='table' AND name='fuzz_jobs'"
            )).scalar()
            legacy_ddl = ddl.replace(
                "base_request_id CHAR(32),",
                "base_request_id CHAR(32) NOT NULL,",
            )
            assert "base_request_id CHAR(32) NOT NULL," in legacy_ddl
            await conn.exec_driver_sql("DROP TABLE fuzz_jobs")
            await conn.exec_driver_sql(legacy_ddl)

        session_id = await _seed_requests(db=maker, count=3)
        async with maker() as session:
            target = (
                await session.execute(select(Request).order_by(Request.timestamp))
            ).scalars().first()
            job = FuzzJob(
                session_id=session_id,
                base_request_id=target.id,
                request_template="GET / HTTP/1.1",
                wordlist_name="params.txt",
            )
            session.add(job)
            await session.commit()
            job_id, target_id = job.id, target.id

        async with engine.begin() as conn:
            await _ensure_fuzz_jobs_base_request_nullable(conn)
            await _ensure_fuzz_jobs_base_request_nullable(conn)  # idempotent
            columns = {
                row[1]: row[3]
                for row in await conn.exec_driver_sql("PRAGMA table_info(fuzz_jobs)")
            }
            assert columns["base_request_id"] == 0
            fks = {
                (row[2], row[3])
                for row in await conn.exec_driver_sql("PRAGMA foreign_key_list(fuzz_jobs)")
            }
            assert ("requests", "base_request_id") in fks

        traffic.AsyncSessionLocal = maker
        await TrafficStorageService._purge_old_requests(2, 0)

        async with maker() as session:
            assert await session.get(Request, target_id) is None
            job = await session.get(FuzzJob, job_id)
            assert job is not None
            assert job.base_request_id is None
            assert job.request_template == "GET / HTTP/1.1"
    finally:
        await engine.dispose()


@pytest_asyncio.fixture
async def pg_session_maker(monkeypatch):
    """Sessionmaker on PostgreSQL, skipped unless TEST_POSTGRES_URL is set.

    CI starts a postgres:16 service and points this variable at it. The schema
    is rebuilt for every test, so a leftover row cannot hide an FK failure.
    """
    from sqlalchemy.pool import NullPool

    url = os.environ.get("TEST_POSTGRES_URL", "").strip()
    if not url:
        pytest.skip("TEST_POSTGRES_URL is not set")

    engine = create_async_engine(url, poolclass=NullPool)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)
        await conn.run_sync(Base.metadata.create_all)
    maker = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    monkeypatch.setattr(traffic, "AsyncSessionLocal", maker)
    try:
        yield maker
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_postgres_retention_nulls_the_fuzz_job_pointer(pg_session_maker):
    """Same contract as SQLite: no FK violation, job keeps its template."""
    maker = pg_session_maker
    session_id = uuid.uuid4()
    now = datetime.now(timezone.utc)
    async with maker() as session:
        session.add(Session(id=session_id, name="pg-retention"))
        await session.flush()
        old = Request(
            id=uuid.uuid4(), session_id=session_id,
            timestamp=now - timedelta(days=30), method="GET",
            url="http://example.test/old", host="example.test", path="/old",
        )
        fresh = Request(
            id=uuid.uuid4(), session_id=session_id,
            timestamp=now - timedelta(minutes=1), method="GET",
            url="http://example.test/new", host="example.test", path="/new",
        )
        session.add_all([old, fresh])
        await session.flush()
        job = FuzzJob(
            session_id=session_id,
            base_request_id=old.id,
            request_template="GET /old HTTP/1.1",
            wordlist_name="params.txt",
        )
        session.add(job)
        await session.commit()
        old_id, fresh_id, job_id = old.id, fresh.id, job.id

    # Age limit: PostgreSQL would raise a ForeignKeyViolation without the
    # pointer update, and the janitor would roll the batch back.
    await TrafficStorageService._purge_old_requests(0, 1)

    async with maker() as session:
        assert await session.get(Request, old_id) is None
        assert await session.get(Request, fresh_id) is not None
        job = await session.get(FuzzJob, job_id)
        assert job is not None
        assert job.base_request_id is None
        assert job.request_template == "GET /old HTTP/1.1"

    # Row cap: still enforced after the pointer was cleared.
    async with maker() as session:
        for i in range(3):
            session.add(Request(
                id=uuid.uuid4(), session_id=session_id,
                timestamp=now + timedelta(minutes=i), method="GET",
                url=f"http://example.test/new{i}", host="example.test",
                path=f"/new{i}",
            ))
        await session.commit()

    await TrafficStorageService._purge_old_requests(2, 0)

    async with maker() as session:
        assert (
            await session.execute(select(func.count(Request.id)))
        ).scalar() == 2


def test_fuzz_job_response_accepts_purged_base_request():
    from api.routes.fuzzer import JobResponse

    response = JobResponse(
        id=uuid.uuid4(),
        session_id=uuid.uuid4(),
        base_request_id=None,
        status="completed",
        total_requests=0,
        completed_requests=0,
        attack_type="sniper",
        wordlist_name="",
        rate_limit_rps=10,
    )
    assert response.base_request_id is None
