"""BUG-04 regression: bound fuzzer concurrency, body size and result storage.

The old job created one coroutine and one HTTP client per payload, read every
response body into memory, and kept all results in a single JSON column returned
by the jobs API. These tests pin the new worker pool, rate validation, streaming
body cap, paginated result table and always-terminal job status.
"""
import asyncio
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread

import httpx
import pytest
import pytest_asyncio
from pydantic import ValidationError
from sqlalchemy import event, func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

import modules.fuzzer.service as fuzzer_service
from api.routes.fuzzer import (
    FuzzCreateRequest,
    get_job,
    get_job_results,
    list_jobs,
)
from core.events.bus import EventBus
from core.storage.database import _enable_sqlite_foreign_keys
from core.storage.models import Base, FuzzJob, FuzzResult, Session
from modules.fuzzer.service import (
    FUZZ_MAX_ANALYSIS_BYTES,
    FUZZ_PREVIEW_BYTES,
    FUZZ_REQUEST_PREVIEW_BYTES,
    FUZZ_WORKERS,
    MAX_PAYLOADS_PER_JOB,
    FuzzerService,
    TokenBucket,
)


@pytest_asyncio.fixture
async def db(tmp_path, monkeypatch):
    engine = create_async_engine(
        f"sqlite+aiosqlite:///{(tmp_path / 'fuzzer.db').as_posix()}",
        connect_args={"check_same_thread": False},
    )
    event.listen(engine.sync_engine, "connect", _enable_sqlite_foreign_keys)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    session_maker = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    monkeypatch.setattr(fuzzer_service, "AsyncSessionLocal", session_maker)
    try:
        yield session_maker
    finally:
        await engine.dispose()


async def _seed_job(db, total=0):
    session_id = uuid.uuid4()
    async with db() as session:
        session.add(Session(id=session_id, name="fuzz"))
        await session.flush()
        job = FuzzJob(
            session_id=session_id,
            base_request_id=None,
            request_template="GET /?q=§p§ HTTP/1.1\r\nHost: example.test\r\n\r\n",
            attack_type="sniper",
            wordlist_name="params.txt",
            status="pending",
            total_requests=total,
            rate_limit_rps=10,
        )
        session.add(job)
        await session.commit()
        return job.id


def _result_payload(mapping, status=200):
    return {
        "payload": mapping,
        "status": status,
        "size": 12,
        "time_ms": 1,
        "error": None,
        "waf_detected": None,
        "grep_results": {},
        "extracted": {},
        "request_preview": "GET / HTTP/1.1",
        "response_preview": "HTTP/1.1 200 OK",
        "body_truncated": False,
        "body_sha256": None,
    }


def test_rate_limit_is_bounded():
    base = {
        "session_id": uuid.uuid4(),
        "base_request_id": uuid.uuid4(),
        "request_template": "GET / HTTP/1.1",
    }
    for invalid in (0, -1, 101):
        with pytest.raises(ValidationError):
            FuzzCreateRequest(**base, rate_limit_rps=invalid)
    assert FuzzCreateRequest(**base, rate_limit_rps=1).rate_limit_rps == 1
    assert FuzzCreateRequest(**base, rate_limit_rps=100).rate_limit_rps == 100


def test_token_bucket_rejects_non_positive_rate():
    with pytest.raises(ValueError):
        TokenBucket(rate=0)
    with pytest.raises(ValueError):
        TokenBucket(rate=-5)


@pytest.mark.asyncio
async def test_create_rejects_too_many_payloads(db, monkeypatch):
    import api.routes.fuzzer as fuzzer_routes

    class FakeService:
        def expand_wordlist(self, _path):
            return ["x"]

        def generate_payloads(self, *_args, **_kwargs):
            return [{}] * (MAX_PAYLOADS_PER_JOB + 1)

    monkeypatch.setattr(fuzzer_routes, "get_fuzzer_service", lambda _request: FakeService())
    body = FuzzCreateRequest(
        session_id=uuid.uuid4(),
        base_request_id=uuid.uuid4(),
        request_template="GET /?q=§p§ HTTP/1.1",
        positions=[{"name": "p", "wordlist_path": "x.txt"}],
    )
    async with db() as session:
        with pytest.raises(Exception) as exc:
            await fuzzer_routes.create_job(body, request=None, db=session)
    assert getattr(exc.value, "status_code", None) == 400


@pytest.mark.asyncio
async def test_worker_pool_bounds_concurrency_and_persists_results(db, tmp_path, monkeypatch):
    job_id = await _seed_job(db)
    service = FuzzerService(event_bus=EventBus(), wordlists_dir=Path(tmp_path))

    active = 0
    max_active = 0

    async def fake_send(client, template, mapping, grep, extractors, current_job_id):
        nonlocal active, max_active
        active += 1
        max_active = max(max_active, active)
        await asyncio.sleep(0.01)
        active -= 1
        return _result_payload(mapping)

    monkeypatch.setattr(service, "_send_payload", fake_send)

    payloads = [f"value-{i}" for i in range(120)]
    await asyncio.wait_for(
        service.run_job(
            job_id=job_id,
            template="GET /?q=§p§ HTTP/1.1\r\nHost: example.test\r\n\r\n",
            positions=[{"name": "p", "wordlist_path": "", "processors": []}],
            wordlists={"p": payloads},
            attack_type="sniper",
            processors=[],
            grep_matches=[],
            extractors=[],
            rate_limit_rps=100,
        ),
        timeout=30,
    )

    assert 1 < max_active <= FUZZ_WORKERS
    async with db() as session:
        job = await session.get(FuzzJob, job_id)
        assert job is not None
        assert job.status == "done"
        assert job.completed_requests == len(payloads)
        assert job.results == []
        count = await session.scalar(
            select(func.count(FuzzResult.id)).where(FuzzResult.job_id == job_id)
        )
        assert count == len(payloads)
        row = (await session.execute(
            select(FuzzResult).where(FuzzResult.job_id == job_id).limit(1)
        )).scalar_one()
        assert row.request_preview == "GET / HTTP/1.1"
        assert row.response_preview == "HTTP/1.1 200 OK"


@pytest.mark.asyncio
async def test_invalid_rate_still_finalizes_the_job(db, tmp_path):
    job_id = await _seed_job(db)
    service = FuzzerService(event_bus=EventBus(), wordlists_dir=Path(tmp_path))

    await asyncio.wait_for(
        service.run_job(
            job_id=job_id,
            template="GET /?q=§p§ HTTP/1.1\r\nHost: example.test\r\n\r\n",
            positions=[{"name": "p", "wordlist_path": "", "processors": []}],
            wordlists={"p": ["x"]},
            attack_type="sniper",
            processors=[],
            grep_matches=[],
            extractors=[],
            rate_limit_rps=0,
        ),
        timeout=5,
    )

    async with db() as session:
        job = await session.get(FuzzJob, job_id)
        assert job is not None
        assert job.status == "failed"
        assert job.completed_requests == 0


class _LargeBodyHandler(BaseHTTPRequestHandler):
    body = b"A" * (3 * 1024 * 1024)

    def do_GET(self):  # noqa: N802
        self.send_response(200)
        self.send_header("Content-Length", str(len(self.body)))
        self.end_headers()
        try:
            self.wfile.write(self.body)
        except (BrokenPipeError, ConnectionResetError):
            # The client is expected to stop reading at the analysis cap.
            pass

    def log_message(self, *_args):
        pass


@pytest.mark.asyncio
async def test_large_response_is_truncated_before_storage(tmp_path, monkeypatch):
    server = ThreadingHTTPServer(("127.0.0.1", 0), _LargeBodyHandler)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        service = FuzzerService(event_bus=EventBus(), wordlists_dir=Path(tmp_path))
        url = f"http://127.0.0.1:{server.server_address[1]}/"
        monkeypatch.setattr(
            service,
            "_parse_raw_http",
            lambda _raw: {"method": "GET", "url": url, "headers": {}, "content": None},
        )
        async with httpx.AsyncClient(timeout=10, trust_env=False) as client:
            result = await service._send_payload(
                client,
                "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
                {"p": "x"},
                [{"name": "hit", "pattern": "AAAA", "is_regex": False}],
                [],
                uuid.uuid4(),
            )
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)

    assert result is not None
    assert result["status"] == 200, result.get("error")
    assert result["body_truncated"] is True
    assert result["size"] >= len(_LargeBodyHandler.body)
    assert result["grep_results"]["hit"] is True
    assert len(result["response_preview"]) <= (
        FUZZ_PREVIEW_BYTES + FUZZ_REQUEST_PREVIEW_BYTES
    )
    assert result["body_sha256"]
    # The analysis buffer is bounded even though the target sent more.
    assert FUZZ_MAX_ANALYSIS_BYTES < len(_LargeBodyHandler.body)


@pytest.mark.asyncio
async def test_job_response_and_results_are_paginated(db):
    job_id = await _seed_job(db, total=3)
    async with db() as session:
        session.add_all([
            FuzzResult(job_id=job_id, **_result_payload({"p": "a"}, 200)),
            FuzzResult(job_id=job_id, **_result_payload({"p": "b"}, 404)),
            FuzzResult(job_id=job_id, **_result_payload({"p": "c"}, 500)),
        ])
        await session.commit()

    async with db() as session:
        response = await get_job(job_id, session)
        assert response.result_count == 3
        assert not hasattr(response, "results")

        listed = await list_jobs(None, session)
        assert len(listed) == 1
        assert listed[0].result_count == 3
        assert not hasattr(listed[0], "results")

        first = await get_job_results(job_id, None, 2, 0, session)
        second = await get_job_results(job_id, None, 2, 2, session)
        only_404 = await get_job_results(job_id, 404, 10, 0, session)
        assert len(first) == 2
        assert len(second) == 1
        assert len(only_404) == 1
        assert only_404[0]["status"] == 404
        assert first[0]["request"] == "GET / HTTP/1.1"


@pytest.mark.asyncio
async def test_legacy_json_results_remain_paginated(db):
    job_id = await _seed_job(db)
    legacy = [
        _result_payload({"p": "old-1"}, 200),
        _result_payload({"p": "old-2"}, 500),
    ]
    async with db() as session:
        job = await session.get(FuzzJob, job_id)
        job.results = legacy
        await session.commit()

    async with db() as session:
        response = await get_job(job_id, session)
        assert response.result_count == 2
        page = await get_job_results(job_id, None, 1, 1, session)
        assert len(page) == 1
        assert page[0]["payload"] == {"p": "old-2"}


@pytest.mark.asyncio
async def test_deleting_job_cascades_results(db):
    job_id = await _seed_job(db)
    async with db() as session:
        session.add(FuzzResult(job_id=job_id, **_result_payload({"p": "x"})))
        await session.commit()

    async with db() as session:
        job = await session.get(FuzzJob, job_id)
        await session.delete(job)
        await session.commit()

    async with db() as session:
        count = await session.scalar(
            select(func.count(FuzzResult.id)).where(FuzzResult.job_id == job_id)
        )
        assert count == 0
