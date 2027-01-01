import asyncio
import uuid
from datetime import timedelta

import pytest
from sqlalchemy import delete, select

from core.events.bus import EventBus
from core.storage.database import AsyncSessionLocal
from core.storage.models import FuzzJob, FuzzResult, Request, Session
from modules.fuzzer.service import FuzzerService

TEMPLATE = "GET /?q=\u00a7x\u00a7 HTTP/1.1\r\nHost: 127.0.0.1:8099\r\n\r\n"


class FakeResponse:
    status_code = 200
    reason_phrase = "OK"
    headers = {"content-type": "text/plain"}
    text = "hello from the target"
    content = b"hello from the target"
    elapsed = timedelta(milliseconds=5)


class RecordingClient:
    init_kwargs = None
    request_kwargs = None
    sent = 0
    closed = False

    def __init__(self, *args, **kwargs):
        type(self).init_kwargs = kwargs
        type(self).sent = 0
        type(self).closed = False

    async def request(self, **kwargs):
        type(self).request_kwargs = kwargs
        type(self).sent += 1
        return FakeResponse()

    async def aclose(self):
        type(self).closed = True


async def _seed():
    sid, rid = uuid.uuid4(), uuid.uuid4()
    async with AsyncSessionLocal() as db:
        db.add(Session(id=sid, name=f"fuzz-options-{sid}"))
        await db.flush()
        db.add(Request(
            id=rid, session_id=sid, method="GET",
            url="http://127.0.0.1:8099/?q=1", host="127.0.0.1:8099",
            path="/", request_headers={},
        ))
        await db.flush()
        job = FuzzJob(
            session_id=sid, base_request_id=rid, request_template=TEMPLATE,
            attack_type="sniper", wordlist_name="tiny", positions=[],
            grep_matches=[], extractors=[], status="pending", total_requests=0,
        )
        db.add(job)
        await db.commit()
        return sid, rid, job.id


async def _cleanup(sid, rid, job_id):
    async with AsyncSessionLocal() as db:
        await db.execute(delete(FuzzResult).where(FuzzResult.job_id == job_id))
        await db.execute(delete(FuzzJob).where(FuzzJob.id == job_id))
        await db.execute(delete(Request).where(Request.id == rid))
        await db.execute(delete(Session).where(Session.id == sid))
        await db.commit()


@pytest.mark.asyncio
async def test_transport_options_and_stop_on_match(monkeypatch):
    sid, rid, job_id = await _seed()

    async def allow(*args, **kwargs):
        return True, None, None

    async def no_pace(*args, **kwargs):
        return None

    monkeypatch.setattr("core.authorization.authorize", allow)
    monkeypatch.setattr("core.roe.pace", no_pace)
    monkeypatch.setattr("modules.fuzzer.service.httpx.AsyncClient", RecordingClient)

    service = FuzzerService(EventBus())
    try:
        await service.run_job(
            job_id=job_id,
            template=TEMPLATE,
            positions=[{"name": "x", "processors": []}],
            wordlists={"x": ["1", "2", "3", "4"]},
            attack_type="sniper",
            processors=[],
            grep_matches=[{"name": "hit", "pattern": "hello", "is_regex": False}],
            extractors=[],
            rate_limit_rps=0,
            options={
                "verify_tls": True,
                "follow_redirects": True,
                "http_version": "2",
                "timeout": 5,
                "proxy": "127.0.0.1:8080",
                "concurrency": 1,
                "stop_on_match": True,
            },
        )
        assert RecordingClient.init_kwargs["verify"] is True
        assert RecordingClient.init_kwargs["follow_redirects"] is True
        assert RecordingClient.init_kwargs["http2"] is True
        assert RecordingClient.init_kwargs["proxy"] == "http://127.0.0.1:8080"
        assert RecordingClient.closed is True
        sent_headers = {str(k).lower() for k in (RecordingClient.request_kwargs or {}).get("headers", {})}
        assert "user-agent" in sent_headers

        async with AsyncSessionLocal() as db:
            job = await db.get(FuzzJob, job_id)
            assert job.status == "stopped"
            assert job.completed_requests == 1
            rows = (await db.execute(
                FuzzResult.__table__.select().where(FuzzResult.job_id == job_id)
            )).all()
            assert len(rows) == 1
    finally:
        await _cleanup(sid, rid, job_id)


@pytest.mark.asyncio
async def test_resume_from_persisted_cursor_skips_completed_payloads(monkeypatch, tmp_path):
    wordlist = tmp_path / "tiny.txt"
    wordlist.write_text("1\n2\n3\n4\n", encoding="utf-8")
    sid, rid = uuid.uuid4(), uuid.uuid4()
    async with AsyncSessionLocal() as db:
        db.add(Session(id=sid, name=f"fuzz-resume-{sid}"))
        await db.flush()
        db.add(Request(
            id=rid, session_id=sid, method="GET",
            url="http://127.0.0.1:8099/?q=1", host="127.0.0.1:8099",
            path="/", request_headers={},
        ))
        await db.flush()
        job = FuzzJob(
            session_id=sid,
            base_request_id=rid,
            request_template=TEMPLATE,
            attack_type="sniper",
            wordlist_name=str(wordlist),
            positions=[{"name": "x", "wordlist_path": str(wordlist), "processors": []}],
            grep_matches=[],
            extractors=[],
            options={"concurrency": 1, "stealth": False},
            status="paused",
            total_requests=4,
            completed_requests=1,
            rate_limit_rps=0,
        )
        db.add(job)
        await db.flush()
        db.add(FuzzResult(
            job_id=job.id, seq=0, payload={"x": "1"}, status=200,
            size=0, time_ms=1, grep_results={}, extracted={},
        ))
        await db.commit()
        job_id = job.id

    async def allow(*args, **kwargs):
        return True, None, None

    async def no_pace(*args, **kwargs):
        return None

    monkeypatch.setattr("core.authorization.authorize", allow)
    monkeypatch.setattr("core.roe.pace", no_pace)
    monkeypatch.setattr("modules.fuzzer.service.httpx.AsyncClient", RecordingClient)

    service = FuzzerService(EventBus(), wordlists_dir=tmp_path)
    try:
        assert await service.start_job_from_db(job_id) is True
        for _ in range(100):
            async with AsyncSessionLocal() as db:
                job = await db.get(FuzzJob, job_id)
                if job.status == "done":
                    break
            await asyncio.sleep(0.05)
        async with AsyncSessionLocal() as db:
            job = await db.get(FuzzJob, job_id)
            assert job.status == "done"
            assert job.completed_requests == 4
            rows = (await db.execute(
                select(FuzzResult).where(FuzzResult.job_id == job_id).order_by(FuzzResult.seq)
            )).scalars().all()
            assert [row.seq for row in rows] == [0, 1, 2, 3]
            assert [row.payload["x"] for row in rows] == ["1", "2", "3", "4"]
        assert RecordingClient.sent == 3
    finally:
        async with AsyncSessionLocal() as db:
            await db.execute(delete(FuzzResult).where(FuzzResult.job_id == job_id))
            await db.execute(delete(FuzzJob).where(FuzzJob.id == job_id))
            await db.execute(delete(Request).where(Request.id == rid))
            await db.execute(delete(Session).where(Session.id == sid))
            await db.commit()


@pytest.mark.asyncio
async def test_pause_resume_flags_are_exposed():
    service = FuzzerService(EventBus())
    job_id = uuid.uuid4()
    assert service.pause_job(job_id) is False
    assert service.resume_job(job_id) is False

    service._pause_events[job_id] = asyncio.Event()
    service._pause_events[job_id].set()
    assert service.pause_job(job_id) is True
    assert service._pause_events[job_id].is_set() is False
    assert service.resume_job(job_id) is True
    assert service._pause_events[job_id].is_set() is True
