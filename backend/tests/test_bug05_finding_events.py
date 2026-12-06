"""BUG-05 regression: ``finding.created`` must never precede its commit.

The old order (flush, publish, commit) let a failed commit leave "ghost"
findings in the WebSocket UI, webhooks, recommendations and Live Audit stats.
These tests pin commit-first publishing, per-row severity validation,
cancellation behaviour, and the content-discovery call site that used to
publish findings that were never persisted at all.
"""
import asyncio
import uuid
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
import pytest_asyncio
from sqlalchemy import event, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

import core.storage.finding_events as finding_events
from core.events.bus import EventBus
from core.storage.database import _enable_sqlite_foreign_keys
from core.storage.models import Base, Finding, Session
from core.storage.traffic import DEFAULT_SESSION_ID
from modules.content_discovery.service import ContentDiscoveryService
from modules.scanner.base_check import CheckResult


class _CapturingBus(EventBus):
    """Record published events without scheduling consumer handlers."""

    def __init__(self):
        super().__init__()
        self.events: list[dict] = []

    async def publish(self, event: dict):
        self.events.append(event)


@pytest_asyncio.fixture
async def db_env(tmp_path, monkeypatch):
    """Isolated database so persistence tests never touch the app DB."""
    engine = create_async_engine(
        f"sqlite+aiosqlite:///{(tmp_path / 'findings.db').as_posix()}",
        connect_args={"check_same_thread": False},
    )
    event.listen(engine.sync_engine, "connect", _enable_sqlite_foreign_keys)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    maker = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    monkeypatch.setattr(finding_events, "AsyncSessionLocal", maker)

    async with maker() as session:
        session.add(Session(id=DEFAULT_SESSION_ID, name="Test session"))
        await session.commit()

    try:
        yield maker, engine
    finally:
        await engine.dispose()


def _result(title: str = "Test finding", severity: str = "high") -> CheckResult:
    return CheckResult(
        triggered=True,
        severity=severity,
        title=title,
        description=f"Description for {title}",
        evidence="evidence",
        remediation="remediation",
        cwe="CWE-79",
    )


async def _stored_titles(maker) -> list[str]:
    async with maker() as session:
        rows = (await session.execute(select(Finding).order_by(Finding.title))).scalars().all()
    return [row.title for row in rows]


@pytest.mark.asyncio
async def test_commit_failure_publishes_nothing(db_env, monkeypatch):
    maker, engine = db_env
    bus = _CapturingBus()

    class FailingCommitSession(AsyncSession):
        async def commit(self):
            raise RuntimeError("commit failed")

    failing = async_sessionmaker(engine, class_=FailingCommitSession, expire_on_commit=False)
    monkeypatch.setattr(finding_events, "AsyncSessionLocal", failing)

    with pytest.raises(RuntimeError, match="commit failed"):
        await finding_events.persist_results(
            bus, [_result()], {"session_id": str(DEFAULT_SESSION_ID)}, "test_check",
        )

    assert bus.events == []
    assert await _stored_titles(maker) == []


@pytest.mark.asyncio
async def test_cancelled_commit_publishes_nothing(db_env, monkeypatch):
    maker, engine = db_env
    bus = _CapturingBus()

    class CancelledCommitSession(AsyncSession):
        async def commit(self):
            raise asyncio.CancelledError()

    failing = async_sessionmaker(engine, class_=CancelledCommitSession, expire_on_commit=False)
    monkeypatch.setattr(finding_events, "AsyncSessionLocal", failing)

    with pytest.raises(asyncio.CancelledError):
        await finding_events.persist_results(
            bus, [_result()], {"session_id": str(DEFAULT_SESSION_ID)}, "test_check",
        )

    assert bus.events == []
    assert await _stored_titles(maker) == []


@pytest.mark.asyncio
async def test_events_are_published_after_commit_and_match_rows(db_env):
    maker, _ = db_env
    bus = _CapturingBus()

    persisted = await finding_events.persist_results(
        bus,
        [_result("First"), _result("Second")],
        {"session_id": str(DEFAULT_SESSION_ID)},
        "test_check",
    )

    assert [result.title for result in persisted] == ["First", "Second"]
    assert [event["title"] for event in bus.events] == ["First", "Second"]
    assert await _stored_titles(maker) == ["First", "Second"]

    async with maker() as session:
        rows = (await session.execute(select(Finding))).scalars().all()
    assert {event["id"] for event in bus.events} == {str(row.id) for row in rows}


@pytest.mark.asyncio
async def test_invalid_severity_does_not_lose_valid_findings(db_env):
    maker, _ = db_env
    bus = _CapturingBus()
    good = _result("Good", "high")
    bad = _result("Bad", "urgent")

    persisted = await finding_events.persist_results(
        bus, [good, bad], {"session_id": str(DEFAULT_SESSION_ID)}, "test_check",
    )

    assert persisted == [good]
    assert [event["title"] for event in bus.events] == ["Good"]
    assert await _stored_titles(maker) == ["Good"]


@pytest.mark.asyncio
async def test_consumer_can_read_the_row_from_the_event(db_env):
    maker, _ = db_env
    bus = EventBus()
    seen: dict[str, object] = {}

    async def handler(event: dict):
        async with maker() as session:
            seen[event["id"]] = await session.get(Finding, uuid.UUID(event["id"]))

    bus.subscribe("finding.created", handler)
    await finding_events.persist_results(
        bus, [_result()], {"session_id": str(DEFAULT_SESSION_ID)}, "test_check",
    )
    await asyncio.gather(*list(bus._tasks))

    assert len(seen) == 1
    assert all(row is not None for row in seen.values())


@pytest.mark.asyncio
async def test_persist_finding_commits_before_publishing(db_env):
    maker, _ = db_env
    bus = _CapturingBus()

    stored = await finding_events.persist_finding(
        bus,
        session_id=str(DEFAULT_SESSION_ID),
        module="content_discovery",
        severity="high",
        title="Sensitive File Exposed: .env",
        description="A sensitive file was reachable.",
        evidence="Status Code: 200",
        cwe="CWE-200",
        cvss_score=7.5,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
    )

    assert stored is True
    assert len(bus.events) == 1

    async with maker() as session:
        row = await session.get(Finding, uuid.UUID(bus.events[0]["id"]))
    assert row is not None
    assert row.module == "content_discovery"


def _mock_response(status: int, content: bytes = b"OK") -> MagicMock:
    response = MagicMock()
    response.status_code = status
    response.content = content
    return response


@pytest.mark.asyncio
@patch("modules.content_discovery.service.httpx.AsyncClient")
async def test_content_discovery_persists_sensitive_file(mock_client_cls, db_env, tmp_path):
    maker, _ = db_env
    bus = _CapturingBus()

    wordlist = tmp_path / "words.txt"
    wordlist.write_text(".env\n")

    wildcard_resp = _mock_response(404, b"Not Found")
    env_resp = _mock_response(200, b"DB_PASSWORD=secret")
    call_count = {"n": 0}

    async def smart_response(*args, **kwargs):
        call_count["n"] += 1
        return wildcard_resp if call_count["n"] == 1 else env_resp

    mock_client = AsyncMock()
    mock_client.request = smart_response
    mock_client.__aenter__ = AsyncMock(return_value=mock_client)
    mock_client.__aexit__ = AsyncMock(return_value=False)
    mock_client_cls.return_value = mock_client

    service = ContentDiscoveryService(bus, wordlists_dir=tmp_path)
    result = await service.discover(
        target_url="http://example.test",
        wordlist_path=str(wordlist),
    )

    assert len(result["discovered"]) == 1
    finding_events = [event for event in bus.events if event["type"] == "finding.created"]
    assert len(finding_events) == 1

    async with maker() as session:
        row = await session.get(Finding, uuid.UUID(finding_events[0]["id"]))
    assert row is not None
    assert row.title.startswith("Sensitive File Exposed")
    assert row.module == "content_discovery"
