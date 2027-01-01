"""
Unit tests for Content Discovery enhancements:
- Wildcard / catch-all detection (baseline fingerprinting)
- Auto-promotion of sensitive files to findings
"""

import pytest
import pytest_asyncio
import sys
import os
import uuid
from unittest.mock import AsyncMock, MagicMock, patch, call
from sqlalchemy import event as sqlalchemy_event
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'backend'))

import core.storage.finding_events as finding_events
from core.events.bus import EventBus
from core.storage.database import _enable_sqlite_foreign_keys
from core.storage.models import Base, Finding, Session
from core.storage.traffic import DEFAULT_SESSION_ID
from modules.content_discovery.service import ContentDiscoveryService


@pytest.fixture(autouse=True)
def _allow_target(monkeypatch):
    """Bypass the RoE gate.

    Content discovery now asks ``authorize()`` before touching the target
    (BUG-06). With no active authorization profile every probe is refused, so
    the wildcard/promotion assertions below never see a response. These tests
    are about parsing and promotion, not about scope, so the gate is stubbed.
    """
    async def _allow(session_id, url):
        return True, None, None

    monkeypatch.setattr("modules.content_discovery.service.authorize", _allow)


# ── Helpers ───────────────────────────────────────────────────────────────────

def _mock_response(status: int, content: bytes = b"OK") -> MagicMock:
    resp = MagicMock()
    resp.status_code = status
    resp.content = content
    # The service fingerprints ``resp.text`` (it hashes the decoded body), so
    # the mock must expose it too: without this the wildcard helpers received
    # a MagicMock and the suite failed with "expected string or bytes-like
    # object" instead of exercising the code under test.
    resp.text = content.decode("utf-8", "replace")
    return resp


@pytest_asyncio.fixture
async def isolated_finding_db(tmp_path, monkeypatch):
    """Give content-discovery findings a real, isolated findings table."""
    engine = create_async_engine(
        f"sqlite+aiosqlite:///{(tmp_path / 'content-discovery.db').as_posix()}",
        connect_args={"check_same_thread": False},
    )
    sqlalchemy_event.listen(engine.sync_engine, "connect", _enable_sqlite_foreign_keys)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    maker = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    monkeypatch.setattr(finding_events, "AsyncSessionLocal", maker)
    async with maker() as session:
        session.add(Session(id=DEFAULT_SESSION_ID, name="Test session"))
        await session.commit()
    try:
        yield maker
    finally:
        await engine.dispose()


# ── Wildcard Detection ────────────────────────────────────────────────────────

class TestWildcardDetection:
    """
    A server that responds 200 OK to a random UUID path is a catch-all.
    Any subsequent result with the same (status, size) signature must be discarded.
    """

    @pytest.mark.asyncio
    @patch("modules.content_discovery.service.httpx.AsyncClient")
    async def test_wildcard_server_produces_zero_results(self, mock_client_cls, tmp_path):
        """
        A catch-all server returns 200 + same body for every path.
        After wildcard detection the service must discard all those hits.
        """
        event_bus = EventBus()

        wordlist = tmp_path / "words.txt"
        wordlist.write_text("admin\nlogin\nbackup\n")

        wildcard_body = b"<html>Home</html>"
        wildcard_resp = _mock_response(200, wildcard_body)

        # All requests return the same wildcard response
        mock_client = AsyncMock()
        mock_client.request = AsyncMock(return_value=wildcard_resp)
        mock_client.__aenter__ = AsyncMock(return_value=mock_client)
        mock_client.__aexit__ = AsyncMock(return_value=False)
        mock_client_cls.return_value = mock_client

        svc = ContentDiscoveryService(event_bus, wordlists_dir=tmp_path)
        result = await svc.discover(
            target_url="http://example.com",
            wordlist_path=str(wordlist),
        )

        assert result["discovered"] == [], \
            "Catch-all server should produce zero discovered paths"

    @pytest.mark.asyncio
    @patch("modules.content_discovery.service.httpx.AsyncClient")
    async def test_non_wildcard_server_keeps_real_results(self, mock_client_cls, tmp_path):
        """
        Wildcard probe returns 404, so none is added to wildcard_signatures.
        Any non-404 result on a real path should be kept.
        """
        event_bus = EventBus()

        wordlist = tmp_path / "words.txt"
        wordlist.write_text("api\n")

        wildcard_resp = _mock_response(404, b"Not Found")
        real_resp = _mock_response(200, b"API endpoint found")

        call_count = {"n": 0}

        async def smart_response(*args, **kwargs):
            call_count["n"] += 1
            # First call is the wildcard probe (random UUID path)
            if call_count["n"] == 1:
                return wildcard_resp
            return real_resp

        mock_client = AsyncMock()
        mock_client.request = smart_response
        mock_client.__aenter__ = AsyncMock(return_value=mock_client)
        mock_client.__aexit__ = AsyncMock(return_value=False)
        mock_client_cls.return_value = mock_client

        svc = ContentDiscoveryService(event_bus, wordlists_dir=tmp_path)
        result = await svc.discover(
            target_url="http://example.com",
            wordlist_path=str(wordlist),
        )

        assert len(result["discovered"]) == 1
        assert result["discovered"][0]["path"] == "api"


# ── Sensitive File Auto-Promotion ─────────────────────────────────────────────

class TestSensitiveFilePromotion:

    @pytest.mark.asyncio
    @patch("modules.content_discovery.service.httpx.AsyncClient")
    async def test_env_file_emits_finding_event(self, mock_client_cls, isolated_finding_db, tmp_path):
        """
        Discovering a .env file must emit a `finding.created` event with high severity.
        """
        event_bus = EventBus()
        emitted: list[dict] = []

        async def capture(event: dict):
            emitted.append(event)

        event_bus.subscribe("finding.created", capture)

        wordlist = tmp_path / "words.txt"
        wordlist.write_text(".env\n")

        wildcard_resp = _mock_response(404, b"Not Found")
        env_resp = _mock_response(200, b"DB_PASSWORD=secret\nAPP_KEY=abc123")

        async def smart_response(method, url, *args, **kwargs):
            # The wildcard baseline probes ``nyx-not-found-<uuid>`` paths first;
            # answering those with the sensitive body made the real hit look
            # like a catch-all. Match on the path, not on the call order.
            return wildcard_resp if "nyx-not-found" in url else env_resp

        mock_client = AsyncMock()
        mock_client.request = smart_response
        mock_client.__aenter__ = AsyncMock(return_value=mock_client)
        mock_client.__aexit__ = AsyncMock(return_value=False)
        mock_client_cls.return_value = mock_client

        svc = ContentDiscoveryService(event_bus, wordlists_dir=tmp_path)
        await svc.discover(
            target_url="http://example.com",
            wordlist_path=str(wordlist),
        )

        finding_events = [e for e in emitted if e.get("type") == "finding.created"]
        import asyncio
        await asyncio.sleep(0.05)
        finding_events = [e for e in emitted if e.get("type") == "finding.created"]
        assert len(finding_events) >= 1

        evt = finding_events[0]
        assert evt["module"] == "content_discovery"
        assert evt["severity"] == "high"
        assert evt["cwe"] == "CWE-200"
        assert ".env" in evt["title"]

        async with isolated_finding_db() as session:
            stored = await session.get(Finding, uuid.UUID(evt["id"]))
        assert stored is not None, "the emitted finding must exist in the database"
        assert stored.module == "content_discovery"

    @pytest.mark.asyncio
    @patch("modules.content_discovery.service.httpx.AsyncClient")
    async def test_normal_path_does_not_emit_finding(self, mock_client_cls, tmp_path):
        """
        Discovering a normal directory (e.g. /api) must NOT emit a finding event.
        """
        event_bus = EventBus()
        emitted: list[dict] = []

        async def capture(event: dict):
            emitted.append(event)

        event_bus.subscribe("finding.created", capture)

        wordlist = tmp_path / "words.txt"
        wordlist.write_text("api\n")

        wildcard_resp = _mock_response(404, b"Not Found")
        api_resp = _mock_response(200, b'{"version": "1.0"}')

        call_count = {"n": 0}

        async def smart_response(*args, **kwargs):
            call_count["n"] += 1
            return wildcard_resp if call_count["n"] == 1 else api_resp

        mock_client = AsyncMock()
        mock_client.request = smart_response
        mock_client.__aenter__ = AsyncMock(return_value=mock_client)
        mock_client.__aexit__ = AsyncMock(return_value=False)
        mock_client_cls.return_value = mock_client

        svc = ContentDiscoveryService(event_bus, wordlists_dir=tmp_path)
        await svc.discover(
            target_url="http://example.com",
            wordlist_path=str(wordlist),
        )

        finding_events = [e for e in emitted if e.get("type") == "finding.created"]
        assert finding_events == []

    @pytest.mark.asyncio
    @patch("modules.content_discovery.service.httpx.AsyncClient")
    async def test_backup_file_emits_finding(self, mock_client_cls, isolated_finding_db, tmp_path):
        """
        .bak files are also sensitive and must trigger a finding.
        """
        event_bus = EventBus()
        emitted: list[dict] = []

        async def capture(event: dict):
            emitted.append(event)

        event_bus.subscribe("finding.created", capture)

        wordlist = tmp_path / "words.txt"
        wordlist.write_text("config.bak\n")

        wildcard_resp = _mock_response(404, b"Not Found")
        bak_resp = _mock_response(200, b"old config content")

        async def smart_response(method, url, *args, **kwargs):
            return wildcard_resp if "nyx-not-found" in url else bak_resp

        mock_client = AsyncMock()
        mock_client.request = smart_response
        mock_client.__aenter__ = AsyncMock(return_value=mock_client)
        mock_client.__aexit__ = AsyncMock(return_value=False)
        mock_client_cls.return_value = mock_client

        svc = ContentDiscoveryService(event_bus, wordlists_dir=tmp_path)
        await svc.discover(
            target_url="http://example.com",
            wordlist_path=str(wordlist),
        )

        import asyncio
        await asyncio.sleep(0.05)
        finding_events = [e for e in emitted if e.get("type") == "finding.created"]
        assert len(finding_events) >= 1

        async with isolated_finding_db() as session:
            stored = await session.get(Finding, uuid.UUID(finding_events[0]["id"]))
        assert stored is not None, "the emitted finding must exist in the database"
