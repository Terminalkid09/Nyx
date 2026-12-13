"""§11.3 — findings carry a request/response snapshot and a replay command."""
import uuid
from types import SimpleNamespace

import pytest
import pytest_asyncio
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from core.storage.evidence import (
    MAX_BODY_CHARS,
    build_curl,
    request_snapshot,
    response_snapshot,
)
from core.storage.models import Base, Finding, Request, Session, SeverityEnum


def _captured(**overrides):
    values = dict(
        method="POST",
        url="https://example.test/login?next=/home",
        http_version="HTTP/1.1",
        request_headers={"Content-Type": "application/json", "X-Test": "a'b"},
        request_body='{"user":"admin"}',
        request_body_binary=None,
        response_status=200,
        response_reason="OK",
        response_headers={"Content-Type": "application/json"},
        response_body='{"ok":true}',
        response_body_binary=None,
        response_content_type="application/json",
        response_size_bytes=11,
        response_time_ms=12,
    )
    values.update(overrides)
    return SimpleNamespace(**values)


def test_request_snapshot_includes_headers_and_body():
    snap = request_snapshot(_captured())

    assert snap["method"] == "POST"
    assert snap["url"].endswith("/login?next=/home")
    assert snap["headers"]["X-Test"] == "a'b"
    assert snap["body"] == '{"user":"admin"}'
    assert snap["body_truncated"] is False


def test_large_bodies_are_capped_and_flagged():
    body = "x" * (MAX_BODY_CHARS + 5000)
    req = request_snapshot(_captured(request_body=body))
    resp = response_snapshot(_captured(response_body=body))

    assert req["body_truncated"] is True
    assert req["body"].endswith("...[truncated]")
    assert len(req["body"]) <= MAX_BODY_CHARS + 20
    assert resp["body_truncated"] is True
    assert resp["body"].endswith("...[truncated]")


def test_binary_bodies_are_not_dumped():
    snap = request_snapshot(
        _captured(request_body=None, request_body_binary=b"\x00\x01\x02")
    )

    assert snap["body"] == "<binary body, 3 bytes>"


def test_curl_is_shell_quoted_and_has_no_raw_newlines():
    cmd = build_curl(
        _captured(
            url="https://example.test/?q=it's",
            request_headers={"X-Test": "line1\r\nline2"},
            request_body='{"a":"b"}',
        )
    )

    assert cmd.startswith("curl -sS -i -X POST")
    assert "it'\"'\"'s" in cmd
    assert "\r" not in cmd and "\n" not in cmd
    assert "--data-raw" in cmd


def test_sensitive_headers_are_redacted_in_snapshots():
    snap = request_snapshot(
        _captured(
            request_headers={
                "Authorization": "Bearer live-secret",
                "Cookie": "session=live-secret",
                "X-Api-Key": "live-key",
                "X-Test": "keep",
            }
        )
    )

    assert snap["headers"]["Authorization"] == "[REDACTED]"
    assert snap["headers"]["Cookie"] == "[REDACTED]"
    assert snap["headers"]["X-Api-Key"] == "[REDACTED]"
    assert snap["headers"]["X-Test"] == "keep"


def test_response_snapshot_redacts_set_cookie():
    snap = response_snapshot(
        _captured(
            response_headers={
                "Set-Cookie": "session=live-secret",
                "Content-Type": "text/html",
            }
        )
    )

    assert snap["headers"]["Set-Cookie"] == "[REDACTED]"
    assert snap["headers"]["Content-Type"] == "text/html"


def test_curl_redacts_credentials_and_drops_derived_headers():
    cmd = build_curl(
        _captured(
            request_headers={
                "Authorization": "Bearer live-secret",
                "Cookie": "session=live-secret",
                "Host": "example.test",
                "Content-Length": "19",
                "X-Test": "keep",
            }
        )
    )

    assert "live-secret" not in cmd
    assert "[REDACTED]" in cmd
    assert "Host:" not in cmd
    assert "Content-Length:" not in cmd
    assert "X-Test: keep" in cmd


def test_response_snapshot_is_none_without_a_response():
    assert response_snapshot(_captured(response_status=None, response_headers=None)) is None


@pytest_asyncio.fixture
async def evidence_client():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    session_maker = async_sessionmaker(
        engine, class_=AsyncSession, expire_on_commit=False
    )
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    async with session_maker() as db:
        session = Session(name="evidence")
        db.add(session)
        await db.flush()

        captured = Request(
            session_id=session.id,
            method="POST",
            url="https://example.test/login?next=/home",
            host="example.test",
            path="/login",
            request_headers={
                "Content-Type": "application/json",
                "X-Test": "a'b",
                "Authorization": "Bearer live-secret",
                "Cookie": "session=live-secret",
                "Host": "example.test",
                "Content-Length": "19",
            },
            request_body='{"user":"admin"}',
            response_status=200,
            response_reason="OK",
            response_headers={"Content-Type": "application/json"},
            response_body='{"ok":true}',
            response_content_type="application/json",
            response_size_bytes=11,
            response_time_ms=12,
        )
        db.add(captured)
        await db.flush()

        finding = Finding(
            session_id=session.id,
            request_id=captured.id,
            module="active_sqli",
            severity=SeverityEnum.HIGH,
            title="SQL injection",
            description="error-based SQLi",
            evidence="payload: ' OR 1=1",
        )
        orphan = Finding(
            session_id=session.id,
            module="passive",
            severity=SeverityEnum.INFO,
            title="No linked request",
            description="finding without a capture",
        )
        db.add_all([finding, orphan])
        await db.commit()
        finding_id, orphan_id = finding.id, orphan.id

    from api.deps import get_db
    from api.routes.scanner import router

    async def _get_db():
        async with session_maker() as db:
            yield db

    app = FastAPI()
    app.include_router(router)
    app.dependency_overrides[get_db] = _get_db

    client = AsyncClient(transport=ASGITransport(app=app), base_url="http://test")
    try:
        yield SimpleNamespace(
            client=client, finding_id=finding_id, orphan_id=orphan_id
        )
    finally:
        await client.aclose()
        await engine.dispose()


@pytest.mark.asyncio
async def test_finding_evidence_returns_snapshots_curl_and_repeater(evidence_client):
    ctx = evidence_client
    resp = await ctx.client.get(f"/api/findings/{ctx.finding_id}/evidence")

    assert resp.status_code == 200
    data = resp.json()
    assert data["finding_id"] == str(ctx.finding_id)
    assert data["request_id"]
    assert data["request"]["method"] == "POST"
    assert data["request"]["headers"]["X-Test"] == "a'b"
    assert data["response"]["status"] == 200
    assert data["response"]["body"] == '{"ok":true}'
    assert data["curl"].startswith("curl ")
    assert data["repeater"]["url"].endswith("/login?next=/home")
    assert data["repeater"]["body"] == '{"user":"admin"}'
    assert data["evidence"] == "payload: ' OR 1=1"

    # Credentials never leave the machine inside evidence or a replay command.
    assert data["request"]["headers"]["Authorization"] == "[REDACTED]"
    assert data["request"]["headers"]["Cookie"] == "[REDACTED]"
    assert data["repeater"]["headers"]["Authorization"] == "[REDACTED]"
    assert "live-secret" not in data["curl"]
    assert "Host:" not in data["curl"]
    assert "Content-Length:" not in data["curl"]


@pytest.mark.asyncio
async def test_finding_without_a_capture_still_returns_its_evidence(evidence_client):
    ctx = evidence_client
    resp = await ctx.client.get(f"/api/findings/{ctx.orphan_id}/evidence")

    assert resp.status_code == 200
    data = resp.json()
    assert data["request"] is None
    assert data["response"] is None
    assert data["curl"] is None
    assert data["repeater"] is None


@pytest.mark.asyncio
async def test_missing_finding_returns_404(evidence_client):
    resp = await evidence_client.client.get(
        f"/api/findings/{uuid.uuid4()}/evidence"
    )
    assert resp.status_code == 404
