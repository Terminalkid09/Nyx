"""Issue #9: finding evidence API with real DB rows and ASGI requests.

The test builds a real SQLite schema, stores a real captured Request and
Finding row, and calls the real FastAPI router. It proves that both the
snapshot endpoints and the replay command redact credentials, omit derived
headers from curl, and behave correctly for findings without a capture.
"""
import uuid
from types import SimpleNamespace

import pytest
import pytest_asyncio
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from core.storage.evidence import (
    MAX_BODY_CHARS,
    REDACTED,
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


def test_issue_9_repro_redacts_authorization_and_cookie_from_curl():
    captured = SimpleNamespace(
        method="GET",
        url="https://api.example.test/orders/1",
        request_headers={
            "Authorization": "Bearer live-secret",
            "Cookie": "session=live-secret",
        },
        request_body=None,
    )
    command = build_curl(captured)

    assert command.startswith("curl -i -X GET")
    assert "live-secret" not in command
    assert command.count(REDACTED) == 2
    assert "Authorization: [REDACTED]" in command
    assert "Cookie: [REDACTED]" in command


def test_all_sensitive_headers_are_redacted_in_snapshots():
    headers = {
        "Authorization": "Bearer auth-secret",
        "Proxy-Authorization": "Basic proxy-secret",
        "Cookie": "session=cookie-secret",
        "X-API-Key": "api-secret",
        "X-Auth-Token": "auth-token-secret",
        "X-CSRF-Token": "csrf-secret",
    }
    request = request_snapshot(_captured(request_headers=headers))
    response = response_snapshot(
        _captured(response_headers={"Set-Cookie": "sid=response-secret", "X-Test": "keep"})
    )

    for name in headers:
        assert request["headers"][name] == REDACTED
    assert response["headers"]["Set-Cookie"] == REDACTED
    assert response["headers"]["X-Test"] == "keep"


def test_snapshot_body_cap_and_binary_marker():
    body = "x" * (MAX_BODY_CHARS + 100)
    request = request_snapshot(_captured(request_body=body))
    response = response_snapshot(_captured(response_body=body))
    binary = request_snapshot(
        _captured(request_body=None, request_body_binary=b"\x00\x01\x02")
    )

    assert request["body_truncated"] is True
    assert request["body"].endswith("...[truncated]")
    assert len(request["body"]) <= MAX_BODY_CHARS + 20
    assert response["body_truncated"] is True
    assert response["body"].endswith("...[truncated]")
    assert binary["body"] == "<binary body, 3 bytes>"


def test_curl_omits_host_and_content_length_and_keeps_safe_headers():
    command = build_curl(
        _captured(
            request_headers={
                "Host": "example.test",
                "Content-Length": "19",
                "Authorization": "Bearer live-secret",
                "X-Test": "keep",
            }
        )
    )

    assert "Host:" not in command
    assert "Content-Length:" not in command
    assert "live-secret" not in command
    assert "X-Test: keep" in command


def test_response_snapshot_is_none_without_a_response():
    assert response_snapshot(
        _captured(response_status=None, response_headers=None)
    ) is None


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
            response_headers={
                "Content-Type": "application/json",
                "Set-Cookie": "sid=live-secret",
            },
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
async def test_finding_evidence_returns_redacted_snapshots_curl_and_repeater(
    evidence_client,
):
    ctx = evidence_client
    response = await ctx.client.get(f"/api/findings/{ctx.finding_id}/evidence")

    assert response.status_code == 200, response.text
    data = response.json()
    assert data["finding_id"] == str(ctx.finding_id)
    assert data["request_id"]
    assert data["request"]["method"] == "POST"
    assert data["request"]["headers"]["X-Test"] == "a'b"
    assert data["request"]["headers"]["Authorization"] == REDACTED
    assert data["request"]["headers"]["Cookie"] == REDACTED
    assert data["response"]["status"] == 200
    assert data["response"]["headers"]["Set-Cookie"] == REDACTED
    assert data["response"]["body"] == '{"ok":true}'
    assert data["curl"].startswith("curl ")
    assert data["repeater"]["url"].endswith("/login?next=/home")
    assert data["repeater"]["body"] == '{"user":"admin"}'
    assert data["repeater"]["headers"]["Authorization"] == REDACTED
    assert data["repeater"]["headers"]["Cookie"] == REDACTED
    assert data["evidence"] == "payload: ' OR 1=1"

    # Credentials never leave the machine inside evidence or a replay command.
    serialized = response.text
    assert "live-secret" not in serialized
    assert "Host:" not in data["curl"]
    assert "Content-Length:" not in data["curl"]


@pytest.mark.asyncio
async def test_finding_without_a_capture_still_returns_its_evidence(evidence_client):
    ctx = evidence_client
    response = await ctx.client.get(f"/api/findings/{ctx.orphan_id}/evidence")

    assert response.status_code == 200
    data = response.json()
    assert data["request"] is None
    assert data["response"] is None
    assert data["curl"] is None
    assert data["repeater"] is None


@pytest.mark.asyncio
async def test_missing_finding_returns_404(evidence_client):
    response = await evidence_client.client.get(
        f"/api/findings/{uuid.uuid4()}/evidence"
    )
    assert response.status_code == 404
