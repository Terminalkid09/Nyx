"""§11.4 — A/B identity replay for IDOR / tenant isolation."""
import uuid
from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient

from core.scope import ScopeViolation
from modules.scanner import authz_ab


def _captured(
    url: str = "https://api.example.test/orders/1",
    method: str = "GET",
    headers: dict | None = None,
    body: str | None = None,
):
    return SimpleNamespace(
        url=url,
        method=method,
        request_headers=headers if headers is not None else {"X-Trace": "1"},
        request_body=body,
    )


async def _allow(url: str):
    return True, None


class _FakeResponse:
    def __init__(self, status: int, content: bytes, headers: dict | None = None):
        self.status_code = status
        self.content = content
        self.headers = headers or {}


class _FakeClient:
    def __init__(self, responses: list[_FakeResponse], calls: list[dict]):
        self.responses = list(responses)
        self.calls = calls

    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        return False

    async def request(self, method, url, headers=None, content=None):
        self.calls.append(
            {"method": method, "url": url, "headers": dict(headers or {}), "body": content}
        )
        return self.responses.pop(0)


def _client(monkeypatch, responses):
    calls: list[dict] = []
    fake = _FakeClient(responses, calls)
    monkeypatch.setattr(authz_ab.httpx, "AsyncClient", lambda **kwargs: fake)
    return calls


@pytest.mark.asyncio
async def test_identical_json_responses_are_flagged(monkeypatch):
    calls = _client(
        monkeypatch,
        [
            _FakeResponse(200, b'{"b":2,"a":1}', {"content-type": "application/json"}),
            _FakeResponse(200, b'{"a":1,"b":2}', {"content-type": "application/json"}),
        ],
    )
    a = _captured(headers={"Authorization": "Bearer A", "X-Trace": "1"})
    b = _captured(headers={"Authorization": "Bearer B"})

    result = await authz_ab.replay_pair(a, b, _allow)

    assert result["suspected"] is True
    assert result["similarity"] == 1.0
    assert result["a"]["status"] == result["b"]["status"] == 200
    assert calls[0]["headers"]["Authorization"] == "Bearer A"
    assert calls[1]["headers"]["Authorization"] == "Bearer B"
    # Transport headers from A are preserved for both probes.
    assert calls[0]["headers"]["X-Trace"] == calls[1]["headers"]["X-Trace"] == "1"


@pytest.mark.asyncio
async def test_b_being_forbidden_is_not_a_finding(monkeypatch):
    _client(
        monkeypatch,
        [
            _FakeResponse(200, b'{"owner":"a"}'),
            _FakeResponse(403, b"forbidden"),
        ],
    )

    result = await authz_ab.replay_pair(_captured(), _captured(), _allow)

    assert result["suspected"] is False
    assert "status differs" in result["reason"]


@pytest.mark.asyncio
async def test_b_login_redirect_is_not_a_finding(monkeypatch):
    _client(
        monkeypatch,
        [
            _FakeResponse(200, b'{"owner":"a"}'),
            _FakeResponse(302, b"", {"location": "/login?next=/orders/1"}),
        ],
    )

    result = await authz_ab.replay_pair(_captured(), _captured(), _allow)

    assert result["suspected"] is False
    assert "login" in result["reason"]


@pytest.mark.asyncio
async def test_anonymous_b_does_not_reuse_a_credentials(monkeypatch):
    calls = _client(
        monkeypatch,
        [
            _FakeResponse(200, b'{"owner":"a"}'),
            _FakeResponse(401, b"unauthorized"),
        ],
    )
    a = _captured(headers={"Authorization": "Bearer A"})
    b = _captured(headers={"X-Other": "value"})

    result = await authz_ab.replay_pair(a, b, _allow)

    assert result["suspected"] is False
    assert "Authorization" not in calls[1]["headers"]


@pytest.mark.asyncio
async def test_different_origins_are_rejected():
    with pytest.raises(ValueError, match="same origin"):
        await authz_ab.replay_pair(
            _captured(), _captured(url="https://other.example.test/orders/1"), _allow
        )


@pytest.mark.asyncio
async def test_out_of_scope_target_is_rejected_before_traffic():
    async def deny(url: str):
        return False, "exclude-rule"

    with pytest.raises(ScopeViolation):
        await authz_ab.replay_pair(_captured(), _captured(), deny)


@pytest.mark.asyncio
async def test_route_returns_the_comparison(monkeypatch):
    from api.deps import get_db
    from api.routes import authz

    session_id = uuid.uuid4()
    captured = SimpleNamespace(
        id=uuid.uuid4(), session_id=session_id, url="https://api.example.test/x"
    )

    class _FakeDB:
        async def get(self, model, ident):
            return captured

    async def _get_db():
        yield _FakeDB()

    async def _fake_replay(a, b, scope_checker):
        return {
            "url": "https://api.example.test/x",
            "method": "GET",
            "a": {"status": 200, "length": 10, "content_type": "application/json"},
            "b": {"status": 200, "length": 10, "content_type": "application/json"},
            "similarity": 1.0,
            "suspected": True,
            "reason": "same resource",
            "diff": "",
        }

    monkeypatch.setattr(authz, "replay_pair", _fake_replay)
    app = FastAPI()
    app.include_router(authz.router)
    app.dependency_overrides[get_db] = _get_db
    app.state.event_bus = None

    client = AsyncClient(transport=ASGITransport(app=app), base_url="http://test")
    try:
        resp = await client.post(
            "/api/authz/ab-test",
            json={
                "request_id_a": str(uuid.uuid4()),
                "request_id_b": str(uuid.uuid4()),
                "session_id": str(session_id),
                "record_finding": True,
            },
        )
    finally:
        await client.aclose()

    assert resp.status_code == 200
    data = resp.json()
    assert data["suspected"] is True
    assert data["finding_recorded"] is False  # no EventBus in this test app


@pytest.mark.asyncio
async def test_same_identity_headers_are_not_suspected(monkeypatch):
    calls = _client(
        monkeypatch,
        [
            _FakeResponse(200, b'{"owner":"a","id":1}'),
            _FakeResponse(200, b'{"owner":"a","id":1}'),
        ],
    )
    a = _captured(headers={"Authorization": "Bearer A", "Cookie": "session=a"})
    b = _captured(headers={"Authorization": "Bearer A", "Cookie": "session=a"})

    result = await authz_ab.replay_pair(a, b, _allow)

    assert result["suspected"] is False
    assert "same identity" in result["reason"]
    assert calls[1]["headers"]["Authorization"] == "Bearer A"


@pytest.mark.asyncio
async def test_anonymous_vs_authenticated_is_still_compared(monkeypatch):
    calls = _client(
        monkeypatch,
        [
            _FakeResponse(200, b'{"owner":"a","id":1}'),
            _FakeResponse(200, b'{"owner":"a","id":1}'),
        ],
    )
    a = _captured(headers={"X-Trace": "1"})
    b = _captured(headers={"Authorization": "Bearer B"})

    result = await authz_ab.replay_pair(a, b, _allow)

    assert result["suspected"] is True
    assert "Authorization" not in calls[0]["headers"]
    assert calls[1]["headers"]["Authorization"] == "Bearer B"


@pytest.mark.asyncio
async def test_route_rejects_identical_request_ids():
    from api.deps import get_db
    from api.routes import authz

    class _ExplodingDB:
        async def get(self, model, ident):
            raise AssertionError("the route must not query the database")

    async def _get_db():
        yield _ExplodingDB()

    app = FastAPI()
    app.include_router(authz.router)
    app.dependency_overrides[get_db] = _get_db

    same = uuid.uuid4()
    client = AsyncClient(transport=ASGITransport(app=app), base_url="http://test")
    try:
        resp = await client.post(
            "/api/authz/ab-test",
            json={"request_id_a": str(same), "request_id_b": str(same)},
        )
    finally:
        await client.aclose()

    assert resp.status_code == 422
    assert "different requests" in resp.json()["detail"]


@pytest.mark.asyncio
async def test_route_does_not_persist_a_finding_for_the_same_identity(monkeypatch):
    from api.deps import get_db
    from api.routes import authz

    session_id = uuid.uuid4()
    captured = SimpleNamespace(
        id=uuid.uuid4(), session_id=session_id, url="https://api.example.test/x"
    )

    class _FakeDB:
        async def get(self, model, ident):
            return captured

    async def _get_db():
        yield _FakeDB()

    async def _same_identity_replay(a, b, scope_checker):
        return {
            "url": "https://api.example.test/x",
            "method": "GET",
            "a": {"status": 200, "length": 10, "content_type": "application/json"},
            "b": {"status": 200, "length": 10, "content_type": "application/json"},
            "similarity": 1.0,
            "suspected": False,
            "reason": "A and B use the same identity headers",
            "diff": "",
        }

    async def _fail_persist(*args, **kwargs):
        raise AssertionError("no finding may be recorded for the same identity")

    monkeypatch.setattr(authz, "replay_pair", _same_identity_replay)
    monkeypatch.setattr(authz, "persist_finding", _fail_persist)
    app = FastAPI()
    app.include_router(authz.router)
    app.dependency_overrides[get_db] = _get_db
    app.state.event_bus = object()

    client = AsyncClient(transport=ASGITransport(app=app), base_url="http://test")
    try:
        resp = await client.post(
            "/api/authz/ab-test",
            json={
                "request_id_a": str(uuid.uuid4()),
                "request_id_b": str(uuid.uuid4()),
                "session_id": str(session_id),
                "record_finding": True,
            },
        )
    finally:
        await client.aclose()

    assert resp.status_code == 200
    assert resp.json()["suspected"] is False
    assert resp.json()["finding_recorded"] is False


@pytest.mark.asyncio
async def test_route_returns_404_for_unknown_requests():
    from api.deps import get_db
    from api.routes import authz

    class _FakeDB:
        async def get(self, model, ident):
            return None

    async def _get_db():
        yield _FakeDB()

    app = FastAPI()
    app.include_router(authz.router)
    app.dependency_overrides[get_db] = _get_db

    client = AsyncClient(transport=ASGITransport(app=app), base_url="http://test")
    try:
        resp = await client.post(
            "/api/authz/ab-test",
            json={
                "request_id_a": str(uuid.uuid4()),
                "request_id_b": str(uuid.uuid4()),
            },
        )
    finally:
        await client.aclose()

    assert resp.status_code == 404
