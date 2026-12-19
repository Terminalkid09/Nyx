"""Issue #12: GraphQL complexity checks and WebSocket replay/fuzz.

No AsyncMock/HTTP mocks: the GraphQL check talks to a real local HTTP server,
WebSocket replay talks to a real local websockets echo server, and the replay
route runs through FastAPI/ASGI with a real SQLite scope-rule database.
"""
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace

import pytest
import pytest_asyncio
import websockets
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from core.scope import ScopeViolation, check_scope
from core.storage.models import Base, TargetScopeRule
from modules.scanner.active.checks.active_graphql_depth import ActiveGraphqlDepthCheck
from modules.scanner.active.registry import active_checks
from modules.ws_replay import replay_frames


class _GraphQLHandler(BaseHTTPRequestHandler):
    mode = "accept"
    requests: list[tuple[str, dict, dict]] = []

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length)
        payload = json.loads(raw.decode("utf-8"))
        type(self).requests.append(
            (self.path, payload, {k.lower(): v for k, v in self.headers.items()})
        )
        if self.mode == "accept" and self.path.startswith("/graphql"):
            status = 200
            body = json.dumps({"data": {"__typename": "Query"}}).encode()
        else:
            status = 400
            body = json.dumps({"errors": [{"message": "query too complex"}]}).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, _format, *_args):
        pass


@pytest.fixture
def graphql_server():
    class Handler(_GraphQLHandler):
        mode = "accept"
        requests = []

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield SimpleNamespace(
            url=f"http://127.0.0.1:{server.server_port}/graphql",
            handler=Handler,
        )
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


@pytest.mark.asyncio
async def test_graphql_alias_and_depth_bombing_hit_real_http_server(graphql_server):
    results = await ActiveGraphqlDepthCheck().run(
        {
            "url": graphql_server.url,
            "headers": {"Authorization": "Bearer local-test"},
        },
        [],
    )

    assert {result.title for result in results} == {
        "GraphQL Alias Bombing Accepted",
        "GraphQL Deep Query Accepted",
    }
    assert all(result.triggered and result.severity == "medium" for result in results)
    assert {result.cwe for result in results} == {"CWE-400", "CWE-770"}
    assert all(result.evidence for result in results)

    requests = graphql_server.handler.requests
    assert len(requests) == 2
    queries = [payload["query"] for _path, payload, _headers in requests]
    assert any("a0: __typename" in query for query in queries)
    assert any("__schema" in query for query in queries)
    assert all(path == "/graphql" for path, _payload, _headers in requests)
    assert all(
        headers.get("authorization") == "Bearer local-test"
        and headers.get("content-type", "").startswith("application/json")
        for _path, _payload, headers in requests
    )


@pytest.mark.asyncio
async def test_graphql_rejected_queries_do_not_trigger(graphql_server):
    graphql_server.handler.mode = "reject"

    results = await ActiveGraphqlDepthCheck().run(
        {"url": graphql_server.url, "headers": {}}, []
    )

    assert results == []
    assert len(graphql_server.handler.requests) >= 2


def test_graphql_depth_check_is_auto_registered():
    names = [check.name for check in active_checks()]
    assert "active_graphql_depth" in names
    assert names.count("active_graphql_depth") == 1


@pytest_asyncio.fixture
async def ws_echo_server():
    connections: list = []

    async def echo(socket):
        connections.append(socket)
        async for message in socket:
            await socket.send(f"echo:{message}")

    server = await websockets.serve(echo, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    try:
        yield SimpleNamespace(
            url=f"ws://127.0.0.1:{port}/socket",
            port=port,
            connections=connections,
        )
    finally:
        server.close()
        await server.wait_closed()


async def _allow(_url: str):
    return True, None


@pytest.mark.asyncio
async def test_ws_replay_sends_frames_and_collects_real_replies(ws_echo_server):
    result = await replay_frames(
        ws_echo_server.url,
        {"X-Replay-Test": "yes"},
        ["hello", "world"],
        scope_checker=_allow,
        delay_ms=0,
        read_timeout=0.2,
    )

    assert result["sent"] == 2
    assert result["received"] == ["echo:hello", "echo:world"]
    assert result["errors"] == []
    assert len(ws_echo_server.connections) == 1


@pytest.mark.asyncio
async def test_ws_replay_enforces_scope_before_connecting(ws_echo_server):
    async def deny(_url: str):
        return False, "exclude-ws"

    with pytest.raises(ScopeViolation) as exc_info:
        await replay_frames(
            ws_echo_server.url,
            {},
            ["x"],
            scope_checker=deny,
        )

    assert "exclude-ws" in str(exc_info.value)
    assert ws_echo_server.connections == []


@pytest.mark.asyncio
async def test_ws_replay_validates_url_and_bounds_without_network():
    with pytest.raises(ValueError, match="ws://"):
        await replay_frames(
            "https://example.test/", {}, ["x"], scope_checker=_allow
        )
    with pytest.raises(ValueError, match="At least one"):
        await replay_frames(
            "ws://example.test/socket", {}, [], scope_checker=_allow
        )
    with pytest.raises(ValueError, match="At most 50"):
        await replay_frames(
            "ws://example.test/socket", {}, ["x"] * 51, scope_checker=_allow
        )
    with pytest.raises(ValueError, match="65536"):
        await replay_frames(
            "ws://example.test/socket",
            {},
            ["x" * (64 * 1024 + 1)],
            scope_checker=_allow,
        )
    with pytest.raises(ValueError, match="more than"):
        await replay_frames(
            "ws://example.test/socket",
            {},
            ["x" * (64 * 1024)] * 9,
            scope_checker=_allow,
        )


def _rule(name: str, rule_type: str, pattern: str, **kwargs) -> TargetScopeRule:
    values = dict(
        session_id=None,
        enabled=True,
        name=name,
        rule_type=rule_type,
        pattern=pattern,
        is_regex=False,
        match_domain=False,
        protocols=[],
        order=0,
    )
    values.update(kwargs)
    return TargetScopeRule(**values)


def test_scope_enforcement_rejects_non_http_and_query_tricks():
    include = _rule("include", "include", "https://example.test")
    exclude = _rule("exclude-api", "exclude", "/api/")

    assert check_scope("file:///etc/passwd", []) == (False, None, None)
    assert check_scope("https://example.test/?next=/api/", [include, exclude]) == (
        True,
        "include",
        "include",
    )
    assert check_scope("http://example.test.evil.test/", [include]) == (
        False,
        None,
        None,
    )
    assert check_scope("https://example.test/api/users", [include, exclude]) == (
        False,
        "exclude-api",
        "exclude",
    )


@pytest_asyncio.fixture
async def scope_db(monkeypatch):
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    maker = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    monkeypatch.setattr("core.storage.database.AsyncSessionLocal", maker)
    try:
        yield maker
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_ws_replay_route_blocks_out_of_scope_and_then_allows_in_scope(
    ws_echo_server, scope_db
):
    from api.routes.ws_replay import router as ws_replay_router

    async with scope_db() as db:
        rule = _rule(
            "exclude-local-ws",
            "exclude",
            f"127.0.0.1:{ws_echo_server.port}",
        )
        db.add(rule)
        await db.commit()
        rule_id = rule.id

    app = FastAPI()
    app.include_router(ws_replay_router)
    async with AsyncClient(
        transport=ASGITransport(app=app), base_url="http://test"
    ) as client:
        denied = await client.post(
            "/api/ws/replay",
            json={
                "url": ws_echo_server.url,
                "headers": {},
                "frames": ["hello"],
                "delay_ms": 0,
                "read_timeout": 0.2,
            },
        )
        assert denied.status_code == 403, denied.text
        assert "exclude-local-ws" in denied.json()["detail"]
        assert ws_echo_server.connections == []

        async with scope_db() as db:
            stored = await db.get(TargetScopeRule, rule_id)
            stored.enabled = False
            await db.commit()

        allowed = await client.post(
            "/api/ws/replay",
            json={
                "url": ws_echo_server.url,
                "headers": {"X-Test": "1"},
                "frames": ["hello", "world"],
                "delay_ms": 0,
                "read_timeout": 0.2,
            },
        )
        assert allowed.status_code == 200, allowed.text
        data = allowed.json()
        assert data["sent"] == 2
        assert data["received"] == ["echo:hello", "echo:world"]
        assert data["errors"] == []
        assert len(ws_echo_server.connections) == 1

        invalid_url = await client.post(
            "/api/ws/replay",
            json={
                "url": f"https://127.0.0.1:{ws_echo_server.port}/",
                "headers": {},
                "frames": ["hello"],
                "delay_ms": 0,
                "read_timeout": 0.2,
            },
        )
        assert invalid_url.status_code == 422

        too_many = await client.post(
            "/api/ws/replay",
            json={
                "url": ws_echo_server.url,
                "headers": {},
                "frames": ["x"] * 51,
                "delay_ms": 0,
                "read_timeout": 0.2,
            },
        )
        assert too_many.status_code == 422


def test_ws_replay_route_registered_once_in_main_app():
    from main import app

    paths = app.openapi()["paths"]
    assert "/api/ws/replay" in paths
    assert "post" in paths["/api/ws/replay"]
    # Port hygiene (#12): one evidence route and one legacy import route set.
    assert "/api/findings/{finding_id}/evidence" in paths
    import_paths = [path for path in paths if path.startswith("/api/import/")]
    assert sorted(import_paths) == [
        "/api/import/burp",
        "/api/import/openapi",
        "/api/import/zap",
    ]
