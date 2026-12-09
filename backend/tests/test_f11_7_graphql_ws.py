"""§11.7 — GraphQL complexity checks and WebSocket replay/fuzz."""
from unittest.mock import AsyncMock, patch

import pytest
import websockets

from core.scope import ScopeViolation
from modules.scanner.active.checks.active_graphql_depth import ActiveGraphqlDepthCheck
from modules.ws_replay import replay_frames

BASE = {"url": "https://api.test/graphql", "headers": {"Authorization": "Bearer x"}}


def _response(status: int, body: str):
    resp = AsyncMock()
    resp.status_code = status
    resp.text = body
    return resp


@pytest.mark.asyncio
async def test_graphql_alias_and_depth_bombing_are_reported():
    client = AsyncMock()
    client.__aenter__.return_value = client
    client.post.return_value = _response(200, '{"data":{"__typename":"Query"}}')

    with patch("httpx.AsyncClient", return_value=client):
        results = await ActiveGraphqlDepthCheck().run(BASE, [])

    assert len(results) == 2
    titles = {r.title for r in results}
    assert "GraphQL Alias Bombing Accepted" in titles
    assert "GraphQL Deep Query Accepted" in titles
    assert all(r.triggered and r.severity == "medium" for r in results)


@pytest.mark.asyncio
async def test_graphql_rejected_queries_do_not_trigger():
    client = AsyncMock()
    client.__aenter__.return_value = client
    client.post.return_value = _response(400, '{"errors":[{"message":"too complex"}]}')

    with patch("httpx.AsyncClient", return_value=client):
        results = await ActiveGraphqlDepthCheck().run(BASE, [])

    assert results == []


async def _allow(url: str):
    return True, None


@pytest.mark.asyncio
async def test_ws_replay_sends_frames_and_collects_replies():
    async def echo(socket):
        async for message in socket:
            await socket.send(f"echo:{message}")

    server = await websockets.serve(echo, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    try:
        result = await replay_frames(
            f"ws://127.0.0.1:{port}/socket",
            {},
            ["hello", "world"],
            scope_checker=_allow,
            delay_ms=0,
            read_timeout=0.2,
        )
    finally:
        server.close()
        await server.wait_closed()

    assert result["sent"] == 2
    assert result["received"] == ["echo:hello", "echo:world"]
    assert result["errors"] == []


@pytest.mark.asyncio
async def test_ws_replay_enforces_scope_before_connecting():
    async def deny(url: str):
        return False, "exclude-ws"

    with pytest.raises(ScopeViolation):
        await replay_frames(
            "wss://api.test/socket",
            {},
            ["x"],
            scope_checker=deny,
        )


@pytest.mark.asyncio
async def test_ws_replay_validates_url_and_frame_limits():
    with pytest.raises(ValueError, match="ws://"):
        await replay_frames("https://api.test/", {}, ["x"], scope_checker=_allow)

    with pytest.raises(ValueError, match="At most"):
        await replay_frames(
            "ws://api.test/",
            {},
            ["x"] * 51,
            scope_checker=_allow,
        )

    with pytest.raises(ValueError, match="65536"):
        await replay_frames(
            "ws://api.test/",
            {},
            ["x" * (64 * 1024 + 1)],
            scope_checker=_allow,
        )
