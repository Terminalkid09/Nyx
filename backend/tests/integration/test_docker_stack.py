"""Real integration checks for the production Docker compose stack (CI-gated)."""
import asyncio
import os

import httpx
import pytest
import websockets

STACK = os.environ.get("NYX_DOCKER_STACK_URL", "").rstrip("/")
API = os.environ.get("NYX_DOCKER_API_URL", "http://127.0.0.1:8000").rstrip("/")
pytestmark = pytest.mark.skipif(
    not STACK,
    reason="set NYX_DOCKER_STACK_URL to run the Docker stack E2E test",
)


def test_dashboard_health_and_api_through_nginx():
    with httpx.Client(timeout=10) as client:
        ui = client.get(f"{STACK}/")
        assert ui.status_code == 200
        assert "text/html" in ui.headers["content-type"]
        assert '<div id="root">' in ui.text

        health = client.get(f"{API}/health")
        assert health.status_code == 200
        payload = health.json()
        assert payload["status"] == "ok", payload
        assert payload["database"]["ok"] is True
        assert payload["proxy"]["ok"] is True

        sessions = client.get(f"{STACK}/api/sessions")
        assert sessions.status_code == 200, sessions.text
        assert isinstance(sessions.json(), list)

        version = client.get(f"{STACK}/api/version")
        assert version.status_code == 200, version.text
        assert version.json()["name"] == "nyx"
        assert version.json()["version"]


@pytest.mark.asyncio
async def test_traffic_websocket_through_nginx():
    ws_url = STACK.replace("http://", "ws://", 1).replace("https://", "wss://", 1)
    async with websockets.connect(
        f"{ws_url}/ws/traffic",
        origin="http://127.0.0.1",
        proxy=None,
        open_timeout=10,
        close_timeout=5,
    ) as ws:
        await ws.send("ping")
        pong = await ws.ping()
        await asyncio.wait_for(pong, timeout=5)
