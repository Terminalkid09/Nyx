"""/api/version exposes the single-source release version for CI/E2E."""

import pytest
from httpx import ASGITransport, AsyncClient

from core.version import VERSION
from main import app


@pytest.mark.asyncio
async def test_api_version_returns_release():
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        resp = await client.get("/api/version")
    assert resp.status_code == 200
    body = resp.json()
    assert body["version"] == VERSION
    assert body["name"] == "nyx"
