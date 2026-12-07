"""The stealth profile is switchable at runtime and rejects unknown names."""

import pytest
from httpx import ASGITransport, AsyncClient

from core.stealth import stealth
from main import app


@pytest.mark.asyncio
async def test_profile_roundtrip_and_validation():
    original = stealth.snapshot()["profile"]
    try:
        async with AsyncClient(
            transport=ASGITransport(app=app), base_url="http://test"
        ) as client:
            profiles = await client.get("/api/stealth/profiles")
            assert profiles.status_code == 200
            assert {"off", "balanced", "paranoid"} <= set(profiles.json())

            initial = await client.get("/api/stealth")
            assert initial.status_code == 200
            assert initial.json()["profile"] == original

            changed = await client.put("/api/stealth", json={"profile": "paranoid"})
            assert changed.status_code == 200
            assert changed.json()["profile"] == "paranoid"

            invalid = await client.put("/api/stealth", json={"profile": "aggressive"})
            assert invalid.status_code == 422
            assert stealth.snapshot()["profile"] == "paranoid"
    finally:
        stealth.set_profile(original)
