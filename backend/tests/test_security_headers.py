"""Clickjacking protection must be a header, not a meta tag.

``frame-ancestors`` is ignored when delivered through ``<meta http-equiv>``
(Chrome logs it as a console error), so the backend sends it on every
response and the document keeps only the directives a meta tag supports.
"""

import pytest
from httpx import ASGITransport, AsyncClient

from main import app


@pytest.mark.asyncio
async def test_responses_carry_frame_and_sniffing_headers():
    async with AsyncClient(
        transport=ASGITransport(app=app), base_url="http://test"
    ) as client:
        for path in ("/api/version", "/health"):
            response = await client.get(path)
            assert response.status_code == 200
            assert response.headers["x-frame-options"] == "DENY"
            assert response.headers["x-content-type-options"] == "nosniff"
            assert "frame-ancestors 'none'" in response.headers[
                "content-security-policy"
            ]
