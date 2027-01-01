from unittest.mock import AsyncMock, patch
from uuid import UUID

import pytest

BASE_REQUEST = {
    "method": "GET",
    "url": "http://example.com/page?foo=bar",
    "headers": {"Host": "example.com"},
}


def _client(response):
    client = AsyncMock()
    client.__aenter__.return_value = client
    client.request.return_value = response
    return client


class TestWeakRandomness:
    @pytest.mark.asyncio
    async def test_explicit_weak_randomness_diagnostic_is_reported(self):
        from modules.scanner.active.checks.active_weak_random import (
            WeakRandomnessCheck,
        )

        response = AsyncMock()
        response.text = (
            "Floyd01 has been remembered with cookie: rememberMe01 "
            "whose value is: 1582573<br/> "
            "Weak Randomness Test java.util.Random.nextFloat() executed"
        )
        response.status_code = 200
        response.headers = {
            "set-cookie": "rememberMe01=1582573; Path=/; Secure; HttpOnly"
        }

        with patch("httpx.AsyncClient", return_value=_client(response)):
            findings = await WeakRandomnessCheck().run(BASE_REQUEST, ["foo"])

        assert len(findings) == 1
        assert findings[0].cwe == "CWE-330"
        assert findings[0].param == "rememberMe01"

    @pytest.mark.asyncio
    async def test_remember_me_cookie_is_replayed_for_the_diagnostic(self):
        from modules.scanner.active.checks.active_weak_random import (
            WeakRandomnessCheck,
        )

        class FakeClient:
            calls = 0

            async def __aenter__(self):
                return self

            async def __aexit__(self, *args):
                return None

            async def request(self, **kwargs):
                self.calls += 1
                response = AsyncMock()
                response.status_code = 200
                if self.calls == 1:
                    response.text = (
                        "Floyd has been remembered with cookie: rememberMe01 "
                        "whose value is: 1234"
                    )
                    response.headers = {
                        "set-cookie": "rememberMe01=1234; Secure; HttpOnly"
                    }
                else:
                    response.text = (
                        "Floyd has been remembered with cookie: rememberMe01\n"
                        "Weak Randomness Test java.util.Random.nextFloat() "
                        "executed"
                    )
                    response.headers = {}
                return response

        fake = FakeClient()
        with patch("httpx.AsyncClient", return_value=fake):
            findings = await WeakRandomnessCheck().run(BASE_REQUEST, ["foo"])

        assert fake.calls == 2
        assert len(findings) == 1
        assert findings[0].cwe == "CWE-330"

    @pytest.mark.asyncio
    async def test_securerandom_is_not_reported(self):
        from modules.scanner.active.checks.active_weak_random import (
            WeakRandomnessCheck,
        )

        response = AsyncMock()
        response.text = (
            "Randomness Test java.security.SecureRandom.nextBytes(byte[]) executed"
        )
        response.status_code = 200
        response.headers = {}

        with patch("httpx.AsyncClient", return_value=_client(response)):
            findings = await WeakRandomnessCheck().run(BASE_REQUEST, ["foo"])

        assert findings == []

    @pytest.mark.asyncio
    async def test_math_random_in_unrelated_page_is_not_reported(self):
        from modules.scanner.active.checks.active_weak_random import (
            WeakRandomnessCheck,
        )

        response = AsyncMock()
        response.text = (
            "<html><script>function animate(){ return Math.random(); }</script>"
            "<p>Welcome to the documentation</p></html>"
        )
        response.status_code = 200
        response.headers = {}

        with patch("httpx.AsyncClient", return_value=_client(response)):
            findings = await WeakRandomnessCheck().run(BASE_REQUEST, ["foo"])

        assert findings == []


class TestTrustBoundary:
    @pytest.mark.asyncio
    async def test_reflected_input_in_session_confirmation_is_reported(self):
        from modules.scanner.active.checks import active_trust_boundary

        canary = "nyxtrustabcdef1234"
        response = AsyncMock()
        response.text = (
            f"Item: 'userid' with value: '{canary}' saved in session."
        )
        response.status_code = 200

        fake_uuid = UUID("abcdef12-3456-7890-abcd-ef1234567890")
        with patch.object(
            active_trust_boundary.uuid, "uuid4", return_value=fake_uuid
        ), patch("httpx.AsyncClient", return_value=_client(response)):
            findings = await active_trust_boundary.TrustBoundaryCheck().run(
                BASE_REQUEST, ["foo"]
            )

        assert len(findings) == 1
        assert findings[0].cwe == "CWE-501"
        assert findings[0].payload == canary

    @pytest.mark.asyncio
    async def test_parameter_name_written_to_session_is_reported(self):
        from modules.scanner.active.checks import active_trust_boundary
        from urllib.parse import parse_qs, urlparse

        canary = "nyxtrustabcdef1234"

        class FakeClient:
            async def __aenter__(self):
                return self

            async def __aexit__(self, *args):
                return None

            async def request(self, **kwargs):
                response = AsyncMock()
                response.status_code = 200
                query = parse_qs(urlparse(kwargs["url"]).query)
                if any(key.startswith(canary) for key in query):
                    response.text = (
                        f"Item: '{canary}' with value: '10340' saved in session."
                    )
                else:
                    response.text = (
                        "Item: 'BenchmarkTest' with value: '10340' saved in session."
                    )
                return response

        base = {
            "method": "GET",
            "url": (
                "http://example.com/page?BenchmarkTest=BenchmarkTest00588"
            ),
            "headers": {},
        }
        fake_uuid = UUID("abcdef12-3456-7890-abcd-ef1234567890")
        with patch.object(
            active_trust_boundary.uuid, "uuid4", return_value=fake_uuid
        ), patch("httpx.AsyncClient", return_value=FakeClient()):
            findings = await active_trust_boundary.TrustBoundaryCheck().run(
                base, ["BenchmarkTest"]
            )

        assert len(findings) == 1
        assert findings[0].cwe == "CWE-501"
        assert findings[0].metadata["vector"] == "name"

    @pytest.mark.asyncio
    async def test_no_reflection_is_not_reported(self):
        from modules.scanner.active.checks.active_trust_boundary import (
            TrustBoundaryCheck,
        )

        response = AsyncMock()
        response.text = "Item: 'userid' with value: 'safe' saved in session."
        response.status_code = 200

        with patch("httpx.AsyncClient", return_value=_client(response)):
            findings = await TrustBoundaryCheck().run(BASE_REQUEST, ["foo"])

        assert findings == []
