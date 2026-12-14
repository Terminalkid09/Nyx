from unittest.mock import AsyncMock, patch

import pytest

BASE = {
    "method": "GET",
    "url": "http://example.com/file?name=test.txt",
    "headers": {},
}


def _response(text: str, status: int = 200):
    response = AsyncMock()
    response.text = text
    response.status_code = status
    return response


def _client(*responses):
    client = AsyncMock()
    client.__aenter__.return_value = client
    client.request.side_effect = list(responses)
    return client


class TestPathTraversalCheck:
    @pytest.mark.asyncio
    async def test_reflected_traversal_in_file_response_is_reported(self):
        from modules.scanner.active.checks.active_path_traversal import (
            PathTraversalCheck,
        )

        client = _client(
            _response("Welcome"),
            _response("Access to file: 'safe.txt' created."),
            _response(
                "Access to file: '..&#x5c;..&#x5c;windows&#x5c;win.ini' created."
            ),
        )
        with patch("httpx.AsyncClient", return_value=client):
            findings = await PathTraversalCheck().run(BASE, ["name"])

        assert len(findings) == 1
        assert findings[0].cwe == "CWE-22"
        assert findings[0].location == "query"
        assert ".." in findings[0].payload

    @pytest.mark.asyncio
    async def test_traversal_without_file_context_is_not_reported(self):
        from modules.scanner.active.checks.active_path_traversal import (
            PathTraversalCheck,
        )

        client = _client(
            _response("Welcome"),
            _response("Value: safe"),
            _response("Value: ../../../../etc/passwd"),
        )
        with patch("httpx.AsyncClient", return_value=client):
            findings = await PathTraversalCheck().run(BASE, ["name"])

        assert findings == []

    @pytest.mark.asyncio
    async def test_baseline_path_page_is_not_reported(self):
        from modules.scanner.active.checks.active_path_traversal import (
            PathTraversalCheck,
        )

        client = _client(
            _response("Access to file: '..\\..\\docs\\index.html' created.")
        )
        with patch("httpx.AsyncClient", return_value=client):
            findings = await PathTraversalCheck().run(BASE, ["name"])

        assert findings == []

    @pytest.mark.asyncio
    async def test_control_that_already_reflects_traversal_is_not_reported(self):
        from modules.scanner.active.checks.active_path_traversal import (
            PathTraversalCheck,
        )

        client = _client(
            _response("Welcome"),
            _response("Access to file: '..\\..\\safe' created."),
            _response("Access to file: '..\\..\\windows\\win.ini' created."),
        )
        with patch("httpx.AsyncClient", return_value=client):
            findings = await PathTraversalCheck().run(BASE, ["name"])

        assert findings == []

    def test_supported_locations_include_cookie_and_header(self):
        from modules.scanner.active.checks.active_path_traversal import (
            PathTraversalCheck,
        )

        assert {"query", "form", "cookie", "header"} <= (
            PathTraversalCheck.supported_locations
        )
