import httpx
import pytest

from modules.scanner.active.checks.xss import XssCheck


@pytest.mark.asyncio
async def test_escaped_reflection_is_not_a_finding(monkeypatch):
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"content-type": "text/html"},
            text="&lt;script&gt;alert(1)&lt;/script&gt;",
        )

    original = httpx.AsyncClient

    class Client(original):
        def __init__(self, *args, **kwargs):
            kwargs["transport"] = httpx.MockTransport(handler)
            super().__init__(*args, **kwargs)

    monkeypatch.setattr(httpx, "AsyncClient", Client)
    result = await XssCheck().run(
        {"method": "GET", "url": "http://target.test/search?q=x"}, ["q"]
    )
    assert result == []


@pytest.mark.asyncio
async def test_raw_html_reflection_is_a_finding(monkeypatch):
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"content-type": "text/html"},
            text="<html><script>alert(1)</script></html>",
        )

    original = httpx.AsyncClient

    class Client(original):
        def __init__(self, *args, **kwargs):
            kwargs["transport"] = httpx.MockTransport(handler)
            super().__init__(*args, **kwargs)

    monkeypatch.setattr(httpx, "AsyncClient", Client)
    result = await XssCheck().run(
        {"method": "GET", "url": "http://target.test/search?q=x"}, ["q"]
    )
    assert len(result) == 1
    assert result[0].cwe == "CWE-79"
