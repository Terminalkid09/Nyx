import asyncio

import httpx
import pytest

from core.http.executor import (
    CURL_CFFI_AVAILABLE,
    ExecutorConfigError,
    HttpExecutor,
    RequestSpec,
    build_raw_request,
)


def _client(handler) -> HttpExecutor:
    return HttpExecutor(transport=httpx.MockTransport(handler))


@pytest.mark.asyncio
async def test_get_preserves_body_headers_and_cookies():
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.headers["x-test"] == "1"
        return httpx.Response(
            200,
            headers={
                "Content-Type": "application/json",
                "Set-Cookie": "sid=abc; Path=/; HttpOnly",
                "X-Reply": "yes",
            },
            content=b'{"ok": true}',
        )

    result = await _client(handler).execute(
        RequestSpec(
            method="GET",
            url="https://example.com/api/items?q=1",
            headers={"X-Test": "1"},
            verify_tls=False,
        )
    )

    assert result.ok
    assert result.response.status == 200
    assert result.response.body_text == '{"ok": true}'
    assert result.response.headers["x-reply"] == "yes"
    assert result.response.cookies == {"sid": "abc"}
    assert result.response.redirect_chain[-1]["status"] == 200
    assert "GET /api/items?q=1 HTTP/1.1" in result.raw_request
    assert "X-Test: 1" in result.raw_request
    assert "200" in result.raw_response


@pytest.mark.asyncio
async def test_follow_redirects_records_every_hop():
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/start":
            return httpx.Response(302, headers={"Location": "/final"})
        return httpx.Response(200, text="done")

    result = await _client(handler).execute(
        RequestSpec(
            method="GET",
            url="https://example.com/start",
            follow_redirects=True,
        )
    )

    assert result.ok
    assert result.response.status == 200
    assert result.response.body_text == "done"
    assert [hop["status"] for hop in result.response.redirect_chain] == [302, 200]
    assert result.response.redirect_chain[0]["location"] == "/final"


@pytest.mark.asyncio
async def test_timeout_is_reported_not_raised():
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectTimeout("target timed out", request=request)

    result = await _client(handler).execute(
        RequestSpec(method="GET", url="https://example.com/slow")
    )

    assert not result.ok
    assert result.response is None
    assert result.error_kind == "timeout"
    assert "timed out" in result.error
    assert "ERROR (timeout)" in result.raw_response


@pytest.mark.asyncio
async def test_binary_body_is_not_mangled():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"Content-Type": "application/octet-stream"},
            content=b"\xff\x00\x01",
        )

    result = await _client(handler).execute(
        RequestSpec(method="GET", url="https://example.com/blob")
    )

    assert result.response.body_encoding == "hex"
    assert result.response.body_text == "ff0001"


def test_raw_request_adds_host():
    raw = build_raw_request(
        RequestSpec(
            method="POST",
            url="https://example.com/login?next=/home",
            headers={"Content-Type": "text/plain"},
            body="hello",
        )
    )
    assert raw.startswith("POST /login?next=/home HTTP/1.1")
    assert "Host: example.com" in raw
    assert raw.endswith("hello")


def test_invalid_url_is_rejected():
    with pytest.raises(ExecutorConfigError):
        RequestSpec(method="GET", url="file:///etc/passwd").normalized()


def test_oversized_body_is_rejected():
    with pytest.raises(ExecutorConfigError):
        RequestSpec(
            method="POST",
            url="https://example.com",
            body="x" * (10 * 1024 * 1024 + 1),
        ).normalized()


@pytest.mark.asyncio
@pytest.mark.skipif(not CURL_CFFI_AVAILABLE, reason="curl_cffi optional extra not installed")
async def test_curl_cffi_backend_round_trip():
    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        await reader.readuntil(b"\r\n\r\n")
        writer.write(
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
            b"Content-Length: 2\r\nConnection: close\r\n\r\nok"
        )
        await writer.drain()
        writer.close()

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    try:
        result = await HttpExecutor(backend="curl_cffi").execute(
            RequestSpec(
                method="GET",
                url=f"http://127.0.0.1:{port}/",
                impersonate="chrome",
            )
        )
        assert result.ok
        assert result.backend == "curl_cffi"
        assert result.response.status == 200
        assert result.response.body_text == "ok"
    finally:
        server.close()
        await server.wait_closed()


@pytest.mark.asyncio
async def test_stealth_headers_are_merged_before_raw_request(monkeypatch):
    from core.stealth import stealth

    captured = {}

    def fake_headers(existing):
        merged = dict(existing)
        merged.setdefault("User-Agent", "stealth-agent")
        return merged

    def handler(request: httpx.Request) -> httpx.Response:
        captured.update(request.headers)
        return httpx.Response(200, text="ok")

    monkeypatch.setattr(stealth, "headers", fake_headers)
    result = await _client(handler).execute(
        RequestSpec(
            method="GET",
            url="https://example.com/",
            stealth=True,
        )
    )
    assert result.ok
    assert captured["user-agent"] == "stealth-agent"
    assert "User-Agent: stealth-agent" in result.raw_request
