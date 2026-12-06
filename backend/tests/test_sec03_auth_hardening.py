"""SEC-03 — local API hardening against DNS rebinding and cross-site requests.

Covers the Host allowlist, Origin/Sec-Fetch-Site checks, the API-key endpoint
browser gate and the WebSocket intercept origin check.
"""
import json

import pytest
from httpx import ASGITransport, AsyncClient
from starlette.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

import main as nyx_main
from core import api_auth


def _http():
    return AsyncClient(transport=ASGITransport(app=nyx_main.app), base_url="http://test")


def _http_same_origin():
    return AsyncClient(
        transport=ASGITransport(app=nyx_main.app),
        base_url="http://127.0.0.1:8000",
    )


# ── Host parsing / allowlist ────────────────────────────────────────────────

@pytest.mark.parametrize("header,expected", [
    ("127.0.0.1", ("127.0.0.1", None)),
    ("127.0.0.1:8000", ("127.0.0.1", 8000)),
    ("LOCALHOST.:5173", ("localhost", 5173)),
    ("[::1]", ("::1", None)),
    ("[::1]:8000", ("::1", 8000)),
    ("testserver", ("testserver", None)),
])
def test_parse_host_accepts_valid_values(header, expected):
    assert api_auth._parse_host(header) == expected


@pytest.mark.parametrize("header", [
    None, "", "   ", "user@127.0.0.1", "127.0.0.1,evil.com",
    "127.0.0.1 evil.com", "127.0.0.1/evil", "127.0.0.1:abc",
    "127.0.0.1:", "127.0.0.1:0", "127.0.0.1:70000", "::1",
    "[::1", "[::1]x", "[::1]:", "[]", "[::1]:70000", "%00",
    "[fe80::1%25eth0]",
])
def test_parse_host_rejects_malformed_values(header):
    assert api_auth._parse_host(header) is None


@pytest.mark.parametrize("header", [
    "127.0.0.1", "127.0.0.1:8000", "localhost:5173", "LOCALHOST:8000",
    "localhost.:8000", "[::1]:8000",
])
def test_host_allowed_for_loopback_names(header):
    assert api_auth.host_allowed(header) is True


@pytest.mark.parametrize("header", [
    None, "", "evil.example.com", "127.0.0.1.evil.com", "localhost.evil.com",
    "127.0.0.1.nip.io", "127.0.0.1@evil.com", "127.0.0.1,evil.com",
    "localhost..", "127.0.0.2",
])
def test_host_allowed_rejects_foreign_names(header):
    assert api_auth.host_allowed(header) is False


def test_allowed_hosts_env_extends_allowlist(monkeypatch):
    monkeypatch.setenv("NYX_ALLOWED_HOSTS", "test, testserver ,proxy.local.")
    assert api_auth.host_allowed("test") is True
    assert api_auth.host_allowed("testserver:8000") is True
    assert api_auth.host_allowed("proxy.local") is True
    assert api_auth.host_allowed("evil.example.com") is False


# ── Origin validation ───────────────────────────────────────────────────────

@pytest.mark.parametrize("origin,host", [
    ("http://127.0.0.1:8000", "127.0.0.1:8000"),
    ("http://localhost:8000", "localhost:8000"),
    ("http://localhost:5173", "localhost:5173"),
    ("http://127.0.0.1:5173", "127.0.0.1:5173"),
    ("https://127.0.0.1:8443", "127.0.0.1:8443"),
])
def test_origin_allowed_for_local_ui(origin, host):
    scheme = "https" if origin.startswith("https") else "http"
    assert api_auth.origin_allowed(origin, host, scheme) is True


@pytest.mark.parametrize("origin", [
    "https://evil.example.com",
    "https://evil.example.com:8000",
    "http://127.0.0.1.evil.com",
    "http://127.0.0.1.nip.io",
    "http://127.0.0.1:9999",
    "null",
    "file:///etc/passwd",
    "",
])
def test_origin_rejected_for_foreign_sources(origin):
    assert api_auth.origin_allowed(origin, "127.0.0.1:8000") is False


# ── HTTP middleware integration ─────────────────────────────────────────────

@pytest.mark.asyncio
async def test_dns_rebinding_cannot_read_api_key():
    async with _http_same_origin() as c:
        resp = await c.get("/api/auth/key", headers={"Host": "evil.example.com"})
    assert resp.status_code == 400
    assert resp.json()["detail"] == "Invalid Host header"
    assert api_auth.API_KEY not in resp.text


@pytest.mark.asyncio
async def test_loopback_host_with_port_and_trailing_dot_is_accepted():
    async with _http_same_origin() as c:
        resp = await c.get("/healthz", headers={"Host": "localhost.:8000"})
    assert resp.status_code == 200


@pytest.mark.asyncio
async def test_cross_site_shutdown_post_is_rejected(monkeypatch):
    calls = []
    monkeypatch.setattr(nyx_main, "_begin_delayed_exit", lambda *a, **k: calls.append(1))
    async with _http_same_origin() as c:
        resp = await c.post(
            "/api/shutdown",
            content="x=1",
            headers={
                "Origin": "https://evil.example.com",
                "Content-Type": "application/x-www-form-urlencoded",
            },
        )
    assert resp.status_code == 403
    assert calls == []


@pytest.mark.asyncio
async def test_cross_site_sec_fetch_alone_is_rejected(monkeypatch):
    calls = []
    monkeypatch.setattr(nyx_main, "_begin_delayed_exit", lambda *a, **k: calls.append(1))
    async with _http_same_origin() as c:
        resp = await c.post("/api/shutdown", headers={"Sec-Fetch-Site": "cross-site"})
    assert resp.status_code == 403
    assert calls == []


@pytest.mark.asyncio
async def test_cross_site_read_is_rejected():
    async with _http_same_origin() as c:
        resp = await c.get("/api/sessions", headers={"Origin": "https://evil.example.com"})
    assert resp.status_code == 403


@pytest.mark.asyncio
async def test_same_origin_browser_post_reaches_handler(monkeypatch):
    calls = []
    monkeypatch.setattr(nyx_main, "_begin_delayed_exit", lambda *a, **k: calls.append(1))
    async with _http_same_origin() as c:
        resp = await c.post(
            "/api/shutdown",
            headers={
                "Origin": "http://127.0.0.1:8000",
                "Sec-Fetch-Site": "same-origin",
            },
        )
    assert resp.status_code == 200
    assert calls == [1]


@pytest.mark.asyncio
async def test_same_origin_get_is_served():
    async with _http_same_origin() as c:
        resp = await c.get("/api/sessions", headers={"Origin": "http://127.0.0.1:8000"})
    assert resp.status_code == 200


@pytest.mark.asyncio
async def test_suite_test_host_still_works():
    async with _http() as c:  # base_url http://test -> Host: test
        resp = await c.get("/api/sessions")
    assert resp.status_code == 200


@pytest.mark.asyncio
async def test_api_key_hidden_from_browsers():
    async with _http_same_origin() as c:
        resp = await c.get("/api/auth/key", headers={"Sec-Fetch-Site": "none"})
    assert resp.status_code == 403
    assert api_auth.API_KEY not in resp.text


@pytest.mark.asyncio
async def test_api_key_available_to_native_local_client():
    async with _http_same_origin() as c:
        resp = await c.get("/api/auth/key")
    assert resp.status_code == 200
    assert resp.text == api_auth.API_KEY


@pytest.mark.asyncio
async def test_rejected_requests_do_not_drain_rate_limit():
    async with _http_same_origin() as c:
        for _ in range(api_auth._RATE_LIMIT_BURST + 10):
            resp = await c.get("/api/sessions", headers={"Host": "evil.example.com"})
            assert resp.status_code == 400
        resp = await c.get("/api/sessions")
    assert resp.status_code == 200


# ── WebSocket origin guard ──────────────────────────────────────────────────

def test_ws_intercept_rejects_foreign_origin():
    with pytest.raises(WebSocketDisconnect) as exc:
        with TestClient(nyx_main.app).websocket_connect(
            "/api/ws/intercept", headers={"origin": "http://evil.example.com"}
        ):
            pass
    assert exc.value.code == 1008


def test_ws_intercept_accepts_local_ui_origin():
    with TestClient(nyx_main.app).websocket_connect(
        "/api/ws/intercept", headers={"origin": "http://127.0.0.1:8000"}
    ) as ws:
        ws.send_text(json.dumps({"type": "ping"}))
        message = ws.receive_json()
    assert message["type"] == "error"


def test_ws_intercept_accepts_non_browser_client():
    with TestClient(nyx_main.app).websocket_connect("/api/ws/intercept") as ws:
        ws.send_text("not-json")
        assert ws.receive_json()["type"] == "error"


def test_ws_traffic_rejects_foreign_origin():
    with pytest.raises(WebSocketDisconnect) as exc:
        with TestClient(nyx_main.app).websocket_connect(
            "/ws/traffic", headers={"origin": "http://evil.example.com"}
        ):
            pass
    assert exc.value.code == 1008
