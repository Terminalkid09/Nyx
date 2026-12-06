"""SEC-07 regression: reverse-proxy (Docker) deployment.

Behind nginx every browser request reaches the API from the proxy's address,
so peer-based authentication returned 401 for every `/api/` call while the
browser had no way to obtain the key, and the WebSocket origin allowlist did
not know the deployment's port 80.

The fix adds an explicit `NYX_TRUSTED_PROXIES` list. Trust does not grant
access: for those peers Host/Origin/Sec-Fetch-Site are enforced and the API
key is still required. nginx injects that key at container start from the
secret file shared with the backend.
"""
from pathlib import Path
from types import SimpleNamespace

import pytest
from httpx import ASGITransport, AsyncClient

PROJECT_ROOT = Path(__file__).resolve().parents[2]
PROXY_PEER = "172.28.0.5"


def _client(peer: str = PROXY_PEER, host: str = "localhost") -> AsyncClient:
    from main import app

    return AsyncClient(
        transport=ASGITransport(app=app, client=(peer, 50000)),
        base_url=f"http://{host}",
    )


def _ws(origin: str) -> SimpleNamespace:
    return SimpleNamespace(headers={"origin": origin})


@pytest.fixture(autouse=True)
def _clean_proxy_env(monkeypatch):
    monkeypatch.delenv("NYX_TRUSTED_PROXIES", raising=False)
    monkeypatch.delenv("NYX_WS_ALLOWED_ORIGINS", raising=False)


# ── Proxy trust never grants access ─────────────────────────────────────────

@pytest.mark.asyncio
async def test_trusted_proxy_still_requires_api_key(monkeypatch):
    monkeypatch.setenv("NYX_TRUSTED_PROXIES", "172.28.0.0/24")
    async with _client() as client:
        response = await client.get("/api/sessions")
    assert response.status_code == 401


@pytest.mark.asyncio
async def test_trusted_proxy_with_key_reaches_api(monkeypatch):
    from core.api_auth import API_KEY

    monkeypatch.setenv("NYX_TRUSTED_PROXIES", "172.28.0.0/24")
    async with _client() as client:
        response = await client.get("/api/sessions", headers={"X-API-Key": API_KEY})
    assert response.status_code == 200


@pytest.mark.asyncio
async def test_untrusted_peer_still_requires_api_key():
    async with _client(peer="203.0.113.9") as client:
        response = await client.get("/api/sessions")
    assert response.status_code == 401


@pytest.mark.asyncio
async def test_loopback_ui_stays_keyless(monkeypatch):
    monkeypatch.setenv("NYX_TRUSTED_PROXIES", "172.28.0.0/24")
    async with _client(peer="127.0.0.1") as client:
        response = await client.get("/api/sessions")
    assert response.status_code == 200


# ── SEC-03 checks still apply through the proxy ─────────────────────────────

@pytest.mark.asyncio
async def test_trusted_proxy_rejects_foreign_origin(monkeypatch):
    from core.api_auth import API_KEY

    monkeypatch.setenv("NYX_TRUSTED_PROXIES", "172.28.0.0/24")
    async with _client() as client:
        response = await client.get(
            "/api/sessions",
            headers={"X-API-Key": API_KEY, "Origin": "http://evil.example"},
        )
    assert response.status_code == 403


@pytest.mark.asyncio
async def test_trusted_proxy_rejects_cross_site_fetch(monkeypatch):
    from core.api_auth import API_KEY

    monkeypatch.setenv("NYX_TRUSTED_PROXIES", "172.28.0.0/24")
    async with _client() as client:
        response = await client.post(
            "/api/sessions",
            json={"name": "csrf-probe", "scope": []},
            headers={"X-API-Key": API_KEY, "Sec-Fetch-Site": "cross-site"},
        )
    assert response.status_code == 403


@pytest.mark.asyncio
async def test_trusted_proxy_rejects_dns_rebinding_host(monkeypatch):
    from core.api_auth import API_KEY

    monkeypatch.setenv("NYX_TRUSTED_PROXIES", "172.28.0.0/24")
    async with _client(host="evil.example") as client:
        response = await client.get("/api/sessions", headers={"X-API-Key": API_KEY})
    # Host allowlist runs before authentication and before the route.
    assert response.status_code == 400


@pytest.mark.asyncio
async def test_browser_cannot_read_api_key_through_proxy(monkeypatch):
    from core.api_auth import API_KEY

    monkeypatch.setenv("NYX_TRUSTED_PROXIES", "172.28.0.0/24")
    async with _client() as client:
        response = await client.get(
            "/api/auth/key",
            headers={"X-API-Key": API_KEY, "Origin": "http://localhost"},
        )
    assert response.status_code == 403
    assert API_KEY not in response.text


# ── Trust list parsing ──────────────────────────────────────────────────────

def test_is_trusted_proxy_parses_cidrs(monkeypatch):
    from core.api_auth import _is_trusted_proxy

    monkeypatch.setenv(
        "NYX_TRUSTED_PROXIES",
        "not-a-cidr, 172.28.0.0/24, 2001:db8::/32",
    )
    assert _is_trusted_proxy("172.28.0.5") is True
    assert _is_trusted_proxy("2001:db8::1") is True
    assert _is_trusted_proxy("172.29.0.5") is False
    assert _is_trusted_proxy("not-an-ip") is False


def test_trusted_proxies_empty_by_default(monkeypatch):
    from core.api_auth import _trusted_proxy_networks

    monkeypatch.delenv("NYX_TRUSTED_PROXIES", raising=False)
    assert _trusted_proxy_networks() == ()


# ── WebSocket origins for proxied deployments ───────────────────────────────

def test_ws_proxy_origin_rejected_by_default():
    from core.api_auth import validate_ws_origin

    assert validate_ws_origin(_ws("http://localhost")) is False


def test_ws_proxy_origin_allowed_explicitly(monkeypatch):
    from core.api_auth import validate_ws_origin

    monkeypatch.setenv("NYX_WS_ALLOWED_ORIGINS", "http://localhost")
    assert validate_ws_origin(_ws("http://localhost")) is True


def test_ws_extra_origin_is_exact(monkeypatch):
    from core.api_auth import validate_ws_origin

    monkeypatch.setenv("NYX_WS_ALLOWED_ORIGINS", "http://localhost:8080")
    assert validate_ws_origin(_ws("http://localhost")) is False
    assert validate_ws_origin(_ws("http://localhost:8080")) is True


def test_ws_wildcard_is_ignored(monkeypatch):
    from core.api_auth import validate_ws_origin

    monkeypatch.setenv("NYX_WS_ALLOWED_ORIGINS", "*")
    assert validate_ws_origin(_ws("http://evil.example")) is False


def test_ws_extra_origin_does_not_open_foreign_hosts(monkeypatch):
    from core.api_auth import validate_ws_origin

    monkeypatch.setenv("NYX_WS_ALLOWED_ORIGINS", "http://localhost")
    assert validate_ws_origin(_ws("http://evil.example")) is False


def test_ws_malformed_port_is_rejected():
    from core.api_auth import validate_ws_origin

    assert validate_ws_origin(_ws("http://localhost:not-a-port")) is False


# ── Deployment wiring is not silently lost ──────────────────────────────────

def test_nginx_template_injects_key_at_runtime():
    template = (PROJECT_ROOT / "frontend" / "nginx.conf.template").read_text(encoding="utf-8")
    assert 'proxy_set_header X-API-Key "${NYX_API_KEY}";' in template
    assert "location /api/ws/" in template
    assert "location /ws/" in template


def test_compose_shares_the_secret_and_trusts_the_proxy():
    compose = (PROJECT_ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    assert "NYX_TRUSTED_PROXIES" in compose
    assert "NYX_WS_ALLOWED_ORIGINS" in compose
    assert "NYX_HOME: /app/data" in compose
    assert "nyx_data:/app/data:ro" in compose
