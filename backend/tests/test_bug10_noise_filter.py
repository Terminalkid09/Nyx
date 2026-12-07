"""Regression tests for BUG-10: the proxy must not hide target traffic.

The old ``NOISE_DOMAINS`` filter matched substrings (so ``github.com`` and
``github.com.attacker.test`` were both dropped) and applied generic probe paths
to every host (so ``/generate_204`` on any target disappeared). Both behaviours
bypassed ``request.captured``, the traffic DB, the passive scanner, AuthKeeper
and the other event consumers. These tests pin the replacement: exact OS/vendor
hosts, paths scoped to their host, a kill switch and a visible counter.
"""

import pytest
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient

from core.metrics import registry
from core.proxy.addons.logger import LoggerAddon


class FakeEngine:
    port = 8080
    host = "127.0.0.1"
    current_session_id = "11111111-1111-1111-1111-111111111111"

    def __init__(self):
        self.events = []

    def emit_event(self, event):
        self.events.append(event)


class FakeRequest:
    def __init__(self, host, path="/", method="GET"):
        self.pretty_host = host
        self.path = path
        self.pretty_url = f"http://{host}{path}"
        self.method = method
        self.scheme = "http"
        self.port = 80
        self.headers = {"Host": host, "Content-Type": "application/json"}
        self.content = b'{"token": "NYX-TEST-TOKEN-NOT-REAL"}'


class FakeFlow:
    def __init__(self, host, path="/"):
        self.request = FakeRequest(host, path)
        self.response = None
        self.metadata = {}


def _addon(**kwargs):
    engine = FakeEngine()
    return LoggerAddon(engine, **kwargs), engine


@pytest.mark.parametrize("host,path", [
    ("github.com", "/"),
    ("api.github.com", "/gists"),
    ("raw.githubusercontent.com", "/owner/repo/main/payload.bin"),
    ("github.com.attacker.test", "/collect"),
    ("mygithub.com", "/"),
    ("notmsftncsi.com", "/"),
])
def test_target_and_lookalike_hosts_are_captured(host, path):
    addon, engine = _addon()
    flow = FakeFlow(host, path)

    addon.request(flow)

    assert addon._is_noise(flow) is False
    assert flow.metadata["nyx_request_id"]
    assert len(engine.events) == 1
    assert engine.events[0]["type"] == "request.captured"
    assert engine.events[0]["host"] == host


@pytest.mark.parametrize("host,path", [
    ("ocsp.digicert.com", "/"),
    ("ctldl.windowsupdate.com", "/"),
    ("www.msftconnecttest.com", "/connecttest.txt"),
    ("www.msftncsi.com", "/ncsi.txt?x=1"),
    ("connectivitycheck.gstatic.com", "/generate_204"),
    ("OCSP.DIGICERT.COM.", "/"),
])
def test_known_os_noise_is_filtered(host, path):
    addon, engine = _addon()
    flow = FakeFlow(host, path)

    assert addon._is_noise(flow) is True
    addon.request(flow)

    assert engine.events == []
    assert addon.filtered_noise_count == 1


@pytest.mark.parametrize("host,path", [
    ("example.com", "/generate_204"),
    ("example.com", "/success.txt"),
    ("example.com", "/connecttest.txt"),
    ("www.msftconnecttest.com", "/other"),
    ("github.com", "/connecttest.txt"),
])
def test_noise_paths_are_scoped_to_their_host(host, path):
    addon, _ = _addon()

    assert addon._is_noise(FakeFlow(host, path)) is False


def test_noise_filter_can_be_disabled():
    addon, engine = _addon(noise_filter_enabled=False)
    flow = FakeFlow("www.msftconnecttest.com", "/connecttest.txt")

    assert addon._is_noise(flow) is False
    addon.request(flow)

    assert len(engine.events) == 1
    assert addon.filtered_noise_count == 0


def test_filtered_noise_increments_counter_and_metric():
    before = registry.counter("proxy_requests_noise_filtered_total")
    addon, engine = _addon()

    addon.request(FakeFlow("ocsp.digicert.com", "/"))

    assert addon.filtered_noise_count == 1
    assert registry.counter("proxy_requests_noise_filtered_total") == before + 1
    assert engine.events == []


@pytest.mark.asyncio
async def test_capture_status_exposes_noise_filter_stats(monkeypatch):
    import api.routes.proxy as proxy_route

    class FakeProxy:
        capture_active = True
        tls_mitm = True

        @staticmethod
        def noise_filter_stats():
            return {"noise_filter_enabled": True, "noise_filtered": 3}

    monkeypatch.setattr(proxy_route, "_engine", FakeProxy())
    app = FastAPI()
    app.include_router(proxy_route.router)

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.get("/api/proxy/capture")

    assert response.status_code == 200
    body = response.json()
    assert body["noise_filtered"] == 3
    assert body["noise_filter_enabled"] is True
