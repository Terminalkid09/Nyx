"""The crawler must follow the proxy port the engine actually bound.

The route used to construct CrawlerService with its 8080 default. When the
engine moved to a neighbouring port (8080 busy, which the desktop handles
automatically), every crawler navigation went through the wrong proxy and the
job appeared to hang until its timeouts.
"""

import uuid
from types import SimpleNamespace

import pytest

from api.routes import crawler as route


def _request(port: int | None):
    state = SimpleNamespace()
    if port is not None:
        state.proxy_engine = SimpleNamespace(port=port)
    return SimpleNamespace(app=SimpleNamespace(state=state))


async def _allow(*_args, **_kwargs):
    return True, "ok", ""


@pytest.fixture
def crawl_request(monkeypatch):
    monkeypatch.setattr(route, "authorize", _allow)
    monkeypatch.setattr(route, "ensure_authorized", lambda *_args: None)
    return route.CrawlStartRequest(
        start_url="http://127.0.0.1/",
        max_pages=1,
        session_id=str(uuid.uuid4()),
    )


@pytest.mark.asyncio
async def test_start_passes_the_live_proxy_port(monkeypatch, crawl_request):
    captured = {}

    def fake_run(job_id, body, proxy_port=8080):
        captured["proxy_port"] = proxy_port

    monkeypatch.setattr(route, "_run_crawl_in_background", fake_run)
    await route.start_crawl(crawl_request, _request(9123))
    assert captured["proxy_port"] == 9123


@pytest.mark.asyncio
async def test_start_falls_back_to_8080_without_an_engine(monkeypatch, crawl_request):
    captured = {}

    def fake_run(job_id, body, proxy_port=8080):
        captured["proxy_port"] = proxy_port

    monkeypatch.setattr(route, "_run_crawl_in_background", fake_run)
    await route.start_crawl(crawl_request, _request(None))
    assert captured["proxy_port"] == 8080
