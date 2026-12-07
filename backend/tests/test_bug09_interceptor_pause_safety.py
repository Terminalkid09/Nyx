"""Regression tests for BUG-09: paused flows must be bounded and releasable.

The interceptor keeps a live mitmproxy flow for every paused request. Without a
TTL or a cap, a target that emits many matching requests can hold connections
and memory forever, and a failed forward/drop decision can strand a flow. These
tests use fake flows/loops so they never touch the real proxy.
"""

import asyncio
import time
import types
import uuid

import pytest
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient

from modules.interceptor.engine import (
    InterceptorEngine,
    InvalidModificationError,
)


class RecordingEventBus:
    def __init__(self):
        self.events = []

    async def publish(self, event):
        self.events.append(event)


class FakeRequest:
    def __init__(self, url="https://target.test/resource"):
        self.method = "GET"
        self.pretty_url = url
        self.pretty_host = "target.test"
        self.path = "/resource"
        self.http_version = "HTTP/1.1"
        self.headers = {"Host": "target.test"}
        self.content = b""
        self._url = url

    @property
    def url(self):
        return self._url

    @url.setter
    def url(self, value):
        if "bad" in value:
            raise ValueError("invalid URL")
        self._url = value


class FakeResponse:
    def __init__(self):
        self.status_code = 200
        self.reason = "OK"
        self.headers = {"Content-Type": "text/plain"}
        self.content = b"ok"


class FakeFlow:
    def __init__(self, url="https://target.test/resource", direction="request"):
        self.request = FakeRequest(url)
        self.response = FakeResponse() if direction == "response" else None
        self.metadata = {}
        self.intercepted = False
        self.resumed = False
        self.killed = False
        self.kill_count = 0

    def intercept(self):
        self.intercepted = True

    def resume(self):
        self.resumed = True

    def kill(self):
        self.killed = True
        self.kill_count += 1


class ImmediateLoop:
    """A running loop stand-in that executes callbacks synchronously."""

    def is_running(self):
        return True

    def call_soon_threadsafe(self, callback, *args):
        callback(*args)


class FakeProxyEngine:
    def __init__(self):
        self.fastapi_loop = None


RULE = {
    "id": str(uuid.uuid4()),
    "enabled": True,
    "scope": "request",
    "intercept_on_match": True,
    "match_type": "url",
    "match_pattern": ".*",
    "is_regex": True,
    "order": 0,
}


@pytest.fixture
def make_engine():
    created = []

    def _make(bus, *, ttl=60.0, max_paused=10):
        engine = InterceptorEngine(
            bus,
            FakeProxyEngine(),
            pause_ttl_seconds=ttl,
            max_paused_flows=max_paused,
        )
        engine._mitmproxy_loop = ImmediateLoop()
        engine._rules_cache = [dict(RULE)]
        engine.enabled = True
        created.append(engine)
        return engine

    yield _make

    for engine in created:
        engine.clear_paused_flows()


def _wait_until(predicate, timeout=2.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if predicate():
            return True
        time.sleep(0.01)
    return predicate()


@pytest.mark.asyncio
async def test_forward_cancels_expiry_timer(make_engine, monkeypatch):
    engine = make_engine(RecordingEventBus(), ttl=0.1)
    flow = FakeFlow()
    engine._check_flow(flow, "request")
    item_id = engine.get_paused()[0]["id"]

    async def no_status(*_args, **_kwargs):
        return None

    monkeypatch.setattr(engine, "_mark_status", no_status)

    await engine.forward_item(item_id)
    time.sleep(0.25)

    assert flow.resumed is True
    assert flow.killed is False
    assert engine.get_paused() == []


def test_pause_ttl_kills_and_removes_flow(make_engine):
    engine = make_engine(RecordingEventBus(), ttl=0.05)
    flow = FakeFlow()

    engine._check_flow(flow, "request")

    assert flow.intercepted is True
    assert len(engine.get_paused()) == 1
    assert _wait_until(lambda: flow.killed)
    assert _wait_until(lambda: engine.get_paused() == [])


def test_expired_flow_emits_expired_event(make_engine, monkeypatch):
    bus = RecordingEventBus()
    engine = make_engine(bus, ttl=0.05)

    async def no_status(*_args, **_kwargs):
        return None

    monkeypatch.setattr(engine, "_mark_status", no_status)
    # The timer runs in a thread; run its small persistence/event coroutines
    # there instead of dropping them for lack of a FastAPI loop.
    engine._schedule_async = lambda coro: asyncio.run(coro)
    flow = FakeFlow()

    engine._check_flow(flow, "request")

    assert _wait_until(
        lambda: any(e["type"] == "interceptor.item.expired" for e in bus.events)
    )
    assert flow.killed is True


def test_pause_cap_evicts_oldest_and_keeps_newest(make_engine):
    engine = make_engine(RecordingEventBus(), ttl=60.0, max_paused=2)
    flows = [FakeFlow(f"https://target.test/{i}") for i in range(3)]

    for flow in flows:
        engine._check_flow(flow, "request")

    paused = engine.get_paused()
    assert len(paused) == 2
    assert flows[0].killed is True
    assert flows[1].intercepted is True
    assert flows[2].intercepted is True
    assert [item["url"] for item in paused] == [
        "https://target.test/1",
        "https://target.test/2",
    ]


def test_disabling_interception_releases_all_paused_flows(make_engine):
    engine = make_engine(RecordingEventBus(), ttl=60.0)
    flows = [FakeFlow(f"https://target.test/{i}") for i in range(2)]
    for flow in flows:
        engine._check_flow(flow, "request")

    engine.pause_intercept()

    assert engine.enabled is False
    assert all(flow.resumed for flow in flows)
    assert all(not flow.killed for flow in flows)
    assert engine.get_paused() == []


@pytest.mark.asyncio
async def test_forward_releases_flow_when_database_is_unavailable(
    make_engine, monkeypatch
):
    engine = make_engine(RecordingEventBus(), ttl=60.0)
    flow = FakeFlow()
    engine._check_flow(flow, "request")
    item_id = engine.get_paused()[0]["id"]

    import modules.interceptor.engine as engine_module

    def broken_session():
        raise RuntimeError("database down")

    monkeypatch.setattr(engine_module, "AsyncSessionLocal", broken_session)

    await engine.forward_item(item_id)

    assert flow.resumed is True
    assert flow.killed is False
    assert engine.get_paused() == []


@pytest.mark.asyncio
async def test_drop_releases_flow_when_database_is_unavailable(
    make_engine, monkeypatch
):
    engine = make_engine(RecordingEventBus(), ttl=60.0)
    flow = FakeFlow()
    engine._check_flow(flow, "request")
    item_id = engine.get_paused()[0]["id"]

    import modules.interceptor.engine as engine_module

    def broken_session():
        raise RuntimeError("database down")

    monkeypatch.setattr(engine_module, "AsyncSessionLocal", broken_session)

    await engine.drop_item(item_id)

    assert flow.killed is True
    assert flow.resumed is False
    assert engine.get_paused() == []


@pytest.mark.asyncio
async def test_invalid_modification_drops_instead_of_stranding_flow(make_engine):
    engine = make_engine(RecordingEventBus(), ttl=60.0)
    flow = FakeFlow()
    engine._check_flow(flow, "request")
    item_id = engine.get_paused()[0]["id"]

    with pytest.raises(InvalidModificationError):
        await engine.forward_item(item_id, {"url": "bad://target"})

    assert flow.killed is True
    assert flow.resumed is False
    assert engine.get_paused() == []


@pytest.mark.asyncio
async def test_missing_request_id_skips_db_but_publishes_paused_event(
    make_engine, monkeypatch
):
    bus = RecordingEventBus()
    engine = make_engine(bus, ttl=60.0)
    flow = FakeFlow()
    flow.metadata = {}

    import modules.interceptor.engine as engine_module

    def should_not_be_called():
        raise AssertionError("a random request_id must not be inserted")

    monkeypatch.setattr(engine_module, "AsyncSessionLocal", should_not_be_called)

    await engine._db_save_intercepted(str(uuid.uuid4()), flow, "request")

    assert len(bus.events) == 1
    assert bus.events[0]["type"] == "interceptor.request.paused"
    assert bus.events[0]["request_id"] is None


def test_status_reports_pause_safeguards(make_engine):
    engine = make_engine(RecordingEventBus(), ttl=42.0, max_paused=7)

    status = engine.get_status()

    assert status["enabled"] is True
    assert status["paused_count"] == 0
    assert status["max_paused"] == 7
    assert status["pause_ttl_seconds"] == 42.0


@pytest.mark.asyncio
async def test_toggle_route_uses_releasing_pause_method():
    from api.routes.interceptor import router

    class FakeEngine:
        enabled = True

        def __init__(self):
            self.pause_calls = 0

        def pause_intercept(self):
            self.pause_calls += 1
            self.enabled = False

        def resume_intercept(self):
            self.enabled = True

        def get_status(self):
            return {"enabled": self.enabled}

    fake = FakeEngine()
    app = FastAPI()
    app.include_router(router)
    app.state.interceptor_engine = fake

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.post("/api/interceptor/toggle")

    assert response.status_code == 200
    assert fake.pause_calls == 1
    assert response.json() == {"enabled": False}
