"""Real WebSocket frame pause/edit/forward/drop, not a UI-only stub."""
import asyncio
from types import SimpleNamespace

import pytest
from mitmproxy import websocket

from modules.interceptor.engine import InterceptorEngine


class FakeMessage:
    def __init__(self, content: bytes, from_client: bool = True, is_text: bool = True):
        self.content = content
        self.from_client = from_client
        self.type = websocket.Opcode.TEXT if is_text else websocket.Opcode.BINARY
        self.timestamp = 1_800_000_000.0
        self.dropped = False
        self.injected = False

    @property
    def is_text(self):
        return self.type == websocket.Opcode.TEXT

    @property
    def text(self):
        if not self.is_text:
            raise AttributeError("binary frame")
        return self.content.decode()

    @text.setter
    def text(self, value):
        if not self.is_text:
            raise AttributeError("binary frame")
        self.content = value.encode()

    def drop(self):
        self.dropped = True


class FakeFlow:
    def __init__(self, messages):
        self.request = SimpleNamespace(
            pretty_url="https://example.test/socket",
            pretty_host="example.test",
            path="/socket",
            http_version="HTTP/1.1",
            method="GET",
        )
        self.websocket = SimpleNamespace(messages=messages, timestamp_end=None)
        self.metadata = {}
        self.injected = []

    def inject(self, from_client, content):
        self.injected.append((from_client, content))


@pytest.fixture(autouse=True)
def _no_ttl(monkeypatch):
    from core.config import settings

    monkeypatch.setattr(settings, "INTERCEPTOR_PAUSE_TTL_SECONDS", 0)


def make_engine():
    engine = InterceptorEngine(event_bus=None, proxy_engine=None)
    engine.enabled = True
    engine.ws_enabled = True
    # Test double for mitmproxy's inject.websocket command.
    engine._inject_ws_message = lambda flow, from_client, content: flow.inject(from_client, content)
    return engine


def test_websocket_frame_is_paused_and_forwarded_with_edit():
    message = FakeMessage(b"hello")
    flow = FakeFlow([message])
    engine = make_engine()

    engine.websocket_message(flow)
    assert message.dropped is True
    paused = engine.get_paused()
    assert len(paused) == 1
    assert paused[0]["kind"] == "websocket"
    assert paused[0]["direction"] == "ws_sent"
    assert paused[0]["body"] == "hello"

    asyncio.run(engine.forward_item(paused[0]["id"], {"body": "edited"}))
    assert flow.injected == [(True, b"edited")]
    assert engine.get_paused() == []


def test_binary_frame_requires_valid_hex_and_can_be_dropped():
    message = FakeMessage(bytes.fromhex("00ff10"), is_text=False)
    flow = FakeFlow([message])
    engine = make_engine()
    engine.websocket_message(flow)

    item_id = engine.get_paused()[0]["id"]
    assert engine.get_paused()[0]["body_encoding"] == "hex"
    with pytest.raises(ValueError):
        asyncio.run(engine.forward_item(item_id, {"body": "not-hex"}))
    # A rejected edit keeps the frame paused so the operator can correct it.
    assert engine.get_paused()[0]["id"] == item_id
    assert flow.injected == []

    asyncio.run(engine.forward_item(item_id, {"body": "00aa"}))
    assert flow.injected == [(True, b"\x00\xaa")]


def test_drop_drops_only_the_frame_and_releases_the_socket():
    first = FakeMessage(b"one")
    second = FakeMessage(b"two", from_client=False)
    flow = FakeFlow([first, second])
    engine = make_engine()
    engine.websocket_message(flow)

    item_id = engine.get_paused()[0]["id"]
    asyncio.run(engine.drop_item(item_id))

    # The most recent frame (the server's) is the one paused; it was already
    # dropped, and dropping in the UI only discards the replacement.
    assert second.dropped is True
    assert first.dropped is False
    assert flow.injected == []
    assert engine.get_paused() == []


def test_url_pattern_filters_frames():
    flow = FakeFlow([FakeMessage(b"hello")])
    engine = make_engine()
    engine.ws_url_pattern = r"only-this-host"

    engine.websocket_message(flow)
    assert engine.get_paused() == []


def test_clear_paused_flows_releases_websocket_without_killing_connection():
    message = FakeMessage(b"hello")
    flow = FakeFlow([message])
    engine = make_engine()
    engine.websocket_message(flow)

    engine.clear_paused_flows()

    assert message.dropped is True
    assert engine.get_paused() == []


def test_injected_replacement_is_not_paused_again():
    injected = FakeMessage(b"edited")
    injected.injected = True
    flow = FakeFlow([injected])
    engine = make_engine()

    engine.websocket_message(flow)

    assert injected.dropped is False
    assert engine.get_paused() == []
