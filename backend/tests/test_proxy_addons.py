"""Unit tests for proxy addons."""
from types import SimpleNamespace

import pytest

from core.proxy.addons.logger import LoggerAddon
from core.proxy.addons.tls_fail import TlsFailTracker
from core.storage.traffic import _source


def _request_flow(headers=None, proxy_mode="regular", content=b""):
    request = SimpleNamespace(
        method="GET",
        pretty_host="example.com",
        pretty_url="http://example.com/a?x=1",
        path="/a?x=1",
        port=80,
        scheme="http",
        http_version="HTTP/1.1",
        headers=dict(headers or {}),
        content=content,
    )
    return SimpleNamespace(
        request=request,
        response=None,
        metadata={},
        client_conn=SimpleNamespace(
            peername=("127.0.0.1", 40000),
            proxy_mode=SimpleNamespace(type_name=proxy_mode),
        ),
    )


def _engine(capture_active=True):
    events = []

    def emit(event):
        events.append(event)

    engine = SimpleNamespace(
        port=8080,
        host="127.0.0.1",
        current_session_id="00000000-0000-0000-0000-000000000001",
        capture_active=capture_active,
        emit_event=emit,
    )
    engine.events = events
    return engine


def _flow(client_ip="192.168.1.163", host="example.com"):
    return SimpleNamespace(
        client_conn=SimpleNamespace(peername=(client_ip, 40000)),
        request=SimpleNamespace(pretty_host=host),
        response=None,
    )


def _failed(data):
    return TlsFailTracker(SimpleNamespace()).tls_failed_client(data)


class TestLoggerSelfTraffic:
    def test_local_target_on_another_port_is_captured(self):
        addon = LoggerAddon(SimpleNamespace(port=8080, host="127.0.0.1"))
        flow = SimpleNamespace(request=SimpleNamespace(pretty_host="127.0.0.1", port=3000))
        assert addon._is_self_traffic(flow) is False

    def test_only_the_proxy_listener_itself_is_dropped(self):
        addon = LoggerAddon(SimpleNamespace(port=8080, host="127.0.0.1"))
        loop = SimpleNamespace(request=SimpleNamespace(pretty_host="localhost", port=8080))
        external = SimpleNamespace(request=SimpleNamespace(pretty_host="example.com", port=8080))
        assert addon._is_self_traffic(loop) is True
        assert addon._is_self_traffic(external) is False


class TestCaptureSource:
    def test_browser_token_marks_source_and_is_removed(self, monkeypatch):
        from core.proxy.addons import logger as logger_mod

        monkeypatch.setattr(logger_mod.settings, "BROWSER_PROXY_TOKEN", "s3cret")
        engine = _engine()
        flow = _request_flow(headers={"X-Nyx-Browser-Token": "s3cret", "Host": "example.com"})

        LoggerAddon(engine).request(flow)

        assert engine.events[0]["source"] == "browser"
        assert "X-Nyx-Browser-Token" not in engine.events[0]["request_headers"]
        assert "x-nyx-browser-token" not in {k.lower() for k in flow.request.headers}
        assert flow.metadata["nyx_source"] == "browser"

    def test_wrong_or_missing_token_is_plain_proxy(self, monkeypatch):
        from core.proxy.addons import logger as logger_mod

        monkeypatch.setattr(logger_mod.settings, "BROWSER_PROXY_TOKEN", "s3cret")
        for headers in ({"X-Nyx-Browser-Token": "guess"}, {}):
            engine = _engine()
            LoggerAddon(engine).request(_request_flow(headers=headers))
            assert engine.events[0]["source"] == "proxy"

    def test_paused_manual_capture_is_not_logged(self, monkeypatch):
        from core.proxy.addons import logger as logger_mod

        monkeypatch.setattr(logger_mod.settings, "BROWSER_PROXY_TOKEN", "")
        engine = _engine(capture_active=False)
        LoggerAddon(engine).request(_request_flow(proxy_mode="regular"))
        assert engine.events == []

    def test_paused_capture_keeps_transparent_mitm(self, monkeypatch):
        from core.proxy.addons import logger as logger_mod

        monkeypatch.setattr(logger_mod.settings, "BROWSER_PROXY_TOKEN", "")
        engine = _engine(capture_active=False)
        LoggerAddon(engine).request(_request_flow(proxy_mode="transparent"))
        assert len(engine.events) == 1

    def test_storage_source_whitelist(self):
        assert _source({"source": "browser"}) == "browser"
        assert _source({"source": "repeater"}) == "proxy"
        assert _source({}) == "proxy"


class TestTlsFailTracker:
    def test_records_failed_handshake_with_sni(self):
        tracker = TlsFailTracker(SimpleNamespace())
        tracker.tls_failed_client(
            SimpleNamespace(
                conn=SimpleNamespace(
                    sni="api.example.com",
                    server_address=("93.184.216.34", 443),
                    error="certificate unknown",
                )
            )
        )
        count, hosts = tracker.snapshot()
        assert count == 1
        assert hosts[0]["host"] == "api.example.com"
        assert hosts[0]["error"] == "certificate unknown"

    def test_falls_back_to_server_address_when_no_sni(self):
        tracker = TlsFailTracker(SimpleNamespace())
        tracker.tls_failed_client(
            SimpleNamespace(
                conn=SimpleNamespace(
                    sni=None,
                    server_address=("93.184.216.34", 443),
                    error="handshake failed",
                )
            )
        )
        _, hosts = tracker.snapshot()
        assert hosts[0]["host"] == "93.184.216.34:443"

    def test_unknown_host_when_nothing_available(self):
        tracker = TlsFailTracker(SimpleNamespace())
        tracker.tls_failed_client(SimpleNamespace(conn=SimpleNamespace(sni=None, server_address=None, error=None)))
        _, hosts = tracker.snapshot()
        assert hosts[0]["host"] == "unknown"

    def test_deque_limited_to_max_failed_hosts(self):
        tracker = TlsFailTracker(SimpleNamespace())
        for i in range(25):
            tracker.tls_failed_client(
                SimpleNamespace(
                    conn=SimpleNamespace(sni=f"h{i}.com", server_address=None, error="err")
                )
            )
        count, hosts = tracker.snapshot()
        assert count == 25
        assert len(hosts) == 20  # deque maxlen
        assert hosts[0]["host"] == "h24.com"  # most recent first

    def test_reset_clears_state(self):
        tracker = TlsFailTracker(SimpleNamespace())
        tracker.tls_failed_client(
            SimpleNamespace(conn=SimpleNamespace(sni="a.com", server_address=None, error="e"))
        )
        tracker.reset()
        count, hosts = tracker.snapshot()
        assert count == 0
        assert hosts == []

    def test_snapshot_does_not_leak_mutation(self):
        tracker = TlsFailTracker(SimpleNamespace())
        tracker.tls_failed_client(
            SimpleNamespace(conn=SimpleNamespace(sni="a.com", server_address=None, error="e"))
        )
        _, hosts = tracker.snapshot()
        hosts.append({"host": "b.com", "error": "x", "ts": 0})
        assert len(tracker.snapshot()[1]) == 1