import asyncio

import pytest

from core.http.executor import ExecutionResult, ResponseData


def _ok_result(spec, status=200, body='{"ok":true}', elapsed=150):
    return ExecutionResult(
        request=spec,
        response=ResponseData(
            status=status,
            reason="OK",
            headers={"Content-Type": "application/json"},
            body_bytes=body.encode(),
            body_text=body,
            content_type="application/json",
            size_bytes=len(body),
            http_version="HTTP/2",
            elapsed_ms=elapsed,
            redirect_chain=[{"url": spec.url, "status": status, "location": None}],
            set_cookie=["sid=abc; Path=/"],
            cookies={"sid": "abc"},
        ),
        raw_request="GET / HTTP/2\r\n\r\n",
        raw_response=f"HTTP/2 {status} OK\r\n\r\n{body}",
        timing={"total_ms": elapsed},
    )


class OkExecutor:
    def __init__(self):
        self.specs = []

    async def execute(self, spec):
        self.specs.append(spec)
        return _ok_result(spec)


class TimeoutExecutor:
    async def execute(self, spec):
        return ExecutionResult(
            request=spec,
            response=None,
            raw_request="GET / HTTP/1.1\r\n\r\n",
            raw_response="ERROR (timeout): timed out",
            error="timed out",
            error_kind="timeout",
            timing={"total_ms": 5},
        )


class ErrorExecutor:
    async def execute(self, spec):
        return ExecutionResult(
            request=spec,
            response=None,
            raw_request="GET / HTTP/1.1\r\n\r\n",
            raw_response="ERROR (network): connection refused",
            error="connection refused",
            error_kind="network",
            timing={"total_ms": 2},
        )


class TestRepeaterService:
    def test_create_tab(self):
        from modules.repeater.service import RepeaterService
        svc = RepeaterService()
        tab = svc.create_tab("test-tab")
        assert tab.name == "test-tab"
        assert tab.id is not None
        assert len(tab.request_history) == 0

    def test_create_tab_with_request_data(self):
        from modules.repeater.service import RepeaterService
        svc = RepeaterService()
        tab = svc.create_tab("imported", {"method": "POST", "url": "https://example.com/api"})
        assert len(tab.request_history) == 1
        assert tab.request_history[0].method == "POST"
        assert tab.request_history[0].url == "https://example.com/api"

    def test_close_tab(self):
        from modules.repeater.service import RepeaterService
        svc = RepeaterService()
        tab = svc.create_tab("test")
        assert svc.close_tab(tab.id) is True
        assert svc.close_tab(tab.id) is False

    def test_get_tabs(self):
        from modules.repeater.service import RepeaterService
        svc = RepeaterService()
        svc.create_tab("a")
        svc.create_tab("b")
        assert len(svc.get_tabs()) == 2

    def test_get_tab_not_found(self):
        from modules.repeater.service import RepeaterService
        svc = RepeaterService()
        assert svc.get_tab("nonexistent") is None

    def test_get_history_empty(self):
        from modules.repeater.service import RepeaterService
        svc = RepeaterService()
        tab = svc.create_tab("test")
        assert svc.get_history(tab.id) == []


class TestRepeaterSendRequest:
    @pytest.mark.asyncio
    async def test_send_request_success(self):
        from modules.repeater.service import RepeaterService

        executor = OkExecutor()
        svc = RepeaterService(executor=executor)
        tab = svc.create_tab("test")
        result = await svc.send_request(
            tab.id,
            "GET",
            "https://example.com",
            {},
            None,
            http_version="2",
        )
        assert result["status"] == 200
        assert result["body"] == '{"ok":true}'
        assert result["time_ms"] == 150
        assert result["http_version"] == "HTTP/2"
        assert result["redirect_chain"][0]["status"] == 200
        assert executor.specs[0].http_version == "2"

    @pytest.mark.asyncio
    async def test_send_request_timeout(self):
        from modules.repeater.service import RepeaterService

        svc = RepeaterService(executor=TimeoutExecutor())
        tab = svc.create_tab("test")
        result = await svc.send_request(tab.id, "GET", "https://example.com", {}, None)
        assert result["status"] == 504
        assert "timed out" in result["body"]
        assert result["error_kind"] == "timeout"

    @pytest.mark.asyncio
    async def test_send_request_error(self):
        from modules.repeater.service import RepeaterService

        svc = RepeaterService(executor=ErrorExecutor())
        tab = svc.create_tab("test")
        result = await svc.send_request(tab.id, "GET", "https://example.com", {}, None)
        assert result["status"] == 0
        assert "connection refused" in result["body"]

    def test_send_request_tab_not_found(self):
        from modules.repeater.service import RepeaterService
        svc = RepeaterService()
        result = asyncio.run(svc.send_request("nonexistent", "GET", "https://example.com", {}, None))
        assert result is None

    @pytest.mark.asyncio
    async def test_cookies_are_kept_per_tab(self):
        from modules.repeater.service import RepeaterService

        executor = OkExecutor()
        svc = RepeaterService(executor=executor)
        tab = svc.create_tab("login")
        await svc.send_request(tab.id, "GET", "https://example.com/login", {}, None)
        await svc.send_request(tab.id, "GET", "https://example.com/home", {}, None)
        assert executor.specs[1].headers["Cookie"] == "sid=abc"
