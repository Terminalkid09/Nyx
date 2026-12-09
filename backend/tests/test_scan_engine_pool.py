"""§11.2 — bounded check concurrency, rate limiting and resume.

The engine keeps the sequential semantics by default (``max_concurrent_checks=1``)
and only parallelises when the caller opts in.
"""
import asyncio
import time

import pytest
from pydantic import ValidationError

from modules.scanner.active.scanner import ActiveScanner, ScanOutcome
from modules.scanner.base_check import CheckResult

BASE_REQUEST = {
    "method": "GET",
    "url": "https://in.example/",
    "headers": {},
    "body": None,
}


class _TrackingCheck:
    def __init__(self, name: str, delay: float = 0.0, tracker: dict | None = None):
        self.name = name
        self.delay = delay
        self.calls = 0
        self.tracker = tracker

    async def run(self, event: dict, request_data: dict) -> list[CheckResult]:
        self.calls += 1
        if self.tracker is not None:
            self.tracker["active"] += 1
            self.tracker["max"] = max(self.tracker["max"], self.tracker["active"])
        try:
            await asyncio.sleep(self.delay)
            return []
        finally:
            if self.tracker is not None:
                self.tracker["active"] -= 1


def _scanner(*checks) -> ActiveScanner:
    scanner = ActiveScanner()
    scanner._checks = list(checks)
    return scanner


@pytest.mark.asyncio
async def test_concurrency_is_bounded_by_the_semaphore():
    tracker = {"active": 0, "max": 0}
    checks = [_TrackingCheck(f"check_{i}", 0.05, tracker) for i in range(6)]

    started = time.monotonic()
    outcome = await _scanner(*checks).scan(
        BASE_REQUEST, ["q"], check_timeout=2, total_budget=10,
        max_concurrent_checks=3,
    )
    elapsed = time.monotonic() - started

    assert isinstance(outcome, ScanOutcome)
    assert tracker["max"] <= 3
    assert tracker["max"] >= 2
    assert outcome.checks_run == 6
    assert sorted(outcome.completed_checks) == [f"check_{i}" for i in range(6)]
    # 6 x 50ms sequential would be 0.3s; three workers finish in ~0.1s.
    assert elapsed < 0.28


@pytest.mark.asyncio
async def test_rate_limit_spaces_check_starts():
    checks = [_TrackingCheck(f"check_{i}") for i in range(3)]

    started = time.monotonic()
    await _scanner(*checks).scan(
        BASE_REQUEST, ["q"], check_timeout=2, total_budget=10,
        max_concurrent_checks=1, rate_limit_per_second=20.0,
    )
    elapsed = time.monotonic() - started

    # 20/s => 50ms between starts; the first starts immediately.
    assert elapsed >= 0.08


@pytest.mark.asyncio
async def test_completed_checks_are_skipped_on_resume():
    first = _TrackingCheck("first")
    second = _TrackingCheck("second")

    outcome = await _scanner(first, second).scan(
        BASE_REQUEST, ["q"], check_timeout=2, total_budget=10,
        completed_checks=["first"],
    )

    assert first.calls == 0
    assert second.calls == 1
    assert outcome.skipped_checks == 1
    assert outcome.completed_checks == ["second"]
    assert outcome.checks_total == 2
    assert outcome.checks_run == 1


@pytest.mark.asyncio
async def test_failed_or_timed_out_checks_are_not_marked_completed():
    class _Hanging(_TrackingCheck):
        async def run(self, event, request_data):
            self.calls += 1
            await asyncio.sleep(10)
            return []

    hanging = _Hanging("hanging")

    outcome = await _scanner(hanging).scan(
        BASE_REQUEST, ["q"], check_timeout=0.05, total_budget=5,
    )

    assert outcome.timed_out is True
    assert outcome.completed_checks == []


@pytest.mark.asyncio
async def test_invalid_pool_settings_are_rejected():
    scanner = _scanner(_TrackingCheck("c"))

    with pytest.raises(ValueError):
        await scanner.scan(BASE_REQUEST, ["q"], max_concurrent_checks=0)
    with pytest.raises(ValueError):
        await scanner.scan(BASE_REQUEST, ["q"], rate_limit_per_second=-1)


class TestAPIFields:
    def test_defaults_and_validation(self):
        from api.routes.active_scanner import ActiveScanRequest

        body = ActiveScanRequest(base_request=BASE_REQUEST, target_params=["q"])
        assert body.max_concurrent_checks == 4
        assert body.rate_limit_per_second == 0.0
        assert body.completed_checks is None

        with pytest.raises(ValidationError):
            ActiveScanRequest(
                base_request=BASE_REQUEST, target_params=[], max_concurrent_checks=0
            )
        with pytest.raises(ValidationError):
            ActiveScanRequest(
                base_request=BASE_REQUEST, target_params=[], max_concurrent_checks=17
            )
        with pytest.raises(ValidationError):
            ActiveScanRequest(
                base_request=BASE_REQUEST, target_params=[], rate_limit_per_second=-1
            )

    @pytest.mark.asyncio
    async def test_route_passes_pool_and_resume_fields(self, monkeypatch):
        from types import SimpleNamespace

        from api.routes.active_scanner import ActiveScanRequest, run_active_scan

        captured: dict = {}

        class _OutcomeScanner:
            async def scan(self, *args, **kwargs):
                captured.update(kwargs)
                return ScanOutcome(
                    results=[], checks_total=2, checks_run=1,
                    completed_checks=["second"], skipped_checks=1,
                )

        async def allow(url: str):
            return True, None

        monkeypatch.setattr(
            "api.routes.active_scanner.make_scope_checker", lambda sid: allow
        )
        request = SimpleNamespace(
            app=SimpleNamespace(
                state=SimpleNamespace(active_scanner=_OutcomeScanner())
            )
        )
        body = ActiveScanRequest(
            base_request=BASE_REQUEST,
            target_params=["q"],
            completed_checks=["first"],
            max_concurrent_checks=2,
            rate_limit_per_second=5.0,
        )

        response = await run_active_scan(body, request)

        assert captured["completed_checks"] == ["first"]
        assert captured["max_concurrent_checks"] == 2
        assert captured["rate_limit_per_second"] == 5.0
        assert response.completed_checks == ["second"]
        assert response.skipped_checks == 1
