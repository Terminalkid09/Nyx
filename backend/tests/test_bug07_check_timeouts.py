"""BUG-07 regression: active checks run under hard time limits.

A probe that hangs (tarpit, slow-drip target, blocking socket) used to stall
the whole active scan: ``run_checks`` awaited every check without a deadline,
so the API request, the AutoScan queue and every other coroutine behind the
same event loop waited forever. These tests pin:

  * a per-check deadline that cancels the hung check and keeps scanning;
  * a whole-scan budget that truncates the scan and reports partial results;
  * ``run_checks`` keeping its historical ``list[dict]`` contract;
  * the API exposing ``timed_out``/``truncated`` and accepting tighter limits;
  * blocking TLS probes running in a worker thread, not on the event loop.
"""
import asyncio
import contextlib
import socket
import threading
import time

import pytest
from pydantic import ValidationError

from modules.scanner.active.scanner import ActiveScanner, ScanOutcome
from modules.scanner.base_check import CheckResult


class _FastCheck:
    name = "fast_check"

    def __init__(self):
        self.calls = 0

    async def run(self, base_request, target_params):
        self.calls += 1
        return [CheckResult(
            triggered=True,
            severity="high",
            title="Fast finding",
            description="A finding produced before another check hangs.",
            cwe="CWE-79",
            param="q",
        )]


class _HangingCheck:
    name = "hanging_check"

    def __init__(self):
        self.calls = 0

    async def run(self, base_request, target_params):
        self.calls += 1
        await asyncio.sleep(3600)


class _BlockingProbeCheck:
    """Mimics a check whose real work is a blocking socket call."""

    name = "blocking_probe_check"

    async def run(self, base_request, target_params):
        from modules.scanner.active.checks.tls_probe import probe_tls

        await asyncio.to_thread(probe_tls, base_request["url"])
        return []


def _scanner(*checks) -> ActiveScanner:
    scanner = ActiveScanner(event_bus=None)
    scanner._checks = list(checks)
    return scanner


def _base(url: str = "https://in.example/") -> dict:
    return {"method": "GET", "url": url, "headers": {}, "body": None}


@pytest.mark.asyncio
async def test_hung_check_is_cancelled_and_the_scan_continues():
    hanging = _HangingCheck()
    fast = _FastCheck()

    outcome = await _scanner(hanging, fast).scan(
        _base(), ["q"], check_timeout=0.1, total_budget=5
    )

    assert isinstance(outcome, ScanOutcome)
    assert outcome.timed_out is True
    assert outcome.truncated is False
    assert hanging.calls == 1
    assert fast.calls == 1
    assert len(outcome.results) == 1
    assert outcome.checks_run == 2
    assert outcome.checks_total == 2
    assert outcome.elapsed_seconds < 2


@pytest.mark.asyncio
async def test_results_from_completed_checks_survive_a_later_timeout():
    fast = _FastCheck()
    hanging = _HangingCheck()

    outcome = await _scanner(fast, hanging).scan(
        _base(), ["q"], check_timeout=0.1, total_budget=5
    )

    assert [r["check"] for r in outcome.results] == ["fast_check"]
    assert outcome.timed_out is True


@pytest.mark.asyncio
async def test_total_budget_truncates_the_scan():
    first, second, third = _HangingCheck(), _HangingCheck(), _HangingCheck()
    first.name, second.name, third.name = "hang_one", "hang_two", "hang_three"

    outcome = await _scanner(first, second, third).scan(
        _base(), ["q"], check_timeout=0.1, total_budget=0.15
    )

    # The budget runs out after at most two checks; the third never starts.
    assert outcome.timed_out is True
    assert outcome.truncated is True
    assert 1 <= outcome.checks_run <= 2
    assert third.calls == 0
    assert outcome.checks_total == 3
    assert outcome.elapsed_seconds < 1.5


@pytest.mark.asyncio
async def test_scan_within_budget_is_not_flagged():
    fast = _FastCheck()

    outcome = await _scanner(fast).scan(
        _base(), ["q"], check_timeout=1, total_budget=5
    )

    assert outcome.timed_out is False
    assert outcome.truncated is False
    assert outcome.checks_run == 1
    assert len(outcome.results) == 1


@pytest.mark.asyncio
async def test_run_checks_keeps_returning_a_plain_list():
    results = await _scanner(_FastCheck()).run_checks(
        _base(), ["q"], check_timeout=1, total_budget=5
    )

    assert isinstance(results, list)
    assert results[0]["check"] == "fast_check"


@pytest.mark.asyncio
async def test_non_positive_limits_are_rejected():
    scanner = _scanner(_FastCheck())

    with pytest.raises(ValueError):
        await scanner.scan(_base(), ["q"], check_timeout=0, total_budget=5)
    with pytest.raises(ValueError):
        await scanner.scan(_base(), ["q"], check_timeout=1, total_budget=0)


def test_depth_profiles_carry_increasing_time_limits():
    from modules.scanner.scan_depth import get_depth

    fast = get_depth("fast")
    balanced = get_depth("balanced")
    deep = get_depth("deep")

    assert 0 < fast.check_timeout_seconds < balanced.check_timeout_seconds < deep.check_timeout_seconds
    assert 0 < fast.total_budget_seconds < balanced.total_budget_seconds < deep.total_budget_seconds
    assert (balanced.check_timeout_seconds, balanced.total_budget_seconds) == (60.0, 600.0)


def test_api_rejects_invalid_budgets():
    from api.routes.active_scanner import ActiveScanRequest

    with pytest.raises(ValidationError):
        ActiveScanRequest(base_request=_base(), target_params=[], check_timeout=0)
    with pytest.raises(ValidationError):
        ActiveScanRequest(base_request=_base(), target_params=[], total_budget=0)
    with pytest.raises(ValidationError):
        ActiveScanRequest(base_request=_base(), target_params=[], total_budget=86401)


@pytest.mark.asyncio
async def test_api_returns_timeout_metadata_and_passes_limits(monkeypatch):
    from types import SimpleNamespace

    from api.routes.active_scanner import ActiveScanRequest, run_active_scan

    outcome = ScanOutcome(
        results=[],
        timed_out=True,
        truncated=False,
        checks_run=2,
        checks_total=7,
        elapsed_seconds=2.5,
    )

    class _OutcomeScanner:
        def __init__(self):
            self.kwargs: dict = {}

        async def scan(self, *args, **kwargs):
            self.kwargs = kwargs
            return outcome

    fake = _OutcomeScanner()

    async def allow(url: str):
        return True, None

    monkeypatch.setattr("api.routes.active_scanner.make_scope_checker", lambda sid: allow)
    request = SimpleNamespace(
        app=SimpleNamespace(state=SimpleNamespace(active_scanner=fake))
    )
    body = ActiveScanRequest(
        base_request=_base(),
        target_params=["q"],
        checks=["hanging_check"],
        check_timeout=2.5,
        total_budget=9,
    )

    response = await run_active_scan(body, request)

    assert response.timed_out is True
    assert response.truncated is False
    assert response.checks_run == 2
    assert response.checks_total == 7
    assert response.elapsed_seconds == 2.5
    assert fake.kwargs["check_timeout"] == 2.5
    assert fake.kwargs["total_budget"] == 9


def _start_tls_tarpit():
    """Accept TCP connections, swallow the ClientHello, never answer."""
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("127.0.0.1", 0))
    server.listen(5)
    server.settimeout(0.1)
    port = server.getsockname()[1]
    stopped = threading.Event()

    def serve():
        while not stopped.is_set():
            try:
                conn, _ = server.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                conn.settimeout(2.0)
                conn.recv(4096)
                stopped.wait(0.7)
            except OSError:
                pass
            finally:
                conn.close()
        with contextlib.suppress(OSError):
            server.close()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    return port, server, thread, stopped


@pytest.mark.asyncio
async def test_blocking_tls_probe_does_not_freeze_the_event_loop():
    port, server, thread, stopped = _start_tls_tarpit()
    scanner = _scanner(_BlockingProbeCheck())
    ticks = 0

    async def ticker():
        nonlocal ticks
        while True:
            await asyncio.sleep(0.02)
            ticks += 1

    tick_task = asyncio.create_task(ticker())
    started = time.monotonic()
    try:
        outcome = await scanner.scan(
            _base(f"https://127.0.0.1:{port}/"),
            ["q"],
            check_timeout=0.25,
            total_budget=2,
        )
        elapsed = time.monotonic() - started
    finally:
        tick_task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await tick_task
        stopped.set()
        thread.join(timeout=2)
        with contextlib.suppress(OSError):
            server.close()

    assert outcome.timed_out is True
    # If probe_tls ran on the loop, the timeout itself could not fire until the
    # tarpit closed (~0.7s) and the ticker would not advance at all.
    assert elapsed < 0.6
    assert ticks >= 5
