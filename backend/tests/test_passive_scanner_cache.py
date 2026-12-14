"""Behavioural tests for the passive scanner's bounded caches and the proxy
engine lifecycle state.

These cover the two performance changes: identical responses are analysed once,
and neither the response cache nor the findings dedup set can grow without
bound. They use a counting fake check instead of the 212 real checks so the
assertion is about the scanner's control flow, not a check's detection logic.
"""
import pytest

import modules.scanner.passive.scanner as scanner_mod
from core.events.bus import EventBus
from core.proxy.engine import ProxyEngine
from modules.scanner.base_check import BaseCheck, CheckResult
from modules.scanner.passive.scanner import PassiveScanner


class CountingCheck(BaseCheck):
    name = "counting"

    def __init__(self, trigger: bool = False):
        self.runs = 0
        self.trigger = trigger

    async def run(self, event, request_data):
        self.runs += 1
        if not self.trigger:
            return []
        return [CheckResult(triggered=True, title="Test finding", cwe="CWE-79")]


def _response(**overrides):
    event = {
        "url": "http://target.test/api/items",
        "method": "GET",
        "status": 200,
        "body": "hello",
        "headers": {"content-type": "text/html"},
        "request_headers": {"content-type": "text/html"},
        "session_id": "00000000-0000-0000-0000-000000000001",
    }
    event.update(overrides)
    return event


@pytest.fixture(autouse=True)
def _no_persistence(monkeypatch):
    async def _fake_persist(*args, **kwargs):
        return None

    monkeypatch.setattr(scanner_mod, "persist_results", _fake_persist)


@pytest.mark.asyncio
async def test_identical_response_is_analysed_once():
    scanner = PassiveScanner(EventBus())
    check = CountingCheck()
    scanner.checks = [check]

    await scanner._on_response(_response())
    await scanner._on_response(_response())

    assert check.runs == 1
    assert scanner.stats["responses_seen"] == 2
    assert scanner.stats["responses_analysed"] == 1
    assert scanner.stats["duplicates_skipped"] == 1


@pytest.mark.asyncio
async def test_same_url_with_different_auth_is_analysed_again():
    """An authenticated response can differ from the anonymous one even with
    the same URL and body, so request headers are part of the fingerprint."""
    scanner = PassiveScanner(EventBus())
    check = CountingCheck()
    scanner.checks = [check]

    await scanner._on_response(_response(request_headers={"authorization": "Bearer a"}))
    await scanner._on_response(_response(request_headers={"authorization": "Bearer b"}))

    assert check.runs == 2


@pytest.mark.asyncio
async def test_duplicate_cache_is_bounded_and_evicts_oldest():
    scanner = PassiveScanner(EventBus())
    check = CountingCheck()
    scanner.checks = [check]

    # Fill beyond the cache cap: the oldest fingerprints must be evicted, so
    # the very first response is analysed again at the end.
    for index in range(scanner_mod.MAX_RESPONSE_FINGERPRINTS + 5):
        await scanner._on_response(_response(url=f"http://target.test/{index}"))

    runs_after_fill = check.runs
    await scanner._on_response(_response(url="http://target.test/0"))

    assert check.runs == runs_after_fill + 1
    assert len(scanner._response_fingerprints) == scanner_mod.MAX_RESPONSE_FINGERPRINTS


@pytest.mark.asyncio
async def test_finding_dedup_is_bounded():
    scanner = PassiveScanner(EventBus())
    scanner.checks = [CountingCheck(trigger=True)]

    for index in range(scanner_mod.MAX_SEEN_FINDINGS + 10):
        await scanner._on_response(_response(url=f"http://target.test/f/{index}"))

    assert len(scanner.seen_findings) == scanner_mod.MAX_SEEN_FINDINGS
    assert scanner.stats["findings_emitted"] == scanner_mod.MAX_SEEN_FINDINGS + 10

    # The first finding aged out of the bounded cache, so it is reported again
    # rather than silently suppressed forever.
    await scanner._on_response(_response(url="http://target.test/f/0"))
    assert scanner.stats["findings_emitted"] == scanner_mod.MAX_SEEN_FINDINGS + 11


@pytest.mark.asyncio
async def test_failed_check_is_counted_and_does_not_stop_the_others():
    class BrokenCheck(BaseCheck):
        name = "broken"

        async def run(self, event, request_data):
            raise RuntimeError("boom")

    scanner = PassiveScanner(EventBus())
    good = CountingCheck()
    scanner.checks = [BrokenCheck(), good]

    await scanner._on_response(_response())

    assert good.runs == 1
    assert scanner.stats["checks_failed"] == 1
    assert scanner.stats["checks_run"] == 2


def test_engine_lifecycle_snapshot():
    engine = ProxyEngine(EventBus())

    assert engine.state == "stopped"
    assert engine.state_snapshot()["state"] == "stopped"
    assert engine.state_snapshot()["last_error"] is None

    engine._set_state("starting")
    engine._set_state("error", "port 8080 busy")
    snapshot = engine.state_snapshot()
    assert snapshot["state"] == "error"
    assert snapshot["last_error"] == "port 8080 busy"

    engine._set_state("running")
    assert engine.state_snapshot()["last_error"] is None
