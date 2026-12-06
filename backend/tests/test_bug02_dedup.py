"""BUG-02 regression: active-scanner deduplication must keep the parameter.

The dedup key used to be (CWE, title), so two vulnerable parameters on the same
endpoint collapsed into one finding. These tests pin the parameter in the key,
keep the intended collapse for repeated payloads on one parameter, and prove
the real SQLi check reports both parameters.
"""
from unittest.mock import AsyncMock, patch

import pytest

from modules.scanner.active.scanner import ActiveScanner
from modules.scanner.base_check import BaseCheck, CheckResult

BASE_REQUEST = {
    "method": "GET",
    "url": "http://example.test/search?q=1&name=2",
    "headers": {"Host": "example.test"},
}


class _StaticCheck(BaseCheck):
    name = "static_check"

    def __init__(self, results):
        self._results = results

    async def run(self, base_request, target_params):
        return list(self._results)


class _OtherCheck(_StaticCheck):
    name = "other_check"


def _scanner(*checks):
    scanner = ActiveScanner(event_bus=None)
    scanner._checks = list(checks)
    return scanner


def _result(param, title="Reflected XSS detected", cwe="CWE-79"):
    return CheckResult(
        triggered=True,
        severity="high",
        title=title,
        description=f"Parameter '{param}' reflects unsanitized input.",
        evidence=f"Param: {param}",
        remediation="Encode output.",
        cwe=cwe,
        param=param,
    )


@pytest.mark.asyncio
async def test_two_params_with_same_cwe_and_title_are_both_reported():
    results = await _scanner(
        _StaticCheck([_result("q"), _result("name")])
    ).run_checks(BASE_REQUEST, ["q", "name"])

    assert len(results) == 2
    assert [r["param"] for r in results] == ["q", "name"]


@pytest.mark.asyncio
async def test_repeated_payloads_on_the_same_param_still_collapse():
    results = await _scanner(
        _StaticCheck([_result("q"), _result("q"), _result("q")])
    ).run_checks(BASE_REQUEST, ["q"])

    assert len(results) == 1
    assert results[0]["param"] == "q"


@pytest.mark.asyncio
async def test_results_without_a_param_keep_old_deduplication():
    results = await _scanner(
        _StaticCheck([_result(None), _result(None)])
    ).run_checks(BASE_REQUEST, [])

    assert len(results) == 1
    assert results[0]["param"] is None


@pytest.mark.asyncio
async def test_same_title_from_different_checks_is_not_collapsed():
    results = await _scanner(
        _StaticCheck([_result("q")]),
        _OtherCheck([_result("q")]),
    ).run_checks(BASE_REQUEST, ["q"])

    assert len(results) == 2


@pytest.mark.asyncio
async def test_real_sqli_check_reports_both_vulnerable_parameters():
    from modules.scanner.active.checks.sqli import SQLiCheck

    response = AsyncMock()
    response.text = "You have an error in your SQL syntax; check the manual"
    response.status_code = 500
    response.headers = {}

    client = AsyncMock()
    client.__aenter__.return_value = client
    client.request.return_value = response

    with patch("httpx.AsyncClient", return_value=client):
        results = await _scanner(SQLiCheck()).run_checks(
            BASE_REQUEST, ["id", "user_id"]
        )

    assert len(results) == 2
    assert {r["param"] for r in results} == {"id", "user_id"}
    assert all(r["check"] == "active_sqli" for r in results)
    assert all(r["cwe"] == "CWE-89" for r in results)


@pytest.mark.asyncio
async def test_result_payload_exposes_the_param():
    results = await _scanner(
        _StaticCheck([_result("name")])
    ).run_checks(BASE_REQUEST, ["name"])

    assert results[0]["param"] == "name"


def test_check_result_param_defaults_to_none():
    assert CheckResult().param is None
