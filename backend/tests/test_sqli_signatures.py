"""Regression coverage for SQL error signatures seen on real targets."""
import json
import re

import httpx
import pytest

from modules.scanner.active.checks.sqli import SQLI_ERROR_PATTERNS, SQLiCheck, _differential


def test_sqlite_driver_prefix_is_detected():
    # Juice Shop returns this HTML body for a UNION/incomplete-input payload.
    body = '<title>Error: SQLITE_ERROR: near "UNION": syntax error</title>'
    assert any(re.search(pattern, body, re.IGNORECASE) for pattern, _ in SQLI_ERROR_PATTERNS)


def test_known_patterns_still_match():
    samples = {
        "you have an error in your sql syntax": "MySQL",
        "ORA-01756": "Oracle",
        "pg_query(): Query failed": "PostgreSQL",
        "SQLITE_CONSTRAINT: UNIQUE constraint failed": "SQLite",
    }
    for body, db in samples.items():
        matches = [
            name
            for pattern, name in SQLI_ERROR_PATTERNS
            if re.search(pattern, body, re.IGNORECASE)
        ]
        assert db in matches, (body, matches)


def test_hidden_error_page_is_a_differential_signal():
    control = httpx.Response(200, text="normal page")
    probe = httpx.Response(500, text="Error processing request.")
    assert _differential(probe, control, "'", "nyxcontrol")


def test_safe_reflection_is_not_a_differential_signal():
    control = httpx.Response(200, text="search: nyxcontrol")
    probe = httpx.Response(200, text="search: '")
    assert not _differential(probe, control, "'", "nyxcontrol")


@pytest.mark.asyncio
async def test_json_login_bypass_is_a_finding(monkeypatch):
    """Juice Shop's login returns a token for a quote payload, not a DB error."""

    def handler(request: httpx.Request) -> httpx.Response:
        data = json.loads(request.content or b"{}")
        if "'" in str(data.get("email", "")):
            return httpx.Response(200, json={"authentication": {"token": "jwt"}})
        return httpx.Response(401, json={"message": "Invalid email or password"})

    original = httpx.AsyncClient

    class Client(original):
        def __init__(self, *args, **kwargs):
            kwargs["transport"] = httpx.MockTransport(handler)
            super().__init__(*args, **kwargs)

    monkeypatch.setattr(httpx, "AsyncClient", Client)
    result = await SQLiCheck().run(
        {
            "method": "POST",
            "url": "http://target.test/rest/user/login",
            "headers": {"Content-Type": "application/json"},
            "body": json.dumps({"email": "test@example.com", "password": "x"}),
        },
        ["email"],
    )
    assert len(result) == 1
    assert result[0].cwe == "CWE-89"
    assert "authentication bypass" in result[0].evidence


@pytest.mark.asyncio
async def test_database_error_already_in_control_is_not_a_finding(monkeypatch):
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(500, text="HSQLDB error in a generic error page")

    original = httpx.AsyncClient

    class Client(original):
        def __init__(self, *args, **kwargs):
            kwargs["transport"] = httpx.MockTransport(handler)
            super().__init__(*args, **kwargs)

    monkeypatch.setattr(httpx, "AsyncClient", Client)
    result = await SQLiCheck().run(
        {"method": "GET", "url": "http://target.test/item?q=x"}, ["q"]
    )
    assert result == []
