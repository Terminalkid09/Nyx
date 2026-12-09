"""§11.6 — headless scan CLI."""
import json
from types import SimpleNamespace

import pytest

import cli
from modules.scanner.active.scanner import ScanOutcome


class _FakeScanner:
    def __init__(self):
        self.calls = []

    async def scan(self, base, params, **kwargs):
        self.calls.append({"base": base, "params": params, **kwargs})
        return ScanOutcome(
            results=[
                {
                    "check": "active_sqli",
                    "severity": "high",
                    "title": "SQL injection",
                    "description": "error",
                    "evidence": "payload",
                    "remediation": "parameterise",
                    "cwe": "CWE-89",
                    "param": "q",
                }
            ],
            checks_run=3,
            checks_total=4,
            elapsed_seconds=0.1,
        )


@pytest.fixture
def fake_scanner(monkeypatch):
    scanner = _FakeScanner()
    monkeypatch.setattr(cli, "ActiveScanner", lambda: scanner)
    monkeypatch.setattr("core.storage.database.init_db", lambda: _noop())
    return scanner


async def _noop():
    return None


@pytest.fixture(autouse=True)
def _allow_scope(monkeypatch):
    async def allow(url):
        return True, None

    monkeypatch.setattr(cli, "make_scope_checker", lambda sid: allow)


def test_cli_fails_on_high_and_writes_report(fake_scanner, tmp_path, capsys):
    out = tmp_path / "report.json"
    code = cli.main([
        "scan", "--target", "https://example.test/search?q=1",
        "--fail-on", "high", "--out", str(out), "--concurrency", "2",
    ])

    assert code == 1
    report = json.loads(out.read_text(encoding="utf-8"))
    assert report["target"] == "https://example.test/search?q=1"
    assert report["passed"] is False
    assert report["summary"]["high"] == 1
    assert report["findings"][0]["cwe"] == "CWE-89"
    assert report["checks_run"] == 3
    assert fake_scanner.calls[0]["max_concurrent_checks"] == 2


def test_cli_below_threshold_exits_zero(fake_scanner, capsys, tmp_path):
    out = tmp_path / "report.json"
    code = cli.main([
        "scan", "--target", "https://example.test/",
        "--fail-on", "critical", "--out", str(out),
    ])

    assert code == 0
    assert json.loads(out.read_text(encoding="utf-8"))["passed"] is True


def test_cli_fail_on_none_never_fails(fake_scanner, tmp_path):
    code = cli.main([
        "scan", "--target", "https://example.test/",
        "--fail-on", "none", "--out", str(tmp_path / "r.json"),
    ])
    assert code == 0


def test_cli_scope_allowlist_rejects_other_hosts():
    async def allow(url):
        return True, None

    checker = cli._build_scope_checker(None, ["example.test"])
    allowed, _ = asyncio_run(checker("https://api.example.test/x"))
    denied, rule = asyncio_run(checker("https://evil.test/x"))

    assert allowed is True
    assert denied is False
    assert rule == "cli-scope"


def asyncio_run(coro):
    import asyncio

    return asyncio.run(coro)


def test_cli_rejects_non_http_target(fake_scanner, capsys):
    code = cli.main(["scan", "--target", "file:///etc/passwd"])
    assert code == 2
    assert "http(s)" in capsys.readouterr().err


def test_cli_rejects_bad_header(fake_scanner):
    code = cli.main([
        "scan", "--target", "https://example.test/", "--header", "nocolon",
    ])
    assert code == 2


def test_cli_parses_query_parameters(fake_scanner, tmp_path):
    cli.main([
        "scan", "--target", "https://example.test/?q=1&lang=it",
        "--out", str(tmp_path / "r.json"),
    ])
    assert fake_scanner.calls[0]["params"] == ["q", "lang"]
