"""Regression tests for BUG-12: unvalidated extractor groups.

A negative group reached ``m.group(-1)`` and raised IndexError, and
``m.lastindex`` (the last group that *participated*) was mistaken for the
group count, so an optional group silently returned the whole match. One bad
extractor also aborted the result loop and discarded the whole response.
"""
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread

import httpx
import pytest
from pydantic import ValidationError

from api.routes.fuzzer import ExtractorConfig, FuzzCreateRequest, GrepMatchConfig
from modules.fuzzer.service import FuzzerService


# ── API validation: fail at creation, not on every response ─────────────────

def test_negative_group_is_rejected():
    with pytest.raises(ValidationError):
        ExtractorConfig(name="t", pattern=r"(a)", is_regex=True, group=-1)


def test_group_beyond_the_pattern_is_rejected():
    with pytest.raises(ValidationError):
        ExtractorConfig(name="t", pattern=r"(a)(b)?", is_regex=True, group=3)


def test_group_without_capture_groups_is_rejected():
    with pytest.raises(ValidationError):
        ExtractorConfig(name="t", pattern=r"abc", is_regex=True, group=1)


def test_valid_optional_group_is_accepted():
    cfg = ExtractorConfig(name="t", pattern=r"(a)(b)?", is_regex=True, group=2)
    assert cfg.group == 2


def test_invalid_extractor_regex_is_rejected():
    with pytest.raises(ValidationError):
        ExtractorConfig(name="t", pattern="[", is_regex=True)


def test_invalid_grep_regex_is_rejected():
    with pytest.raises(ValidationError):
        GrepMatchConfig(name="g", pattern="(", is_regex=True)


def test_plain_text_matchers_are_not_compiled():
    assert ExtractorConfig(name="t", pattern="[", is_regex=False).pattern == "["
    assert GrepMatchConfig(name="g", pattern="(", is_regex=False).pattern == "("


def test_job_request_rejects_a_bad_extractor():
    with pytest.raises(ValidationError):
        FuzzCreateRequest(
            session_id=uuid.uuid4(),
            base_request_id=uuid.uuid4(),
            request_template="GET / HTTP/1.1",
            extractors=[
                {
                    "name": "token",
                    "pattern": r"(a)",
                    "is_regex": True,
                    "group": -1,
                }
            ],
        )


# ── Extraction semantics ─────────────────────────────────────────────────────

@pytest.fixture
def service():
    # The extraction helpers do not touch the bus, DB or network.
    return FuzzerService(event_bus=None)


def test_optional_group_not_participating_returns_none(service):
    extracted = service._extract_values(
        "a",
        [{"name": "tok", "pattern": r"(a)(b)?", "is_regex": True, "group": 2}],
        uuid.uuid4(),
    )
    # Before the fix this returned "a", the whole match.
    assert extracted == {"tok": None}


def test_optional_group_present_returns_its_value(service):
    extracted = service._extract_values(
        "ab",
        [{"name": "tok", "pattern": r"(a)(b)?", "is_regex": True, "group": 2}],
        uuid.uuid4(),
    )
    assert extracted == {"tok": "b"}


def test_pattern_without_groups_cannot_return_group_one(service):
    extracted = service._extract_values(
        "abc",
        [{"name": "tok", "pattern": r"abc", "is_regex": True, "group": 1}],
        uuid.uuid4(),
    )
    assert extracted == {"tok": None}


def test_legacy_negative_group_is_isolated(service):
    extracted = service._extract_values(
        "ab",
        [{"name": "tok", "pattern": r"(a)(b)?", "is_regex": True, "group": -1}],
        uuid.uuid4(),
    )
    assert extracted == {"tok": None}


def test_one_bad_extractor_does_not_block_the_next(service):
    extracted = service._extract_values(
        "token=abc123",
        [
            {"name": "bad", "pattern": "[", "is_regex": True, "group": 0},
            {"name": "good", "pattern": r"token=(\w+)", "is_regex": True, "group": 1},
        ],
        uuid.uuid4(),
    )
    assert extracted == {"bad": None, "good": "abc123"}


def test_invalid_grep_does_not_block_the_next(service):
    matches = service._grep_values(
        "token=abc123",
        [
            {"name": "bad", "pattern": "(", "is_regex": True},
            {"name": "good", "pattern": r"token=\w+", "is_regex": True},
        ],
        uuid.uuid4(),
    )
    assert matches == {"bad": False, "good": True}


def test_valid_matchers_pass_validation(service):
    assert service.validate_matchers(
        [{"name": "tok", "pattern": r"(a)(b)?", "is_regex": True, "group": 2}],
        [{"name": "hit", "pattern": r"ok", "is_regex": True}],
    ) is None


def test_validate_matchers_reports_the_bad_entry(service):
    reason = service.validate_matchers(
        [{"name": "tok", "pattern": r"(a)", "is_regex": True, "group": 5}],
        [],
    )
    assert reason is not None
    assert "tok" in reason
    assert "group 5" in reason


# ── Defense in depth: reject before sending any traffic ─────────────────────

@pytest.mark.asyncio
async def test_run_job_rejects_invalid_config_without_sending(service, monkeypatch):
    finalized = []

    async def fake_finalize(job_id, completed, failed=False):
        finalized.append((completed, failed))

    monkeypatch.setattr(service, "_finalize_job", fake_finalize)

    await service.run_job(
        job_id=uuid.uuid4(),
        template="GET / HTTP/1.1\r\nHost: example.test\r\n\r\n",
        positions=[],
        wordlists={},
        attack_type="sniper",
        processors=[],
        grep_matches=[],
        extractors=[
            {"name": "tok", "pattern": "[", "is_regex": True, "group": 0}
        ],
        rate_limit_rps=10,
    )

    assert finalized == [(0, True)]


# ── End to end: a bad extractor no longer discards the response ─────────────

class _TokenHandler(BaseHTTPRequestHandler):
    body = b"token=abc123"

    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(self.body)))
        self.end_headers()
        self.wfile.write(self.body)

    def log_message(self, *_args):
        pass


@pytest.mark.asyncio
async def test_bad_extractor_no_longer_discards_the_response(tmp_path, monkeypatch):
    server = ThreadingHTTPServer(("127.0.0.1", 0), _TokenHandler)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        service = FuzzerService(event_bus=None, wordlists_dir=tmp_path)
        url = f"http://127.0.0.1:{server.server_address[1]}/"
        monkeypatch.setattr(
            service,
            "_parse_raw_http",
            lambda _raw: {"method": "GET", "url": url, "headers": {}, "content": None},
        )
        async with httpx.AsyncClient(timeout=10, trust_env=False) as client:
            result = await service._send_payload(
                client,
                "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
                {},
                [],
                [
                    {
                        "name": "legacy_bad",
                        "pattern": r"(a)(b)?",
                        "is_regex": True,
                        "group": -1,
                    },
                    {
                        "name": "token",
                        "pattern": r"token=(\w+)",
                        "is_regex": True,
                        "group": 1,
                    },
                ],
                uuid.uuid4(),
            )
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)

    assert result is not None
    # Before the fix the IndexError escaped to the outer handler and replaced
    # the whole result with status=None and an error.
    assert result["status"] == 200, result.get("error")
    assert result["error"] is None
    assert result["body_sha256"]
    assert result["extracted"] == {"legacy_bad": None, "token": "abc123"}
