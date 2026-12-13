"""Regression checks for the command-injection and cookie probes."""
from modules.scanner.active.checks.active_cmdi import CMDI_PAYLOADS, _inject
from modules.scanner.active.checks.active_secure_cookie import SecureCookieCheck


def test_cmdi_mutates_header_cookie_and_query():
    base = {
        "method": "GET",
        "url": "http://target.test/item?id=1",
        "headers": {"X-Test": "benchmark", "Cookie": "sid=benchmark"},
        "body": "",
    }

    assert "2811" in _inject(base, "id", "; echo 2811")["url"]
    assert _inject(base, "X-Test", "; echo 2811")["headers"]["X-Test"] == "; echo 2811"
    # Cookie values are percent-encoded so the Cookie header stays valid; a
    # container that URL-decodes (the servlet idiom) sees the raw payload.
    from urllib.parse import unquote
    cookie = _inject(base, "sid", "; echo 2811")["headers"]["Cookie"]
    assert unquote(cookie) == "sid=; echo 2811"


def test_every_cmdi_probe_has_a_marker_not_present_in_the_payload():
    for payload, marker in CMDI_PAYLOADS:
        assert marker not in payload, (payload, marker)


def test_secure_cookie_check_has_expected_identity():
    assert SecureCookieCheck().name == "active_secure_cookie"
