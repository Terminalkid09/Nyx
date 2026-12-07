"""Regression tests for BUG-13: relative URLs discovered with host=''.

Relative links and relative Location headers are valid discoveries, but they
were stored raw: host was empty, identical paths from different origins
collided, and the UI could not attribute or filter them. They must be resolved
against the page that contained them; unattributable values are dropped.
"""
from unittest.mock import AsyncMock

import pytest

from modules.automation.engine import AutoScanEngine


@pytest.fixture
def engine():
    return AutoScanEngine(AsyncMock(), AsyncMock(), AsyncMock())


def _discover(engine, url, base=None, source="response_body"):
    event = {"url": base} if base else {}
    engine._add_discovered(url, source, event)
    return engine.get_discovered_urls()


def test_relative_body_link_is_resolved(engine):
    item = _discover(engine, "/api/v1/users", "https://target.test/page")[0]
    assert item["url"] == "https://target.test/api/v1/users"
    assert item["host"] == "target.test"
    assert item["source"] == "response_body"


def test_dot_relative_links_are_resolved(engine):
    _discover(engine, "./settings", "https://target.test/app/page")
    _discover(engine, "../admin", "https://target.test/app/page")
    urls = {item["url"] for item in engine.get_discovered_urls()}
    assert urls == {
        "https://target.test/app/settings",
        "https://target.test/admin",
    }


def test_bare_relative_api_path_is_resolved(engine):
    item = _discover(engine, "api/v1/users", "https://target.test/app/")[0]
    assert item["url"] == "https://target.test/app/api/v1/users"
    assert item["host"] == "target.test"


def test_protocol_relative_url_inherits_the_base_scheme(engine):
    item = _discover(engine, "//cdn.test/collect", "https://target.test/page")[0]
    assert item["url"] == "https://cdn.test/collect"
    assert item["host"] == "cdn.test"


def test_relative_redirect_is_resolved(engine):
    item = _discover(
        engine, "/login", "https://target.test/private", source="redirect"
    )[0]
    assert item["url"] == "https://target.test/login"
    assert item["source"] == "redirect"


def test_same_path_on_different_hosts_does_not_collide(engine):
    _discover(engine, "/api/v1/users", "https://a.test/page")
    _discover(engine, "/api/v1/users", "https://b.test/page")
    hosts = sorted(item["host"] for item in engine.get_discovered_urls())
    assert hosts == ["a.test", "b.test"]


def test_relative_url_without_a_base_is_dropped(engine):
    _discover(engine, "/admin")
    _discover(engine, "api/v1/users")
    assert engine.get_discovered_urls() == []


def test_non_http_schemes_are_dropped(engine):
    for value in ("javascript:alert(1)", "mailto:a@b.test", "data:text/html,x"):
        _discover(engine, value, "https://target.test/page")
    assert engine.get_discovered_urls() == []


def test_absolute_url_is_unchanged(engine):
    item = _discover(engine, "https://other.test/x?q=1", "https://target.test/page")[0]
    assert item["url"] == "https://other.test/x?q=1"
    assert item["host"] == "other.test"


def test_fragment_is_removed_and_deduplicates(engine):
    _discover(engine, "/a#one", "https://target.test/")
    _discover(engine, "/a#two", "https://target.test/")
    items = engine.get_discovered_urls()
    assert len(items) == 1
    assert items[0]["url"] == "https://target.test/a"


def test_userinfo_is_stripped(engine):
    item = _discover(
        engine, "https://user:secret@target.test/private", "https://target.test/"
    )[0]
    assert item["url"] == "https://target.test/private"
    assert "secret" not in item["url"]


def test_malformed_port_is_dropped(engine):
    _discover(engine, "https://target.test:notaport/x", "https://target.test/")
    assert engine.get_discovered_urls() == []


def test_no_discovery_has_an_empty_host(engine):
    for value, base in [
        ("/a", "https://target.test/page"),
        ("./b", "https://target.test/page"),
        ("//cdn.test/c", "https://target.test/page"),
        ("https://other.test/d", "https://target.test/page"),
    ]:
        _discover(engine, value, base)
    items = engine.get_discovered_urls()
    assert items
    assert all(item["host"] for item in items)
