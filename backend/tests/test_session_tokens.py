"""Per-window tokens: root mints, child uses, revocation is immediate."""
import time

import pytest

from core import api_auth
from core.config import settings


@pytest.fixture(autouse=True)
def _clean_registry(monkeypatch):
    monkeypatch.setattr(settings, "SESSION_TOKEN_TTL_SECONDS", 3600)
    monkeypatch.setattr(settings, "SESSION_TOKEN_MAX_CHILDREN", 8)
    api_auth.SESSION_TOKENS.clear_children()
    yield
    api_auth.SESSION_TOKENS.clear_children()


def test_root_token_is_valid_and_children_are_distinct():
    registry = api_auth.SESSION_TOKENS
    assert registry.validate(api_auth.SESSION_TOKEN) is True
    first, first_expiry = registry.mint()
    second, _ = registry.mint()
    assert first != second
    assert first != api_auth.SESSION_TOKEN
    assert first_expiry > time.time()
    assert registry.validate(first) is True
    assert registry.child_count() == 2


def test_child_token_cannot_be_used_as_root():
    registry = api_auth.SESSION_TOKENS
    child, _ = registry.mint()
    assert registry.is_root(child) is False
    assert registry.is_root(api_auth.SESSION_TOKEN) is True


def test_revoked_or_expired_child_is_rejected():
    registry = api_auth.SESSION_TOKENS
    child, _ = registry.mint()
    assert registry.revoke(child) is True
    assert registry.validate(child) is False
    assert registry.revoke(child) is False

    expired, _ = registry.mint()
    # Move only this child's expiry into the past.
    registry._children[expired] = time.time() - 1
    assert registry.validate(expired) is False
    assert registry.child_count() == 0


def test_child_limit_evicts_the_oldest(monkeypatch):
    monkeypatch.setattr(settings, "SESSION_TOKEN_MAX_CHILDREN", 2)
    registry = api_auth.SESSION_TOKENS
    first, _ = registry.mint()
    second, _ = registry.mint()
    third, _ = registry.mint()
    assert registry.child_count() == 2
    assert registry.validate(first) is False
    assert registry.validate(second) is True
    assert registry.validate(third) is True


def test_root_cannot_be_revoked():
    registry = api_auth.SESSION_TOKENS
    assert registry.revoke(api_auth.SESSION_TOKEN) is False
    assert registry.validate(api_auth.SESSION_TOKEN) is True
