import logging
import re
import uuid
from urllib.parse import urlparse

from core.storage.models import TargetScopeRule

logger = logging.getLogger(__name__)

_ALLOWED_SCHEMES = frozenset({"http", "https"})


class ScopeViolation(Exception):
    """Raised when an active scan target is outside the configured scope."""

    def __init__(self, url: str, rule: str | None = None):
        self.url = url
        self.rule = rule
        detail = f"URL out of scope: {url}"
        if rule:
            detail += f" (rule: {rule})"
        super().__init__(detail)


def _parse_http_url(url: str):
    """Return a parsed http(s) URL, or None for anything else.

    Scope enforcement is a security control: non-web schemes, missing hosts
    and malformed ports must be rejected instead of silently allowed.
    """
    try:
        parsed = urlparse((url or "").strip())
        if (parsed.scheme or "").lower() not in _ALLOWED_SCHEMES:
            return None
        if not parsed.hostname:
            return None
        # urlparse defers the port validation until .port is read.
        parsed.port
        return parsed
    except ValueError:
        return None


def get_url_domain(url: str) -> str:
    parsed = _parse_http_url(url)
    return (parsed.hostname or "").lower() if parsed else ""


def _protocols_allow(rule: TargetScopeRule, scheme: str) -> bool:
    protocols = getattr(rule, "protocols", None) or []
    if isinstance(protocols, dict):
        protocols = [name for name, enabled in protocols.items() if enabled]
    allowed = {str(item).strip().upper() for item in protocols if str(item).strip()}
    return not allowed or scheme.upper() in allowed


def _host_matches(host: str, pattern: str) -> bool:
    candidate = (pattern or "").strip().lower().rstrip(".")
    if candidate.startswith("*."):
        candidate = candidate[2:]
    candidate = candidate.lstrip(".")
    if not candidate:
        return False
    return host == candidate or host.endswith("." + candidate)


def _path_matches(path: str, pattern: str) -> bool:
    candidate = pattern or ""
    if not candidate or candidate == "/":
        return True
    if not candidate.startswith("/"):
        candidate = "/" + candidate
    return path == candidate or path.startswith(candidate.rstrip("/") + "/")


def _match_pattern(parsed, rule: TargetScopeRule) -> bool:
    pattern = (rule.pattern or "").strip()
    if not pattern:
        return False

    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower().rstrip(".")
    port = parsed.port
    path = parsed.path or "/"

    if rule.is_regex:
        try:
            target = (
                host
                if getattr(rule, "match_domain", False)
                else f"{scheme}://{host}{path}"
            )
            return bool(re.search(pattern, target, re.IGNORECASE))
        except re.error:
            logger.warning("Ignoring invalid scope regex %r", pattern)
            return False

    raw = pattern.lower()

    # Path fragment: never match the query string (the old substring check over
    # the full URL let "/api/" in ?next=/api/ turn an out-of-scope URL in).
    if raw.startswith("/"):
        return raw in path

    # Full URL with scheme, e.g. https://example.com/api
    if "://" in raw:
        try:
            parsed_pattern = urlparse(raw)
            pattern_host = (parsed_pattern.hostname or "").lower().rstrip(".")
            pattern_port = parsed_pattern.port
        except ValueError:
            return False
        if not pattern_host or (
            parsed_pattern.scheme and parsed_pattern.scheme.lower() != scheme
        ):
            return False
        if not _host_matches(host, pattern_host):
            return False
        if pattern_port is not None and pattern_port != port:
            return False
        return _path_matches(path, parsed_pattern.path)

    # host[:port][/path] without a scheme, e.g. example.com or localhost:8000
    if "/" in raw:
        head, _, tail = raw.partition("/")
        pattern_path = "/" + tail
    else:
        head, pattern_path = raw, ""

    try:
        parsed_pattern = urlparse("//" + head)
        pattern_host = (parsed_pattern.hostname or "").lower().rstrip(".")
        pattern_port = parsed_pattern.port
    except ValueError:
        return False

    # Host-like patterns need a host boundary: "example.com" must not match
    # "example.com.evil.test". A bare word stays a path fragment.
    if pattern_host and ("." in head or ":" in head or pattern_host == "localhost"):
        if pattern_port is not None and pattern_port != port:
            return False
        if not _host_matches(host, pattern_host):
            return False
        return _path_matches(path, pattern_path)

    return raw in path


def match_url(url: str, rule: TargetScopeRule) -> bool:
    parsed = _parse_http_url(url)
    if parsed is None:
        return False
    if not _protocols_allow(rule, parsed.scheme.lower()):
        return False
    return _match_pattern(parsed, rule)


def check_scope(
    url: str, rules: list[TargetScopeRule]
) -> tuple[bool, str | None, str | None]:
    parsed = _parse_http_url(url)
    if parsed is None:
        return False, None, None

    enabled_rules = [r for r in rules if getattr(r, "enabled", True)]
    if not enabled_rules:
        return True, None, None

    includes = [r for r in enabled_rules if r.rule_type == "include"]
    excludes = [r for r in enabled_rules if r.rule_type == "exclude"]

    if includes and not excludes:
        for r in includes:
            if match_url(url, r):
                return True, r.name, "include"
        return False, None, None

    if excludes and not includes:
        for r in excludes:
            if match_url(url, r):
                return False, r.name, "exclude"
        return True, None, None

    if includes and excludes:
        matched_include = None
        for r in includes:
            if match_url(url, r):
                matched_include = r
                break
        if not matched_include:
            return False, None, None
        for r in excludes:
            if match_url(url, r):
                return False, r.name, "exclude"
        return True, matched_include.name, "include"

    return True, None, None


async def is_url_in_scope(session_id, url: str) -> tuple[bool, str | None]:
    """Async helper for callers that must decide before issuing a probe."""
    checker = make_scope_checker(session_id)
    return await checker(url)


def _coerce_session_id(value) -> uuid.UUID | None:
    if value is None:
        return None
    if isinstance(value, uuid.UUID):
        return value
    try:
        return uuid.UUID(str(value))
    except (ValueError, AttributeError, TypeError):
        return None


def make_scope_checker(session_id):
    """Build an async ``(url) -> (in_scope, rule_name)`` checker.

    The rules created from the Target Scope UI have ``session_id = NULL``
    (global). Loading only the session's own rules - as the old helper did -
    would silently ignore them and allow everything.
    """
    sid = _coerce_session_id(session_id)

    async def is_in_scope(url: str) -> tuple[bool, str | None]:
        if _parse_http_url(url) is None:
            return False, "invalid-target"

        from sqlalchemy import or_, select

        from core.storage.database import AsyncSessionLocal

        async with AsyncSessionLocal() as db:
            if sid is None:
                condition = TargetScopeRule.session_id.is_(None)
            else:
                condition = or_(
                    TargetScopeRule.session_id == sid,
                    TargetScopeRule.session_id.is_(None),
                )
            result = await db.execute(
                select(TargetScopeRule)
                .where(condition)
                .order_by(TargetScopeRule.order)
            )
            rules = list(result.scalars().all())

        in_scope, rule_name, _ = check_scope(url, rules)
        return in_scope, rule_name

    return is_in_scope
