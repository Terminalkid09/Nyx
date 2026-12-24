import ipaddress
import logging
import re
import uuid
from dataclasses import dataclass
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


MAX_NETWORK_SCOPE_ENTRIES = 64
MAX_NETWORK_SCOPE_PORTS = 64
NETWORK_PROTOCOLS = frozenset({"tcp", "udp", "icmp", "icmpv6"})


class NetworkScopeError(ValueError):
    """Invalid network scope, target, port or protocol value."""


@dataclass(frozen=True)
class NetworkScopeDecision:
    allowed: bool
    reason: str | None
    rule_name: str | None
    matched_rules: tuple[str, ...]
    ports: tuple[int, ...] | None
    protocols: tuple[str, ...] | None


def parse_network_target(value: str):
    if not isinstance(value, str):
        raise NetworkScopeError(f"invalid CIDR: {value!r}")
    raw = value.strip()
    if not raw or len(raw) > 64:
        raise NetworkScopeError(f"invalid CIDR: {value!r}")
    try:
        network = ipaddress.ip_network(raw, strict=False)
    except ValueError as exc:
        raise NetworkScopeError(f"invalid CIDR: {value!r}") from exc
    if network.prefixlen == 0:
        raise NetworkScopeError("network scope must not include a /0 network")
    return network


def normalize_network_cidrs(
    values, *, field_name: str = "targets", required: bool = True
) -> list[str]:
    if values is None:
        values = []
    if not isinstance(values, (list, tuple)):
        raise NetworkScopeError(f"{field_name} must be a list of CIDRs")
    if required and not values:
        raise NetworkScopeError(f"{field_name} must contain at least one CIDR")
    if len(values) > MAX_NETWORK_SCOPE_ENTRIES:
        raise NetworkScopeError(
            f"{field_name} accepts at most {MAX_NETWORK_SCOPE_ENTRIES} entries"
        )
    normalised: list[str] = []
    for item in values:
        text = str(parse_network_target(item))
        if text not in normalised:
            normalised.append(text)
    return normalised


def normalize_network_ports(values, *, field_name: str = "ports") -> list[int]:
    if values is None:
        return []
    if not isinstance(values, (list, tuple)):
        raise NetworkScopeError(f"{field_name} must be a list of integers")
    if len(values) > MAX_NETWORK_SCOPE_PORTS:
        raise NetworkScopeError(
            f"{field_name} accepts at most {MAX_NETWORK_SCOPE_PORTS} entries"
        )
    ports: set[int] = set()
    for port in values:
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            raise NetworkScopeError(f"{field_name} must be integers between 1 and 65535")
        ports.add(port)
    return sorted(ports)


def normalize_network_protocols(values, *, field_name: str = "protocols") -> list[str]:
    if values is None:
        return []
    if not isinstance(values, (list, tuple)):
        raise NetworkScopeError(f"{field_name} must be a list of protocols")
    normalised: set[str] = set()
    for item in values:
        if not isinstance(item, str):
            raise NetworkScopeError(f"{field_name} must contain valid protocols")
        protocol = item.strip().lower()
        if protocol not in NETWORK_PROTOCOLS:
            raise NetworkScopeError(f"unsupported protocol: {item!r}")
        normalised.add(protocol)
    return sorted(normalised)


def network_contains(container_cidr: str, requested_cidr: str) -> bool:
    try:
        container = parse_network_target(container_cidr)
        requested = parse_network_target(requested_cidr)
    except NetworkScopeError:
        return False
    if container.version != requested.version:
        return False
    return requested.subnet_of(container)


def network_overlaps(first_cidr: str, second_cidr: str) -> bool:
    try:
        first = parse_network_target(first_cidr)
        second = parse_network_target(second_cidr)
    except NetworkScopeError:
        return False
    if first.version != second.version:
        return False
    return first.overlaps(second)


def _intersect_restriction(current, added):
    if not added:
        return current
    added_set = set(added)
    if current is None:
        return added_set
    return set(current) & added_set


def check_network_scope(targets, rules, *, ports=None, protocols=None) -> NetworkScopeDecision:
    try:
        requested_targets = normalize_network_cidrs(targets, field_name="targets")
        requested_ports = normalize_network_ports(ports, field_name="ports")
        requested_protocols = normalize_network_protocols(protocols, field_name="protocols")
    except NetworkScopeError:
        return NetworkScopeDecision(False, "invalid_target", None, (), None, None)

    includes = []
    excludes = []
    for rule in rules:
        if not getattr(rule, "enabled", True):
            continue
        try:
            rule_type = str(getattr(rule, "rule_type", "")).strip().lower()
            if rule_type not in {"include", "exclude"}:
                raise NetworkScopeError("invalid rule_type")
            cidr = str(parse_network_target(getattr(rule, "cidr", "")))
            rule_ports = normalize_network_ports(getattr(rule, "ports", []))
            rule_protocols = normalize_network_protocols(getattr(rule, "protocols", []))
        except NetworkScopeError:
            return NetworkScopeDecision(False, "invalid_scope_rule", None, (), None, None)
        entry = {
            "name": getattr(rule, "name", "") or "",
            "cidr": cidr,
            "ports": rule_ports,
            "protocols": rule_protocols,
        }
        (includes if rule_type == "include" else excludes).append(entry)

    if not includes:
        return NetworkScopeDecision(False, "no_scope", None, (), None, None)

    for target in requested_targets:
        for exclusion in excludes:
            if network_overlaps(target, exclusion["cidr"]):
                return NetworkScopeDecision(
                    False, "excluded", exclusion["name"] or None, (), None, None
                )

    matched: list[str] = []
    covering_rules = []
    for target in requested_targets:
        target_covered = False
        for include in includes:
            if network_contains(include["cidr"], target):
                target_covered = True
                if include["name"] and include["name"] not in matched:
                    matched.append(include["name"])
                if include not in covering_rules:
                    covering_rules.append(include)
        if not target_covered:
            return NetworkScopeDecision(False, "out_of_scope", None, (), None, None)

    effective_ports = set(requested_ports) if requested_ports else None
    effective_protocols = set(requested_protocols) if requested_protocols else None
    for include in covering_rules:
        effective_ports = _intersect_restriction(effective_ports, include["ports"])
        if effective_ports is not None and not effective_ports:
            return NetworkScopeDecision(
                False, "port_not_authorized", None, tuple(matched), None, None
            )
        effective_protocols = _intersect_restriction(
            effective_protocols, include["protocols"]
        )
        if effective_protocols is not None and not effective_protocols:
            return NetworkScopeDecision(
                False, "protocol_not_authorized", None, tuple(matched), None, None
            )

    return NetworkScopeDecision(
        True,
        None,
        matched[0] if matched else None,
        tuple(matched),
        tuple(sorted(effective_ports)) if effective_ports is not None else None,
        tuple(sorted(effective_protocols)) if effective_protocols is not None else None,
    )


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
