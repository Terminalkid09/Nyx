"""One authorization check for every outbound active probe.

Two independent gates, both fail-closed:

1. **Session scope** — the include/exclude rules the user configured for the
   session that produced the request.
2. **Rules of Engagement** — active, correctly signed profiles (F-01).

With no scope rules and no RoE profiles, both gates allow (the desktop
workflow); with any rule or profile configured, a probe must satisfy it.
"""
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone

from core.config import settings
from core.roe import (
    authorize_url,
    network_policy_allows,
    network_policy_from_model,
    verify_network_policy,
)
from core.scope import (
    NetworkScopeError,
    check_network_scope,
    is_url_in_scope,
    normalize_network_cidrs,
    normalize_network_ports,
    normalize_network_protocols,
)


def _as_uuid(value):
    """Accept the UUID objects routes get from the DB and the strings they
    receive from API bodies. The scope query binds a UUID column, so passing a
    raw string raised ``'str' object has no attribute 'hex'`` and turned every
    gated job into an error instead of a decision."""
    if value is None or isinstance(value, uuid.UUID):
        return value
    try:
        return uuid.UUID(str(value))
    except (TypeError, ValueError):
        return None


@dataclass(frozen=True)
class NetworkAuthorizationGrant:
    session_id: str
    roe_profile_id: str
    roe_profile_name: str
    roe_signature: str
    targets: tuple[str, ...]
    ports: tuple[int, ...] | None
    protocols: tuple[str, ...] | None
    peer_limit: int
    session_limit: int
    matched_scope_rules: tuple[str, ...]
    authorized_at: datetime

    def snapshot(self) -> dict:
        return {
            "session_id": self.session_id,
            "roe_profile_id": self.roe_profile_id,
            "roe_profile_name": self.roe_profile_name,
            "roe_signature": self.roe_signature,
            "targets": list(self.targets),
            "ports": list(self.ports) if self.ports is not None else None,
            "protocols": list(self.protocols) if self.protocols is not None else None,
            "peer_limit": self.peer_limit,
            "session_limit": self.session_limit,
            "matched_scope_rules": list(self.matched_scope_rules),
            "authorized_at": self.authorized_at.isoformat(),
        }


@dataclass(frozen=True)
class NetworkAuthorizationResult:
    allowed: bool
    reason: str | None = None
    detail: str | None = None
    grant: NetworkAuthorizationGrant | None = None


def _utc_now(value: datetime | None) -> datetime:
    if value is None:
        return datetime.now(timezone.utc)
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _intersect_policy(current: tuple | None, policy_values: list) -> tuple | None:
    if not policy_values:
        return current
    restricted = set(policy_values)
    if current is None:
        return tuple(sorted(restricted))
    return tuple(sorted(set(current) & restricted))


async def authorize_network_start(
    *,
    session_id,
    roe_profile_id,
    targets,
    ports=None,
    protocols=None,
    peer_count: int = 1,
    now: datetime | None = None,
) -> NetworkAuthorizationResult:
    """Fail-closed authorization gate for remote interception start."""
    raw_session = session_id
    sid = _as_uuid(session_id)
    if raw_session is None:
        return NetworkAuthorizationResult(False, "missing_session", "session_id is required")
    if sid is None:
        return NetworkAuthorizationResult(False, "invalid_session", "session_id is not a valid UUID")

    raw_roe = roe_profile_id
    rid = _as_uuid(roe_profile_id)
    if raw_roe is None:
        return NetworkAuthorizationResult(False, "missing_roe_profile", "roe_profile_id is required")
    if rid is None:
        return NetworkAuthorizationResult(False, "invalid_roe_profile", "roe_profile_id is not a valid UUID")

    try:
        normalised_targets = normalize_network_cidrs(targets, field_name="targets")
        normalised_ports = normalize_network_ports(ports, field_name="ports")
        normalised_protocols = normalize_network_protocols(protocols, field_name="protocols")
    except NetworkScopeError as exc:
        return NetworkAuthorizationResult(False, "invalid_request", str(exc))
    if isinstance(peer_count, bool) or not isinstance(peer_count, int) or peer_count < 1:
        return NetworkAuthorizationResult(False, "invalid_request", "peer_count must be a positive integer")

    from sqlalchemy import func, or_, select

    from core.storage.database import AsyncSessionLocal
    from core.storage.models import (
        NetworkRoEProfile,
        NetworkScopeRule,
        RemoteInterceptionSession,
        Session,
    )

    async with AsyncSessionLocal() as db:
        session_exists = await db.scalar(select(Session.id).where(Session.id == sid))
        if session_exists is None:
            return NetworkAuthorizationResult(False, "session_not_found", "engagement session does not exist")
        scope_result = await db.execute(
            select(NetworkScopeRule)
            .where(or_(NetworkScopeRule.session_id == sid, NetworkScopeRule.session_id.is_(None)))
            .order_by(NetworkScopeRule.order)
        )
        scope_rules = list(scope_result.scalars().all())
        profile = await db.get(NetworkRoEProfile, rid)
        if profile is None:
            return NetworkAuthorizationResult(False, "roe_not_found", "network RoE profile does not exist")
        if not profile.active:
            return NetworkAuthorizationResult(False, "roe_inactive", "network RoE profile is inactive")
        policy = network_policy_from_model(profile)
        if not verify_network_policy(policy, settings.secret_key):
            return NetworkAuthorizationResult(False, "invalid_signature", "network RoE signature is invalid")
        active_sessions = await db.scalar(
            select(func.count())
            .select_from(RemoteInterceptionSession)
            .where(
                RemoteInterceptionSession.roe_profile_id == rid,
                RemoteInterceptionSession.status.in_(("starting", "active")),
            )
        ) or 0

    scope_decision = check_network_scope(
        normalised_targets,
        scope_rules,
        ports=normalised_ports,
        protocols=normalised_protocols,
    )
    if not scope_decision.allowed:
        return NetworkAuthorizationResult(
            False,
            scope_decision.reason or "out_of_scope",
            scope_decision.rule_name,
        )

    effective_now = _utc_now(now)
    allowed, reason = network_policy_allows(
        policy,
        normalised_targets,
        now=effective_now,
        peer_count=peer_count,
        active_sessions=int(active_sessions),
    )
    if not allowed:
        return NetworkAuthorizationResult(False, reason or "not_authorized", policy.name)
    try:
        policy_ports = normalize_network_ports(list(policy.ports), field_name="ports")
        policy_protocols = normalize_network_protocols(
            list(policy.protocols), field_name="protocols"
        )
    except NetworkScopeError:
        return NetworkAuthorizationResult(False, "invalid_policy", "network RoE policy contains invalid fields")

    effective_ports = _intersect_policy(scope_decision.ports, policy_ports)
    if effective_ports == ():
        return NetworkAuthorizationResult(False, "port_not_authorized", "network RoE excludes the requested ports")
    effective_protocols = _intersect_policy(scope_decision.protocols, policy_protocols)
    if effective_protocols == ():
        return NetworkAuthorizationResult(False, "protocol_not_authorized", "network RoE excludes the requested protocols")

    grant = NetworkAuthorizationGrant(
        session_id=str(sid),
        roe_profile_id=str(rid),
        roe_profile_name=policy.name,
        roe_signature=policy.signature,
        targets=tuple(normalised_targets),
        ports=effective_ports,
        protocols=effective_protocols,
        peer_limit=int(policy.max_peers),
        session_limit=int(policy.max_sessions),
        matched_scope_rules=scope_decision.matched_rules,
        authorized_at=effective_now,
    )
    return NetworkAuthorizationResult(True, None, None, grant)


async def authorize(
    session_id, url: str, *, require_session: bool = False
) -> tuple[bool, str | None, str | None]:
    """Return (allowed, kind, detail) where kind is "out_of_scope"/"roe".

    ``require_session`` is the fail-closed mode used by every HTTP endpoint
    that launches an active probe. Without it, omitting ``session_id`` skipped
    the session scope rules entirely: a URL excluded by the engagement the
    operator was working in could be scanned through any unrestricted session
    (or none at all). Internal callers such as the CLI keep the permissive
    default because they have no session context and are already governed by
    the Rules of Engagement.
    """
    raw_session = session_id
    session_id = _as_uuid(session_id)
    if raw_session is None:
        if require_session:
            return False, "missing_session", "session_id is required for active probes"
    elif session_id is None:
        # A malformed session id must not silently degrade to "no scope rules":
        # that would turn a typo into an unscoped engagement.
        return False, "invalid_session", str(raw_session)
    if session_id is not None:
        in_scope, rule_name = await is_url_in_scope(session_id, url)
        if not in_scope:
            return False, "out_of_scope", rule_name

    allowed, reason = await authorize_url(url)
    if not allowed:
        return False, "roe", reason
    return True, None, None
