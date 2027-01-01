# ADR 0002: Separate fail-closed network scope/RoE and rollback journal

- **Status:** accepted
- **Date:** 2026-12-24

## Context

The existing URL authorization layer (`core/authorization.py`,
`core/scope.py`, `core/roe.py`) protects HTTP probes. It accepts host/path
patterns, allows when no rule or profile is configured, and must keep its
current behaviour for existing HTTP endpoints. Remote interception changes the
traffic path outside the LAN and requires non-negotiable RoE enforcement:
valid signed RoE, explicit target allowlist, time window, operational limits,
exclusions, audit and fail-closed behaviour. Rollback state must survive a
restart or a mid-operation failure.

## Decision

- Add dedicated tables with Alembic revision `d2f4a6b8c0e1`:
  `network_roe_profiles`, `network_scope_rules`, `remote_interception_sessions`
  and `remote_rollback_journal`. Existing `authorization_profiles` and
  `target_scope_rules` stay unchanged.
- Add a separate fail-closed gate, `authorize_network_start`. It requires a
  valid engagement session, at least one enabled include CIDR rule (session or
  global), an active HMAC-SHA256 signed network RoE profile, an authorized
  time window, no overlap with exclusions, full containment of every requested
  target, and intersection of requested ports/protocols with scope and RoE
  restrictions. Peer and concurrent-session limits are enforced from the
  signed profile. `/0` networks and malformed rules fail closed; no rules means
  no remote start.
- `RemoteInterceptionProvider` exposes only the gated `start`, `stop` and
  `status` lifecycle methods. Concrete providers implement `_start`, `_stop`
  and `_status`; subclasses cannot override or reassign the public methods.
  `_start` receives the frozen `NetworkAuthorizationGrant` and is never called
  after a denied authorization. Request options reject credential-like keys.
- `stop` and rollback do not require a fresh RoE: they only restore state and
  must work after an authorization expires or is revoked. Start authorization
  decisions and provider outcomes are written to the audit trail. Unexpected
  provider exceptions are replaced with a safe `provider_error`.
- G0 adds no HTTP route, UI or provider implementation. Those arrive in G1–G3
  after the contract is approved.

## Consequences

- Existing MITM, AP and HTTP authorization behaviour is not changed.
- Network scope and URL scope intentionally use different matching rules; the
  duplication is deliberate so neither semantics weakens the other.
- Remote operations need an explicit network RoE profile plus network scope
  rules; operators cannot rely on the legacy allow-by-default path.
- The rollback journal is persisted in the same database as the rest of Nyx,
  so a restart can find an interrupted session. G1/G2 must implement the
  startup rollback policy (local automatic cleanup, router confirmation).
- Provider implementations must enforce the returned grant inside WireGuard,
  router and proxy rules and must keep secrets out of journal/config/logs.

## Alternatives considered

- **Extend `TargetScopeRule` and `AuthorizationProfile`:** would mix host/URL
  patterns with CIDR/port semantics and risk changing existing HTTP endpoints.
  Rejected.
- **Allow-by-default when no network rule exists:** violates fail-closed
  requirements. Rejected.
- **In-memory rollback state:** loses cleanup information after a crash.
  Rejected.
- **Require active RoE for stop/rollback:** could prevent teardown after an
  engagement window ends. Rejected.
