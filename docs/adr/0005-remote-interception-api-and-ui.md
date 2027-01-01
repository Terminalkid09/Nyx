# ADR 0005 — Remote interception HTTP API and operator UI

- **Status:** Accepted
- **Date:** 2026-12-25
- **Context:** G3 (HTTP API, React UI and real Electron E2E for remote interception)

## Decision

1. A dedicated FastAPI router at `/api/remote-interception` exposes the G0–G2
   capability without changing any existing MITM/AP route:
   - `GET /providers`, `GET /status`, `POST /start`, `POST /stop`,
     `GET /sessions`, `POST /rollback/{id}/confirm`,
     `GET /sessions/{id}/peer-config`;
   - `GET/POST/DELETE /scope` for per-session `NetworkScopeRule` records;
   - `GET/POST /roe`, `POST /roe/{id}/activate|deactivate`,
     `DELETE /roe/{id}` for HMAC-signed `NetworkRoEProfile` records;
   - `GET/POST/PUT/DELETE /routers` and `POST /routers/{name}/capabilities`
     for owner-only OpenWrt credential profiles.
2. The router relies on the existing API authentication middleware (loopback
   Host/Origin checks, `X-Nyx-Token` in token mode, `X-API-Key` for non-loopback
   callers) and never bypasses it. No new unauthenticated listener is added.
3. Authorization errors from `authorize_network_start` map to 400 only for
   malformed/missing identifiers and to 403 for out-of-scope, excluded,
   unsigned/tampered RoE, inactive profile, window or port/protocol denials.
   Provider conflicts map to 409, SSH/router upstream failures to 502,
   `session_not_found` to 404 and unexpected provider failures to 500. Error
   details always pass through `sanitize_text` and are truncated; exception
   codes are not echoed raw.
4. Router profile responses contain only non-secret metadata (`name`, `host`,
   `port`, `username`, `auth_mode`, `has_password`, `has_private_key`).
   Passwords, private keys and pinned host keys are never returned by list,
   create, rotate or delete. Session responses expose only whitelisted
   provider config keys, targets, status, sanitized error fields and journal
   step summaries; secret material in `provider_config` cannot reach the API.
   Peer configuration (`GET /sessions/{id}/peer-config`) is available only for
   the WireGuard provider, is built on demand and is served with
   `Cache-Control: no-store`.
5. Network RoE profiles are normalized and signed server-side with
   `sign_network_policy`; list responses include `signature_valid` computed
   live so tampered rows are visible and fail closed on start. Scope rules are
   validated with `normalize_network_*`, reject `/0`, invalid protocols and
   malformed CIDRs, and require an existing engagement session.
6. The frontend adds a `Remote Interception` page
   (`frontend/src/components/RemoteInterception/`) registered at
   `/remote-interception` in the sidebar, workspace tabs and E2E route smoke
   list. It provides provider selection with capability and unsupported-reason
   display, provider-specific start forms (WireGuard interface/ports; OpenWrt
   router profile, redirect/SPAN/both, LAN interface, Nyx endpoint, redirect
   port, SPAN target), live status and warning/error display, stop, pending
   rollback confirmation, WireGuard peer-config viewing, network scope and
   signed RoE management, and router profile management with capability
   detection. The start button is disabled when the selected provider reports
   `supported: false`; client-side validation blocks missing RoE, empty
   targets, invalid ports and missing provider options before any request.
7. The real Electron E2E suite covers remote interception end to end with no
   mocked product API/backend: a standalone AsyncSSH OpenWrt emulator
   (`desktop/e2e/openwrt_emulator.py`) runs on loopback, router credentials are
   stored through the real API, capabilities are detected, the real UI starts a
   redirect session with `198.51.100.10/32` targeting an in-scope network RoE,
   verifies active status and journal-backed session metadata, stops it and
   asserts every router journal step is reverted and no credentials leak.
8. Backend API tests run through the ASGI app and real SQLite/SQLAlchemy with
   fake providers injected only at the provider cache boundary; real provider
   behavior remains covered by the G1/G2 suites and the Electron E2E. Frontend
   tests use Vitest/Testing Library with mocked `apiClient`, matching the
   existing Network test pattern.

## Consequences

- The API exposes remote interception to the operator UI without touching
  legacy MITM/AP flows.
- Starting a session still requires a signed network RoE and explicit scope;
  the API adds no bypass. Cleanup (`stop`, rollback confirmation) stays
  available after RoE expiry.
- Router credentials and session keys remain in `nyx.secret`; the UI can
  configure profiles but cannot read stored secrets back.
- No physical OpenWrt router or WireGuard peer has been validated; the E2E
  OpenWrt path uses the loopback AsyncSSH emulator described in ADR 0004.
