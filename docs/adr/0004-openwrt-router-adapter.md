# ADR 0004 — OpenWrt router adapter over allowlisted SSH

- **Status:** Accepted
- **Date:** 2026-12-25
- **Context:** G2 (OpenWrt router provider, strategy (c))

## Decision

1. The first router adapter targets OpenWrt through `asyncssh` (pinned
   `asyncssh>=2.24.2,<3`). Nyx only orchestrates the router; it does not spoof
   on the remote LAN.
2. Router credentials are stored in owner-only `nyx.secret` records as named
   profiles (`router_openwrt:<name>:*`), referenced by `router_ref` only.
   Profiles carry host, port, username, pinned OpenSSH host key and a password
   or PEM private key. The store validates all fields, supports rotation and
   revocation, and never returns secrets through status, config, journal or
   error messages.
3. Every remote command is constructed from validated tokens (interfaces,
   IPv4 CIDR targets, ports, generated `nyx_remote_<8hex>` table names) and
   checked against a fixed allowlist before execution. No shell is invoked;
   the nftables ruleset is sent on stdin via `nft -f -`.
4. SSH connections verify the pinned host key before authentication and
   ignore local SSH configuration and agent (`config=()`, `agent_path=None`).
   Authentication failures and host-key mismatches map to static error codes.
5. Capabilities are detected with fixed probes (`ubus call system board`,
   `nft list ruleset`, `tc qdisc show`); missing `nftables` for redirect or
   `tc`/`mirred` for SPAN fails explicitly with `capability_unsupported`.
6. Two modes are implemented, combinable as `both`:
   - `redirect`: one nftables `inet` table for the session with a target set
     from the frozen grant, prerouting DNAT of authorized TCP 80/443 to the
     Nyx endpoint, and a forward-chain kill switch that drops un-redirected
     scoped packets on those ports. Redirect ports are restricted to
     authorized ports in `{80, 443}` over TCP; a grant with no usable port
     fails with `no_redirect_ports`. `nyx_endpoint` must not lie inside an
     authorized target.
   - `span`: a tc ingress qdisc on the LAN interface with `u32` mirred filters
     limited to authorized targets/protocols/ports, capped at 128 filters.
     Unsupported protocol/port combinations fail with `no_span_filters`.
7. Preflight conflicts (existing table or existing ingress qdisc) fail closed
   without modifying router state. Router rollback steps use the `router_`
   journal prefix (`router_nft_table`, `router_tc_qdisc`). Stop and failed
   starts delete them automatically; startup recovery leaves them pending and
   requires explicit operator confirmation through `confirm_remote_rollback`,
   which can retry previously failed router steps.
8. Tests use a real AsyncSSH server emulator on loopback that enforces an
   independent command allowlist, tracks nft tables/qdiscs/filters, supports
   password and public-key auth, and injects unsupported capabilities and
   failures. The suite runs on Windows and Linux in CI. No physical OpenWrt
   router or hardware has been tested.

## Consequences

- Router operations are emulator-verified and cross-platform on the Nyx host;
  real firmware differences (nft/ubus/tc syntax, SSH user privileges) remain
  untested and require lab validation before field claims.
- The adapter depends on `asyncssh`; if the package is missing the provider
  reports `supported: false` and starts fail closed.
- Router SSH hosts are IPv4 addresses or hostnames (IPv6 target traffic is
  rejected explicitly).
