# ADR 0003: WireGuard provider firewall, kill switch and journal model

- **Status:** accepted
- **Date:** 2026-12-25

## Context

ADR 0001 chose system WireGuard tools orchestrated by Python for strategy (b).
G1 must turn the frozen `NetworkAuthorizationGrant` into an actual Linux data
plane: interface provisioning, peer routing, port/protocol restrictions,
transparent-proxy redirect, an always-on kill switch, secret handling and
restart-safe rollback. Existing MITM/AP flows and HTTP endpoints must not
change.

## Decision

- Linux only for the G1 data plane. The provider probes `wg`, `ip`, `iptables`,
  root privileges and transparent proxy loopback reachability before touching
  state; missing capability fails closed with `capability_unsupported` or
  `proxy_unavailable`. Windows reports the provider unsupported and is covered
  by loopback/gate/journal tests only.
- Commands are built from fixed argument lists and validated identifiers; no
  shell is used. Private keys reach `wg set` through an ephemeral 0600 file in
  the owner-only `/etc/wireguard/nyx` directory (0700), removed immediately
  after `wg set` and on rollback. Ubuntu 26.04 confines `/usr/bin/wg` with an
  AppArmor profile that denies key files in `/tmp` and on standard input, so
  the key directory is deliberately under `/etc/wireguard`.
- Peer `AllowedIPs` on the client config is exactly the authorized target
  CIDRs; the server accepts only the peer overlay address from the tunnel. The
  overlay is a private IPv4 network that must not overlap authorized targets.
- Forwarding is limited by two dedicated iptables chains named from the remote
  session id: a filter chain hooked at `FORWARD` for the tunnel interface with
  accept rules for authorized targets/ports/protocols and an unconditional
  final `DROP` (kill switch, not configurable and not disableable through
  options), and a NAT chain hooked at `PREROUTING` that DNATs authorized TCP
  80/443 to the loopback transparent proxy port, with `route_localnet` enabled
  only on the tunnel interface. Authorized non-proxy traffic requires an
  uplink interface and is masqueraded; without an uplink it fails closed.
  IPv6 targets are rejected explicitly in G1.
- Every resource that outlives the process is written to
  `remote_rollback_journal` (`pending` before the command, `applied` after):
  session key prefix, interface, sysctl values, chains, jumps, rules. Stop and
  failed starts revert steps in reverse order, tolerate already-absent
  resources and mark failures; a session with pending failed steps becomes
  `needs_rollback`. Startup recovery reverts local resources automatically and
  marks the session `interrupted`; `router_*` resources are skipped and require
  explicit operator confirmation.
- Secrets live in `nyx.secret` under `remote_wireguard:<remote_session>:...`
  with owner-only permissions; rotation and per-session revocation are
  mandatory. Error messages, journal rows, provider config and status never
  include private keys or credential strings.

## Consequences

- Real kernel WireGuard and firewall behavior is exercised in the isolated
  Linux network-namespace CI job; Docker is not required.
- The proxy scope addon adds defense in depth for tunnel peers: flows from a
  registered peer IP must match the registered target/port/protocol scope or
  receive a 403 and an audit entry. Existing local proxy flows are untouched.
- Router/provider rollback after a crash needs operator confirmation by design;
  local WireGuard cleanup is automatic.
- Physical peers, MTU discovery on real links and Windows WireGuard remain
  unverified and require the lab checklist in `docs/MITM_BEYOND_LAN.md`.
