# ADR 0001: WireGuard with system tools for remote interception

- **Status:** accepted
- **Date:** 2026-12-24

## Context

MITM Beyond the LAN strategy (b) lets a remote router or target OS join an
overlay terminated by Nyx, so Nyx can intercept remote traffic without a third
device or a cloud service. The transport must fit Nyx's fail-closed network
scope and Rules of Engagement (RoE), keep operations auditable, restore state
after errors or restarts, and avoid an unnecessary packet-path dependency in
Python. The first router adapter (strategy (c), OpenWrt) will be delivered
separately.

## Decision

- Use WireGuard as the first VPN/TUN transport for strategy (b), with the
  operating system's WireGuard tools and driver (`wg`, `wg-quick`, kernel or
  platform driver) orchestrated by Python. Python does not implement the
  encrypted data plane.
- The G1 provider manages keys, peers, `AllowedIPs`, interface, firewall/NAT
  rules, MTU, DNS and the always-on kill switch, and records every change in
  the rollback journal for teardown and restore.
- Every start goes through `RemoteInterceptionProvider.start`, which calls
  `authorize_network_start` before the provider hook. Peer `AllowedIPs` and
  route/firewall rules are derived only from the frozen
  `NetworkAuthorizationGrant`; no wildcard `/0` network, implicit default or
  out-of-scope peer is allowed. A denied or failed authorization never reaches
  route code.
- A signed network RoE profile and explicit session network scope are
  mandatory for remote starts. The existing local MITM and WiFi AP flows are
  unchanged.
- Activation keys are stored in the existing owner-only `nyx.secret` store for
  now; credentials and keys must not appear in provider options, journal rows,
  logs, API responses or error messages. Stop and rollback stay available
  without a fresh RoE so an expired engagement cannot block cleanup.
- G1 tests use an isolated Linux Docker lab with a real WireGuard peer, a lab
  target and a test CA. CI also runs provider/authorization network checks on
  Windows without a WireGuard tunnel; that limit is reported explicitly.

## Consequences

- No new Python runtime dependency is required for the data plane in G0.
- WireGuard is available on many routers and operating systems, and its
  configuration is small enough to journal and roll back deterministically.
- Nyx needs administrator/root rights and installed WireGuard tools. Platform
  behaviour (Linux netfilter/nftables, Windows driver/firewall) differs and
  must be tested per platform.
- The Docker lab and loopback tests do not prove every real network (NAT, MTU,
  asymmetric routing, DNS, router firmware). Live peer and router tests remain
  lab-only and require explicit approval.
- The Windows WireGuard data plane is not verified by the agreed G1 CI design;
  only Linux Docker exercises the full peer-to-proxy path.

## Alternatives considered

- **Python userspace WireGuard implementation or library:** introduces a new
  dependency and native code in the traffic path, with licence, maintenance
  and performance trade-offs. Rejected in favour of system tools.
- **OpenVPN or IPsec overlay:** more daemons, certificates and configuration;
  less uniform router support. Rejected for the first implementation.
- **Cloud relay (strategy (d)):** violates the no-cloud/no-extra-device
  constraint and remains out of scope.
