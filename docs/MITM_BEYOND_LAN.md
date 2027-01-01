# MITM Beyond the LAN — Four Strategies

> **Status:** technical analysis plus implemented paths: the WiFi AP join and
> captive portal ([`WIFI_AP_JOIN.md`](WIFI_AP_JOIN.md)), the passive remote
> sensor agent (strategy (a), [`NYX_SENSOR.md`](NYX_SENSOR.md)), and the
> internal remote interception contract, Linux WireGuard provider and OpenWrt
> router adapter (strategies (b) and (c), G0 + G1 + G2 + G3 + G4). G1 ships key
> management, `AllowedIPs` limited to the signed scope, an always-on kill
> switch, firewall redirect to the transparent proxy, rollback journal,
> startup recovery and a proxy scope guard. G2 adds the OpenWrt SSH adapter
> with fixed allowlisted commands, router credential profiles, capability
> detection for redirect and SPAN, router journal steps requiring operator
> confirmation on recovery, and an AsyncSSH server emulator test suite. G3
> adds the fail-closed `/api/remote-interception` HTTP API, the Remote
> Interception UI page, and a real Electron E2E run that starts and stops an
> OpenWrt redirect session against the loopback AsyncSSH emulator without
> mocking the backend or API. G4 adds the operator runbook, API/error
> reference and lab validation checklist in
> [`REMOTE_INTERCEPTION_RUNBOOK.md`](REMOTE_INTERCEPTION_RUNBOOK.md).
> Strategy (d) remains analysis. This document answers four questions:
> does a strategy need another device, what is free, what can Nyx actually
> see, and how are scope and the RoE preserved once the target is outside the
> local segment.

**Today.** Nyx intercepts traffic on the segment where it runs: local MITM
(`backend/api/routes/mitm.py`, `backend/core/proxy/engine.py`), ARP/DHCP/NDP
spoofing (`modules/arp_spoof.py`, `dns_spoof`, `dhcp_spoof`, `ndp_spoof`),
WiFi AP mode (`modules/wifi_ap.py`), transparent WinDivert/iptables/pf,
IP forwarding, firewall rules, the CA portal and RoE-scoped authorization.
ARP/DHCP/NDP spoofing and the Linux transparent proxy path are exercised by
the current test suite and lab. WiFi AP mode is implemented for Linux and
Windows. It can clone an SSID the target already saved (WPA2 or open) and it
serves a captive portal on the AP gateway, so a joined device opens the CA
page without typing an IP. Its Linux traffic path is simulated in CI with
network namespaces (NAT, DNAT to the loopback proxy, `SO_ORIGINAL_DST`, QUIC
reject, portal bypass, rollback), but no test has ever started hostapd on a
real WiFi adapter or associated a real client. Strategy (a), a passive Go
sensor that captures in another segment and forwards frames to the controller,
is implemented (pairing, scope filtering, store-and-forward, shared decoders);
it is capture-only, without active probes or mTLS yet.

**Baseline rule.** Nyx must run somewhere and terminate the traffic. The goal
is to avoid a *third* device besides Nyx + target + existing router, and to
avoid recurring cost. Admin rights, routing, and CA trust on the target cannot
be avoided. No strategy is "free and problem-free".

---

## (a) Remote sensor / agent

- **What it is.** A small Go binary on a second machine or Raspberry Pi in
  another segment. It captures or probes locally and forwards events to the
  Nyx controller, collaborator-style. Nyx does not spoof on that segment.
- **Extra device?** Yes, a dedicated sensor, or an agent installed on an
  existing target/router.
- **Free / problem-free?** Open source, but it needs installation, network
  reachability to the controller, mTLS, version management and store-and-forward.
- **What Nyx sees.** Only what the sensor captures in its own segment. TLS is
  not decrypted unless the CA is trusted by the target.
- **Scope / RoE.** Signed RoE, allowlist, filtering **before** events leave the
  sensor, no capture outside scope.
- **Effort:** L. Reuses the Go collaborator. Backlog, not a first step when
  "no extra device" is a requirement.
- **Status: implemented (passive capture).** The standalone Go agent lives in
  `sensor/`; the controller routes are `/api/sensors/*`. Scope is enforced on
  the sensor before queueing and again on the controller before decoding;
  batches are spooled to disk when the controller is unreachable. See
  [`NYX_SENSOR.md`](NYX_SENSOR.md). Active probes and mTLS are not implemented
  yet; traffic uses a per-sensor bearer token over HTTP (private network/VPN
  or TLS reverse proxy recommended).

## (b) VPN / TUN overlay with Nyx as the server

- **What it is.** Nyx runs a WireGuard server; the existing remote router or
  the target's OS joins as a peer. Once in the overlay, Nyx intercepts in-band
  or transparently. No extra Nyx device.
- **Extra device?** No, beyond Nyx + target + router. The remote side must be
  WireGuard-capable (often the router itself).
- **Free / problem-free?** WireGuard is free and open source, but routing,
  keys, admin access, firewall rules, MTU and CA trust still have to be handled.
- **What Nyx sees.** Peer traffic that is routed to Nyx. Traffic from non-peers
  is invisible. TLS still needs the CA.
- **Scope / RoE.** `AllowedIPs`, signed RoE, target scope, no interception
  outside the allowlist.
- **Effort:** M/L.
- **Status: WireGuard provider implemented for Linux (G1); internal only.**
  `core.remote_interception.contract.RemoteInterceptionProvider` defines the
  gated `start`/`stop`/`status` lifecycle and
  `core.authorization.authorize_network_start` enforces a valid session,
  explicit CIDR include scope, active signed network RoE, window, exclusions,
  port/protocol intersection and peer/session limits before any provider hook.
  `core.remote_interception.wireguard.WireGuardInterceptionProvider` sits on
  that gate: it checks platform/tools/root and transparent proxy reachability,
  generates per-session keys in the owner-only `nyx.secret` store
  (`core.remote_interception.keys`), derives the peer `AllowedIPs` only from
  the frozen grant, creates the WireGuard interface with fixed-argv commands
  (`wg`, `ip`, `iptables`, no shell), limits forwarded traffic to the granted
  targets/ports/protocols, redirects authorized TCP 80/443 to the loopback
  transparent proxy with `SO_ORIGINAL_DST`, and ends the forward chain with a
  non-configurable `DROP` kill switch. Start creates
  `remote_interception_sessions` and writes every resource to
  `remote_rollback_journal`; stop and failed starts revert in reverse order,
  revoke session keys and report `needs_rollback` when cleanup fails. Startup
  recovery rolls back local journal steps automatically (`interrupted`) and
  leaves router steps for explicit confirmation. A proxy addon
  (`core.proxy.addons.remote_scope`) denies remote-peer flows outside the
  registered scope in depth. **Verified on a Linux network namespace lab in CI
  with a real WireGuard peer, DNAT to loopback, a transparent proxy stub,
  kill-switch drops and rollback; Windows runs loopback/gate/journal tests only
  (no WireGuard data plane). No physical peer or router has been tested yet.**
  See [`ADR 0001`](adr/0001-wireguard-remote-interception.md),
  [`ADR 0002`](adr/0002-network-scope-roe-contract.md),
  [`ADR 0003`](adr/0003-wireguard-provider-firewall-and-journal.md) and the
  operator runbook [`REMOTE_INTERCEPTION_RUNBOOK.md`](REMOTE_INTERCEPTION_RUNBOOK.md).

## (c) Existing upstream router / AP

- **What it is.** SSH or API access to the router (OpenWrt, UniFi, Fritz,
  ASUS, MikroTik): port mirroring/SPAN, `redir`, DHCP/DNS changes or
  transparent forwarding toward Nyx's address. Nyx orchestrates the router and
  does no local spoofing.
- **Extra device?** No, beyond Nyx + the existing router.
- **Free / problem-free?** Free firmware features, but router admin access is
  required, not every router exposes SPAN, and managed routers may forbid it.
- **What Nyx sees.** What the router mirrors or redirects. A partial SPAN
  leaves traffic invisible. TLS still needs the CA.
- **Scope / RoE.** Signed RoE + allowlist; router rules restricted to the
  engagement; no forwarding outside scope.
- **Effort:** M.
- **Status: OpenWrt adapter implemented (G2); emulator-verified only.**
  `core.remote_interception.openwrt.OpenWrtInterceptionProvider` sits on the
  same gated contract as G1. Router credentials live in owner-only profile
  records in `nyx.secret` (`core.remote_interception.router_credentials`),
  referenced only by profile name; profiles support rotation and revocation
  and never appear in status, journal, config or errors. SSH connects with
  `asyncssh` using a pinned OpenSSH host key (mismatch fails closed) and
  password or private-key auth; every remote command is built from validated
  tokens and checked against a fixed allowlist without a shell. Capability
  detection probes `ubus call system board`, `nft list ruleset` and
  `tc qdisc show`; missing support fails explicitly with
  `capability_unsupported`.
  - **Redirect mode** installs one nftables `inet` table for the session
    (`nyx_remote_<id>`) with a target set derived only from the frozen grant,
    a prerouting DNAT of authorized TCP 80/443 to the Nyx endpoint and an
    always-on forward-chain kill switch that drops un-redirected scoped
    packets. Redirect and kill switch are not configurable off.
  - **SPAN mode** installs a tc ingress qdisc on the LAN interface and `u32`
    mirred filters limited to the authorized targets/protocols/ports (maximum
    128 filters). **Both** combines redirect and SPAN.
  - Existing table/qdisc conflicts fail closed. Start journals
    `router_nft_table` and `router_tc_qdisc`; stop and failed starts delete the
    table/qdisc automatically, while crash recovery leaves router steps pending
    and requires explicit `confirm_remote_rollback`. No physical OpenWrt
    router has been tested; G2 tests run against a real AsyncSSH server
    emulator on loopback on Windows and Linux in CI. See
    [`ADR 0004`](adr/0004-openwrt-router-adapter.md) and the operator runbook
    [`REMOTE_INTERCEPTION_RUNBOOK.md`](REMOTE_INTERCEPTION_RUNBOOK.md).

## (d) Cloud relay / orchestrator

- **What it is.** A cloud controller where remote sensors register; commands
  fan out to local Nyx instances; multi-site and multi-tenant.
- **Extra device?** Yes: cloud infrastructure plus sensors.
- **Free / problem-free?** No. Cloud account, connectivity, mTLS, data
  residency and scaling costs apply.
- **What Nyx sees.** What the sensors forward. TLS still needs the CA.
- **Scope / RoE.** Signed RoE, no data outside scope, explicit retention.
- **Effort:** L. Backlog, not a first step when "no extra device / no cloud"
  is a requirement.

---

## If "no extra device" and "free" are hard requirements

No technique satisfies both plus zero configuration, zero admin work and no CA.
The honest minimum is **(b) + (c)**:

1. One Nyx host, the target and the existing router.
2. **(c)** Router SSH/API → SPAN/`redir` toward Nyx, or **(b)** Nyx as a
   WireGuard server with the remote router/OS as a peer.
3. CA trust on the target for decryption. Without it, use Activity Monitor and
   the packet views, which show destinations but not plaintext.
4. Router admin access, routing, firewall rules, a signed RoE, and "no scope =
   no start" enforcement.

**(a)** and **(d)** need an extra device or cloud infrastructure, so they are
out of scope under the no-extra-device constraint.

---

## Scope and RoE (non-negotiable)

- `core/authorization`, `core/scope` and `core/roe` are the enforcement layer;
  the existing review references are §12 (Authorization Firewall) and §13.
- Signed RoE, target allowlist, time window, rate cap, exclusions and audit.
- Hard enforcement everywhere: proxy, scanners, MITM, DHCP, AP, router
  forwarding, VPN `AllowedIPs` and sensor filtering.
- **Legacy and remote gates are separate.** Existing MITM/AP flows keep their
  current behavior. Remote interception uses a new fail-closed network gate
  (`core.authorization.authorize_network_start`) backed by dedicated
  `network_scope_rules`, `network_roe_profiles`,
  `remote_interception_sessions` and `remote_rollback_journal` tables
  (Alembic revision `d2f4a6b8c0e1`). It requires a valid engagement session,
  at least one enabled explicit CIDR include rule, an active HMAC-signed
  network RoE profile, an authorized time window, no exclusion overlap, and
  intersects allowed ports/protocols and peer/session limits; `/0` networks
  are rejected. Missing scope, invalid or tampered signatures, expired windows
  and malformed rules fail closed. Stop and rollback do not require a fresh
  RoE so cleanup cannot be blocked by an expired engagement. The contract and
  gate are verified. G1 adds WireGuard data-plane enforcement, the proxy
  scope guard, journal rollback and startup recovery; G2 adds the OpenWrt
  router adapter with fixed allowlisted SSH commands, router credentials,
  capability detection, nftables redirect/SPAN plans and router rollback
  steps that require operator confirmation after a crash. G3 exposes them
  through the authenticated `/api/remote-interception` router (providers,
  status, start/stop, sessions, rollback confirmation, WireGuard peer config,
  network scope and signed network RoE CRUD, router profile metadata and
  capability detection) and a React page at `/remote-interception`; router
  secrets are never returned, provider errors are sanitized and mapped,
  WireGuard peer config is served with `Cache-Control: no-store`, and API + UI
  tests plus the real Electron/OpenWrt-emulator E2E cover the flow. No HTTP
  route bypasses the existing token/loopback API authentication.
- **AP Range (partial).** Linux uses a hostapd MAC allowlist
  (`macaddr_acl=1`), a dnsmasq known-host allowlist, client isolation
  (`ap_isolate=1`), refusal to start with an empty allowlist, a subnet that
  does not overlap the uplink, NAT through the uplink, DNAT of TCP 80/443 to
  the transparent proxy on 127.0.0.1 (the proxy is not exposed on the LAN),
  and a QUIC reject. It skips DHCP/ARP/NDP while the AP runs, removes its
  rules, address, forwarding and `route_localnet` state on stop, and rolls
  back on a failed start. Config files are private (0700 directory, 0600),
  dnsmasq keeps no query log or lease file, and hostapd does not log to
  syslog. It does **not** yet implement nftables isolation, per-client audit,
  shaping or lease healing. Windows hosted-network mode cannot enforce a MAC
  allowlist and cannot start an open clone.
  **Join path.** `GET /api/mitm/wifi/networks` scans nearby SSIDs (Linux `iw`,
  Windows `netsh`) so the operator can clone one the target already saved. A
  saved WPA2 SSID with its key, or a saved open SSID on Linux, makes the device
  join by itself; a new SSID always needs one manual selection, and a device
  already connected to another network is not redirected. A captive portal on
  the AP gateway answers the OS probe URLs (Android `generate_204`, Apple
  `hotspot-detect.html`, Windows `connecttest.txt`, Firefox
  `detectportal.firefox.com`) and offers the CA download, so the sign-in sheet
  opens the page. Only those probe names and the gateway's port 80 are
  answered locally; every other HTTP/HTTPS connection still reaches the
  transparent proxy. Devices that use DNS-over-HTTPS, or that have the SSID
  saved with a different security type, will not show the sheet.
  **Tested offline and in a Linux network-namespace CI job only; no live AP
  hardware test exists.** When the MAC allowlist is omitted the AP serves
  every client that joins, and an open clone with no allowlist is reachable by
  nearby devices; use the allowlist or stop the AP after the test. The same
  allowlist logic would extend to (a–d).
- Never intercept a device that is not authorized. Legal scope comes before
  technique.

## Remaining technical blockers (do not promise them away)

- **TLS:** without the CA on the target there is no decryption. Android 7+ and
  iOS apps ignore user-installed CAs; mTLS and pinning defeat it entirely;
  QUIC/HTTP3 application data is not decrypted — only Initial metadata
  (SNI/ALPN/TLS version/HTTP/3) is visible, see
  [`QUIC_VISIBILITY.md`](QUIC_VISIBILITY.md).
- **Network:** asymmetric routing, NAT, partial SPAN, WireGuard MTU,
  iptables/pf/WinDivert and nftables behaviour differ per environment.
- **Privileges:** router admin access, `requireAdministrator`/sudo,
  Npcap/WinDivert.
- **Legal:** RoE, out-of-scope targets and the threat model.

## Presenting the AP path to a reviewer

The AP path is labelled **lab-ready, not field-proven**. That label is the
honest one, and it is also the stronger engineering story:

- **Verified:** unit tests for validation, config generation, subnet choice,
  rule ordering, MAC allowlists, file permissions and rollback; a real
  loopback test of the captive portal; and a Linux kernel simulation of NAT,
  loopback DNAT, `SO_ORIGINAL_DST`, QUIC reject and the portal bypass, run in
  CI with `sudo` on every branch.
- **Not verified:** a real hostapd start on a WiFi adapter, real client
  association, driver AP mode, captive-portal detection on a physical phone,
  and Windows hosted-network/ICS.
- **Why it stays:** the feature is opt-in, clearly scoped, and every failure is
  reported instead of hidden. It shows the difference between "works on my
  laptop" and "has a reproducible test of the traffic path plus a written list
  of what is untested". Removing it would remove the only zero-spoofing path
  and the clearest example of that discipline.
- **What to do next:** run the Kali + USB adapter procedure in
  `docs/NYX_TEST_GUIDE.md`, record the result, and only then change the label
  from lab-ready to field-tested.

## Lab runbook and validation checklist

The complete operator procedure, API reference, error-code table and evidence
record are in
[`REMOTE_INTERCEPTION_RUNBOOK.md`](REMOTE_INTERCEPTION_RUNBOOK.md). Use it only
in an authorized lab with written approval and a dedicated router/peer; never
on production or third-party networks. Before changing the "lab/emulator
verified" label, complete and record:

- [ ] **WireGuard lab** (Linux host, dedicated lab peer): provider supported,
      kernel rules and interface created, authorized TCP 80/443 traffic reaches
      the transparent proxy, unauthorized targets/ports are dropped by the
      always-on kill switch, stop reverts all local journal steps and revokes
      session keys, restart recovery marks the session `interrupted` and rolls
      local state back.
- [ ] **OpenWrt lab** (dedicated authorized router): pinned host key and auth
      checks fail closed, capability detection reports real `ubus`/`nft`/`tc`
      support, redirect/SPAN rules cover only the frozen grant, out-of-scope
      traffic is dropped, stop deletes the session table/qdisc and marks steps
      `reverted`, crash recovery leaves router steps pending until **Confirm
      rollback** and reports failures honestly.
- [ ] **Evidence**: host OS, Nyx commit, router/peer model and firmware, exact
      commands, screenshots/output and every deviation or manual fix.

Do not check an item not directly observed. The detailed checklist lives in
sections 7 and 8 of the runbook.

## Recommendation

With "no extra device + no cloud", the implementable path is **Phase G =
(b) + (c)** using the existing Nyx host, the existing router, CA trust and a
signed RoE. Strategies (a) and (d) remain backlog and require infrastructure
outside Nyx.

G0 landed the provider contract, fail-closed network authorization model,
rollback session/journal schema and ADRs. G1 added the Linux WireGuard
provider, key store, kill switch, rollback journal, startup recovery and
proxy scope guard, verified in an isolated Linux lab. G2 adds the OpenWrt
router adapter over allowlisted SSH commands, verified with a local AsyncSSH
emulator. G3 adds the authenticated HTTP API, the Remote Interception UI and
real Electron/OpenWrt-emulator E2E coverage. G4 adds the operator runbook,
API and error reference and lab validation checklist in
[`REMOTE_INTERCEPTION_RUNBOOK.md`](REMOTE_INTERCEPTION_RUNBOOK.md). No physical
remote peer, router or live network has been tested yet.
