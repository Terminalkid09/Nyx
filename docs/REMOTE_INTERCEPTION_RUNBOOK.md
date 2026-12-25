# Remote Interception Runbook

> **Status: lab/emulator verified, not field-proven.** G0–G4 implement the
> remote interception contract, the Linux WireGuard provider, the OpenWrt
> router adapter, the authenticated HTTP API, the React UI and the real
> Electron E2E flow against a loopback AsyncSSH OpenWrt emulator. No physical
> WireGuard peer, physical OpenWrt router or live engagement network has been
> tested. Use this runbook only in an authorized lab with written approval.
> Background and design record: [`MITM_BEYOND_LAN.md`](MITM_BEYOND_LAN.md).
> Decisions: ADR [`0001`](adr/0001-wireguard-remote-interception.md),
> [`0002`](adr/0002-network-scope-roe-contract.md),
> [`0003`](adr/0003-wireguard-provider-firewall-and-journal.md),
> [`0004`](adr/0004-openwrt-router-adapter.md),
> [`0005`](adr/0005-remote-interception-api-and-ui.md).

## 1. Non-negotiable safety rules

- Intercept only devices and CIDRs listed in a signed engagement RoE and an
  explicit network scope include rule. Never use `/0` networks, and never test
  on production or third-party networks without written authorization.
- Keep router credentials and session keys in `nyx.secret`; never put
  passwords or private keys in chat, tickets, shell history, journal, status,
  logs or screenshots.
- Use a dedicated lab router/peer and an isolated lab network. Do not test the
  second phase (physical hardware) without explicit operator approval.
- Leave the kill switch on. WireGuard and OpenWrt redirect modes both end
  their forwarding path with an always-on drop rule; it cannot be disabled
  from the API or UI.
- If a crash leaves router rollback steps pending, confirm cleanup from the
  intended Nyx host only after checking the router state. Do not delete the
  router table/qdisc by hand unless the runbook rollback step is unavailable.

## 2. Prerequisites

### 2.1 Common

- Nyx 2.0.0 with the G0–G4 tree; API token in packaged/desktop mode.
- A valid engagement session id (the default session works for a fresh lab).
- Network scope rules and an active, HMAC-signed network RoE profile for the
  target CIDRs, ports and protocols.
- Engagement session, scope and network RoE are separate from the legacy
  MITM/AP scope and RoE; creating them does not change existing flows.
- TCP/UDP/ICMP only; IPv6 targets are rejected explicitly by both providers.
- TLS decryption still needs the Nyx CA trusted by the target; remote
  interception only delivers the traffic to Nyx.

### 2.2 WireGuard provider (strategy (b))

- Linux host with root privileges, `ip`, `iptables` and `wg` available in
  `PATH`; Windows/macOS report `supported: false` with the reason.
- Transparent proxy listener reachable on loopback (`transparent_proxy_port`,
  default `8082`; pass `transparent_proxy_port` only if the proxy uses another
  port).
- Ephemeral keys are generated into `/etc/wireguard/nyx` (owner-only, AppArmor
  friendly) and session key material is stored in `nyx.secret`; keys are
  revoked on stop/failure.
- A lab client or router that can import the peer configuration and route
  authorized targets to the WireGuard peer.

### 2.3 OpenWrt provider (strategy (c))

- OpenWrt router reachable over SSH (IPv4 address or hostname), with a user
  allowed to run the fixed CLI subset: `ubus call system board`,
  `nft list ruleset`, `nft list table inet nyx_remote_*`, `nft -f -`,
  `nft delete table inet nyx_remote_*`, `tc qdisc show ...`,
  `tc qdisc add/del ...` and `tc filter add ...`.
- The router SSH host key fingerprint in OpenSSH `known_hosts` format,
  pinned in the router profile; host-key mismatch fails closed.
- Password or PEM private-key authentication. The profile is stored in
  `nyx.secret`; the API returns only `name`, `host`, `port`, `username`,
  `auth_mode`, `has_password` and `has_private_key`.
- `nft` for redirect mode and `tc`/`mirred` for SPAN mode; capability detection
  reports which modes are supported.
- A Nyx host IPv4 address reachable from the router for redirect mode
  (`nyx_endpoint`). It must not be inside an authorized target CIDR.
- The transparent proxy must listen on the redirect port (default `8082`)
  bound on the router-reachable Nyx address.

## 3. Operator flow (UI)

1. Open **Remote Intercept** (`/remote-interception`) from the sidebar under
   **TRAFFIC**.
2. Confirm the safety notice and the **Kill switch: always on** indicator.
3. Under **OpenWrt router profiles** (for strategy (c)), save a router profile
   with name, host, SSH port, username, pinned host key and password or private
   key. Saving an existing name rotates the credentials and clears the form
   fields; stored secrets are never displayed back. Click **Detect** to probe
   capabilities.
4. Under **Network scope rules**, add at least one enabled include rule with a
   CIDR and optional ports/protocols.
5. Under **Network Rules of Engagement**, create a signed profile with targets,
   exclusions, ports, protocols and peer/session limits. The profile is active
   and signed on creation; deactivate or delete it when the engagement ends.
   The list shows `invalid signature` if the stored row was tampered with.
6. Select the **Provider** (WireGuard or OpenWrt). An unsupported provider
   shows `Unsupported on this host: <reason>` and disables **Start**.
7. Fill the start form:
   - shared: signed network RoE profile, target CIDRs (one per line or comma
     separated), optional ports, optional protocol checkboxes, peer count;
   - WireGuard: interface (default `wg0`), listen port (default `51820`), proxy
     port (default `8082`) and optional peer endpoint;
   - OpenWrt: router profile, mode (`redirect`, `span`, `both`), LAN interface
     (default `br-lan`), Nyx endpoint and redirect port for redirect/both, SPAN
     destination interface for span/both.
8. Click **Start Remote Interception**. The status panel shows the state,
   active targets, capabilities, warnings and sanitized errors. For WireGuard,
   **Show peer config** fetches the peer configuration on demand; it is served
   with `Cache-Control: no-store` and is not available for OpenWrt.
9. Verify authorized traffic reaches Nyx and unauthorized traffic is dropped by
   the kill switch (see the lab checklist in section 7).
10. Click **Stop Remote Interception**. Stop reverts local firewall/interface
    state or router nft/tc resources and records each journal step as
    `reverted`.
11. If a session shows **rollback pending** / `needs_rollback`, inspect the
    journal and click **Confirm rollback** (or `POST
    /api/remote-interception/rollback/{id}/confirm`) to retry the remaining
    router steps. A failed retry leaves the session `needs_rollback`.

The same operations are available through the REST API. In packaged/desktop
mode send `X-Nyx-Token`; non-loopback callers also need `X-API-Key`.

## 4. API reference

Base path: `/api/remote-interception`.

| Method | Path | Use |
|---|---|---|
| GET | `/providers` | Provider list with state, capabilities, `supported` and unsupported `reason` |
| GET | `/status?provider_id=&session_id=` | Latest state for one provider/session |
| POST | `/start` | Start a session; body: `session_id`, `roe_profile_id`, `provider_id`, `targets`, optional `ports`, `protocols`, `peer_count`, `options` |
| POST | `/stop` | Stop by `session_id`, `provider_id`, optional `remote_session_id`, `reason` |
| GET | `/sessions?session_id=&limit=` | Recent sessions with safe provider config, targets, errors, journal summary |
| POST | `/rollback/{remote_session_id}/confirm` | Confirm/retry pending router rollback steps |
| GET | `/sessions/{remote_session_id}/peer-config` | WireGuard peer config only; `Cache-Control: no-store` |
| GET | `/scope?session_id=` | List network scope rules for a session |
| POST | `/scope` | Add an include/exclude CIDR rule (ports/protocols optional) |
| DELETE | `/scope/{rule_id}` | Delete a scope rule |
| GET | `/roe` | List network RoE profiles with live `signature_valid` |
| POST | `/roe` | Create and sign a network RoE profile |
| POST | `/roe/{id}/activate` / `/deactivate` | Toggle profile activation |
| DELETE | `/roe/{id}` | Delete a network RoE profile |
| GET | `/routers` | List router profile metadata (no secrets) |
| POST | `/routers` | Create or rotate a router profile (secrets stored only) |
| PUT | `/routers/{name}` | Rotate an existing profile |
| DELETE | `/routers/{name}` | Revoke and delete a profile |
| POST | `/routers/{name}/capabilities` | Probe OpenWrt `ubus`/`nft`/`tc` capabilities |

Request options reject credential-like keys at the contract boundary. Provider
options are validated by the provider: unknown keys, `/0`, wildcard or
malformed CIDRs, `/32`-less hosts where a network is required, `nyx_endpoint`
inside a target CIDR, missing ports for redirect, or unsupported protocol/port
combinations fail closed.

### 4.1 Error mapping

| HTTP | Meaning / examples |
|---|---|
| 400 | Malformed/missing identifiers, invalid options, invalid scope/RoE fields, unsupported provider capability, missing router profile, invalid router credentials |
| 403 | Authorization denial: missing/invalid/out-of-scope target, excluded target, missing/inactive/unsigned/tampered RoE, time window closed, port/protocol denial, peer/session limit |
| 404 | Unknown provider, session or remote session not found |
| 409 | Conflict: interface/table/qdisc in use (`interface_in_use`, `firewall_conflict`, `router_conflict`) |
| 422 | Request validation error (for example secret-like option keys or missing targets) |
| 500 | Unexpected provider failure (`provider_error`) |
| 502 | SSH/router upstream failure (`ssh_auth_failed`, `ssh_host_key_mismatch`, `ssh_connect_failed`, `router_connection_failed`, `router_command_failed`, `router_command_timeout`, `router_health_failed`) |

Error details are sanitized with `sanitize_text` (secret assignments and
key-shaped tokens redacted, length-capped). The raw provider exception code is
not echoed in the message.

## 5. Provider option reference

### 5.1 WireGuard

| Option | Default | Notes |
|---|---|---|
| `interface` | `wg0` | Letters/digits/underscore, max 15 chars; conflict fails closed |
| `listen_port` | `51820` | UDP listen port |
| `mtu` | `1420` | 1280–1500 |
| `transparent_proxy_port` | `8082` | Loopback proxy port; provider checks reachability before starting |
| `overlay_cidr` | free `10.200.64.0/24`–`10.200.79.0/24` candidate | Private IPv4 `/8`–`/30`, must not overlap authorized targets |
| `dns` | none | Optional authorized target IPv4 address; requires port 53 and UDP/TCP in the RoE |
| `peer_public_key` | generated peer key | Optional pre-shared peer public key (not a secret option key) |
| `generate_peer_keypair` | `true` when no peer key | Generate a peer keypair in `nyx.secret` |
| `peer_endpoint` | none | Optional valid host/IP endpoint for the peer |
| `uplink_interface` | detected | Optional interface override for forwarding/NAT |

`AllowedIPs`, firewall chains, accept rules and DNAT are derived only from the
frozen authorization grant. The forward chain always ends in `DROP`; every
resource is journaled, and startup recovery rolls local steps back
automatically (`interrupted`).

### 5.2 OpenWrt

| Option | Required for | Notes |
|---|---|---|
| `router_ref` | all modes | Profile name in `nyx.secret` |
| `mode` | all modes | `redirect`, `span` or `both` |
| `lan_interface` | all modes | Interface name, max 15 chars |
| `nyx_endpoint` | `redirect`, `both` | Nyx IPv4 address reachable by the router; must not be in a target CIDR |
| `redirect_port` | `redirect`, `both` | TCP port on Nyx, 1–65535 (default 8082) |
| `span_target` | `span`, `both` | SPAN/mirror destination interface |

In redirect mode, target ports are restricted to authorized TCP 80/443; the
nftables table is named `nyx_remote_<8hex>` and includes an always-on
kill-switch drop rule. SPAN mirrors only authorized targets/protocols/ports
using tc ingress u32 filters (maximum 128). Pre-existing tables/qdiscs fail
closed without touching them.

## 6. Rollback and crash recovery

- Every start writes session and rollback journal rows; stop reverts in reverse
  order. Local WireGuard/sysctl/interface/key steps revert automatically.
- On restart, `recover_interrupted_sessions` rolls back local resources and
  marks the session `interrupted`. Router resources (`router_nft_table`,
  `router_tc_qdisc`) are deliberately not touched automatically; the session
  becomes `needs_rollback` and the UI shows **Confirm rollback**.
- Confirmation retries pending/applied/failed router steps through the pinned
  SSH profile; success marks steps `reverted` and the session `interrupted`.
  Failures return HTTP 200 with `confirmed: false`, `failures` and
  `pending_steps`, and keep the session `needs_rollback`.
- Stop/rollback do not require a fresh RoE, so cleanup cannot be blocked by an
  expired engagement window.

## 7. Lab validation checklist (before any field claim)

Run only in a dedicated, authorized lab. Record date, host OS, Nyx commit,
router/peer model and firmware/OS versions, commands, screenshots/output and
any deviation. Do not check an item you did not observe.

### 7.1 WireGuard lab (Linux host, authorized lab peer)

- [ ] Host meets prerequisites: root, `wg`, `ip`, `iptables`, proxy listener on
      loopback port 8082; provider reports `supported: true`.
- [ ] Create a scope include rule and a signed network RoE for one lab target
      CIDR/port; verify starting with a missing scope/RoE or out-of-scope target
      is denied (403) and records no traffic.
- [ ] Start WireGuard with explicit options (interface, listen port, proxy
      port, optional overlay/DNS); confirm status `active`, `AllowedIPs`
      contains only granted targets, and peer config downloads with
      `Cache-Control: no-store`.
- [ ] From the lab peer, confirm an authorized TCP 80/443 flow reaches Nyx's
      transparent proxy and is tagged with the remote scope.
- [ ] Confirm an unauthorized target, an unauthorized port/protocol and a
      direct non-proxied path are dropped by the kill switch (no leakage, no
      forwarded traffic).
- [ ] Stop from the UI/API; confirm interface/key/firewall/sysctl cleanup,
      journal steps `reverted`, no keys remain in `nyx.secret`, and the lab peer
      loses the tunnel.
- [ ] Force a restart during an active session; confirm startup recovery marks
      it `interrupted` and local state is rolled back. Record any manual fix.

### 7.2 OpenWrt lab (dedicated authorized router)

- [ ] Confirm the router runs supported OpenWrt with `ubus`, `nftables`
      (redirect) and/or `tc`/`mirred` (SPAN); record firmware version.
- [ ] Store a router profile with pinned host key; verify wrong host key fails
      with `ssh_host_key_mismatch`, wrong password with `ssh_auth_failed`, and
      no secret is returned by `/routers` or `/sessions`.
- [ ] Run capability detection and record supported modes; verify an
      unsupported mode fails closed with `capability_unsupported`.
- [ ] Create scope/RoE for a lab target/port; start `redirect` with a Nyx
      endpoint reachable from the router and a redirect port served by Nyx.
- [ ] From a lab client behind the router, confirm only authorized TCP 80/443
      traffic reaches Nyx with the correct original destination; confirm
      out-of-scope traffic is dropped by the nftables kill switch.
- [ ] Stop; confirm `nft list ruleset` no longer contains the session table,
      journal steps are `reverted`, and client traffic returns to normal.
- [ ] Simulate a crash/restart during an active router session; confirm the
      session shows `needs_rollback`, the router table remains until operator
      confirmation, then **Confirm rollback** removes it and marks steps
      `reverted`. Test a failed SSH retry path and record the result.
- [ ] If testing SPAN, verify `tc qdisc show dev <lan>` and mirror filters are
      limited to granted targets/protocols/ports (≤128), then stop and confirm
      the qdisc/filters are removed. Do not enable SPAN on a production router.

### 7.3 Evidence and sign-off

Record the results in the lab report (not in source control if it contains
network details). Until both checklists are complete, the label remains
**lab/emulator verified, not field-proven** in `MITM_BEYOND_LAN.md`,
`ARCHITECTURE.md`, `threat-model.md` and `FEATURES.md`.

## 8. Troubleshooting

| Symptom / error | Action |
|---|---|
| `capability_unsupported` on WireGuard | Use Linux, install `wg`/`ip`/`iptables`, run as root |
| `capability_unsupported` on OpenWrt | Check `ubus`, `nft` and `tc`/`mirred` via **Detect**; update router firmware or use supported mode |
| `proxy_unavailable` | Ensure Nyx transparent proxy listens on `transparent_proxy_port` on loopback and the service is running |
| `router_profile_missing` | Save the router profile under the exact `router_ref` name |
| `ssh_host_key_mismatch` | Re-pin the router host key only after verifying it out of band |
| `router_conflict` / `interface_in_use` | Stop the conflicting session or choose a free interface/table; never delete foreign router state |
| `no_redirect_ports` | The RoE must authorize TCP and at least one of 80/443 for redirect mode |
| `no_span_filters` | The RoE must authorize at least one of TCP/UDP/ICMP and a supported port/protocol combination |
| `rollback_pending` / `needs_rollback` | Inspect `/sessions` journal, fix SSH reachability, then use **Confirm rollback** |
| `signature_valid: false` | The stored network RoE was modified outside the API; create a new profile; never start with it |
| UI **Start** disabled | Selected provider reports `supported: false`; read the reason shown under the provider selector |

## 9. Verification record (G0–G4)

- G0: contract tests and fail-closed network authorization gate.
- G1: WireGuard provider unit tests, Windows loopback compatibility, and a real
  kernel network-namespace lab in CI (WireGuard peer, DNAT to loopback
  transparent proxy, kill-switch drops, rollback).
- G2: OpenWrt provider suite against a real AsyncSSH server emulator on
  Windows and Linux CI, including auth, pinned host key, capability failures,
  conflict recovery with confirmation and secret redaction.
- G3: ASGI API tests with SQLite/SQLAlchemy and real scope/RoE signing, Vitest
  UI tests, and the real Electron E2E suite starting/stopping an OpenWrt
  redirect session through the real API against the standalone AsyncSSH
  emulator (`desktop/e2e/openwrt_emulator.py`) with no backend/API mocks.
- G4: runbook, documentation consolidation and full offline test sweep.
- Not verified: physical WireGuard peer/router hardware, real OpenWrt firmware
  syntax differences, live network path, real router rollback under crash, and
  CA trust on a physical target.
