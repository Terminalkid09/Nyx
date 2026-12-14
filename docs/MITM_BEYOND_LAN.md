# MITM Beyond the LAN — Four Strategies

> **Status:** technical analysis, not an implemented feature. This document
> answers four questions: does a strategy need another device, what is free,
> what can Nyx actually see, and how are scope and the RoE preserved once the
> target is outside the local segment.

**Today.** Nyx intercepts traffic on the segment where it runs: local MITM
(`backend/api/routes/mitm.py`, `backend/core/proxy/engine.py`), ARP/DHCP/NDP
spoofing (`modules/arp_spoof.py`, `dns_spoof`, `dhcp_spoof`, `ndp_spoof`),
WiFi AP mode (`modules/wifi_ap.py`), transparent WinDivert/iptables/pf,
IP forwarding, firewall rules, the CA portal and RoE-scoped authorization.
ARP/DHCP/NDP spoofing and the Linux transparent proxy path are exercised by
the current test suite and lab. WiFi AP mode is implemented for Linux and
Windows. Its Linux traffic path is simulated in CI with network namespaces
(NAT, DNAT to the loopback proxy, `SO_ORIGINAL_DST`, QUIC reject, rollback),
but no test has ever started hostapd on a real WiFi adapter or associated a
real client. Nothing in the shipped product extends the interception point
beyond the local segment yet.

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
  allowlist. The target joins the SSID manually; use an SSID/passphrase the
  target already trusts to make it join automatically, and only on an
  authorized engagement. Nyx does not discover or auto-connect arbitrary
  nearby devices, and a device already connected to another network is not
  redirected. **Tested offline and in a Linux network-namespace CI job only;
  no live AP hardware test exists.** The same allowlist logic would extend to
  (a–d).
- Never intercept a device that is not authorized. Legal scope comes before
  technique.

## Remaining technical blockers (do not promise them away)

- **TLS:** without the CA on the target there is no decryption. Android 7+ and
  iOS apps ignore user-installed CAs; mTLS and pinning defeat it entirely;
  QUIC/HTTP3 needs separate handling.
- **Network:** asymmetric routing, NAT, partial SPAN, WireGuard MTU,
  iptables/pf/WinDivert and nftables behaviour differ per environment.
- **Privileges:** router admin access, `requireAdministrator`/sudo,
  Npcap/WinDivert.
- **Legal:** RoE, out-of-scope targets and the threat model.

## Recommendation

With "no extra device + no cloud", the implementable path is **Phase G =
(b) + (c)** using the existing Nyx host, the existing router, CA trust and a
signed RoE. Strategies (a) and (d) remain backlog and require infrastructure
outside Nyx.
