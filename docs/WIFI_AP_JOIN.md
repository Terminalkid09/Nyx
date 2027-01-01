# WiFi AP join and captive portal

> **Status:** implemented on Linux and Windows (hosted network). **Lab-ready,
> not field-proven.** The traffic path is tested on a real Linux kernel in CI;
> hostapd, a WiFi adapter in AP mode and a physical phone association have
> never been tested in this repository. This is the one component outside the
> 2.0.0 production-ready claim; the changelog and release notes name it. See
> [Limits](#limits).

This document explains the one AP path that needs no spoofing: the target
joins a network it already saved, Nyx is the gateway, and a captive portal
opens the CA page. It covers what the feature does, how it works, what is
tested, what is not, and the security rules around it.

Code: `backend/modules/wifi_ap.py`, `backend/modules/captive_portal.py`,
`backend/api/routes/mitm.py`. UI: **MITM → WiFi AP**.
Offline test contract: `docs/TESTING.md`. Editable architecture diagram:
`docs/diagrams/mitm-flow.drawio`.

---

## 1. What it does

Nyx starts a WiFi access point. A target device connects to it. Nyx gives the
device an address over DHCP, forwards its traffic to the uplink, and redirects
TCP 80/443 to the transparent proxy on `127.0.0.1`. No ARP, DHCP or NDP
spoofing is used while the AP runs. A small HTTP server on the AP gateway
answers the operating system's captive-portal probes, so the phone shows its
"Sign in to this network" sheet and opens the page where the CA is installed.

The hard part is not the AP. It is the join. A phone does not join a new
network by itself. It joins a network it saved before. So the operator picks
an SSID that the target already knows, and clones it with the same security
type and key.

## 2. The SSID is yours to choose (and why it is "custom")

There is no fixed Nyx SSID requirement. `wifi_ap_ssid` accepts any 1–32
printable characters except a double quote and control characters.

- **Auto-join:** set the SSID to the exact name the target saved, and use the
  same security type and key. The phone associates on its own.
- **A new name:** the operator or the phone user must select it once. That is
  still useful, but it is not automatic.
- **Wrong security type:** a phone that saved the SSID as WPA3, WPA2-Enterprise
  or with a different key will not complete the handshake. The clone must
  match what the phone saved.

`GET /api/mitm/wifi/networks` scans visible SSIDs (Linux `iw`, Windows
`netsh`) and returns name, security and signal. It only lists networks. Nyx
does not connect to them and does not read their keys. The operator supplies
the key, or marks the clone as open when the saved network is open.

An open clone is Linux-only: the Windows hosted-network API requires a key.

## 3. How the join and the redirect work

```mermaid
flowchart LR
    subgraph Target["Target device"]
        PHONE["Phone or laptop<br/>saved SSID"]
    end

    subgraph Nyx["Nyx host"]
        HOSTAPD["hostapd<br/>AP + WPA2 or open"]
        DNS["dnsmasq<br/>DHCP + probe names"]
        PORTAL["Captive portal<br/>gateway :80"]
        NAT["iptables<br/>NAT + DNAT 80/443"]
        PROXY["Transparent proxy<br/>127.0.0.1:8080"]
        CA["CA page<br/>/ca"]
    end

    UPLINK["Existing router<br/>uplink"]

    PHONE -->|"associates to the cloned SSID"| HOSTAPD
    PHONE -->|"DHCP"| DNS
    PHONE -->|"OS probe"| PORTAL
    PORTAL -->|"302 to portal page"| CA
    PHONE -->|"other TCP 80/443"| NAT
    NAT -->|"DNAT"| PROXY
    PROXY -->|"forwarded traffic"| UPLINK
    DNS -->|"lease: gateway + DNS"| PHONE
```

```mermaid
sequenceDiagram
    autonumber
    participant OP as Operator
    participant UI as Nyx UI
    participant AP as hostapd + dnsmasq
    participant PH as Target phone
    participant PT as Captive portal
    participant PX as Transparent proxy

    OP->>UI: Scan nearby, pick saved SSID + key
    UI->>AP: Start AP with the same SSID/security
    AP-->>PH: Beacon with the saved SSID
    PH->>AP: WPA2 handshake with its saved key
    AP-->>PH: DHCP lease, gateway 192.168.42.1
    PH->>PT: Probe generate_204 / hotspot-detect.html
    PT-->>PH: 302 http://192.168.42.1/
    PH->>PT: GET /
    PT-->>PH: Page with CA download
    PH->>PX: Other HTTP/HTTPS traffic (DNAT)
    PX-->>PH: Intercepted or tunnelled response
```

### Traffic rules

- AP subnet: a free `/24` that does not overlap the uplink. Default
  `192.168.42.0/24`, gateway `.1`, DHCP `.10–.100`, 12 h lease.
- `nat` masquerades the AP subnet through the uplink interface.
- `PREROUTING` accepts the gateway's TCP 80 **before** the DNAT, so the portal
  stays local.
- TCP 80 and 443 from other AP clients are DNATed to the transparent listener
  on `127.0.0.1`; `route_localnet` makes that possible without exposing the
  regular proxy on the LAN.
- UDP 443 is rejected so QUIC clients fall back to TCP/TLS.
- `ap_isolate=1` stops clients from talking to each other.
- On stop, rules, address, forwarding and `route_localnet` are restored.

## 4. Captive portal

The portal is a small `ThreadingHTTPServer` bound to the gateway address,
port 80. It is not bound to `0.0.0.0` and it is not the CA portal on port
18081.

It answers the probe hosts and paths that Android, Apple, Windows and Firefox
use:

| Client | Probe |
|---|---|
| Android | `connectivitycheck.gstatic.com/generate_204` |
| Apple | `captive.apple.com/hotspot-detect.html` |
| Windows | `www.msftconnecttest.com/connecttest.txt`, `www.msftncsi.com/ncsi.txt` |
| Firefox | `detectportal.firefox.com/success.txt` |

`dnsmasq` resolves those names to the gateway. The portal returns a `302` to
`http://<gateway>/`. The page shows the cloned SSID (HTML-escaped), a
**Download Certificate** button and short install steps for Android and iOS.
`/ca` serves the mitmproxy CA with an attachment filename. A missing CA is
reported as `404`, never faked. Other paths on the gateway also redirect to the
portal page, so a browser that opens the gateway directly still sees it.

Only the probe names and the gateway's port 80 are local. Every other HTTP or
HTTPS connection still goes to the transparent proxy. If port 80 is busy, the
portal does not start; the AP keeps running and the response says so.

The page below is served by the real `CaptivePortal` code on loopback for this
document, with a test SSID:

![Captive portal page](assets/demo/captive-portal.png)

## 5. Safety, scope and known risks

- **No deauthentication and no forced join.** Nyx cannot make a device leave
  its current network. A device already connected elsewhere stays there. Use
  ARP/DHCP mode for that case.
- **MAC allowlist.** `wifi_ap_allowed_macs` turns on the hostapd MAC ACL
  (`macaddr_acl=1`), a dnsmasq known-host allowlist, and is required for a
  target-scoped AP. An explicitly empty list is rejected.
- **Unscoped AP.** When the list is omitted, the AP serves every client that
  joins. This is the legacy behaviour and it is now reported in the start
  warnings. With an **open** clone and no allowlist, any nearby device can
  join and be proxied. Keep the AP up only for the authorized test, or add the
  target MACs.
- **Private MAC addresses.** iOS and Android may use a randomized MAC for the
  saved network. Add that MAC to the allowlist, or the device is refused.
- **RoE.** The selected target IP is used for authorization, but the AP subnet
  is a shared path. Without an allowlist, do not treat "the target IP" as the
  only client that can be intercepted.
- **Portal exposure.** The page is unauthenticated by design: a client must
  reach it before it trusts the CA. It serves only a static page, the CA
  download and a health check. It logs no client address. The SSID is escaped;
  the redirect target is built from the fixed gateway, not from the `Host`
  header.
- **Files.** AP config files contain the WPA key. They live in a `0700`
  directory, are written `0600`, and are deleted on stop. dnsmasq keeps no
  query log and no lease file; hostapd does not log to syslog.
- **Windows.** A target-scoped AP with a MAC allowlist is refused, because the
  hosted-network API cannot filter MACs. Open clones are refused too. ICS must
  be enabled manually.

## 6. Tested, and not tested

Evidence on 14 December 2026, PR #16 head:

| Check | Result | What it proves |
|---|---|---|
| Backend suite | 1,689 passed, 64 skipped | validation, config, rule order, cleanup, scans, portal |
| Captive portal socket test | 8 passed | real HTTP server: probes, CA, escaping, busy port |
| AP network namespaces (CI) | 4 passed | real Linux kernel: NAT, DNAT, `SO_ORIGINAL_DST`, QUIC reject, portal bypass |
| Frontend | 75 passed; tsc, ESLint, build | the panel and the request fields compile and render in tests |
| Desktop E2E | 28/28 in CI | real Electron, backend and proxy; **not** the AP |
| Soak | 8-minute full-coverage diagnostic passes (41/41 routes, 7/7 checks); 6-hour release gate not passed | route/API coverage and memory floor only |
| CI on the PR head | 15/15 jobs green | all of the above in a clean runner |

The AP job in `.github/workflows/ci.yml` runs
`backend/tests/test_wifi_ap_netns.py` as root on Ubuntu. It applies the exact
rules `_nat_commands()` generates. It does **not** start hostapd, does not use
a WiFi adapter and does not associate a phone.

Not tested anywhere yet:

- hostapd start on a real adapter in AP mode;
- driver support and regulatory-domain behaviour;
- a real phone joining the cloned SSID;
- the OS sign-in sheet on a physical device;
- Windows hosted network + ICS end to end;
- coexistence with a real uplink, captive-portal detection in every OS
  version, and DoH-only clients (which may never show the sheet).

The UI change was checked by `tsc`, ESLint, the production build and a fresh
screenshot of the running panel (`docs/assets/demo/tour/10a-mitm-ap.png`). The
published tour video predates this panel and does not start an AP. The portal
image above is a real server response, not a mock of the control panel.

## 7. Limits

| Limit | Effect |
|---|---|
| The target must have saved the SSID | A new SSID always needs one manual selection |
| Security type and key must match | WPA3/Enterprise/different key fails the handshake |
| No deauth | A device on another network is not moved |
| DoH / DoT clients | The probe may bypass dnsmasq; the sheet may not open |
| Port 80 must be free on the gateway | Otherwise the portal is off; the CA page is manual |
| Open clone needs Linux | Windows hosted network requires a key |
| MAC allowlist needs Linux | Windows cannot filter clients |
| No per-client audit or shaping | The AP is a lab tool, not a production hotspot |
| No hardware test | "Works" means the rules work on the kernel, not the radio |

## 8. How to run it

Linux host with a WiFi adapter that supports AP mode, a second adapter or
Ethernet for the uplink, and `hostapd`, `dnsmasq`, `iptables`, root.

1. Open **MITM**.
2. Enable **WiFi AP**.
3. Click **Scan nearby** and pick the SSID the target saved.
4. Type the same WPA2 key, or tick **Open network** if the saved network is
   open.
5. Optional: enter the target MACs in the allowlist field.
6. Start. Read the warnings: they state whether the portal started, whether
   the AP is scoped, and that a device on another Wi-Fi will not move.
7. On the phone, wait for the sign-in sheet, open the CA page, install the
   certificate, then browse.
8. Stop MITM. The AP, rules and forwarding are removed.

Windows: Nyx uses the hosted-network API and needs ICS enabled on the WiFi
adapter. If the driver does not support hosted networks, use **Mobile
Hotspot** manually and open `http://192.168.137.1:18081/` for the CA page.

## 9. Troubleshooting

| Symptom | Check |
|---|---|
| AP does not start | `hostapd`/`dnsmasq`/`iptables` installed, root, adapter supports AP mode |
| Phone does not join | SSID/key/security type differ from the saved network; private MAC blocked by the allowlist |
| No sign-in sheet | Port 80 busy, DoH in use, or the OS did not probe; open `http://<gateway>/` manually |
| Page opens but no CA | Proxy not started yet, so the CA file does not exist |
| HTTPS still encrypted | CA not installed or not trusted; Android apps and iOS apps may ignore user CAs |
| No traffic in Nyx | Wrong uplink interface, NAT rule missing, or the client is isolated |

## 10. What would make it field-tested

Run the Kali + USB adapter procedure in
[`NYX_TEST_GUIDE.md`](NYX_TEST_GUIDE.md) on real hardware, with a real phone:

1. Start the AP, join from the phone, confirm the sign-in sheet and the CA
   download.
2. Confirm HTTP and HTTPS capture, and QUIC fallback.
3. Confirm stop restores the uplink and the phone recovers.
4. Record the adapter, driver, phone OS and result in this document.
5. Only then change the label from lab-ready to field-tested.

Until then, the reviewer-facing claim is the one in
[`MITM_BEYOND_LAN.md`](MITM_BEYOND_LAN.md#presenting-the-ap-path-to-a-reviewer):
the traffic path is reproducible, the radio path is not.
