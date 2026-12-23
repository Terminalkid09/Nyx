# Nyx Desktop — End-to-End Test Guide

> **Version:** 2.0.0 | **Backend:** FastAPI + mitmproxy 12 | **Runtime:** Python 3.12–3.15 (3.15 primary) | **Frontend:** React + Electron

---

## 1. Start the application

### Option A — installed build

1. Run `Nyx-Setup-2.0.0.exe` (or `Nyx 2.0.0.msi` for a managed deploy).
   Windows asks for elevation because transparent interception and firewall
   rules need it.
2. Launch Nyx from the Start menu or the desktop shortcut.
3. The Electron shell starts the bundled `nyx-backend.exe`, picks a free API
   and proxy port (8000/8080 when available), and opens the UI.

### Option B — source checkout

```bash
# Terminal 1 — backend (Python 3.12–3.15)
cd backend
pip install -r requirements.txt -r requirements-dev.txt
python -m uvicorn main:app --host 127.0.0.1 --port 8000

# Terminal 2 — UI
cd frontend
npm install
npm run dev        # http://localhost:5173, proxied to :8000

# Or the Electron shell (starts its own backend)
cd desktop
npm start
```

### Readiness check

```bash
curl http://127.0.0.1:8000/health      # status, version, proxy, memory
curl http://127.0.0.1:8000/api/version # {"name":"nyx","version":"2.0.0"}
```

The MITM page shows the proxy engine state (`stopped`, `starting`, `running`,
`stopping`, `error`), the measured startup time and the last startup error.

---

## 2. MITM interception (two devices)

Requirements: PC and target on the same network; admin/root on the Nyx host.

1. Open **MITM**, enter the target IP and the gateway IP.
2. Choose the transport:
   - **Auto** — DHCP first, ARP fallback after ~20 s.
   - **ARP classic** — continuous ARP replies.
   - **ARP reactive** — answers only when the target asks for the gateway;
     lowest traffic, recommended for modern phones.
   - **DHCP only** — rogue DHCP lease, no ARP.
   - **WiFi AP** — the target joins Nyx's hotspot instead of being spoofed.
     Use **Scan nearby** to list the SSIDs in range and pick one the target
     already saved; a device joins that SSID by itself (same security type:
     WPA2 with its key, or open + open). A new SSID always needs one manual
     selection by the user, and a device connected to another Wi-Fi is not
     redirected: that is what ARP/DHCP mode is for. A **captive portal** on the
     AP gateway makes the phone open the CA page by itself after the join.
     Use only an authorized engagement. Linux needs hostapd + dnsmasq +
     iptables, root, and a WiFi adapter that is not the uplink (typically a USB
     adapter). AP start picks a free /24, NATs through the uplink, DNATs TCP
     80/443 to the proxy on 127.0.0.1 and rejects UDP/443. While the AP runs,
     DHCP/ARP/NDP spoofing is skipped. Open clones are Linux-only; Windows
     needs a hosted-network driver and ICS.

     **AP test status.** The AP rules are covered by offline unit tests and by
     `backend/tests/test_wifi_ap_netns.py`, which CI runs as root on Ubuntu
     with two network namespaces and the real kernel (NAT, DNAT to loopback,
     `SO_ORIGINAL_DST`, QUIC reject). This proves the traffic path, **not** the
     WiFi layer: hostapd start, driver AP mode and real client association
     have never been exercised on hardware in this repository. Treat the AP as
     lab-ready, not field-proven.
3. Start interception. The dashboard shows the active target and gateway.
4. Install the Nyx CA on the target from the CA portal
   (`http://<nyx-ip>:18081/`) to decrypt HTTPS. Without it, HTTPS is tunnelled.
5. Open **Proxy** and confirm requests appear. Stop interception when finished;
   leases and firewall rules are restored.

> Transparent MITM cannot be verified from a single machine: it needs a real
> target. The rest of this guide can run against a local target.

---

## 3. Proxy, Repeater, Interceptor, Match & Replace

Use a local target such as `python .live_test/target.py` (port 8099).

| Step | Action | Expected |
|---|---|---|
| 3.1 | Browse through the proxy | Request and response appear in **Proxy** |
| 3.2 | Send a request to **Repeater**, change a header and the body, send it | The target reflects the modified header/body |
| 3.3 | Create an **Interceptor** rule on a path, enable interception, request that path | The request is paused in **Interceptor** |
| 3.4 | Edit a header, click Forward | The target receives the edited header |
| 3.5 | Create a **Match & Replace** rule on a header value | The rewritten value reaches the target |
| 3.6 | Add a response-body rule | The response shown in Nyx is rewritten |

Repeater and the proxy never apply the stealth profile: they must send exactly
what the operator wrote.

---

## 4. Passive and active scanning

1. With capture on, request a page that exposes headers, cookies or a `.env`.
2. **Scanner** lists passive findings; the header shows checks registered,
   responses analysed, duplicates skipped and failures.
3. Run an **Active Scan** on a parameter (for example `?id=1`) with the `sqli`
   and `xss` checks.
4. Findings are persisted, deduplicated per parameter, and appear in **Proxy**,
   **Scanner**, the report and the attack-path graph.
5. A check that exceeds `SCAN_CHECK_TIMEOUT_SECONDS` is cancelled and counted;
   it cannot block the rest of the scan.

---

## 5. Fuzzer, crawler and content discovery

- **Fuzzer:** create a job from a raw request with `§position§` markers, choose
  the attack type and wordlist, run it. Results are written in batches to
  `fuzz_results`; `/api/fuzzer/jobs/{id}/results` supports paging.
- **Crawler:** start from a URL. It uses Playwright and the proxy port the
  engine actually bound; the job moves from `running` to `completed`.
- **Content discovery:** choose a wordlist and extensions; soft-404
  calibration prevents a catch-all page from producing false positives.

---

## 6. Site Map

Open **Site Map**. It aggregates every host and path in the current session,
with methods, status codes, hit counts and the last-seen time. Use the filter
and copy a path's URL. When the capture exceeds the map limit, the header says
**partial** instead of hiding hosts.

### Directory discovery

1. In the **Directory discovery** panel choose a wordlist and, optionally,
   `php,html,js` extensions. Start against the local target.
2. Confirm the result table shows status/size/redirect/time and that **Stop**
   ends the run promptly.
3. Point the panel at a server with a catch-all page. Confirm soft-404
   calibration does **not** report every path as a hit.
4. Put a host outside the session scope in the base URL and confirm the run
   fails closed instead of probing it.

### Attack Path

1. Open **Attack Path** with at least one stored finding. Confirm the five
   columns are severity lanes (not attack order), clicking a node shows its
   evidence, and **Connected only** hides isolated findings while **Show all**
   restores them.
2. With an empty session, confirm the shared empty state explains that passive
   or active scanning is required (it must not look like a broken graph).
3. Confirm edges say whether they are the same exchange or an exposure that
   precedes a severe finding, and that an arrow pointing left is explained.
   Do not read an edge as proof of exploitation.

---

## 7. Scan Stealth

Open **Settings → Scan Stealth**.

| Profile | Spacing | Behaviour |
|---|---|---|
| `off` | none | No shaping; Nyx identifies itself. Only for targets you own. |
| `balanced` (default) | 50 ms + 0–150 ms jitter | Browser-like headers, adaptive backoff on 403/429/503 |
| `paranoid` | 400 ms + 0–800 ms jitter | Same, much slower and more irregular |

Apply a profile and confirm the message and the live counters (paced requests,
blocked answers, backoffs, hosts tracked). The environment variable
`NYX_STEALTH_PROFILE` sets the startup default. Repeater and proxy requests are
not altered.

---

## 8. Network capture

1. Open **Network** and choose the interface (the default-route interface is
   marked).
2. Keep the default filter (`tcp or udp or icmp or arp`) for ordinary capture.
   Enable the opt-in toggles **IPv6/ICMPv6** (`ip6 or icmp6`), **DNS**,
   **DHCP/DHCPv6**, **SMB**, **STP**, **IGMP**, or click **LAN protocols** to
   enable all ten toggles. Start capture and generate traffic (`ping`/`ping6`,
   DNS/mDNS/LLMNR, DHCP/DHCPv6, HTTP, SMB, STP/IGMP on a bridged LAN).
3. Confirm the packet list and detail dissection show source/destination; IPv6
   packets also expose `next_header` and `hop_limit`. Confirm decoded frames
   for ARP, ICMP, **ICMPv6/NDP/RA**, DNS/mDNS/LLMNR, DHCP/DHCPv6, STP, IGMP,
   SMB (connection metadata only, no file content) and QUIC Initial metadata.
   Confirm TCP/UDP streams and PCAP export still work.
4. Use the **Visual filter** bar: protocol chips plus text filter the loaded
   Packets and Decoded frames; the text field filters Streams by IP/port. It
   makes no extra backend calls, and **Clear filters** restores the lists.
5. Stop capture. Captures need Npcap on Windows and root on Linux/macOS.
6. **Passive Network does not parse HTTP/TLS:** mitmproxy owns HTTP/1.1,
   HTTP/2, WebSocket and TLS interception, so those flows appear in **Proxy**
   and **MITM**, not as Network protocol frames. Network decoding also never
   decrypts TLS or QUIC application data; only QUIC Initial metadata is read.
7. Packet rewriting (UDP policy, QUIC blocking) requires the elevated
   transparent transport and is exercised from **MITM**.
8. STP is L2-only and may not appear on Wi-Fi adapters or interfaces that are
   not bridged; IGMP, NDP and DHCPv6 likewise need the capture interface to see
   that segment's link-local traffic.

---

## 9. Reports

Generate HTML, Markdown and JSON reports from a session. PDF needs the optional
WeasyPrint dependency **and** native Pango/GTK; without them the API returns a
400 that names the missing libraries, and the other formats keep working.

---

## 10. Automated checks

```bash
# Backend — full suite on Python 3.15
cd backend && NYX_SKIP_OS_CLEANUP=1 python -m pytest -q

# Legacy suites at the repository root
PYTHONPATH=backend python -m pytest tests -q

# Frontend
cd frontend
npx tsc --noEmit
npm test
npm run build
```

CI runs the full backend suite on 3.15, verifies dependency installs on 3.12
and 3.14, installs exactly what the README documents on a fresh Windows
runner, and builds/type-checks/tests the frontend.

The live harness in `.live_test/` adds:

```bash
python .live_test/e2e_flows.py        # 17 end-to-end flows
python .live_test/live_extra.py       # header edits, interception, stealth, capture
python .live_test/frontend_smoke.py   # every primary UI route in Chromium
python .live_test/build_matrix.py     # regenerate docs/NYX_TEST_MATRIX.md
```

These scripts send traffic only to the local target on `127.0.0.1:8099`.

---

## 11. Troubleshooting

| Symptom | Cause / fix |
|---|---|
| API on 8001 instead of 8000 | Port 8000 was busy; the shell picks the next free port. |
| Proxy on another port | Port 8080 was busy; the engine moves and reports the real port. |
| MITM start returns 400 | Not elevated, or WinDivert/port redirect failed. Read the message; use the manual proxy (Stealth Mode) if needed. |
| HTTPS not decrypted | The target does not trust the Nyx CA. Install it from the CA portal. |
| PDF export returns 400 | WeasyPrint or native Pango/GTK is missing. |
| Crawler stays `running` | Confirm Playwright Chromium is installed (`playwright install chromium`) and the proxy port matches `/api/settings/proxy`. |
| Empty Site Map | The capture is bound to another session; switch the session or browse through the proxy again. |
