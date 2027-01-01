# Nyx User Guide

> **Version:** 2.0.0
> **Runtime:** Python 3.12–3.15 (3.15 primary)
> **Platform:** Windows / macOS / Linux

---

## Table of Contents

1. [Getting Started](#1-getting-started)
2. [Dashboard](#2-dashboard)
3. [Proxy & Traffic Interception](#3-proxy--traffic-interception)
4. [Crawler](#4-crawler)
5. [Scanner](#5-scanner)
6. [Repeater](#6-repeater)
7. [Decoder](#7-decoder)
8. [Fuzzer](#8-fuzzer)
9. [Session Handling](#9-session-handling)
10. [Keyboard shortcuts](#10-keyboard-shortcuts)
11. [Report Generation](#11-report-generation)
12. [Troubleshooting](#12-troubleshooting)

---

## 1. Getting Started

### Desktop App (Recommended)

1. Install and launch Nyx
2. The Electron app starts the backend automatically and opens the UI
3. You should see the **Dashboard** with live stats

### Development Mode

**Terminal 1 — Backend** (Python 3.12–3.15):
```bash
cd backend
pip install -r requirements.txt -r requirements-dev.txt
python -m uvicorn main:app --host 127.0.0.1 --port 8000
```

**Terminal 2 — Frontend:**
```bash
cd frontend
npm run dev
# Opens at http://localhost:5173
```

---

## 2. Dashboard

The Dashboard shows real-time security testing stats.

**Quick Action buttons:**
- **Browser** (Electron only) — Launches a proxied browser window
- **New Scan** — Start a new active scan
- **Proxy** — View intercepted traffic
- **Findings** — View security findings
- **Repeater** — Replay HTTP requests
- **Fuzzer** — Parameter fuzzing
- **Automation** — Scheduled scans
- **Live** — Live audit mode

**Stats Cards:**
- Total Findings — all vulnerabilities discovered
- Active Scans — currently running scans
- Endpoints — total discovered endpoints
- Proxy Today — proxy requests today
- Scan History — historical scan jobs

**Charts:**
- Findings by Severity (donut chart)
- 14-Day Finding Trend (line chart)
- Top Vulnerability Types (bar chart)

---

## 3. Proxy & Traffic Interception

### Start Interception

1. Go to **Proxy Config**
2. Set **Proxy Host** to `0.0.0.0`
3. Set **Proxy Port** to `8080`
4. Set **Mode** to `transparent`
5. Click **Start Interception**

### MITM (Man-in-the-Middle)

For intercepting traffic from other devices:

1. Go to **MITM** from the sidebar
2. **Scan Network** (or type the **Target IP**, e.g. phone on same WiFi)
3. Set **Gateway IP** (your router)
4. Choose the interception method: **Auto** (default) = rogue DHCP first (stealth, no "suspicious network" alert), with automatic **ARP fallback** if DHCP does not convert within ~20s; **ARP** = instant spoofing but the target may show a "suspicious network" alert (pick **ARP mode: Reactive** to answer only when the target asks — no flooding, virtually undetectable); **DHCP** = rogue DHCP only; **WiFi AP mode** = Nyx creates its own hotspot — enter the **SSID** and **WPA passphrase**, plus an optional comma-separated **MAC allowlist**; the target joins and you become the legitimate gateway, so no spoofing occurs at all. Use the SSID/passphrase of a network the target already trusts to make it join automatically; only on an authorized engagement. (Nyx does not discover or auto-connect arbitrary nearby devices.) On Linux this needs hostapd + dnsmasq + iptables, root, and a WiFi adapter that is not the one carrying the internet connection (use a USB adapter). AP start picks a subnet that does not overlap your LAN, NATs clients through the uplink and redirects TCP 80/443 to the transparent proxy, so the target needs no proxy settings. A device already connected to another Wi-Fi is not moved to the AP: it stays on the real router until someone reconnects it. The AP path is covered by offline tests and a Linux network-namespace CI simulation only; it has never been run on real WiFi hardware, and Nyx does not promise a trace-free AP.
5. Enable **DNS Spoof** if needed
6. Click **Start**

> **💡 Already-connected target?** A Wi-Fi toggle only renews the old lease directly with the router (Nyx never sees it). Ask the target to **"forget the network"** and rejoin, or wait for the automatic ARP fallback. During the DHCP phase Nyx also NAKs the target's renewals to force it back to DISCOVER.

### Network and Sensors (passive capture)

The **Network** page captures traffic on this host (or imports a PCAP/PCAPNG),
decodes passive protocols and exports `.pcap`/`.pcapng`.

The **Sensors** page (`/sensors`) extends passive capture to a second host or
network segment:

1. Under **Pair a sensor**, enter a name, one or more scope CIDRs (comma or
   newline separated) and optional ports. Click **Create pairing code**.
2. Copy the generated command and run the Go agent on the Linux host or
   Raspberry Pi. The one-time code expires in 10 minutes.
3. Paired sensors show **Online**/**Offline**, forwarding and drop counters,
   and buffered packet/frame counts. Click **Inspect** to see **Packets**,
   **Frames**, **QUIC** and **SMB** for that sensor.
4. Click **Revoke**, then **Confirm revoke**, to invalidate the sensor token
   and drop its buffered state.

The page is passive-only: no active probes or scans run from it. See
[`NYX_SENSOR.md`](NYX_SENSOR.md) for build steps and agent flags.

### View Captured Traffic

Go to **Proxy** → all requests appear in real-time.
Filter by method, host, or status code.
Click a request to view headers and body.

### Site Map

Go to **Site Map** for the target tree of the current session: every host,
every path, the HTTP methods seen, response status codes and hit counts.
Use the filter to search by host, path or method, and copy a path's URL with
one click. The map is aggregated in the backend, so it stays fast on sessions
with tens of thousands of requests. When the capture is larger than the map
limit, the header shows **partial** instead of silently hiding hosts.

#### Directory discovery

The same page has a **Directory discovery** panel for paths that no link points
to. It is the gobuster-style step, but it runs in the backend and respects the
session scope and RoE:

1. Choose a wordlist, optional extensions (`php,html,js`) and the target base
   URL.
2. Start the run and watch the results table: status, size, redirect and
   response time. The run can be stopped at any time.
3. Soft-404 calibration marks catch-all responses as not-found instead of
   reporting every path as a hit. A `200` that is identical to the calibration
   page is not a discovery.
4. Scope/RoE are checked for every probe. Out-of-scope targets fail closed.

The panel reuses `/api/content-discovery`, so the wordlist catalog and the
scanner share the same lists. A discovered path can be sent to the Crawler or
the active scanner without copy-paste.

#### Attack Path

**Attack Path** builds a graph from the findings stored in the current session.
Nodes are findings. The five columns are severity lanes,
not attack steps: a box further right is more
severe, not necessarily later. An edge has one
of two reasons: "the same HTTP exchange" or
"a lower-severity exposure precedes a severe
finding on the same host". Arrows can point left;
they describe stored evidence, not chronology.
Use it to review a chain (for example a leaked
key → an admin endpoint → an IDOR) before
writing the report. The default **Connected
only** view hides findings with no edge;
**Show all** audits the full session. It is
an investigation aid: an edge is a correlation
from stored evidence, not proof that the
chain was exploited. The graph is capped
(500 nodes / 100 edges per host) so a long
session cannot exhaust memory. The UI draws
at most 100 visible nodes.

### Beyond the LAN (WAN / VPN)

Nyx intercepts any device that can reach the proxy port; the physical LAN is
not a requirement. These topologies are supported today:

| Strategy | How | Notes |
|---|---|---|
| **Manual proxy over a routed network** | Set **Proxy Host** to `0.0.0.0`, forward TCP 8080 on the router/firewall, then point the target's HTTP and HTTPS proxy at `<public-ip>:8080` | Works across the internet; the target must trust the Nyx CA for HTTPS |
| **VPN (site-to-site or client)** | Put the target and the Nyx host on the same VPN (WireGuard, OpenVPN, Tailscale) and use Nyx's VPN address as the proxy | Recommended: the proxy port is never exposed publicly |
| **Reverse SSH tunnel** | On a public VPS: `ssh -R 8080:127.0.0.1:8080 user@vps`; point the target at `vps:8080` | No inbound port on the Nyx machine; the tunnel dies with the SSH session |
| **Dedicated relay/agent** | A small relay on a VPS with authenticated proxy access | Not bundled: requires infrastructure and certificate handling outside Nyx |

**Built-in Remote Intercept page.** For authorized lab engagements, open
**Remote Intercept** (`/remote-interception`) under **TRAFFIC**. Create a
network scope include rule and a signed network RoE profile, then choose either
the **WireGuard** provider (Linux host) or the **OpenWrt router** provider.
For OpenWrt, save a router profile with its pinned SSH host key, run
**Detect** for capabilities, and choose `redirect`, `span` or `both`. The page
shows provider support reasons, active targets, warnings and sanitized errors;
**Start** is disabled when the provider is unsupported on the host. **Stop**
reverts the journaled resources. A session left in `needs_rollback` after a
crash shows **Confirm rollback**. WireGuard peer config is available on demand
and never cached. This path is lab/emulator verified only, not field-proven;
see [`REMOTE_INTERCEPTION_RUNBOOK.md`](REMOTE_INTERCEPTION_RUNBOOK.md) for
prerequisites, the API reference and the physical-lab checklist.

> **Security:** the proxy has no built-in authentication. Expose it only over a
> VPN or a firewall rule restricted to the target's address; never on an open
> public interface. Stop interception when the engagement ends.

### Stop Interception

Go to **MITM** → click **Stop**. Traffic is restored.

---

## 4. Crawler

The crawler uses Playwright to spider websites, auto-fill forms, and handle JavaScript.

### Start a Crawl

1. Go to **Crawler** from the sidebar
2. Enter a **Target URL** (e.g., `https://example.com`)
3. Configure settings:
   - **Max Depth** (default: 3)
   - **Max Pages** (default: 50)
   - **Scope Include** — only crawl matching paths
   - **Scope Exclude** — skip matching paths
   - **Form Auto-Fill** — credentials for forms
   - **Custom Headers** — additional HTTP headers
   - **Login Macro** — pre-auth login steps
   - **Respect robots.txt**
4. Click **Start Crawl**

### Monitor Progress

The left panel shows:
- Status (Running/Completed/Stopped/Failed)
- Progress bar with pages crawled
- Speed (pages/sec) and elapsed time

The right panel shows:
- Discovered URLs list
- Discovered forms
- Crawl Jobs history

### Login Macro

For sites requiring authentication, add login steps:
1. **Step 1**: POST to login endpoint with credentials
2. Subsequent steps for multi-factor or redirects
3. The crawler captures cookies/tokens after each step

### Stop a Crawl

Click **Stop** on the active job, or use the **X** button on a running job in the list.

---

## 5. Scanner

### Passive Scanner

Runs automatically on proxied traffic:
- 210+ vulnerability checks
- Findings appear in **Scanner → Passive Findings**
- Filter by severity (Critical, High, Medium, Low, Info)
- Click a finding for details, evidence, and remediation
- Evidence and the copyable `curl` command redact `Authorization`, `Cookie`,
  `Set-Cookie`, `Proxy-Authorization`, `X-API-Key`, `X-Auth-Token` and
  `X-CSRF-Token` as `[REDACTED]`, and omit `Host`/`Content-Length`. Add your
  own token before replaying
- Use **Retest** to verify if the vulnerability persists

### Active Scanner

1. Go to **Scanner → Active Scanner**
2. Select a proxied request from the dropdown
3. Choose checks to run:
   - SQL Injection (SQLi)
   - Cross-Site Scripting (XSS)
   - SSRF, Open Redirect, LFI, IDOR, SSTI, XXE
   - GraphQL depth/alias bombing (`active_graphql_depth`)
4. Click **Run Scan**
5. Results appear below with title, description, and evidence

### Finding Evidence and Replay

`GET /api/findings/{finding_id}/evidence` returns the finding's captured
request/response snapshots, a `curl` replay command and a Repeater payload.
Bodies are capped at 64 KiB and marked `body_truncated` when shortened.

Sensitive headers (`Authorization`, `Proxy-Authorization`, `Cookie`,
`Set-Cookie`, `X-API-Key`, `X-Auth-Token`, `X-Access-Token`,
`X-Session-Token`, `X-CSRF-Token`, `X-XSRF-Token`) are replaced with
`[REDACTED]` in every snapshot and replay command. `Host` and
`Content-Length` are omitted from `curl` because curl computes them.
Credentials are never copied into evidence: replay commands need your own
valid token in place of `[REDACTED]`. A finding without a linked capture still
returns its textual evidence with null snapshots.

### Scan Stealth

Controls how active scanning, fuzzing, discovery and automation reach the
target. Open **Settings → Scan Stealth** and choose a profile:

| Profile | Spacing | Use it when |
|---|---|---|
| `off` | none | The target is yours and speed matters most. Nyx identifies itself. |
| `balanced` (default) | 50 ms + 0–150 ms jitter | Normal engagements. Browser-like headers and adaptive backoff on block responses. |
| `paranoid` | 400 ms + 0–800 ms jitter | Monitored targets. Slower, irregular probing. |

Requests are spaced per host, jittered, and slowed further when the target
answers 403, 429 or 503. Explicit headers (including a `User-Agent` in a raw
request) are never overwritten, and the Repeater and proxy always send exactly
what you wrote. `NYX_STEALTH_PROFILE` sets the startup default; `PUT
/api/stealth` changes it at runtime. The panel shows paced requests, blocked
answers, backoffs and hosts tracked.

### Custom Checks

Create custom regex-based checks:
1. Go to **Scanner → Custom Checks**
2. Define match patterns against responses
3. Test inline with the test runner
4. Enable/disable as needed

---

## 6. Repeater

Replay and modify HTTP requests:

1. Go to **Repeater**
2. Create a new tab or send a request from Proxy
3. Edit URL, method, headers, body
4. Click **Send**
5. View the response (status, headers, body)
6. Browse request history

### WebSocket Replay

In **WebSocket Viewer**, select a captured frame and use the **Replay / fuzz
frames** panel. The URL is prefilled from the owning proxied request, and you
can send one frame per line. The target is checked against session scope
before any connection opens; out-of-scope targets return 403. Requests are
limited to 50 frames, 64 KiB per frame and 512 KiB in total.

---

## 7. Decoder

Transform and analyze data:

| Input | Codec | Output |
|---|---|---|
| `dGVzdA==` | Base64 Decode | `test` |
| `hello world` | URL Encode | `hello%20world` |
| JWT token | JWT Decode | Header + Payload |
| Any string | Smart Decode | Auto-detected encoding |
| Any string | Hex Dump | Hex output |
| Any string | Hash | MD5, SHA1, SHA256 |

---

## 8. Fuzzer

Parameter fuzzing with multiple attack modes:

1. Go to **Fuzzer**
2. Click **New Job**
3. Configure:
   - Target URL with position markers
   - Attack type: Sniper, Pitchfork, Cluster Bomb
   - Wordlist or custom payloads
   - Grep matches and response extractors
4. Click **Start**
5. Results stream in real-time

---

## 9. Session Handling

### Cookie Jar

View, search, and clear intercepted cookies.

### Macros

Create sequences of automated requests:
1. Add steps (URL, method, body)
2. Run the macro to execute all steps
3. Cookies are captured and shared across steps

### Session Check Rules

Define rules to detect valid/invalid sessions:
- Match on response headers, body, or status code
- Supported operators: equals, contains, regex, exists

### Match & Replace

Real-time request/response rewriting:
1. Create a rule with a regex pattern
2. Enter replacement text
3. Choose scope (request/response/both)
4. Toggle rules on/off

### Interceptor

Pause and modify traffic in real-time:
1. Enable the interceptor toggle
2. Requests/responses pause for inspection
3. Choose **Forward** (with edits) or **Drop**

---

## 10. Keyboard shortcuts

Settings → Keyboard shortcuts controls eight global actions: command palette,
sidebar focus, next/previous workspace, close workspace, new scan, evidence
search and Settings. Chords require a modifier, duplicate assignments are
rejected and **Reset defaults** restores the shipped map. The palette is the
fastest way to reach every route; [ROUTES.md](ROUTES.md) lists them.

## 11. Report Generation

1. Go to **Reporter** or click **Generate Report** from Dashboard
2. Select a session (or generate from all findings)
3. Choose format: JSON, HTML, or PDF
4. Reports include:
   - Executive summary
   - Findings matrix with severity
   - Technical evidence
   - Remediation recommendations

---

## 12. Troubleshooting

### Common Issues

| Issue | Solution |
|---|---|
| Dashboard shows "Failed to load" | Check backend is running on port 8000 |
| No traffic in Proxy | Verify proxy settings (host 0.0.0.0, port 8080) |
| Crawler shows error boundary | Refresh the page and try a valid URL |
| Active Scanner no results | Select a request from proxy first |
| Electron app won't start | Run as administrator (Windows) or check Python install |
| MITM not intercepting | Ensure target and gateway IPs are correct on the same subnet |
| Site Map empty | Traffic was captured under another session; switch session or browse through the proxy again |
| Crawler stuck on running | Install Playwright Chromium and confirm the crawler uses the live proxy port shown in Settings |
| Scans feel slow | Check the Scan Stealth profile; `balanced` adds spacing and jitter by design |

### Known Limitations

- The proxy has no built-in authentication: reach it over a VPN or a
  firewalled address when the target is outside the LAN
- Crawler requires Playwright browsers (`playwright install chromium`)
- HTTPS interception requires CA certificate installation
- ARP/DHCP/NDP spoofing requires admin/root privileges
- Stealth pacing trades speed for lower observability. A `paranoid` scan of a
  large parameter set legitimately takes much longer than `off`.
- PDF reports need WeasyPrint and native Pango/GTK; without them the API
  returns a 400 and HTML/Markdown/JSON reports keep working.

### Logs

- Backend logs: `backend/nyx.log`
- Desktop logs: Viewable via Electron DevTools (Ctrl+Shift+I)
- Frontend console: Browser DevTools (F12)
