<p align="center">
  <img src="desktop/icon.png" alt="Nyx Logo" width="120" />
</p>

<h1 align="center">Nyx</h1>
<p align="center">
  <strong>Next-Generation Web Security Testing Suite</strong>
</p>

<p align="center">
  <a href="#features">Features</a> •
  <a href="#quick-start">Quick Start</a> •
  <a href="#architecture">Architecture</a> •
  <a href="#desktop-app">Desktop App</a> •
  <a href="#building-from-source">Building</a> •
  <a href="#documentation">Documentation</a> •
  <a href="#license">License</a> •
  <a href="SECURITY.md">Security</a>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/python-3.12%E2%80%933.15-blue?style=flat-square&logo=python&logoColor=white" alt="Python 3.12-3.15" />
  <img src="https://img.shields.io/badge/react-18-61dafb?style=flat-square&logo=react&logoColor=white" alt="React 18" />
  <img src="https://img.shields.io/badge/electron-43-47848f?style=flat-square&logo=electron&logoColor=white" alt="Electron 43" />
  <img src="https://img.shields.io/badge/Go-1.22-00ADD8?style=flat-square&logo=go&logoColor=white" alt="Go 1.22" />
  <img src="https://img.shields.io/badge/C++17-00599C?style=flat-square&logo=cplusplus&logoColor=white" alt="C++17" />
  <img src="https://img.shields.io/badge/license-MIT-green?style=flat-square" alt="MIT License" />
  <img src="https://img.shields.io/badge/platform-windows%20%7C%20macos%20%7C%20linux-brightgreen?style=flat-square" alt="Cross-platform" />
</p>

---

## Overview

**Nyx** is an open-source, modular web security testing platform built for penetration testers and security researchers. It combines traffic interception, automated vulnerability scanning, intelligent fuzzing, auto-exploit generation with interactive PoCs, and professional report generation into a single, cohesive suite — available as a **desktop app** (no Docker or Python required), a **Docker deployment**, or a **source-based development setup**.

### Feature Overview

| Area | Capabilities |
|------|-------------|
| **Traffic interception** | ARP spoofing (zero-config LAN MITM), transparent proxy, regular forward proxy, WebSocket capture |
| **Network layer (passive)** | Wireshark-style LAN capture: live packet list with detail dissection, TCP/UDP stream reassembly, protocol decoders (TLS/HTTP/HTTP2/DNS/QUIC), PCAP/PCAPNG export, ARP-spoof & ICMP-tunnel detection |
| **Vulnerability scanning** | 210+ passive checks, 110+ active probes, custom regex checks, content discovery, JS-aware crawler |
| **Scan stealth** | Three profiles (`off`, `balanced`, `paranoid`) with per-host pacing, jitter, browser-like headers and adaptive backoff on 403/429/503 — without altering Repeater or proxy requests |
| **Automation** | Scheduled scans, webhooks, auto-reports, auto-exploit PoC generator (21+ CWE types) |
| **Testing tools** | Repeater, Fuzzer (multi-mode), Sequencer, Comparer, Decoder, Session Handling, A/B replay (two identities + anonymous leg) |
| **API inventory** | OpenAPI 2.0/3.x documents and Burp XML exports become an endpoint inventory with contract warnings, optionally added to the session scope |
| **OAST** | Self-hosted Collaborator server (Go) for blind XXE/SSRF/DNS exfiltration detection |
| **Advanced MITM** | ARP/DHCP/NDP spoofing with auto-fallback, rogue-DHCP-first stealth mode with post-stop lease healing (targets recover in seconds), **reactive ARP** (sniff-and-reply, undetectable), **RA spoofing (IPv6)**, **WiFi AP mode** (rogue hotspot — the target connects to you, zero spoofing), network device discovery, always-on CA portal with QR install, QUIC/HTTP3 blocking, gRPC parsing (native C++ module) |
| **Smart Triage** | Severity-based finding grouping, retest with the outcome recorded, operator severity override, false-positive dismissal (hidden from reports, evidence kept) |
| **Recommendation Engine** | Auto-suggests next actions (fuzz, exploit, scan) when findings are created |
| **Auto Exploit** | URL structure analysis + DB findings lookup → smart CWE suggestions with ranking |
| **Compliance Reports** | OWASP Top 10, PCI-DSS v4.0, GDPR Art. 32, NIS2 Art. 21(2) and ISO/IEC 27001:2022 Annex A reports auto-generated from findings; measures a scan cannot evidence are marked NOT ASSESSED instead of passing |
| **Security Hardening** | Host/Origin validation, token-bucket rate limiting, Prometheus metrics, structured JSON logging, sensitive header redaction, immutable audit trail; **optional** SQLCipher AES-256 encryption at-rest (off by default — the SQLite file is plaintext unless `NYX_SQLCIPHER_KEY` is set) |
| **Operations & Compliance** | Health checks (`/health`, `/healthz`), `/api/version`, `/metrics` endpoint, 1396 tests, CI/CD pipeline, Electron code signing |

Nyx is an open-source web security testing platform. It provides traffic interception, automated scanning, fuzzing, and reporting — with a focus on LAN-based zero-config MITM interception and self-hosted OAST.

---

## Features

### 🔀 Traffic Analysis
| Module | Description |
|--------|-------------|
| **Proxy** | HTTP/HTTPS intercepting proxy with live WebSocket streaming |
| **Site Map** | Aggregated host/path tree for the current session — methods, status codes, hit counts and filters, like Burp's target tree |
| **Interceptor** | Pause, inspect, and modify requests/responses in real time |
| **Repeater** | Manually craft and replay HTTP requests with full header control |
| **Match & Replace** | Automated request/response rewriting rules (regex supported) |
| **WebSocket Viewer** | Inspect and replay WebSocket frames |
| **QUIC/HTTP3 Blocking** | Drops targets' UDP/443 so QUIC-capable clients fall back to interceptable TCP/TLS — no traffic escapes the proxy |
| **Network (Packet Capture)** | Wireshark-style passive capture of the LAN: live packet list, TCP/UDP stream reassembly, protocol decoders (TLS/HTTP/HTTP2/DNS/QUIC), PCAP export — independent of the proxy |
| **Activity Monitor** | Live per-target view of contacted domains (TLS SNI + HTTP Host) — full visibility of what each device is doing even without a trusted certificate |
| **HAR Export** | One-click export of the captured session as HAR 1.2 (opens in Chrome DevTools, Firefox, Charles) |

### 🔍 Scanning & Discovery
| Module | Description |
|--------|-------------|
| **Passive Scanner** | 210+ checks analyzing traffic in real time for vulnerabilities + Wappalyzer-style tech fingerprinting + info disclosure (credit cards, SSN, API keys) |
| **Active Scanner** | 138 active probes: SQLi, XSS, SSRF, SSTI, XXE, IDOR, and more — with boolean-blind SQLi, time-based blind detection, context-aware XSS, and OAST. Checks run concurrently, deduplicated per parameter, and every probe passes the scope/RoE gate and its rate cap |
| **Scan Depth Profiles** | `fast` / `balanced` / `deep` — control scanner intensity (payload counts, blind/time/OAST checks) via `GET /api/active-scanner/depths` |
| **Smart IDOR Check** | JSON-aware IDOR detection that compares schema vs values (cross-account data access) to eliminate false positives |
| **Custom Checks** | User-defined regex/string checks with severity, run against captured requests |
| **Content Discovery** | Concurrent directory/file brute-forcing with soft-404 body-similarity filtering, optional recursion, and auto-finding for sensitive files (`.env`, `.bak`) |
| **Crawler** | JS-aware autonomous spidering via Playwright (headless Chromium) |
| **Collaborator (OAST)** | Self-hosted out-of-band server (Go) — detects blind XXE, blind SSRF, DNS exfiltration via DNS/HTTP interactions with webhook forwarding |
| **Live Audit** | Continuous passive analysis of all proxied traffic |

### ⚡ Automation & Workflows
| Module | Description |
|--------|-------------|
| **Auto-Auth Keeper** | Zero-config session recovery. Silently learns your login POSTs and auto-refreshes tokens/cookies if a scan hits a 401/403. |
| **Scheduled Scans** | Cron-based scan scheduling (e.g. nightly full scans) |
| **Webhooks** | Instant Slack/Discord alerts on new findings |
| **Auto-Reports** | Automated JSON/HTML/Markdown report generation with severity charts |
| **Auto-Exploit** | CWE-to-PoC engine with interactive HTML pages, URL analysis + DB findings lookup → smart CWE ranking, context-aware encoding, data extraction payloads (21+ CWE types) |
| **Recommendation Engine** | Listens to `finding.created` events and auto-generates actionable recommendations — "Fuzz this parameter", "Generate exploit", "Active scan endpoint", "Retest", "Crawl", "Content discovery" |
| **Smart Triage** | Severity-based finding grouping with filtering, retest endpoint, recent findings view |
| **CSRF PoC Generator** | One-click proof-of-concept HTML for CSRF vulnerabilities |
| **Scan Templates** | Save and reuse scan configurations |
| **Param Discovery** | Automated parameter discovery and chaining |

### 🛠 Advanced Tools
| Module | Description |
|--------|-------------|
| **Fuzzer** | Multi-mode parameter fuzzing (Sniper, Battering Ram, Cluster Bomb) with wordlists, extractors, and grep matchers |
| **Sequencer** | Token entropy analysis (chi-squared, compression ratio, Monte Carlo) |
| **Comparer** | Side-by-side request/response diffing |
| **Decoder** | 15 codecs: Base64, JWT, URL, hex, hashes, Gzip, and more |
| **API Inspector** | Automatic REST, GraphQL, and gRPC detection and classification |
| **Inspector** | Deep HTTP request/response analysis |
| **Search** | Full-text search across all captured traffic |
| **Session Handling** | Macro-based session management and cookie jar automation |
| **Backup & Export** | Full DB backup + findings export in JSON/CSV with severity/module/session filters |

### 📊 Management
| Module | Description |
|--------|-------------|
| **Dashboard** | Real-time overview: findings, trends, scan activity, traffic stats, fuzz job counts, active pipelines, recommendations widget |
| **Recommendations** | Dedicated page listing all active recommendations grouped by module, with execute and dismiss actions |
| **Smart Triage** | Severity-grouped findings with filtering, retest, recent view |
| **Plugins** | Plugin registry — list, register, toggle, delete, reload |
| **Settings** | System info viewer, proxy host/port/mode editor |
| **WebSocket Messages** | Captured WebSocket frames viewer with direction labels and payload inspection |
| **Auth Scan** | Create/manage auth profiles (form/cookie/header), run authenticated active scans with auto-exploit generation |
| **Scan Policies** | View/manage scan policy configuration files |
| **Automations** | Webhook CRUD + test, Cron-based schedule CRUD + toggle, Scan templates, CSRF PoC generator |
| **Projects** | Isolated workspaces with import/export |
| **Organizer** | Tag, flag, and annotate requests for workflow management |
| **Scan Jobs** | Monitor and manage running scans |
| **Auth Tester** | Automated authentication bypass and authorization testing |

---

## Module Guide — Complete Reference

### 🔀 Traffic Analysis

#### Proxy (Intercepting Proxy)
The core of Nyx — an HTTP/HTTPS intercepting proxy that captures all traffic in real time.

**How to use:**
1. Ensure Nyx backend is running (desktop app or `uvicorn`)
2. Configure your browser/system proxy to `127.0.0.1:8080`
3. Open the **Proxy** tab in Nyx → you'll see requests streaming in live
4. Use the search bar to filter by URL, method, status, or MIME type
5. Click any request to inspect headers, body, and response details
6. Right-click → _Send to Repeater_, _Send to Fuzzer_, _Send to Scanner_, _Send to Comparer_

**Behind the scenes:** The proxy runs on mitmproxy and streams all traffic via WebSocket to the frontend. Every request/response is stored in the database with full metadata (timing, headers, body, cookies).

**Filters available:** Method, status code range, MIME type, URL search/regex, scope-only.

---

#### Interceptor
Pause, inspect, and modify requests/responses in real time before they reach the server/client.

**How to use:**
1. Go to **Interceptor** tab
2. Click the toggle to enable interception
3. Add rules (optional): match by header, body, URL, or status code
4. When paused: **Forward** (send modified) or **Drop** (discard)
5. Edit headers/body in the JSON editor before forwarding

**Use cases:** Modify auth tokens, inject XSS payloads, bypass client-side validation.

---

#### Repeater
Manually craft and replay HTTP requests with full control. Unlike the Interceptor (which sits in the live traffic path), the **Repeater is a standalone HTTP client** — it sends requests directly to the target via `httpx.AsyncClient` without going through the proxy.

| | Proxy (Interceptor) | Repeater |
|---|---|---|
| **How requests arrive** | Captured live from browser/app | Copied manually from Proxy history |
| **Server perspective** | Sees the **modified** request instead of the original | Every send is a **new independent** connection |
| **Traffic flow** | Request is paused, modified, then **continues** to the server | Each click sends a **new** request to the target |
| **Best for** | Altering a single request on the fly while browsing | Testing 100 variations, comparing responses, working offline |

**How to use:**
1. Go to **Repeater** tab → create a session
2. Enter method, URL, headers, and body
3. Click **Send** → response appears immediately
4. Modify and re-send to test different payloads

**Tip:** Right-click any request in Proxy → _Send to Repeater_ to pre-fill method, URL, headers, and body from captured traffic.

---

#### Match & Replace
Automatically rewrite requests/responses on the fly using regex patterns.

**How to use:**
1. Go to **Match & Replace** tab → **Add Rule**
2. Set **Match** (regex/string) and **Replace** (supports `$1`, `$2`)
3. Choose **Scope:** request headers, request body, response headers, response body
4. Toggle enabled

**Examples:** Swap User-Agent, strip security headers, modify CSP, alter redirects.

---

### 🔍 Scanning & Discovery

#### Passive Scanner
Analyzes all proxied traffic in real time for vulnerabilities — **zero intrusive requests, 210+ checks.**

**Detects:** API keys, tokens, passwords, internal IPs, missing security headers, CORS misconfigs, cookie issues, path traversal, open redirects, exposed `.env`/`.git`, technology fingerprinting, and more.

**How to use:** No setup required — activates automatically when proxy traffic flows. Findings appear in real-time in the **Scanner** → _Passive_ tab with severity, evidence, and remediation advice.

---

#### Active Scanner
Proactively probes targets with 110+ check modules.

**Checks include:** SQLi (all major DBs), XSS (reflected/stored/DOM), SSRF, SSTI (Jinja2/Freemarker/Velocity/etc.), XXE (in-band + OOB), Command Injection, Directory Traversal, IDOR, Open Redirect, Prototype Pollution, LDAP Injection, NoSQL Injection, GraphQL Introspection, WebSocket Hijacking.

**How to use:**
1. **Scanner** → **Active Scan** → configure target
2. Select check modules and speed (Slow/Medium/Fast)
3. Click **Start Scan** → findings appear in real-time

---

#### Scan Stealth
Shapes how active scans, fuzzing, discovery and automation reach the target.

- **`off`** sends no shaping and identifies Nyx; use it only on targets you own.
- **`balanced` (default)** spaces requests per host (50 ms + 0–150 ms jitter),
  fills browser-like `User-Agent`/`Accept` headers only when the request has
  none, and backs off on `403`/`429`/`503`.
- **`paranoid`** uses 400 ms + 0–800 ms jitter for monitored targets.

**How to use:** **Settings → Scan Stealth**, pick a profile and click Apply.
The panel shows paced requests, blocked answers, backoffs and hosts tracked.
`GET/PUT /api/stealth` exposes the same controls; `NYX_STEALTH_PROFILE` sets the
startup default. Repeater and the proxy never apply the profile: they send
exactly the request you wrote.

---

#### Content Discovery
Brute-force directories and files on a target using customizable wordlists.

**How to use:**
1. **Content Discovery** → enter target URL
2. Select wordlist, extensions (`.php`, `.bak`, `.json`), methods, throttle
3. Click **Start** → results with status codes and timings

**Built-in wordlists:** SecLists-derived dirs (~20k), files (~11k), common (~4.7k), API endpoints, parameter names (~6.4k) and a curated backup/secret list, plus a quick list for the pipeline. Import your own from the UI/API (`POST /api/content-discovery/wordlists/upload`) and manage them with `GET /wordlists/meta`, `GET /wordlists/{name}/preview`, `DELETE /wordlists/{name}`.

---

#### Crawler
JS-aware autonomous spider using Playwright (headless Chromium).

**How to use:**
1. **Crawler** → enter starting URL
2. Configure max pages, same-origin, form fill, auth cookies
3. Click **Start** → discovers pages, forms, JS routes, API calls

---

### ⚡ Automation & Workflows

#### Scheduled Scans
Run scans automatically on a cron schedule.

**How to use:**
1. **Automation** → **Scheduled Scans** → **Add Schedule**
2. Set name, target URL, cron expression, template
3. Enable → runs automatically

**Examples:** `0 2 * * *` (daily 2 AM), `0 */6 * * *` (every 6h), `0 0 * * 0` (weekly).

---

#### Webhooks
Send instant alerts to Slack/Discord/custom HTTP on new findings.

**How to use:**
1. **Automation** → **Webhooks** → **Add Webhook**
2. Set name, type (Slack/Discord/Custom), URL, events
3. Test with _Send Test_ button

---

#### Scan Templates
Save and reuse scan configurations.

**How to use:** Configure a scan → **Save as Template** → reuse later. Pre-built: Quick Scan, Full Audit, API Audit, Auth Bypass.

---

#### Auto-Exploit
Generates interactive PoCs for 21+ CWE types. After finding a vulnerability, creates a ready-to-use HTML page demonstrating the exploit.

**Supported types:** XSS (interactive alert/fetch), SQLi (data extraction table), Path Traversal (file reader), Command Injection (terminal emulator), SSRF (port scanner), CSRF (auto-submitting form), XXE (file reader via OOB), SSTI (RCE), Prototype Pollution, and more.

**How to use:**
1. **Auto-Exploit** → enter vulnerable URL/parameter
2. Select CWE type (or auto-detect)
3. Click **Generate Exploit** → interactive HTML PoC
4. Open in browser to test, export for developers

---

#### CSRF PoC Generator
One-click proof-of-concept HTML for CSRF vulnerabilities.

**How to use:** Right-click request in Proxy/Repeater → _Generate CSRF PoC_ → HTML form that auto-submits.

---

#### Param Discovery
Automatically discover and chain parameters.

**How to use:**
1. **Automation** → **Param Discovery** → enter target URL
2. Tests 25+ common parameter names (id, user, admin, token, debug)
3. Chain results to fuzz sequences of parameters

---

### 🛠️ Advanced Tools

#### Fuzzer
Multi-mode parameter fuzzing (comparable to Burp Intruder).

**Attack types:**
| Type | Description |
|------|-------------|
| **Sniper** | One position at a time |
| **Battering Ram** | Same payload in all positions |
| **Pitchfork** | Parallel payload sets |
| **Cluster Bomb** | Cartesian product of all sets |

**How to use:**
1. **Fuzzer** → select request → mark `§PAYLOAD§` positions
2. Choose attack type, payload sets, processors, extractors, grep matches
3. Set rate limit → **Start** → results stream in real-time

**Processors:** Base64, URL encode, hash, uppercase, lowercase, prefix/suffix.

---

#### Sequencer
Token entropy analysis (session tokens, CSRF tokens, reset tokens).

**Tests:** Chi-Square, compression ratio, Monte Carlo, character frequency, bit distribution.

**How to use:** Collect 100+ samples → **Analyze** → entropy score 0-100 + heatmap + bit distribution.

---

#### Comparer
Side-by-side request/response diffing.

**How to use:** Select two items → choose comparison type (headers/body) → color-coded diff (green=added, red=removed, yellow=modified).

**Use cases:** Compare responses with different auth levels, before/after changes.

---

#### Decoder
15 codecs: Base64, URL, hex, HTML, JWT, Hash (MD5/SHA1/SHA256/SHA512), Gzip, Unicode, Charset detection, Recursive decode, Smart Decode, Hash Identify, Format Convert.

**How to use:** Paste input → select operation → result appears immediately. Chain operations by clicking _Send to_.

---

#### API Inspector
Auto-detect REST, GraphQL, gRPC, and SOAP endpoints from proxied traffic.

**How to use:** Proxy traffic normally → **API Inspector** → endpoints automatically classified with parameter schemas, auth requirements, and rate limiting hints.

---

#### Inspector
Deep analysis of individual requests/responses.

**Features:** Parsed headers with security warnings, formatted body (JSON/XML/HTML), params, cookies with flag analysis, timing breakdown (DNS/connect/TTFB), redirect chain.

---

#### Session Handling
Macro-based session management with cookie jar.

**How to use:**
1. **Session Handling** → create **Session Rule** (URL match + action)
2. Create **Macro:** sequence of requests (login → get token → access)
3. Extract values from responses via regex
4. Nyx auto-authenticates when session expires

**Use cases:** Auto-login before scanning, refresh OAuth tokens, maintain multi-step sessions.

---

### 📊 Management

#### Dashboard
Real-time overview: stat counters, severity donut chart, 14-day trend, top vulnerability types, affected endpoints, recent findings, scan history, active scan progress. Auto-refreshes every 8 seconds.

---

#### Projects
Isolated workspaces with own traffic, findings, scope, scans, and reports. Export/import as `.nyx` files.

---

#### Organizer
Tag, flag (Red/Yellow/Green/Blue), and annotate requests. Filter by tag/flag/note.

---

#### Scan Jobs
Monitor all scans with status (Pending/Running/Completed/Failed/Cancelled). Cancel running scans, review completed results, re-run, export findings.

---

#### Auth Tester
Record a login sequence → Nyx analyzes JWT tokens, brute-forces weak secrets, tests OAuth flows, checks session entropy and expiry.

---

### 🛡️ Advanced: Network MITM

#### MITM (Man-in-the-Middle)
Intercept traffic from any device on the same LAN **without configuring the target's proxy settings.** Four interception modes:

| Mode | How it works | "Suspicious network" alert on target |
|------|--------------|--------------------------------------|
| **Auto** (default) | Rogue DHCP server first (stealth); if the target does not take the lease within ~20s, **ARP spoofing starts automatically** as fallback | Only if ARP fallback kicks in |
| **ARP — Classic** | Classic ARP spoofing (periodic flooding) — instant interception | Yes (Android/iOS detect it) |
| **ARP — Reactive** | **Stealth ARP**: no flooding — Nyx listens and answers only when the target asks "who is the gateway?" — ~10x less traffic, looks like normal ARP | No (recommended default for modern phones) |
| **DHCP** | Rogue DHCP server only — target must forget & rejoin the Wi-Fi once | No |
| **WiFi AP mode** | Turns the NIC into a rogue hotspot (**Nyx** SSID); the target connects to *you* and you ARE the legitimate gateway/DHCP/DNS — nothing to spoof, works even with client isolation | No (by design — you are the router) |

**IPv6 targets** are handled with **RA (Router Advertisement) spoofing** — forged RAs elect Nyx as the target's IPv6 router legitimately, so IPv6 traffic is intercepted without NDP detection.

**How to use:**
1. Launch Nyx with Administrator rights — the packaged Windows build asks through UAC; in a source checkout start it from an elevated shell
2. **MITM** tab → click **Scan Network** to auto-discover all devices on LAN
3. Check the devices to intercept (or type IP manually via text field + _Add_)
4. Set gateway (auto-detected) → Toggle DNS spoofing if needed
5. Click **Start Interception**
6. If the target does not reconnect on its own (existing connection), the DHCP phase NAKs the target's renewal so it drops the old lease and re-negotiates — a fresh **DISCOVER** that Nyx can answer
7. Install the CA on the target: open `http://<NYX_IP>:18081` from the device (or scan the QR in the MITM tab); the portal follows the proxy if 18081 is taken
8. **Stop Interception** when done

> **💡 For already-connected devices:** a Wi-Fi **toggle** only renews the old lease directly with the router (which Nyx never sees). If the target is already connected, ask it to **"forget the network"** and rejoin — this forces a broadcast DISCOVER that the rogue DHCP server can win, or wait for the automatic ARP fallback.

> **Scan uses a two-pass ARP probe:** fast pass (60 concurrent, 0.5s timeout) catches responsive devices, then a slow pass (20 concurrent, 1.5s timeout) probes remaining IPs. Devices with randomized MACs are identified via hostname (e.g. "S25-di-Cristian" → Samsung Galaxy S25). Multiple targets can be intercepted simultaneously.

---

#### Monitoring vs Decrypting a Target

On any modern OS, decrypting the HTTPS traffic of a device requires that
device to trust your certificate — there is no way around it (Android 7+
apps even ignore user-installed CAs by default). Nyx therefore gives you two
distinct, honest layers of visibility:

| Layer | What you see | Requirement |
|-------|-------------|-------------|
| **Activity Monitor** (always on) | Every domain each target contacts — live, per-IP, with request counts and recency. Plus DNS queries (with DNS spoofing), plain HTTP in full, traffic volumes/timing | Nothing — works out of the box |
| **Packets (network layer)** (auto with session) | Raw packets scoped to the selected targets + DHCP handshake frames; double-click opens a Wireshark-style dissection (layer tree + hexdump) — the fastest way to see *why* a target isn't decrypting (ClientHello → RST = cert rejection, UDP/443 = QUIC bypass, missing DISCOVER = DHCP takeover failed) | Nothing — degrades gracefully if Npcap is missing |
| **Full decryption** | Complete request/response contents | The Nyx CA installed on the target: open `http://<nyx-ip>:18081` from the device or scan the QR shown in the app |

The Activity Monitor reframes what other tools dismiss as "failed TLS
handshakes": every ClientHello carries the hostname in clear text, so a
transparent MITM can always tell you *where* a device is connecting — only
*what is being said* requires its trust.

---

#### Proxy Configuration (Upstream Proxy)
Route all Nyx traffic through an external proxy (corporate proxy, SOCKS, Burp chaining).

**How to use:**
1. **Proxy Config** → toggle ON
2. Set protocol (HTTP/HTTPS/SOCKS5), host, port, auth
3. Optional: scope-only routing, exclude hosts
4. **Save** → **Test Connection** to verify

---

#### Target Scope
Define in-scope hosts/URLs for scanning and reporting. Supports exact URL, wildcards (`*`), or regex. Out-of-scope traffic is still captured but excluded from scans/reports.

---

#### Live Audit
Continuous passive analysis — enabled by default. Analyzes every request/response in real-time with passive scanner checks.

---

#### Smart Triage
Prioritize findings by severity, exploitability, and CVSS-like scoring. Mark as Confirmed / False Positive / Out of Scope / Reviewed. Bulk actions available.

---

#### Backup & Export
Full DB backup (`.sqlite`) + findings export as JSON/CSV with severity, module, session, and date filters.

---

## Quick Start

### Desktop App (no dependencies)

Download the latest installer for your platform from the [Releases](https://github.com/Terminalkid09/nyx/releases) page:

| Platform | Installer |
|----------|-----------|
| **Windows** | `Nyx Setup *.exe` |
| **macOS** | `Nyx *.dmg` |
| **Linux** | `Nyx *.AppImage` or `nyx_*.deb` |

Double-click and launch. No Python, Node.js, or Docker required — the packaged
app starts its own backend process; nothing runs in a container.

> **💡 Administrator rights:** the Windows build carries a
> `requireAdministrator` manifest, so **Windows shows the UAC prompt as soon as
> you launch it** (accept it — Nyx needs raw sockets for ARP/DNS spoofing,
> WinDivert for the transparent proxy, and the firewall rules it manages).
> macOS/Linux have no equivalent prompt: start the app with `sudo` when you
> need spoofing, or run it as a normal user for forward-proxy mode.

> **🔌 Ports are automatic:** Nyx prefers API `8000`, proxy `8080`, CA portal
> `18081`, and collaborator HTTP `9999` / DNS `53`, but never fails when one is
> taken — each listener walks to the next free port and every URL the UI shows
> (proxy address, QR code, settings) uses the port it actually bound. The
> desktop shell also chooses free API, proxy and collaborator HTTP ports before
> launch. Nothing to configure by hand.
>
> The collaborator falls back from DNS `53` to `5353` then `15353` and logs the
> port it owns. A fallback DNS port is reachable only if the callback payload
> targets that port; the log states this explicitly instead of pretending OOB
> DNS still works on 53.

### Docker (optional — for the web UI only)

```bash
git clone https://github.com/Terminalkid09/nyx.git
cd nyx
cp .env.example .env
# Edit .env and set a strong SECRET_KEY
docker compose up --build -d
```

| Service | URL |
|---------|-----|
| **Dashboard** | [http://localhost](http://localhost) |
| **Proxy** | `127.0.0.1:8080` (configure your browser) |
| **API** | [http://localhost:8000](http://localhost:8000) |

The stack pins its bridge network to `172.28.0.0/24` so nginx is the only
trusted proxy, and the backend accepts unauthenticated API calls from exactly
that range. If another Docker network already owns the range, `up` fails with
*"Pool overlaps with other one on this address space"*: pick a free one and
set both variables to it.

```bash
NYX_DOCKER_SUBNET=172.30.0.0/24 TRUSTED_PROXY_CIDRS=172.30.0.0/24 \
  docker compose up --build -d
```

### Source (development)

> **Python 3.12–3.15 is required for source installs** (3.15 is the primary
> target). mitmproxy 12.3.1 supports 3.15 natively and uses the standard-library
> Zstandard module on 3.14+, so a clean install needs no compiler or Microsoft
> C++ Build Tools. Python 3.10/3.11 are no longer supported by mitmproxy 12.
> The packaged desktop app bundles its own runtime and is not affected.
> PDF report export additionally needs the native Pango/GObject libraries
> (GTK on Windows, `libpango` on Linux); without them PDF export returns a
> clear 400 and HTML/Markdown reports keep working.

```bash
# Backend
cd backend
pip install -r requirements.txt -r requirements-dev.txt
python -m uvicorn main:app --reload --host 0.0.0.0 --port 8000

# Frontend (separate terminal)
cd frontend
npm install
npm run dev
```

### Quality gates

```bash
# Backend (pytest.ini sets asyncio_mode=auto: no CLI flag needed)
cd backend && python -m pytest -q

# Legacy unit suites (hermetic DB via tests/conftest.py)
PYTHONPATH=backend python -m pytest tests -q

# Frontend: type check, lint, unit tests, bundle
cd frontend
npm run type-check
npm run lint        # errors fail; warnings are tracked debt
npm test
npm run build
```

---

## Architecture

Nyx is built as a modular, event-driven system designed for performance and extensibility.

### High-Level Architecture

```
┌─────────────────────────────────────────────────────┐
│  Desktop (Electron)   (optional)                     │
│  ┌──────────┐  spawns   ┌──────────────────────────┐ │
│  │  Install │ ────────→ │  Backend (FastAPI/Python)│ │
│  │  (NSIS/  │           │  ┌────────────────────┐  │ │
│  │   DMG/   │  loads    │  │ mitmproxy (Proxy)  │  │ │
│  │  AppImg) │ ←──────── │  │ Scanners (320+ chk)│  │ │
│  │          │  HTTP     │  │ Fuzzer / Crawler   │  │ │
│  │  Frontend│           │  │ Auto-Exploit (21+)│  │ │
│  │  (React) │           │  │ Reporter (mod/html)│  │ │
│  │          │           │  │ DB / Backup/Export │  │ │
│  └──────────┘           │  │ Event Bus          │  │ │
│                         │  └────────────────────┘  │ │
│                         │  SQLAlchemy ← SQLite/PG  │ │
│                         └──────────────────────────┘ │
└─────────────────────────────────────────────────────┘
```

### Module Communication (Event-Driven)

All modules communicate through an async **EventBus** publish/subscribe system, enabling real-time decoupled interaction between the proxy engine, scanners, and analysis tools.

```
ProxyEngine (mitmproxy thread)
  │
  ├── LoggerAddon ──emit_event()── asyncio.run_coroutine_threadsafe()──→ FastAPI event loop
  │     │
  │     └── EventBus.publish("request.captured" / "response.received")
  │           │
  │           ├── TrafficStorageService  — stores requests/responses in DB
  │           ├── PassiveScanner         — 210+ real-time vulnerability checks
  │           ├── AutoScanEngine         — queues automatic active scans
  │           ├── SessionHandlingEngine  — cookie jar + session recording
  │           ├── LiveAuditService       — live traffic statistics
  │           ├── ApiInspector           — classifies API (REST/GraphQL/gRPC)
  │           ├── RecommendationEngine   — listens to `finding.created` and generates next-step suggestions
  │           └── WebSocketManager       — real-time notifications to UI
  │
  ├── InterceptorEngine (mitmproxy addon)
  │     │  flow.intercept() → synchronous pause
  │     └── API forward_item() → modify method/url/headers/body → flow.resume()
  │
  ├── MatchReplaceEngine (mitmproxy addon)
  │     │  re.sub() inline, non‑blocking
  │     └── auto‑refresh every 30s from DB
  │
  └── InjectorAddon (mitmproxy addon)
        │  match_type: "header" | "body"
        └── _is_text_content() → skips binary (images, zip, pdf)
```

**Tools that do NOT use the proxy (standalone HTTP clients):**

| Module | Engine | Description |
|--------|--------|-------------|
| **Repeater** | `httpx.AsyncClient` | Send HTTP requests directly to target, independent of the proxy |
| **Fuzzer** | `httpx.AsyncClient` | Parameter fuzzing with wordlists, sends requests bypassing the proxy |
| **Active Scanner** | `httpx.AsyncClient` | 110+ active probes, does not pass through the proxy |
| **Auto-Exploit** | `httpx.AsyncClient` | Generates exploits and tests them directly |
| **RecommendationEngine** | EventBus subscriber | Passive listener on `finding.created` — no HTTP calls, pure rule engine |

| Layer | Technology | Purpose |
|-------|-----------|---------|
| **Desktop** | Electron 43 | Native wrapper with auto-update, system tray, one-click launch |
| **Frontend** | React 18, TypeScript, Tailwind CSS, Vite | Modern dark-theme SPA with live WebSocket updates |
| **Backend** | Python 3.12–3.15, FastAPI, SQLAlchemy, mitmproxy 12 | REST/WS API, proxy engine, scanners, fuzzer, auto-exploit, reports |
| **Collaborator** | Go 1.22, custom DNS/HTTP server | Out-of-band (OAST) interaction detection — records DNS + HTTP callbacks, forwards via webhook |
| **Native module** | C++17, pybind11 | High-performance gRPC protobuf frame parser for inspecting gRPC traffic |
| **Database** | SQLite (default) or PostgreSQL | Persistent storage for all traffic, findings, and configs |
| **Orchestration** | Docker Compose | One-command deployment |

---

## Desktop App

Nyx is available as a native desktop application via Electron, providing:

- **One-click launch** — No Docker, Python, or Node.js required
- **System tray integration** — Runs in the background
- **Auto-updates** — Silent updates from GitHub Releases
- **Cross-platform** — Windows (NSIS), macOS (DMG), Linux (AppImage/deb)

### ⚡ Desktop vs Web — Capabilities Comparison

| Feature | Desktop (Electron) | Web (Docker / `uvicorn`) |
|---------|-------------------|--------------------------|
| **Transparent Proxy** | ✅ Always | ✅ Always |
| **ARP Spoofing** | ✅ Elevated at launch (UAC) | ❌ Blocked (no privileges) |
| **DNS Spoofing** | ✅ Elevated at launch (UAC) | ❌ Blocked (no privileges) |
| **Forward proxy (regular)** | ✅ Always | ✅ Always |
| **All tools** (Scanner, Fuzzer, etc.) | ✅ Always | ✅ Always |
| **Download CA** | ✅ One-click | ✅ `GET /api/ca-certificate` |

> **⚠️ ARP Spoofing requires admin privileges** because it sends raw network packets (via `scapy`). On Windows/Mac/Linux, only admin can create raw sockets.
>
> **How to launch with admin:**
> - **Windows:** nothing to do — the app manifest requests elevation, so clicking
>   `Nyx.exe` (or the Start-menu/desktop shortcut) raises the UAC prompt. The
>   backend it spawns inherits that elevation.
> - **macOS/Linux:** `sudo /opt/Nyx/nyx-backend` or `sudo npm start` (dev mode)
>
> **Transparent proxy is supported on all platforms:**
> | Platform | IP Forwarding | Port Redirect |
> |----------|---------------|---------------|
> | **Windows** | `netsh int ip set forwarding` | WinDivert (Npcap) |
> | **Linux** | `sysctl net.ipv4.ip_forward` | `iptables` REDIRECT |
> | **macOS** | `sysctl net.inet.ip.forwarding` | `pfctl` rdr rules |
>
> Without admin, Nyx still works as a **regular forward proxy** (like Burp) — just configure the target device with `PC_IP:8080` as proxy.

### Building the Desktop App

```bash
# 1. Build the backend binary (Python → standalone executable)
cd desktop
npm run build:backend

# 2. Build the frontend
cd ../frontend
npm install && npm run build

# 3. Package the Electron app
cd ../desktop
npm run dist:win    # Windows
npm run dist:mac    # macOS
npm run dist:linux  # Linux
```

The installer will be generated in `desktop/dist/`.

---

## Configuration

### Environment Variables

| Variable | Default | Description |
|----------|---------|-------------|
| `DATABASE_URL` | absolute `sqlite+aiosqlite:///…/nyx.db` | Database connection string. The SQLite path is anchored (`NYX_HOME`, then an existing DB, then the project root), so it no longer depends on the process CWD. Use `postgresql+asyncpg://...` for PostgreSQL |
| `SECRET_KEY` | auto-generated | Backend secret key for sessions |
| `DEBUG` | `false` | Enable debug logging |
| `PROXY_HOST` | `127.0.0.1` | Proxy listen address |
| `PROXY_PORT` | `8080` | Proxy listen port |
| `API_HOST` | `0.0.0.0` | API listen address |
| `API_PORT` | `8000` | API listen port |
| `MAX_BODY_SIZE_BYTES` | `10485760` | Max request/response body size (10 MB) |
| `PLAYWRIGHT_BROWSERS_PATH` | Playwright default (`~/.cache/ms-playwright`, `%LOCALAPPDATA%\ms-playwright`, or a bundled `.local-browsers`) | Directory containing Playwright browser binaries for the crawler. If no Chromium is found there, the crawler falls back to a system Edge/Chrome and then to plain-HTTP BFS |
| `MAX_STORED_REQUESTS` | `100000` | Max intercepted requests kept in DB (0 = unlimited) |
| `REQUEST_RETENTION_HOURS` | `168` | Hours to keep intercepted requests (7 days) |
| `NYX_SQLCIPHER_KEY` | *(empty)* | Opt-in SQLCipher AES-256 encryption at-rest (requires `pysqlcipher3`). Empty means the database is stored **in clear** |
| `API_ALLOWED_HOSTS` | *(empty)* | Comma-separated extra Host header names accepted by the API (loopback plus `test`/`testserver` are always allowed) |
| `TRUSTED_PROXY_CIDRS` | *(empty)* | Comma-separated reverse-proxy networks allowed to call the API without `X-API-Key` (set by `docker-compose.yml`) |
| `API_REQUIRE_SESSION_TOKEN` | `false` | Require the per-boot `X-Nyx-Token` on every API call and WebSocket upgrade, even from loopback (on in the packaged desktop build) |
| `RATE_LIMIT_RPS` | `100` | Sustained API requests per second allowed per remote client IP |
| `RATE_LIMIT_BURST` | `50` | Instantaneous burst allowance for a remote client (429 beyond it) |
| `RATE_LIMIT_RPS_LOCAL` | `600` | Same limits for loopback / trusted-proxy callers (the UI, the CLI, endpoint sweeps) |
| `RATE_LIMIT_BURST_LOCAL` | `300` | Burst allowance for loopback / trusted-proxy callers |
| `INTERCEPTOR_PAUSE_TTL_SECONDS` | `120` | Auto-resume a paused intercepted flow after this many seconds (0 disables) |
| `PROXY_NOISE_DOMAINS` | *(empty)* | Comma-separated override of the built-in noise-host list the proxy drops (health checks, OCSP, …) |
| `LOG_FORMAT` | `text` | Set to `json` for structured JSON logging (useful for ELK/Grafana) |

### API authorization (scope + token)

Two gates apply to anything that generates traffic, both fail-closed:

1. **Engagement scope.** Every endpoint that sends requests on its own —
   `POST /api/active-scanner/run`, `/api/auto-exploit/verify`,
   `/api/auto-exploit/execute`, `/api/crawler/start`, `/api/ab-test/run`,
   `/api/content-discovery/start`, `/api/auth-scan/scan`, `/api/repeater/send` —
   requires `session_id` in the body. Omitting it is a **400**
   (`missing_session`/`invalid_session`); a target outside the session's rules or
   outside the Rules of Engagement is a **403** (`out_of_scope`/`roe`). There is
   no "no session" mode that skips the scope check.
2. **Local API token.** With `API_REQUIRE_SESSION_TOKEN=true` (the packaged
   desktop build), every `/api/` call and the `/ws/traffic` WebSocket must carry
   the token generated at boot and stored in `NYX_HOME/session.token`: the
   `X-Nyx-Token` header for HTTP, `?token=` for the socket (browsers cannot set
   WS headers). Only the CA download/QR/uninstall pages and `/api/mitm/portal*`
   are exempt, because a target device's browser has to reach them to install or
   remove the CA. `POST /api/scope/check` takes an optional `session_id` and, when
   given, answers with that session's rules (plus legacy global rules) instead of
   every rule in the database.

### Compliance Reports

Nyx generates compliance reports automatically from your findings:

```bash
# OWASP Top 10 2021
GET /api/compliance/owasp

# PCI-DSS v4.0
GET /api/compliance/pci-dss

# GDPR Art. 32
GET /api/compliance/gdpr

# All frameworks combined
GET /api/compliance/full

# Quick dashboard status
GET /api/compliance/status
```

### Encryption at-Rest (SQLCipher, opt-in)

**Default: the database is NOT encrypted.** `nyx.db` is a plain SQLite file. It
contains intercepted traffic, including cookies and credentials in request and
response **bodies** — header redaction covers header names only, it cannot
redact secrets inside a JSON body or a form post. Full-disk encryption
(BitLocker/FileVault/LUKS) on the host is therefore a **requirement**, not a
suggestion; SQLCipher is the per-database alternative:

```bash
pip install pysqlcipher3
export NYX_SQLCIPHER_KEY="your-strong-password"
```

With the key set and `pysqlcipher3` installed, the database is encrypted with
AES-256-CBC and is unreadable without the key. If the key is set but the driver
is missing, Nyx logs a warning and **falls back to plaintext** — check the
startup log before trusting the file. Recommended for: shared machines,
compliance (PCI-DSS §3.4, GDPR Art. 32), and production deployments.

### Headless CLI (CI)

Run the active checks without the UI, write a JSON report and fail the build
when a finding reaches the threshold:

```bash
cd backend
python nyx_cli.py scan --url https://target.example/ \
  --fail-on high --out nyx-report.json
```

Exit codes: `0` clean at/above threshold, `1` threshold met, `2` error.
Useful flags: `--params id,user_id`, `--checks active_sqli,active_xss`,
`--depth fast|balanced|deep`, `--timeout 600`.

### Import an API description

An OpenAPI 2.0/3.x document (JSON or YAML) becomes an endpoint inventory
without a single request being sent:

```bash
cd backend
python nyx_cli.py import openapi spec.yaml --out inventory.json
python nyx_cli.py import openapi spec.yaml --fail-on medium   # CI gate on warnings
```

A Burp Suite XML item export is read into the same inventory by
`POST /api/import/burp` (`{"document": "<xml text>"}`): requests are
deduplicated by method and path, so a history with 400 hits on `/api/users`
becomes one endpoint, and the captured query parameters are kept. The UI
(**Import API**) offers both formats side by side.

The same inventory is available over HTTP with `POST /api/import/openapi`
(`{"document": "<spec text>", "session_id": "<uuid>", "apply_scope": true}`).
With `apply_scope` each server declared by the document becomes an `include`
rule in that session, so later probes pass the scope/RoE gate instead of being
refused. The payload also carries **contract warnings** — operations without a
security requirement, plaintext servers, parameters without a schema type,
deprecated operations — so a CI job can fail on them.

### Multi-identity replay (IDOR)

Send the same request as two users and compare what comes back:

```bash
curl -X POST http://127.0.0.1:8000/api/ab-test/run -H 'Content-Type: application/json' -d '{
  "session_id": "<session-uuid>",
  "url": "https://target.example/api/items/42",
  "identity_a": {"name": "alice", "headers": {"Cookie": "session=<alice>"}},
  "identity_b": {"name": "bob",   "headers": {"Cookie": "session=<bob>"}}
}'
```

The reply is a verdict — `suspected_idor`, `isolated`, `review`,
`unauthenticated_access` or `inconclusive` — with the similarity score, the
signals behind it and every sample. Per-response tokens (CSRF nonces, long
ids) are normalised before comparing, so a rotated nonce does not look like an
isolation. The request goes through the same scope/RoE gate as any other probe.
The same comparison runs from the **A/B Test** page in the UI.

### Prometheus Metrics

Nyx exposes a `/metrics` endpoint in Prometheus text format:

```bash
curl http://127.0.0.1:8000/metrics
```

Metrics include: `proxy_requests_total`, `proxy_responses_total`, `proxy_responses_2xx/4xx/5xx_total`, `mitm_sessions_active`, `mitm_arp/dhcp/ndp_spoofs_total`, `http_errors_5xx_total`, `nyx_process_uptime_seconds`.

### Structured JSON Logging

For ELK/Loki/Grafana integration:

```bash
set LOG_FORMAT=json
Nyx.exe 2>&1 | jq .
```

Output format: `{"ts": "...", "level": "INFO", "logger": "...", "msg": "..."}`

### Proxy Configuration

Nyx supports two proxy modes:

#### Regular Mode (forward proxy — like Burp)
Configure your browser/device proxy to `PC_IP:8080` (or whichever port Nyx
reports in Settings/Proxy Log — it moves off 8080 when that port is busy).
Works everywhere, no admin needed.

| Device | Proxy Host | Proxy Port |
|--------|-----------|------------|
| Same PC | `127.0.0.1` | `8080` |
| Phone/tablet (same WiFi) | `192.168.1.155` (PC IP) | `8080` |

#### Transparent Mode (zero-config — ARP spoofing)
Nyx impersonates the gateway towards the target device. Traffic is intercepted **without any configuration** on the target.
- ✅ Works with any device (phone, tablet, IoT)
- ✅ No need to touch target proxy settings
- ⚠️ Requires **admin** (ARP spoofing via raw socket)
- 🔥 Enable in 1 click from UI → MITM → Start

#### HTTPS Interception

To intercept HTTPS, install the Nyx CA certificate on the target device:

1. Download: `GET /api/ca-certificate` or click _Download CA_ in the UI
2. Install as a trusted certificate:
   - **Android:** Settings → Security → Certificates → Install
   - **iOS:** Install profile → Settings → General → Profile → Trust
   - **Windows/macOS:** Double-click → Install → Trusted Root Certification Authorities

> Installing the CA on the **operator PC** is optional — it is only needed to
> browse through Nyx from this machine, and Nyx never installs it automatically.
> `GET /api/ca/status` reports where it is trusted (per store);
> `POST /api/ca/remove` removes it and **verifies** the stores afterwards,
> answering `removed: false` if a certificate is still trusted (removing from
> `LocalMachine` needs an elevated Nyx). Firefox's own NSS store and Java
> keystores are separate and are not touched.

---

## Development

### Running Tests

```bash
# Full backend suite (1370 backend + 43 frontend tests: modules, API contracts, scanners)
cd backend
python -m pytest -q

# Run specific test suite
python -m pytest tests/test_interceptor_api.py -v
python -m pytest tests/test_repeater.py -v
python -m pytest tests/test_mitm.py -v

# Legacy suites at the repository root
PYTHONPATH=backend python -m pytest tests -q

# Frontend: type check, unit tests, build
cd frontend
npx tsc --noEmit
npm test
npm run build
```

### Live end-to-end checks

`backend/tests/test_api_route_contracts.py` walks every GET endpoint through
ASGI and fails on any 500. For a running instance (Electron or `uvicorn`), the
scripts in `.live_test/` exercise real traffic, writes and full flows:

```bash
python .live_test/build_matrix.py   # coverage matrix -> docs/NYX_TEST_MATRIX.md
python .live_test/endpoint_sweep.py # read endpoints, flags 5xx
python .live_test/write_sweep.py    # write endpoints, flags 5xx
python .live_test/e2e_flows.py      # 17 cross-module flows via the proxy
npx electron .live_test/browser_smoke.js  # integrated browser smoke test
```

### Project Structure

```
nyx/
├── backend/                 # Python backend (FastAPI + mitmproxy)
│   ├── api/routes/          # REST API endpoint modules
│   ├── core/                # Database, events, storage, scope, OS abstractions
│   ├── modules/             # Scanner, fuzzer, auto-exploit, decoder, etc.
│   ├── reporter/            # Report generation (HTML/JSON/MD)
│   ├── tests/               # 1390+ pytest tests (CI-verified)
│   └── wordlists/           # Built-in wordlists for fuzzer
├── frontend/                # React/TypeScript SPA
│   ├── src/components/      # UI component directories
│   ├── src/api/             # API client and endpoints
│   └── src/store/           # Zustand state management
├── desktop/                 # Electron desktop wrapper
├── collaborator/            # Go-based OAST server (DNS/HTTP callbacks)
│   ├── dns/                 # DNS listener for interaction detection
│   ├── http/                # HTTP handler for interaction recording
│   └── webhook/             # Slack/Discord/custom webhook forwarding
├── native/                  # C++ native modules
│   └── grpc_parser/         # gRPC protobuf frame parser (pybind11 bindings)
├── docs/                    # User guide, test guide, coverage matrix, review
├── .github/workflows/       # CI/CD: build & test on push, release on tag
├── .dockerignore            # Docker build exclusions
├── docker-compose.yml       # Production deployment (PostgreSQL + nginx)
└── docker-compose.dev.yml   # Dev PostgreSQL only
```

---

## Documentation

| Document | What it covers |
|---|---|
| [`docs/NYX_USER_GUIDE.md`](docs/NYX_USER_GUIDE.md) | Install, first scan, each tab explained |
| [`docs/NYX_TEST_GUIDE.md`](docs/NYX_TEST_GUIDE.md) | How to test the build end to end |
| [`docs/NYX_TEST_MATRIX.md`](docs/NYX_TEST_MATRIX.md) | Generated API coverage matrix (endpoint × test × live status) |
| [`docs/NYX_LIVE_TEST_REPORT.md`](docs/NYX_LIVE_TEST_REPORT.md) | Live verification evidence for 2.0.0 (Python 3.15, E2E, browser, packaging) |
| [`docs/MITM_BEYOND_LAN.md`](docs/MITM_BEYOND_LAN.md) | Four ways to extend interception beyond the LAN, with scope/RoE constraints |
| [`docs/NYX_REVIEW_v1.0.0.md`](docs/NYX_REVIEW_v1.0.0.md) | Archived v1.0.0 security/code review (historical) |
| [`docs/threat-model.md`](docs/threat-model.md) | Assets, trust boundaries, threats |
| [`SECURITY.md`](SECURITY.md) | Vulnerability disclosure, scope, safe defaults |

`docs/NYX_REPORT.md` is a historical snapshot of the 0.1.x architecture.

## License

This project is licensed under the [MIT License](LICENSE).

## Contributors

| | What they built |
|---|---|
| **[Terminalkid09](https://github.com/Terminalkid09)** | Creator and lead developer — the entire platform: proxy engine, MITM interception (ARP/DHCP/NDP, auto-fallback, reactive ARP, WiFi AP mode), all scanning modules (passive/active scanner, fuzzer, auto-exploit, session handling, match & replace), Repeater, Interceptor, decoding tools, storage/session architecture, Electron desktop app, CI and release pipeline. Network-layer MITM integration: dedicated MITM session, target-scoped packet feed with Wireshark-style detail, session sync and reliability fixes across the stack |
| **[traynertunder2047](https://github.com/traynertunder2047)** | Network capture layer: passive packet engine (pcap, BPF, interface watchdog), protocol decoders (TLS, HTTP, HTTP/2, DNS, QUIC), TCP/UDP stream reassembly, live stats, PCAP/PCAPNG support, ARP spoof detector, ICMP tunnel detector, UDP modifier and the Network tab UI |

## Authorized Use Only

Nyx is a security testing tool intended for **authorized penetration testing,
security research, and education**. Intercepting network traffic from devices
you do not own or do not have explicit written permission to test is **illegal**
in most jurisdictions (computer fraud and abuse laws, wiretapping statutes).
Install CA certificates only on devices you are authorized to test, and remove
them when the engagement ends. The authors accept no liability for misuse.

---

<p align="center">
  Built with ❤️ by <a href="https://github.com/Terminalkid09">Terminalkid09</a> &amp; <a href="https://github.com/traynertunder2047">traynertunder2047</a>
</p>
