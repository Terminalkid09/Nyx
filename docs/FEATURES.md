# Nyx features

This is the per-feature reference for Nyx 2.0. It explains what each screen and
module does, how the backend implements it, what is verified, and where the
limits are. For the system diagrams see [DIAGRAMS.md](DIAGRAMS.md); for the
generated module/check index see [MODULES.md](MODULES.md).

Nyx is a local-first web security testing suite. It ships as an Electron
desktop app, a Docker stack and a source checkout. Unless stated otherwise, a
feature works in all three; features marked **desktop** need the Electron shell
(proxy/capture bridge, UAC, tray or auto-update).

## At a glance

| Area | What you get | Start here |
|---|---|---|
| Capture | Proxy, docked browser, Repeater/Intruder/Scanner in one history | §1, §2 |
| Control | HTTP and WebSocket interception, Match & Replace, trace evidence | §4, §5 |
| Testing | Passive + active scanner, Triage, Verifier, Auto Exploit, A/B | §6, §8 |
| Network | HTTPS MITM, LAN capture, Nyx Sensor (F-05), DNS/ARP/NDP spoofing, PCAP | §3 |
| Operations | Signed RoE, reports, scheduling, desktop tokens, CLI/API | §9–§12 |

## Contents

1. [Workbench and traffic history](#1-workbench-and-traffic-history)
2. [Proxy and HTTP protocol support](#2-proxy-and-http-protocol-support)
3. [MITM (LAN interception)](#3-mitm-lan-interception)
4. [Interceptor](#4-interceptor)
5. [Match & Replace](#5-match--replace)
6. [Scanner](#6-scanner)
7. [Discovery and input tools](#7-discovery-and-input-tools)
8. [Advanced tools](#8-advanced-tools)
9. [Automation, reporting and compliance](#9-automation-reporting-and-compliance)
10. [Desktop, token model and updates](#10-desktop-token-model-and-updates)
11. [CLI, API and integrations](#11-cli-api-and-integrations)
12. [Security posture](#12-security-posture)
13. [Known limits](#13-known-limits)
14. [Environment variables](#14-environment-variables)

---

## 1. Workbench and traffic history

The Workbench is the single history for everything Nyx sends or observes.
Proxy capture, the docked browser, Repeater, Intruder, Scanner and imported
requests all become rows in the same `requests` table.

| Capability | Detail |
|---|---|
| Sources | `proxy`, `browser`, `repeater`, `intruder`, `scanner`. The source is not a label the client can set: the shell injects a per-boot provenance token into the browser partition, `LoggerAddon` validates it with `hmac.compare_digest`, marks the row `source=browser` and removes the header before storage and forwarding. |
| One request model | Method, URL, host, path, query, scheme, port, HTTP version, headers, body (text or binary), raw request/response, status, timing, TLS metadata, redirect chain, cookies and parent request. |
| Parent chain | Request-based handoffs keep `parent_id` / `request_id`, so a derived request is traceable to the captured one. |
| Virtualized list | The history table pages and virtualizes large sessions instead of rendering every row. |
| Persistence | SQLite by default, PostgreSQL through `DATABASE_URL`. `MAX_STORED_REQUESTS` and `REQUEST_RETENTION_HOURS` bound the table; 0 means unlimited. |
| Live updates | `/ws/traffic` pushes new rows to the UI. The socket requires the same `X-Nyx-Token`/`?token=` as the API in packaged builds. |
| Browser badge | The docked browser shows `PROXIED` or `DIRECT`; the badge reflects the real state of the session, not the last button the user clicked. |
| Pause capture | Stops new manual/browser proxy history. Transparent MITM target traffic keeps flowing, because that is the network tool's purpose and is not produced by the browser proxy. |
| Retention | Bodies are capped by `MAX_BODY_SIZE_BYTES` (10 MB) and marked truncated when the cap is hit. Sensitive headers (`Authorization`, `Cookie`, `Set-Cookie`, API keys, CSRF tokens) are redacted before storage and live broadcast. |

### Cross-tool handoff

A request moves between tools through one canonical `RequestSeed`, not through
per-page navigation payloads. The shared **Send to** menu appears on history
records and Triage findings and offers Repeater, Active Scanner, Intruder,
Exploit Verifier, A/B Test and Sequencer.

- Method, URL, headers (object or text), body, host/path, `request_id`,
  `request_session_id` and the parent record are preserved where the target
  tool understands them.
- Verifier and A/B Test accept the same seed directly, so opening them from a
  captured request fills the form instead of asking for a copy/paste.
- Sequencer receives the session id, which is what its live token capture needs.
- `frontend/src/utils/requestHandoff.ts` is the single mapping layer;
  `frontend/src/utils/requestHandoff.test.ts` pins the field mapping and the
  E2E suite drives history -> Verifier through the real UI.

### Docked browser (desktop)

The browser is a hardened `<webview>` in its own persistent partition. It has
no Node access and no preload, only `http(s)` URLs are allowed, and it uses the
Nyx proxy for loopback targets too (`proxyBypassRules: '<-loopback>'`). The
shell captures the page DOM and a screenshot through the main process, not
through page JavaScript.

---

## 2. Proxy and HTTP protocol support

The proxy is mitmproxy-driven and has two modes:

- **Regular proxy**: clients configure `127.0.0.1:8080` (or the chosen port).
- **Transparent proxy**: traffic redirected by WinDivert/iptables is accepted
  without client configuration.

| Capability | Status |
|---|---|
| HTTP/1.1 interception and editing | **Supported** |
| HTTP/2 interception and editing | **Supported** (ALPN `h2`; the UI shows `HTTP/2`) |
| WebSocket capture and interception | **Supported** (text and binary frames) |
| gRPC / HTTP/2 parsing | **Supported** through the native C++ parser |
| HTTP/3 / QUIC interception | **Not decrypted.** QUIC is either blocked on UDP/443 so clients fall back to TCP/TLS, or allowed and observed passively in the Network page. mitmproxy does not terminate QUIC. |
| HAR export | Supported |
| PCAP / PCAPNG export | Supported through the Network page |
| Upstream proxy | Supported (HTTP/SOCKS; separate proxy config page) |
| TLS MITM toggle | Supported: decrypt only when the Nyx CA is trusted; otherwise HTTPS is tunnelled untouched |
| Pinned / ignored hosts | Bypass list; captive-portal and vendor telemetry hosts are excluded by default |
| Body limits | Streaming-safe cap; huge bodies are truncated, not buffered without bound |

The source of truth for a request is the raw captured flow, not a re-rendered
approximation. The HTTP/2 textual request line shown in the UI is a readable
equivalent because HTTP/2 has no textual request line.

### Rules of Engagement (RoE) and scope

Two independent gates protect every outbound active request:

1. **Session scope** — include/exclude rules for the engagement.
2. **Rules of Engagement** — active, signed profiles with targets, exclusions,
   time windows and a maximum request rate.

Both fail closed. `POST /api/active-scanner/run`, crawler, content discovery,
Repeater, Intruder, A/B, verifier and auto-exploit all require a `session_id`
for active probes. A missing/malformed session is a 400, an out-of-scope or
out-of-RoE target is a 403. RoE pacing is applied immediately before each
request, not once per job.

RoE profiles are signed with HMAC-SHA256 over the signed fields (name, targets,
exclusions, window, max RPS). Editing those fields outside the API invalidates
the signature, and an invalid profile is ignored rather than silently widening
the engagement. The form exposes an explicit **Accept any target (*)** option
that signs a wildcard target for a disposable lab or a broad authorized
engagement; exclusions, the time window and the rate limit still apply.

---

## 3. MITM (LAN interception)

The MITM page is a separate workflow from the proxy: it changes the target's
network path, so it has explicit safety rails and rollback.

| Mode | What it does | Notes |
|---|---|---|
| ARP spoofing | Positions Nyx between target and gateway | Reactive mode answers only observed ARP traffic, which is harder to detect than a broadcast flood |
| DHCP spoofing | Hands the target a gateway/DNS pointing at Nyx | Rogue-DHCP-first stealth mode; leases are healed on stop |
| NDP / RA spoofing | IPv6 equivalent | Router Advertisement with a controlled lifetime |
| DNS spoofing | Answers selected names with a controlled address | Used with the CA portal for transparent HTTPS |
| WiFi AP mode | The target joins Nyx's hotspot. Full guide: [`WIFI_AP_JOIN.md`](WIFI_AP_JOIN.md). | No spoofing at all; the strongest option when the target can join a network. Linux needs hostapd + dnsmasq + iptables and root; AP start adds NAT and redirects TCP 80/443 from the AP interface to the transparent proxy, so clients need no proxy settings. **Join path:** scan nearby SSIDs and clone one the target already saved (WPA2 with its key, or open for an open network), so the device joins with no manual step; a brand-new SSID always needs one selection by the user, and a device on another Wi-Fi stays there. A **captive portal** on the AP gateway answers the OS probe URLs (Android, Apple, Windows, Firefox), so the sign-in sheet opens the CA page by itself; only the probes and the gateway's own port 80 are local, all other traffic still reaches the proxy. Open clones are Linux-only (Windows hosted network needs a key). Windows needs a hosted-network driver and ICS. Offline tests cover the rules, and a Linux network-namespace CI job exercises the redirect, NAT, QUIC and portal path on a real kernel; a live AP start on WiFi hardware is not in the current test report. |
| WinDivert / iptables | Redirects TCP 80/443 into mitmproxy | Windows uses WinDivert; Linux uses nftables/iptables |
| QUIC handling | `drop` (default) or `allow` | `drop` forces the TCP/TLS fallback that can be intercepted; `allow` preserves HTTP/3. Passive capture decrypts QUIC Initial packets to show SNI/ALPN/TLS versions/HTTP/3 (v1/v2) while application data stays encrypted — see [`QUIC_VISIBILITY.md`](QUIC_VISIBILITY.md) |
| CA portal | `http://<nyx-ip>:18081` install/remove pages and QR | Exempt from the API token so the target's browser can reach it |
| Network page | Npcap/Scapy capture, TCP/UDP streams, IPv4/IPv6 LAN metadata (ARP, ICMP, ICMPv6/NDP/RA, DNS/mDNS/LLMNR, DHCP/DHCPv6, SMB, STP, IGMP, QUIC connections with SNI/ALPN/HTTP/3), opt-in protocol toggles + **LAN protocols** preset, client-side visual filter, PCAP export | Passive; it does not parse HTTP/TLS (mitmproxy owns those flows) or decrypt TLS/QUIC application data. STP BPDUs are L2-only and may be missing on Wi-Fi/non-bridged interfaces |
| Remote sensor (Nyx Sensor) | Passive capture from another segment with a Go agent: pairing code, scope allowlist, store-and-forward, plus the **Sensors** page (`/sensors`) to pair, monitor, inspect packets/frames/QUIC/SMB and revoke agents | See [`NYX_SENSOR.md`](NYX_SENSOR.md). Linux live capture (`AF_PACKET`) or PCAP replay; frames reuse the same decoders on `/api/sensors/{id}/*`. No active probes, no TLS decryption; bearer token over HTTP (use a private network/VPN/TLS proxy) |

The Windows app requests administrator rights because firewall, forwarding and
WinDivert operations need them. Stopping MITM restores firewall rules, IP
forwarding, ARP/DHCP/NDP state and leases. The stop path is intentionally
fail-closed: an incomplete cleanup is reported instead of leaving the target
without a gateway.

### Remote interception (beyond the LAN)

The **Remote Intercept** page (`/remote-interception`) exposes the beyond-LAN
providers behind a separate fail-closed network gate. Legacy MITM/AP scope and
RoE are unchanged; remote interception requires a valid engagement session, an
enabled explicit CIDR include rule, and an active HMAC-signed network RoE with
window, exclusions, port/protocol restrictions and peer/session limits (`/0`
networks are rejected).

- **WireGuard provider (Linux):** per-session keys in the owner-only
  `nyx.secret` store, fixed-argv `wg`/`ip`/`iptables` operations, `AllowedIPs`
  limited to the frozen grant, TCP 80/443 DNAT to the loopback transparent
  proxy, always-on forward `DROP` kill switch, journaled rollback and startup
  recovery. The UI offers interface/listen/proxy port options and on-demand
  peer config (`Cache-Control: no-store`).
- **OpenWrt provider:** router credentials in owner-only `nyx.secret` profiles
  (rotated/revoked, never returned by the API), pinned SSH host key, fixed
  allowlisted commands without a shell, `ubus`/`nft`/`tc` capability detection,
  nftables redirect with an always-on kill switch and/or tc ingress SPAN
  filters, and router journal steps that require **Confirm rollback** after a
  crash.
- **API and UI:** `/api/remote-interception/*` uses the existing API token and
  loopback protections; errors are sanitized and mapped; secrets are excluded
  from all responses. The React page handles scope/network RoE CRUD, router
  profiles and capabilities, start/stop, status, warnings and rollback
  confirmation.

**Verification:** contract, API, Vitest UI tests, a Linux kernel
network-namespace WireGuard lab, an AsyncSSH OpenWrt emulator suite and the
real Electron E2E start/stop of an OpenWrt redirect session against the
emulator. **Not verified:** physical WireGuard peer/router hardware, real
OpenWrt firmware syntax and a live network path. Operator procedure, API
reference, error table and lab checklist:
[`REMOTE_INTERCEPTION_RUNBOOK.md`](REMOTE_INTERCEPTION_RUNBOOK.md).

---

## 4. Interceptor

The Interceptor pauses matching HTTP requests/responses and WebSocket frames.

- **HTTP rules**: scope (`request`, `response`, `both`), match type (`url`,
  `host`, `path`, `method`, `body`, `status`, `header`, `cookie`), regex or
  literal match, ordering, enable/disable.
- **Actions**: forward, forward-all, drop, drop-all, edit method/URL/status,
  headers and body; request and response bodies are both editable.
- **Diff**: original vs edited, side by side.
- **TTL**: a paused flow that nobody resolves is resumed with a 504 after
  `INTERCEPTOR_PAUSE_TTL_SECONDS` (default 120 s), so closing the UI cannot hang
  the target forever.
- **Response editing**: changing `flow.request` on a paused response would
  forward the original bytes back; the editor writes `flow.response` instead.

### WebSocket interception

WebSocket frames are paused, edited, forwarded or dropped independently of the
HTTP connection:

- Text frames are edited as text; binary frames are shown and edited as hex.
- Forwarding a frame resumes only that frame, not the whole socket.
- mitmproxy does not wait for `HTTPFlow.resume()` on a WebSocket frame, so Nyx
  removes the paused message from the connection and re-injects it on forward.
  Drop simply releases it without injecting.
- The URL filter is a regex against the upgrade URL; empty means every
  WebSocket.
- Frames are captured to `websocket_messages` even when interception is off, so
  the viewer and the evidence survive a restart. The paused item itself is
  intentionally in memory: it belongs to a live socket and cannot outlive it.
- Invalid hex is rejected and the frame stays paused so the operator can fix
  the edit instead of forwarding half-decoded bytes.

---

## 5. Match & Replace

Match & Replace rewrites traffic in flight without pausing it.

- **Scopes**: request/response headers, request/response bodies, request URL,
  or the whole request/response.
- **Matching**: literal or regex, ordered rules, per-rule enable/disable.
- **Preview**: apply a pattern to a sample before saving it; regex errors are
  reported, not swallowed.
- **Trace**: every application records rule, direction, method, URL and the
  before/after values.
- **Persistence**: the trace is stored in `match_replace_traces`, not in a
  100-item memory deque. `MATCH_REPLACE_TRACE_LIMIT` (default 1000) and
  `MATCH_REPLACE_TRACE_RETENTION_DAYS` (default 30) bound it; the UI shows the
  current limits and can export the trace as JSON or clear it.
- **Deleting a rule does not delete its history**: the trace keeps a soft
  `rule_id` and the rule name so the evidence remains readable.

The default is deliberately bounded rather than infinite: a test run can
rewrite thousands of requests, and an unbounded audit table would grow the
local database without limit. If an engagement needs a longer record, raise the
two environment variables or export the JSON before clearing.

---

## 6. Scanner

Nyx has two scanner engines that share one `RequestContext`.

### Passive scanner

The passive engine reads already-captured traffic and never sends a request.
It covers headers, cookies, CORS, CSP, HSTS, cache, JWT, secrets, technology
fingerprints, TLS/certificate metadata, HTTP/2 downgrade, information
disclosure, dangerous methods and similar issues. Generator meta values and
WordPress plugin slugs are kept as version-aware fingerprints. Findings are
enriched with `location`, `param`, `payload`, `confidence` and
`evidence_request_id`.

### Active scanner

The active engine has two complementary layers:

- **Query checks** (the checks previously called "legacy") are the original
  per-CWE probes. They build `?param=payload` themselves and still cover the
  query string.
- **Multi-location matrix** covers query, form, JSON, XML (text and
  attributes), multipart, GraphQL variables, cookie, header and path
  parameters. CMDi, SQLi (including blind), path traversal, XSS, SSTI, LDAP,
  XPath and the other checks that use the shared `inject_param` layer inherit
  the same locations. It sends a baseline, a benign control and the probe, and
  only reports a family when the probe differs from both. The Docker format lab
  exercises 27 family×location combinations, not just query strings.

The query checks are not dead code: they are the real SQLi/XSS/LFI/SSTI/SSRF
payload families. The cleanup removed only duplicate implementations that
could not distinguish a vulnerability from a normal response (two HTTP
parameter-pollution checks and a second NoSQL check). They were deleted, not
hidden in the registry. The surviving HPP check requires the duplicate values
to be reflected; the surviving NoSQL check covers query and JSON bodies and
compares against the original response.

| Capability | Detail |
|---|---|
| Check families | SQLi, XSS, SSTI, LFI/traversal, reflected path traversal, SSRF, XXE, command injection, LDAP/XPath/NoSQL, weak hash/crypto, weak randomness, trust boundary, deserialization, JWT, CORS, CSRF, host-header, request smuggling, cache poisoning/deception, HTTP method/verb, default panels, exposed files, TLS/cipher/HSTS, OAST and more. `docs/MODULES.md` is the generated list. |
| Confirmation | Baseline + control + probe; a finding is `firm` or `confirmed` depending on independent signals. |
| Dedupe | Stable key on CWE/title + location + parameter; duplicate checks cannot flood the report. |
| CVSS | Score/vector mapped from the CWE when available. |
| Depth | `fast`, `balanced`, `deep`: caps payloads, skips blind/time/OAST checks on fast, and enforces a wall-clock budget. |
| Concurrency | Bounded per scan (`SCAN_MAX_CONCURRENCY`); one hung check times out without blocking the rest. |
| Scope/RoE | Checked once at scan start and again for every check and probe. |
| Stealth | `off`, `balanced`, `paranoid`: per-host pacing, jitter, browser-like headers and adaptive backoff on 403/429/503, separate from RoE. |
| Persistence | Findings survive restarts; the scan queue is persistent and resumes interrupted work. |
| Custom checks | Regex-based custom checks from the UI. |
| Source-assisted | `POST /api/source-scan` analyzes caller-supplied source text for weak hash/crypto and weak-random/trust-boundary patterns. It reads only the text in the request; the backend never opens a path from the payload. The OWASP adapter uses it for the hash/crypto cases whose digest/ciphertext is written to a file that is not served over HTTP. |
| Non-query inputs | Checks declare `supported_locations`; the scanner passes the selected form/JSON/cookie/header parameter to checks that can mutate it, instead of silently running them with an empty query list. |
| Retest/triage | Retest with a stored outcome, severity override, false-positive dismissal with evidence kept. |
| Evidence & replay | `GET /api/findings/{id}/evidence` returns bounded request/response snapshots (64 KiB cap), a replay command and Repeater payload. Credential headers are `[REDACTED]` in snapshots, curl and Repeater data; `Host` and `Content-Length` are omitted from curl. Replay commands require the tester's own credentials. |
| GraphQL depth/alias | `active_graphql_depth` probes common GraphQL paths with alias-bombing and deep-query payloads and reports endpoints that answer 200 with data and no errors. |
| Recommendations | When a finding is created, the recommender suggests the next action (fuzz, exploit, scan) with **why**, confidence and known limits. The card stays short; the click prefills the target tool (URL, parameter, finding and request id) so the operator does not retype context. |

### Scope of "all checks tested"

Every check has a unit/integration test or is exercised by the full backend
suite; the real-target E2E covers the end-to-end path and a representative set
of detection families, not all 141 active and 211 passive checks against every
target. The test matrix in [TESTING.md](TESTING.md) states exactly what ran.
Do not read a green suite as "every check was proven against a live target".

---

## 7. Discovery and input tools

| Tool | What it does |
|---|---|
| Crawler | BFS + optional Playwright rendering + form extraction, canonical URLs, disk checkpoint/resume, Site Map inventory and handoff to the scan queue. |
| Site Map | Crawl inventory plus a directory-discovery panel that reuses `/api/content-discovery`: wordlist, extensions, start/stop, live results and status/size comparison. |
| Content Discovery | Wordlist-driven path discovery with status/size/redirect comparison, shared wordlist catalog, bounded concurrency and scope/RoE. |
| Intruder (Fuzzer) | Sniper, battering ram, pitchfork and cluster bomb; positions in URL/headers/body; grep/extract; per-attack transport options; resume after restart; results stored one row per payload. |
| Wordlists | One catalog for Intruder, Content Discovery and Scanner: bundled lists, categories, preview with line numbers, source/license, SHA-256, dedupe and request estimate. Custom lists are uploaded to `NYX_HOME/wordlists` and appear in the same picker. |
| Param discovery | Extracts and tests candidate parameters before an active scan. |
| Repeater | Full request editor, tabs, send, response viewer, raw/hex, save to history. |
| Sequencer | Token randomness analysis. |
| Comparer | Side-by-side request/response comparison. |
| Decoder | Encode/decode common transforms. |
| API Inspector | Infers API shape and contract warnings from observed traffic. |
| Session Handling | Cookie jar, macros and session checks. |
| Organizer | Notes/tags/collections for requests. |
| Global Search | Search across history and findings. |
| Clickbandit | Clickjacking proof-of-concept generator. |

---

## 8. Advanced tools

The "Advanced Tools" group is not a junk drawer, but it is deliberately
opt-in. These are the tools and the question each answers:

| Tool | Question it answers | Status |
|---|---|---|
| **Comparer** | "What changed between these two responses?" | Shipped |
| **Auto Exploit** | "Given this CWE/finding, what is a runnable PoC?" | Shipped. Generates PoCs for 22 CWE families (curl/Python/JS/HTML), can execute the probe, and can generate an **interactive system-terminal hand-off**. The script opens PowerShell, macOS Terminal or a Linux emulator, configures the target/parameter/injection and gives CMDi a command prompt and SQLi, path traversal/LFI, SSRF, SSTI, XXE, LDAP, XPath and NoSQL a raw-payload prompt. It never auto-sends a target command; the operator types each line. It is HMAC-signed by the backend and verified by the Electron main process before it is written, so the renderer cannot inject its own script. **Open terminal** is available before generating or executing a PoC; curl/Python/JavaScript/HTML remain output formats for code generation, not console modes. The command console keeps `cd` across stateless requests. CSRF and missing-auth are PoC-only because a 200 response is not proof. |
| **Exploit Verifier** | "Is the injected response materially different from the baseline?" | Shipped. Sends baseline + injected, classifies status/body/time delta as confirmed/probable/unverified. It is evidence, not proof. |
| **A/B Test** | "Does user B see user A's data, or does anonymous see it?" | Shipped. This is an access-control/IDOR differential, not UI experimentation: two identities plus an optional anonymous leg, same request, diffed response. It is useful precisely when a single-identity scanner cannot tell authorization from a shared public page. |
| **Import API** | "I already have an OpenAPI document, Burp XML or ZAP JSON export; can Nyx start from it?" | Shipped. Parses OpenAPI 2.0/3.x, Burp XML and ZAP JSON message exports locally into an endpoint inventory with contract warnings; malformed ZAP messages are skipped and counted. Applying declared servers to the session scope is a separate opt-in. It sends no traffic. |
| **Attack Path** | "Which findings chain into a path?" | Shipped graph view built from stored findings. Five columns are severity lanes, not attack steps; purple edges mean the findings share an HTTP exchange, amber edges mean a lower-severity exposure precedes a severe finding on the same host. Arrows can point left. **Connected only** hides isolated findings by default; **Show all** audits the full session. It is an investigation aid, not a claim that every edge was exploited. |
| **WebSocket MSG** | "What frames were captured?" | Shipped; interception lives in the Interceptor page, the viewer is read-only evidence. |
| **Smart Triage** | "What should I fix first?" | Shipped: severity grouping, retest, override, dismissal. |
| **Auth Scan** | "Are there authentication/session weaknesses?" | Shipped (auth checks + auth tester). |
| **Scan Policies** | "Which checks/depth should this scan use?" | Shipped templates and policies. |
| **Automations** | "Run this on a schedule or send a webhook." | Shipped scheduled scans, webhooks, auto-report. |
| **Inspector** | "What is this request/response made of?" | Shipped. |
| **Search** | "Where did I see this string?" | Shipped. |

A/B Test and Import API stay because they answer questions the scanner cannot:
authorization differential and existing API inventory. They are not required
for a basic scan, which is why they live under Advanced Tools rather than the
main Workflow.

---

## 9. Automation, reporting and compliance

- **Scheduled scans** with policies/templates, pause/resume and run history.
- **Webhooks** on scan/finding events with retry and signature checks.
- **Auto-report**: JSON/HTML/Markdown evidence packages.
- **Compliance reports**: OWASP Top 10, PCI-DSS v4.0, GDPR Art. 32, NIS2
  Art. 21(2), ISO/IEC 27001:2022. Measures a scan cannot evidence are marked
  `NOT ASSESSED`, not "pass".
- **OAST collaborator**: embedded Python DNS/HTTP listener inside the backend
  process; the active OAST check uses it for blind XXE/SSRF. The Go server in
  `collaborator/` remains a reference standalone deployment, not a packaged
  process.
- **Live Audit**: passively audits traffic as it arrives.
- **Metrics**: Prometheus endpoint and in-app counters.
- **Backup/restore**: database backup endpoint and a documented restore path.

---

## 10. Desktop, token model and updates

- The Electron main process spawns the backend on free ports, passes the
  database home, browser provenance secret and API port, and waits for
  `/health` before showing the UI.
- The React renderer has no Node access. `preload.js` exposes only the proxy,
  capture, CA, API-key and session-token bridge.
- **Per-window token**: the main process keeps the boot token and mints a child
  token for each window through `POST /api/session-tokens`. The child can use
  the API but cannot mint/revoke other children. Closing the window revokes it;
  the TTL (`SESSION_TOKEN_TTL_SECONDS`, default 12 h) bounds a leaked renderer.
  The renderer never sees the boot token in a packaged build.
- The docked browser and the standalone browser window use the hardened
  `persist:nyx-browser` partition. The browser provenance token is separate
  from the API token.
- Windows builds request UAC (`requireAdministrator`) because MITM needs
  firewall/forwarding/WinDivert. macOS/Linux packages are unsigned by default.
- Auto-update: `electron-updater` checks the configured GitHub release feed;
  download is explicit, not silent.
- Installer artifacts: NSIS/MSI (Windows), DMG (macOS), AppImage/deb (Linux).

### Why SQLite by default, and when to use PostgreSQL

SQLite is the right default for a local-first desktop tool: it is a single
file, needs no server, survives a crash with WAL, and keeps captured traffic on
the operator's machine. The trade-off is one writer at a time and no network
access. PostgreSQL is supported for shared/team deployments or long-running
services where multiple processes write concurrently; set
`DATABASE_URL=postgresql+asyncpg://...`. The schema and migrations are the same.
The Match & Replace trace uses the configured database, so it follows the same
choice; its limits exist because SQLite is a local file that should not grow
without bound, not because SQLite cannot handle 1000 rows.

---

## 11. CLI, API and integrations

- Headless CLI for CI (`nyx scan ...`) with JSON output and exit codes.
- REST API under `/api/`, OpenAPI schema at `/openapi.json`, health at
  `/health` and `/healthz`, version at `/api/version`, metrics at `/metrics`.
- Import: OpenAPI 2.0/3.x, Burp XML and ZAP JSON.
- WebSocket replay: `POST /api/ws/replay` sends up to 50 bounded text frames to a ws(s) target and returns replies/errors. The target is checked against session scope before connecting; out-of-scope targets return 403.
- Export: JSON, HTML, Markdown, HAR, PCAP/PCAPNG.
- Proxy configuration for mitmproxy/httpx/Playwright is centralized, so tools
  that respect the environment use the same upstream proxy.

---

## 12. Security posture

- API bound to loopback by default; Host/Origin validation blocks DNS
  rebinding and cross-site calls.
- Per-window `X-Nyx-Token`, optional `X-API-Key`, token-bucket rate limiting,
  structured audit log, sensitive-header redaction.
- TLS verification is off only for tool-generated probes; the UI/CA path uses
  the Nyx CA. Never expose the proxy or API to an untrusted network.
- SQLCipher is opt-in (`NYX_SQLCIPHER_KEY`); without it the SQLite file is
  plaintext. Use full-disk encryption if the host is shared.
- The tool is for authorized testing only. The RoE/scope gates are guardrails,
  not a substitute for written authorization.

---

## 13. Known limits

- HTTP/3 is not decrypted; QUIC is blocked to force TCP fallback or observed
  passively (Initial packets expose SNI/ALPN/TLS/version metadata; see
  [`QUIC_VISIBILITY.md`](QUIC_VISIBILITY.md)).
- Passive Network parsing covers IPv6/ICMPv6/NDP/RA, DNS/mDNS/LLMNR,
  DHCP/DHCPv6, SMB metadata, STP and IGMP; HTTP/TLS remain mitmproxy-owned.
  STP is L2-only and may not be visible on Wi-Fi adapters or interfaces that
  are not bridged; IGMP, NDP and DHCPv6 also require visibility of that LAN
  segment. Expanded protocols are opt-in and the default filter stays
  `tcp or udp or arp or icmp`.
- Nyx Sensor has no active probes and lives on Linux only for live capture;
  PCAP replay works everywhere. Sensor pairing/ingest use a bearer token over
  HTTP without mTLS, and controller-side sensor counters are in memory.
- WiFi AP mode is implemented for Linux and Windows but has no live-hardware
  verification in the current test report. Linux AP Range enforces a MAC/DHCP
  allowlist; Windows cannot. It does not auto-connect nearby devices: the
  target joins the SSID manually, and a device already connected elsewhere is
  not redirected. The Linux traffic path (collision-free subnet, NAT, DNAT to
  the loopback proxy, QUIC reject, rollback) is simulated in CI with network
  namespaces; that proves the kernel rules, not that a given WiFi adapter
  supports AP mode. nftables isolation, per-client audit and lease healing are
  not implemented.
- Remote interception is lab/emulator verified only: WireGuard data plane is
  Linux-only (Windows/macOS report `supported: false`), IPv6 targets are
  rejected, and no physical peer, OpenWrt router or live network has been
  tested. Router crash recovery needs operator confirmation and remains
  pending if SSH is unreachable. TLS still requires CA trust on the target.
- WebSocket paused frames are in memory; the captured message history is
  persisted, the live pause is not.
- Match & Replace trace is bounded (1000 rows / 30 days by default); raise the
  limits or export before clearing.
- The browser provenance token is per boot, not per tab; the API token is per
  window.
- The installer/UAC/CA/LAN path is verified on the build machine; a clean-VM
  matrix (Windows/macOS/Linux) is a release checklist item, not a CI job in
  this repository. The documented E2E runs from source on the build machine.
- Active checks are not all proven against one live target; see
  [TESTING.md](TESTING.md) for the exact matrix.
- The scanner now covers weak hash, weak cryptography, weak randomness and
  trust-boundary cases, but the evidence is hybrid: hash/crypto use source text
  supplied by the caller because their digest/ciphertext is not returned over
  HTTP. The benchmark report labels those modes explicitly and keeps FPR at 0.
- On the 12–13 Dec 2026 full OWASP Benchmark run (2,740 cases, chunked by category
  group on the current PR #14 tree), the scanner scored **89.54% TPR and 0
  FPR**: TP 1,267, FN 148, TN 1,325. The report is hybrid, not pure DAST
  (hash/crypto are source-assisted). Eight of eleven categories are at or above
  85%; path traversal (80.45%), SQLi (77.94%) and CMDi (50.79%) are below
  because their remaining ground truth is write-only, stored-procedure/
  enumeration, or environment-array only.
  These are documented black-box limits, not benchmark-tuned detections.
- Path-traversal detection confirms a reflected traversal in a file-operation
  response; the 26 remaining write-only or non-resolving cases are documented
  false negatives. The 60 SQLi and 62 command-injection cases are not
  observable over HTTP and are not claimed as DAST detections. The live lab
  suite (DVWA, bWAPP, Juice Shop) is the non-source-shaped end-to-end check;
  see [MODULE_READINESS.md](MODULE_READINESS.md).

---

## 14. Environment variables

The full table lives in [README.md](../README.md#environment) and the old
long-form table was folded into this document. The most important ones:

| Variable | Default | Effect |
|---|---|---|
| `DATABASE_URL` | `sqlite+aiosqlite:///…/nyx.db` | SQLite or PostgreSQL connection |
| `NYX_HOME` | app data dir | Database, CA, session token, wordlists, evidence |
| `PROXY_HOST` / `PROXY_PORT` | `127.0.0.1` / `8080` | Proxy bind (set `0.0.0.0` only for deliberate LAN capture) |
| `API_HOST` / `API_PORT` | `127.0.0.1` / `8000` | API bind |
| `API_REQUIRE_SESSION_TOKEN` | `false` | Packaged desktop sets `1` |
| `SESSION_TOKEN_TTL_SECONDS` | `43200` | Child token lifetime |
| `INTERCEPTOR_PAUSE_TTL_SECONDS` | `120` | Paused HTTP/WS frame timeout |
| `MATCH_REPLACE_TRACE_LIMIT` | `1000` | Persisted trace rows |
| `MATCH_REPLACE_TRACE_RETENTION_DAYS` | `30` | Trace retention |
| `MAX_STORED_REQUESTS` | `100000` | History rows |
| `REQUEST_RETENTION_HOURS` | `168` | History retention |
| `MAX_BODY_SIZE_BYTES` | `10485760` | Body cap |
| `SCAN_ENFORCE_SCOPE` | `true` | Fail-closed scope/RoE gate |
| `TLS_MITM` | `true` | Decrypt HTTPS when the CA is trusted |
| `NYX_SQLCIPHER_KEY` | empty | Optional encryption at rest |
