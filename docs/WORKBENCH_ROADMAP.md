# Nyx Unified Workbench — Roadmap

> Status: W0–W7 first + second pass + shell-fix pass implemented, 2026-12-07; deeper roadmap items remain proposals.
> Core branch: `feat/burp-style` (from `origin/dev-web`).
> Parallel branches: `feat/ui-ux`, `feat/packaging`, `feat/docs`.
> "Burp-style" is internal shorthand for the interaction model — one workbench, one history, send-to everywhere. We do **not** clone Burp's UI, branding or feature list.

## 1. Goal

Nyx already has broad coverage: proxy, repeater, fuzzer, scanner, crawler, OAST, MITM, packet capture, reports, automation. The problem is not missing modules. The problem is that each module is a separate page with its own request editor, its own HTTP client and its own idea of a "request".

The goal is to make Nyx feel like **one workbench**:

- capture once, use everywhere;
- every HTTP tool shares one request model and one executor;
- every result can be sent to every other tool without losing headers, body bytes or timing;
- every feature gets deeper, not just wider;
- stealth is a property of each request, not a profile hidden in Settings;
- Nyx keeps its differentiators (MITM, passive network capture, OAST, compliance) instead of becoming a Burp clone.

## 2. Principles

1. **One record, one history, many views.** Proxy, Repeater, Intruder, Scanner and Browser all read and write the same traffic record.
2. **Lossless send-to.** Moving a request between tools must preserve raw bytes, header order, HTTP version, TLS metadata and timing.
3. **Depth before breadth.** Every existing module gets a "what is missing compared with the best tool for this job?" pass. New modules are out of scope unless they remove a real workflow gap.
4. **Stealth is per request.** A browser request, a Repeater send, an Intruder burst and a scanner probe have different detection risks. One global "stealth" toggle is not enough.
5. **Safe by default.** Every outbound request passes the session scope and Rules of Engagement gate. No tool gets a bypass.
6. **Small PRs, feature flags.** The workbench ships behind a flag until parity; no big-bang rewrite of 50 routes.
7. **Keep Nyx's edge.** MITM, network packets, OAST and compliance are reasons to use Nyx. The workbench must surface them, not hide them behind a generic proxy UI.
8. **Benchmark, then improve.** We study the interaction model of mature tools, then remove their friction. We do not copy their layout or terminology.

## 3. Baseline (before the workbench slice)

| Area | What exists | Main gap |
|---|---|---|
| Global navigation | 38 sidebar links in 5 groups, plus 36 top-bar tabs (`Sidebar.tsx`, `TabBar.tsx`) | Two competing navigation systems; duplicated labels; top bar is a second global menu, not workspace tabs; horizontal scrolling hides entries |
| Proxy | mitmproxy engine, HTTP history, WebSocket capture, Match & Replace, Interceptor, Site Map, Activity Monitor, HAR export | History and tools are separate pages; no shared selection; context actions are inconsistent; no unified request detail |
| Manual testing | Repeater, Comparer, Decoder, Sequencer, Inspector, API Inspector, Organizer, Search | Repeater is standalone (`httpx`, no HTTP/2, redirect or cookie controls); no tab history; every tool has its own input format |
| Intruder | Fuzzer with Sniper, Battering Ram, Cluster Bomb, wordlists, extractors, grep matchers | No Pitchfork, no attack save/resume, no per-attack connection/redirect/cookie policy, no unified result model |
| Scanner | 210+ passive checks, 110+ active checks, depth profiles, custom checks, Live Audit, Crawler, Content Discovery, OAST, Auth Scan, scan jobs, policies | Orchestration is split across pages; no single scan queue/finding model; scan-from-history is partial; stealth is header/pacing only |
| Browser | Separate Electron window (`desktop/browser.html`), `<webview>`, proxy state read once at launch | No live capture toggle, no tabs, no history, no "show in Proxy", no DOM/screenshot bridge, no per-site scope; browser and workbench are disconnected |
| Network | Passive capture, packet list, stream reassembly, DNS/DHCP/ARP/ICMP/QUIC decoders, PCAP export, MITM feed | Stop wipes the capture (issue #6); protocol coverage is IPv4-centric (issue #7); packet view is not linked to HTTP flows |
| MITM | ARP/DHCP/NDP/RA, reactive ARP, Wi-Fi AP, CA portal, QUIC blocking, device discovery | Diagnostics live on a separate page; packet and HTTP views do not cross-link; IPv6 transparent interception is limited |
| Stealth | `core/stealth.py`: per-host pacing, jitter, browser-like headers, backoff | No TLS fingerprint (JA3/JA4), no HTTP/2 settings/header-order control, no UA-CH, no per-tool profile, no detection regression suite |
| Data | SQLite/PostgreSQL, requests, findings, sessions, projects, backup/export, retention | Retention FK bug (#5); no pagination/virtualization budget for 100k+ rows; Postgres test gap |
| Desktop | Electron 43, PyInstaller backend, electron-builder, NSIS/MSI, auto-update, Go collaborator | Unsigned macOS builds; no Playwright browser shipped; Npcap not bundled/checked; installer/UAC path not exercised in CI |
| Docs | README, REFERENCE, ARCHITECTURE, PACKAGING, security/test docs | No contributor guide/CLA; no ADRs; roadmap and workbench behavior undocumented |

### 3.1 Delivered foundation (2026-12-07)

| Area | What is now in the tree | Next depth |
|---|---|---|
| Shared core | `HttpExecutor` (httpx default, bundled `curl_cffi`), unified `Request` record with `source`/`parent_id`/raw/timing/TLS, `/api/workbench` history/execute/replay/HAR/sitemap, Alembic migrations, virtualized paged history | Raw-bytes request mode, explicit ALPN/client-cert UI, measured 100k-row query benchmark |
| Shell | One workbench route with internal tools, consolidated sidebar, pinned/recent workspace tabs, `Ctrl/Cmd+K` command palette | Persisted tab layout, full keyboard-only audit |
| History / Proxy | Source/method/status/search filters, request/response/raw detail, replay, send to Repeater/Scanner/Browser, virtualized 100/250/500-row pages, live proxy records in the same timeline | Multi-select/bulk actions, saved filters, MIME/host facets, packet-view cross-links |
| Repeater | Per-tab HTTP version/redirect/TLS/cookie/timeout/proxy/impersonation, pause, response diff, duplicate, Content-Length repair, save `.http`, copy as curl, OAST insertion, send-to | Raw/parsed editor sync, named saved requests |
| Intruder | Per-attack transport/pacing options, pause/resume, durable resume across restart, stop-on-match, stealth toggle, OAST insertion, replay and CSV/JSON export | Per-position payload file UI, detection regression suite |
| Scanner | Scan-from-history and scan-from-URL handoff, persistent single-worker queue, per-check progress/cancel, cross-scan finding dedupe, parameter/CWE/CVSS metadata | Re-scan/triage actions from the queue, per-job result paging |
| Browser | Docked `<webview>` on the standalone browser partition, up to 8 tabs, per-tab navigation, DOM/screenshot capture, "show in Proxy", hardened guest | Per-site scope badge, live capture toggle inside the panel, request/response link in history |
| Stealth | `curl_cffi` bundled in release builds; per-request opt-in in Repeater; Intruder toggle; consistent UA + UA-CH browser profiles; preview endpoint and Settings preview; pacing/backoff shared with `core.stealth` | JA3/JA4 profile matrix, HTTP/2 settings parity, automated fingerprint regression suite |

## 4. Target model

### 4.1 `TrafficRecord` — the canonical request

One model used by every HTTP-capable module:

- identity: `id`, `session_id`, `parent_id` (send-to chain), `source` (`proxy`, `browser`, `repeater`, `intruder`, `scanner`, `import`, `network`);
- request: method, scheme, host, port, path, query, HTTP version, ordered headers, body as bytes, raw bytes;
- response: status, reason, ordered headers, body as bytes, raw bytes, timing breakdown;
- transport: TLS version/cipher/ALPN/SNI, client certificate, proxy used, redirect chain;
- analysis: tags, notes, scope decision, severity, linked findings, replay count;
- timestamps: captured, sent, received.

Raw bytes and parsed views are both stored. Header order and exact body bytes matter for stealth and for reproducing a target's behavior; re-serializing a parsed object is not lossless.

### 4.2 `HttpExecutor` — one client, many tools

A shared executor used by Repeater, Intruder, Scanner and the import/replay paths:

- HTTP/1.1 and HTTP/2, explicit ALPN;
- TLS 1.2/1.3, custom CA bundle, client certificates, SNI override;
- redirect policy (`never`, `follow`, `same-host`, max hops);
- cookie jar policy (`off`, `per-request`, `session`);
- timeouts, retries, connection reuse, per-host concurrency;
- upstream proxy / SOCKS / proxy chaining;
- raw request mode (send exactly the bytes the operator wrote);
- response size limit, streaming, timing breakdown;
- structured error taxonomy (`dns`, `connect`, `tls`, `timeout`, `reset`, `http`, `policy`).

The executor is also where stealth profiles apply. It must expose a "preview what will be sent" view so the operator can see the final headers, TLS profile and HTTP/2 settings before sending.

### 4.3 Workbench shell

- **Sidebar** = global navigation (where am I?).
- **Top bar** = open workspace tabs (what am I working on?), not a second global menu.
- **Command palette** (`Ctrl/Cmd+K`) = every route, action and recent item.
- **Context menu** on any row: Send to Repeater, Intruder, Scanner, Comparer, Organizer, Copy as curl, Save, Export.
- **Workbench layout**: list/history on the left, request/response in the center, inspector/details on the right, bottom dock for notes, search hits, tasks and scan output.
- **Persisted state**: open tabs, split sizes, filters and last selection survive a reload.

### 4.4 Scope and RoE

Every executor call receives a `session_id`, resolves the scope and RoE, and records the decision on the `TrafficRecord`. Out-of-scope requests are refused before the socket opens, with a UI that explains which rule blocked them. This gate is shared, not reimplemented per module.

### 4.5 Event flow

```
Proxy / Browser / Import
        │
        ▼
   TrafficRecord ──► history store ──► Site Map / search / reports
        │                 │
        │                 ├── Passive scanner / Live Audit
        │                 └── Recommendations / Triage
        ▼
   HttpExecutor ──► Repeater / Intruder / Active Scanner
        │
        └── scope + RoE + stealth profile + audit log
```

## 5. Workstreams

Each workstream is a vertical slice with a measurable exit criterion. Dependencies are explicit; no workstream starts before its dependency has a merged foundation.

### W0 — Foundation: model, executor, adapters

**Why:** Every other slice duplicates request parsing and HTTP behavior today. Fix that once.

**Deliverables**
- `TrafficRecord` model and storage migration (raw + parsed, parent/child).
- `HttpExecutor` with HTTP/1.1, HTTP/2, TLS, redirects, cookies, timeouts, client certs, proxy chaining and timing.
- Adapters so existing Repeater, Fuzzer and Scanner use the executor behind a feature flag.
- Parity tests: same request through the old and new path produces the same method, URL, headers, body and status for a local test server.
- A "request preview" endpoint/renderer used by the workbench.

**Exit:** Repeater, Fuzzer and Scanner run through the executor with no behavior change in the default profile; all existing tests pass; a single request can round-trip through the model without losing header order or body bytes.

**Depends on:** nothing. **Blocks:** W2, W3, W4, W5, W7.

### W1 — Workbench shell and navigation

**Why:** 38 sidebar links and 36 top-bar tabs are two competing menus. The shell must make the workflow obvious before pages are deepened.

**Deliverables**
- One global navigation (sidebar) with job-based groups: Workbench, Target, Discover, Analyze, Automate, Settings.
- Top bar becomes workspace tabs (open request, Repeater tab, Intruder attack, scan), with close/reorder/pin and a "+" menu.
- Command palette with routes, actions and recent records.
- Shared list/detail/split-pane primitives, empty/loading/error states, keyboard shortcuts.
- Deep links keep working; old routes redirect or remain as aliases.
- Accessibility pass on the shell (focus order, labels, contrast, reduced motion).

**Exit:** Every route is reachable from one navigation system; there are no duplicate global links; `Ctrl/Cmd+K` reaches any page/action; a keyboard-only user can open a request, send it to Repeater and return.

**Depends on:** W0 for record actions. **Parallel:** `feat/ui-ux` owns the visual system and shell; `feat/burp-style` owns behavior and workbench components. Coordinate the component boundary before coding.

### W2 — Proxy, history and traffic sources

**Why:** Proxy history is the source of truth for everything else. It must be fast, filterable and actionable.

**Deliverables**
- Virtualized HTTP history with method/status/MIME/host/scope filters, regex search, sorting, multi-select, notes, color and tags.
- Request/response detail with raw, parsed, headers, body, hex, render, timing, TLS and redirect chain.
- Context menu and keyboard actions: Send to Repeater/Intruder/Scanner/Comparer/Organizer, Copy as curl, Save, Export, Repeat.
- Site Map generated from history, with per-host/path counts and scope highlighting.
- Interceptor queue with forward/drop/edit, pause rules and TTL.
- Match & Replace visibility (which rule changed which request).
- WebSocket history linked to the originating HTTP flow.
- Activity Monitor and HAR export fed by the same records.
- HTTP/2, TLS passthrough, client certificates, upstream proxy and listener settings exposed where the operator needs them.
- "Packet view" link for flows captured by the Network module.

**Exit:** 100k records scroll and filter without freezing; every context action preserves the request; a request captured by Proxy can be replayed and its result appears as a child record.

**Depends on:** W0, W1.

### W3 — Repeater depth

**Why:** Repeater is the most-used manual tool and currently the shallowest.

**Deliverables**
- Multiple tabs with per-tab history, undo/redo and duplicate.
- Raw and parsed editors with synchronization; "update Content-Length" and "fix headers" actions.
- HTTP/1.1 and HTTP/2 selection, ALPN, redirect policy, cookie jar, client certificate, proxy override, timeout.
- Response view: raw, rendered, headers, hex, timing, TLS, redirect chain, diff against previous send.
- Send-to from Proxy, Site Map, Scanner, Intruder results and Network flows.
- Save/load requests, export as curl/HTTPie, copy as code.
- Stealth preview: final headers, TLS/HTTP2 profile, estimated fingerprint, scope decision.
- OAST integration: insert a Collaborator payload and see interactions without leaving the tab.

**Exit:** A tester can work for an hour without opening another page: capture, edit, send, diff, save, send to Intruder/Scanner, check OAST.

**Depends on:** W0, W2.

### W4 — Intruder depth

**Why:** Fuzzer has the attack types but not the control, resumability or result workflow of a mature intruder.

**Deliverables**
- Payload positions/markers in the request editor; auto-mark parameters.
- Attack types: Sniper, Battering Ram, Pitchfork, Cluster Bomb (keep existing), plus a clear custom sequence mode.
- Payload sources: list, file, numbers, dates, brute-force charset, runtime generator, previous response extractor.
- Processors/encoders: URL, Base64, hash, case, prefix/suffix, JSON escape, HTML escape; chainable.
- Match/grep/extract rules on status, headers, body, regex, timing and length.
- Per-attack concurrency, rate limit, jitter, redirect policy, cookie policy, retry and stop-on-match.
- Pause/resume, save/load attack, resume after restart, duplicate attack.
- Result table with sort/filter, response diff, "send this result to Repeater", export CSV/JSON.
- Scope/RoE gate and stealth profile per attack; OAST payloads.
- Backpressure: bounded queue, no unbounded memory at 10k+ requests.

**Exit:** A 10k-request attack runs without leaks, can be paused/resumed, and its results can be filtered and replayed; the same attack config can be saved and rerun.

**Depends on:** W0, W3 (shared editor components).

### W5 — Scanner depth

**Why:** Nyx has 320+ checks but the scan workflow is fragmented across Passive, Active, Live Audit, Crawler, Discovery, Auth Scan, Scan Jobs and Policies.

**Deliverables**
- One scan queue and one finding model for passive, active, live, crawl and discovery results.
- Scan configuration: target/scope, auth, depth profile, check selection, concurrency, rate, stealth, OAST, max requests/time.
- Scan from a `TrafficRecord`, from Site Map, or from a raw URL; scan a whole site map branch.
- Per-check progress, timing, request/response evidence, deduplication and false-positive/triage state.
- Re-scan a finding with the current session/auth; record the outcome.
- Crawl + audit pipeline: crawl first, review the site map, then scan selected branches.
- Custom checks, API import (OpenAPI/Burp XML) and scan policies integrated into the same queue.
- Compliance mapping shown on the finding and in reports.
- Stealth: per-scan pacing, TLS/HTTP2 profile, header profile, backoff, payload mutation review.

**Exit:** One scan can be configured, started, paused, resumed and reviewed from one place; findings deduplicate across passive/active/live; a re-scan updates the existing finding instead of creating a duplicate.

**Depends on:** W0, W2, W3 (editor/evidence components).

### W6 — Browser and packet-level visibility

**Why:** The embedded browser is the natural way to generate traffic, but today it is a separate window with a proxy state fixed at launch. The packet view is a separate page with no link to HTTP flows.

**Deliverables**
- Browser: always proxied when capture is on, live capture toggle, multiple tabs, back/forward/reload, history, bookmarks for targets, downloads, find, zoom, DevTools.
- "Show in Proxy" / "Send to Repeater" from the browser, and "Open in browser" from a history row.
- Per-tab scope indicator; out-of-scope hosts visibly marked; optional block.
- Certificate status per origin (trusted CA, untrusted, pinned) and a one-click CA portal link.
- Optional DOM/screenshot capture for a flow, with explicit consent and size limits.
- Device/UA emulation and a clear "this changes the fingerprint" warning.
- Decide the embedding: separate window first (low risk), docked `WebContentsView` later. Do not mix the decision with W0.
- Network packet view: filter by target/session, link a packet/stream to the corresponding HTTP flow, show MITM diagnostics (ClientHello, RST, QUIC, DHCP/NDP) in context.
- Fix the stop/snapshot lifecycle (#6) and expand protocol coverage (#7) in this workstream or in dedicated PRs.

**Exit:** Browse a target, see the request in history, send it to Repeater and inspect the matching packet without leaving Nyx; stopping capture keeps the last capture visible.

**Depends on:** W1, W2; #6/#7 for the packet side.

### W7 — Stealth and fingerprint

**Why:** "Not being detected as a tool" is a product requirement, not a profile. Today stealth is headers, pacing and jitter; TLS and HTTP/2 still look like Python/httpx/mitmproxy.

**Threat model — what identifies a tool**
- TLS: JA3/JA4, cipher order, extensions, ALPN, GREASE, certificate handling.
- HTTP/2: SETTINGS values, window size, priority, pseudo-header order, HPACK behavior.
- HTTP/1.1: header order, casing, default headers, `Connection`, `Accept-Encoding`.
- Browser signals: UA, UA-CH (`Sec-CH-UA*`), `Accept-Language`, `Sec-Fetch-*`, referrer.
- Timing: request interval distribution, concurrency, retries, backoff.
- Network: DNS resolver, QUIC behavior, TCP/IP stack (OS-level, cannot be fully hidden).
- Interception: CA issuer/name, certificate chain, error pages, TLS termination behavior.
- Payloads: scanner/fuzzer signatures, default wordlists, parameter order, OAST domains.

**Deliverables**
- Per-tool stealth profiles: `browser`, `repeater-raw`, `intruder-stealth`, `scanner-paranoid`, with an explicit "what changes" preview.
- TLS impersonation for the executor (evaluate `curl_cffi` / `tls-client`; dependency and license review before adoption). Fall back to httpx if unavailable, and say so in the UI.
- HTTP/2 settings and header-order control where the client allows it; otherwise document the limitation.
- UA-CH, `Sec-Fetch-*`, `Accept-Language` and header-order profiles that match the chosen browser.
- No accidental proxy/tool headers (`Via`, `X-Forwarded-For`, `Proxy-Connection`, mitmproxy defaults) on outbound requests.
- Neutral error pages and configurable CA display name (with a warning that a private CA is still detectable).
- Timing profiles: per-host spacing, jitter, burst limits, adaptive backoff (extend `core/stealth.py`).
- Detection regression suite: compare Nyx fingerprints against real Chrome/Firefox on a local canary and public fingerprint endpoints; fail CI on known tool signatures.
- Documentation of residual risk: a TLS-terminating proxy is detectable by design; stealth reduces obvious signatures, it does not make interception invisible.

**Exit:** Browser, Repeater, Intruder and Scanner can each select a profile; a fingerprint test shows no `python`, `httpx`, `mitmproxy` or `Nyx` signature in the selected profile; the UI states what is still detectable.

**Depends on:** W0; applied incrementally to W2–W6.

### W8 — Data, performance and reliability

**Why:** A workbench is only useful if 100k requests, a long capture and a PostgreSQL deployment behave.

**Deliverables**
- History pagination/virtualization and indexes; query budgets for filters and search.
- Retention fix (#5) and a tested retention policy on SQLite and PostgreSQL.
- Bounded memory for history, packet buffers, WebSocket queues and scan results; explicit drop counters.
- Backpressure and graceful shutdown for proxy, capture, scans and Intruder.
- Postgres parity in CI (not only SQLite); migration tests.
- Backup/restore and project/session export verified with large datasets.
- Metrics for queue depth, drops, latency, DB size and retention runs.

**Exit:** 100k requests and a multi-hour capture remain responsive; retention completes on both databases; no unbounded queue; shutdown leaves no orphan process or OS rule.

**Depends on:** W0, W2, W5.

### W9 — Extensibility and automation

**Why:** Nyx already has automations, plugins, custom checks, OAST, reports and exploit tooling; they should plug into the workbench instead of living on isolated pages.

**Deliverables**
- Plugin API for custom checks, tabs, context actions and exporters; versioned, documented, sandboxed where possible.
- Custom checks usable from the scan queue and from a history selection.
- Macros/session handling available to Repeater, Intruder and Scanner.
- Import/export: OpenAPI, Burp XML, HAR, curl, project files; round-trip tests.
- Reports: select findings from the workbench, generate HTML/PDF/Markdown, compliance mapping.
- Automations: scheduled scans, webhooks, auto-reports, recommendations, triage, A/B test, verifier, attack path, clickbandit, auto-exploit — all linked to the same finding/record IDs.
- CLI and API parity for the actions available in the UI.

**Exit:** A third-party plugin can add a check and a context action without editing core; an automation can consume a history selection and produce a report.

**Depends on:** W0, W2, W5.

### W10 — Packaging and distribution

**Why:** The packaged desktop app is the primary product, but several distribution paths are untested or incomplete.

**Deliverables**
- Clean-machine install test for Windows NSIS/MSI, macOS DMG and Linux AppImage/deb.
- Signing/notarization decision and CI wiring (or an explicit "unsigned" release note).
- Bundle or reliably install Playwright Chromium for the crawler; detect and explain the fallback.
- Npcap/WinDivert detection with a clear install prompt; no silent capture failure.
- CA installation/removal path verified on Windows/macOS/Linux; portal reachable from a target.
- First-run experience: dependency checks, admin prompt, port selection, backend log location.
- Auto-update path tested from the previous release; no duplicate assets or stale `latest.yml`.
- Docker image parity: backend + frontend + collaborator, health checks, no root-only assumptions.
- CI matrix: backend tests on SQLite and PostgreSQL, frontend tests, desktop lint, packaging smoke test.

**Exit:** A clean VM installs, launches, captures, scans and updates without manual steps; every dependency gap is either bundled or explained before the user hits it.

**Depends on:** W6 (browser), W8 (data). Can start in parallel with W0/W1.

### W11 — Documentation and community

**Why:** The project is growing and has an external contributor. The license and contribution rules must be explicit before more code lands.

**Deliverables**
- `CONTRIBUTING.md`: setup, branch/PR rules, commit style, tests, scope/RoE expectations, security reporting.
- DCO and/or CLA decision; sign-off required in PRs.
- User guide that matches the workbench, not the old page list.
- API reference, architecture diagrams, ADRs for major decisions.
- Security policy, issue/PR templates, release notes template.
- README/REFERENCE feature matrix kept in sync with the roadmap.
- License decision record (see §11) before any `LICENSE` change.

**Exit:** A new contributor can clone, install, run the relevant tests and open a compliant PR in under 30 minutes; every major design decision has an ADR; the license status is unambiguous.

**Depends on:** W1 (for the user guide), but CONTRIBUTING and ADRs can start now.

## 6. Coverage matrix

Every current page/module maps to at least one workstream. Nothing is silently dropped.

| Current module | Workstream | Depth outcome |
|---|---|---|
| Proxy / HTTP history | W2 | Shared history, filters, context actions, raw/parsed detail |
| Site Map | W2 | Generated from history, scope-aware |
| Interceptor | W2 | Queue, rules, edit/forward/drop, TTL |
| Match & Replace | W2 | Rule trace on the request |
| WebSocket Viewer / WS Messages | W2 | Linked to originating flow, replay |
| Network packet capture | W6 + #6/#7 | Linked to HTTP flows, retained on stop, broader protocols |
| MITM | W6 | Diagnostics beside the traffic, packet↔flow link |
| Activity Monitor | W2 | Fed by the same records |
| HAR export | W2 | Consistent with history selection |
| Repeater | W3 | Tabs, history, HTTP/2, redirects, cookies, diff, stealth preview |
| Fuzzer / Intruder | W4 | Pitchfork, save/resume, processors, results, backpressure |
| Passive scanner | W5 | One finding model, evidence, dedupe |
| Active scanner | W5 | One scan queue, depth/stealth, re-scan |
| Live Audit | W5 | Same finding model, pause/resume |
| Crawler | W5 | Crawl → review → scan pipeline |
| Content Discovery | W5 | Results in the same queue/finding model |
| Auth Scan / Auth Tester | W5 | Auth profiles shared with scans |
| Custom Checks | W5/W9 | Usable from history and scan queue |
| Scan Jobs / Policies | W5 | Queue, config, resume |
| Sequencer | W9 | Shared request/response viewer |
| Comparer | W9 | Diff from any two records |
| Decoder | W9 | Context action on any selected value |
| Inspector | W2/W9 | Reuses the shared detail view |
| API Inspector | W9 | Import/inventory into the workbench |
| Organizer | W2/W9 | Tags/notes on records and findings |
| Global Search | W2 | Search across records/findings |
| A/B Test | W9 | Uses the shared executor and records |
| Auto Exploit / Verifier / Attack Path / Clickbandit | W9 | Linked to findings and records |
| AutoScan / Scheduled / Webhooks / Automations | W9 | Consume the scan queue and records |
| Reports / Reporter | W9 | Select findings in the workbench |
| Recommendations / Triage | W5/W9 | Same finding IDs |
| Projects / Sessions / Backup | W8 | Large-data export/import |
| Embedded browser | W6 | Always proxied, tabs, show-in-proxy, DOM/screenshot |
| Settings / Proxy Config / Scope / RoE | W1/W2 | Global status and scope, not per-page copies |
| Dashboard | W1 | Workbench-aware landing page |
| Onboarding | W1 | Updated for the workbench, not the old page list |
| gRPC / native parser | W2 | Reuses the shared detail view; parsing stays native |
| QUIC/HTTP3 blocking | W6 | Policy visible next to the intercepted traffic, with its detectability stated |
| CSRF PoC / Param discovery | W5/W9 | Context actions on selected records/findings |
| Plugins | W9 | Versioned plugin API and context actions |
| Compliance reports | W9 | Findings mapped to frameworks from the same finding model |
| Docker | W10 | Smoke-tested deployment path |
| Metrics / Health | W8 | Queue/DB/latency metrics |
| Packaging / Updater | W10 | Clean install, signing, deps |
| Docs / README / REFERENCE | W11 | Workbench-era documentation |
| License / contribution | W11 | Decision record, DCO/CLA |

## 7. Parallel branches and PR strategy

### Branch map

| Branch | Owns | Must not touch |
|---|---|---|
| `feat/burp-style` | `TrafficRecord`, `HttpExecutor`, workbench behavior, new workbench components, backend APIs | Global visual system/navigation (owned by `feat/ui-ux`) |
| `feat/ui-ux` | Sidebar, top workspace tabs, design tokens, shared primitives, layout, accessibility | Backend behavior, scanner/fuzzer logic |
| `feat/packaging` | Electron main/preload/browser shell, electron-builder, CI/release workflows, dependency bundling | Backend feature code, frontend page logic |
| `feat/docs` | README, REFERENCE, ARCHITECTURE, CONTRIBUTING, ADRs, user guide | Runtime code |

Optional: split `feat/stealth` from `feat/burp-style` after W0 if the fingerprint work touches enough files to justify it. Until then, keep it in the core branch to avoid a third cross-cutting branch.

### Rules

1. Every branch starts from `origin/dev-web` and rebases on it at least once a week. Long-lived divergence is the main merge risk.
2. One PR = one vertical slice or one coherent refactor. Aim for ≤ ~400 changed lines; split model/API/UI into stacked PRs if needed.
3. Feature-flag incomplete UI (`VITE_WORKBENCH_V2`) and keep the old route working until parity.
4. No cross-branch commits. If a change is needed in another track, open a small PR there and rebase.
5. Every PR links its issue and includes: what changed, how it was tested, screenshots for UI, migration/rollback notes.
6. Merge order: W0 foundation → W1 shell → W2 history → W3 Repeater → W4 Intruder → W5 Scanner → W6 browser → W7 stealth. W8/W10/W11 can merge independently if they do not touch the same files.
7. Do not push directly to `dev-web`. Open PRs from the feature branches; keep `main`/`dev-web` green.
8. The UI branch lands the shell/navigation first; the core branch then builds workbench pages on those primitives. If the order flips, the core PR must not duplicate the shell.

### Second pass (2026-12-07)

The first workbench slice was extended in place with the gaps that blocked real
use: browser tabs/DOM/screenshot/show-in-Proxy, OAST in Repeater and Intruder,
durable Intruder resume, a persistent Scanner queue with progress/cancel and
finding dedupe, virtualized history, consistent UA-CH profiles with a preview
API, `curl_cffi` in the packaged backend/Docker/CI, and a Playwright demo whose
screenshots are attached to every release tag. Legacy routes and the
`/api/requests` router were removed rather than kept as shims; HAR and sitemap
exports now live under `/api/workbench`.

### Third pass (2026-12-07): shell fixes, diagrams and demo docs

The shell was corrected for the installed-app issues: the docked browser now
uses the explicit proxy for loopback targets, sends the per-boot session
token, enables capture before the first navigation, and shows the proxy
state. Browser tabs survive Workbench tool switches, and Workbench tools stay
mounted so switching tools does not reset panels. Local console flash was
removed with hidden Windows process helpers. The deterministic demo now also
has a real `npm run demo:browser` flow: a local target is browsed in the real
Electron shell, the request is found in the unified history, and the webview
URL survives the History → Browser tool switch.

Diagrams are committed under `docs/diagrams/` with sources and rendered
files. [DIAGRAMS.md](DIAGRAMS.md), [DEMO.md](DEMO.md) and
[NEXT_PHASES.md](NEXT_PHASES.md) document the diagrams, all demo modes, and
the next scan/wordlist/crawler/interceptor work.

### Current branch state

`feat/ui-ux`, `feat/packaging` and `feat/docs` were fast-forwarded to `origin/dev-web` on 2026-12-07; they had been 56 commits behind and 0 ahead. `feat/burp-style` is based on `92aa302` (`origin/dev-web`) and carries the roadmap commit.

## 8. Definition of done

For every PR:

- [ ] The changed behavior has a test (backend unit/integration, frontend component, or a documented manual check when automation is impossible).
- [ ] Backend: `pytest` for the touched area; frontend: `type-check`, `lint`, `test`; desktop: `node --check` for Electron entry points.
- [ ] Scope/RoE gate is applied to every new outbound path.
- [ ] No new tool/proxy fingerprint unless the PR is explicitly about stealth and documents it.
- [ ] Performance budget: no unbounded list/queue; paging/virtualization for large data.
- [ ] UI changes include keyboard access and an empty/loading/error state.
- [ ] Docs updated (user guide, API, architecture or ADR).
- [ ] Feature flag/default-off for incomplete behavior; rollback is a flag flip.
- [ ] PR description states what was **not** done.

For a workstream:

- [ ] Exit criterion met.
- [ ] Regression tests added.
- [ ] Telemetry/metrics where the feature can fail silently.
- [ ] User-facing docs and release notes.
- [ ] A short demo script or screenshots for review.

## 9. Sequencing

No calendar estimates; the order is dependency-driven.

| Milestone | Contents | Why now |
|---|---|---|
| M0 — now | Issues #5/#6/#7 assigned; this roadmap; UI/UX audit; packaging audit; CONTRIBUTING; branch sync | Unblock the contributor and make the tracks explicit |
| M1 — foundation | W0 + W1 + W2 | Everything else needs one record, one executor and one shell |
| M2 — manual testing | W3 + W4 | Repeater and Intruder are the highest-frequency workflows |
| M3 — scanning + browser | W5 + W6 | Scanner uses the executor; browser generates the traffic |
| M4 — stealth + data | W7 + W8 | Apply fingerprint work to real tools; make long sessions reliable |
| M5 — release | W9 + W10 + W11 | Automation, packaging and docs for a release candidate |

## 10. Stealth acceptance tests

Run these on a local canary and on public fingerprint pages; record the result in the PR.

| Check | Method | Pass condition |
|---|---|---|
| TLS fingerprint | JA3/JA4 comparison against real Chrome/Firefox | No `python`, `httpx`, `mitmproxy` signature in the selected profile |
| HTTP/2 settings | SETTINGS frame, window size, priority, pseudo-header order | Matches the chosen browser profile within tolerance |
| Header order/casing | Local echo server + raw capture | Matches the profile; no accidental `Via`/`X-Forwarded-For`/`Proxy-Connection` |
| UA-CH | `Sec-CH-UA*` and `Navigator`-equivalent values | Consistent with the UA; no contradictions |
| Timing | Inter-arrival distribution over 100 requests | Jitter/backoff within the profile; no fixed 0 ms burst |
| Error pages | Trigger DNS/TLS/connect errors through the proxy | No tool name, version or default mitmproxy page |
| CA behavior | Target-side certificate inspection | Documented; private CA is still detectable |
| DNS/QUIC | Target-side resolver/QUIC logs | Behavior matches the selected policy; blocking is explicit |
| Payload signatures | WAF/IDS canary with scanner/fuzzer profiles | No default tool payload strings unless the check intentionally sends them |
| Residual risk | Written note in the PR | Honest statement of what remains detectable |

## 11. License strategy

Current state:

- `LICENSE` is MIT and names only `Terminalkid09`.
- `desktop/package.json` says MIT; `README.md` and `docs/REFERENCE.md` show the MIT badge.
- Aegis (`Terminalkid09/aegis-ecosystem`) is AGPL-3.0.
- Scapy 2.8.0 is GPL-2.0-only. `backend/requirements.txt` depends on it.
- `traynertunder2047` has commits in the repository; there is no CLA or CONTRIBUTING yet.

The conflict:

- AGPL-3.0 and GPL-2.0-only are incompatible in a combined work. Nyx cannot be distributed as AGPL-3.0 while it includes Scapy without replacing Scapy or obtaining a different license for it.
- GPL-2.0-only is compatible with Scapy and gives copyleft, but it has no AGPL-style network-use clause.
- MIT is compatible with everything and is the simplest option, but it does not prevent closed-source forks; the combined binary still carries Scapy's GPL obligations.

Options:

1. **Keep MIT (recommended for now).** No license change while the contributor relationship and CLA are undefined. Add `CONTRIBUTING.md` and a DCO; revisit after W0.
2. **GPL-2.0-only.** The closest compatible copyleft to Aegis. Requires written consent from every copyright holder and a CLA/DCO for future contributions; update `LICENSE`, `desktop/package.json`, README/REFERENCE badges, `THIRD_PARTY_NOTICES`.
3. **AGPL-3.0.** Only after replacing Scapy with a permissive capture/parsing stack (or a legally reviewed separate-process boundary). This is a project, not a license-file edit. Do not promise it in the roadmap until the replacement is scoped.

Recommendation: keep MIT for this planning cycle. Add `CONTRIBUTING.md` and a DCO now; record the license decision in an ADR before changing `LICENSE`; if copyleft is chosen, use GPL-2.0-only and document Scapy; if AGPL is non-negotiable, schedule the Scapy replacement as a separate workstream.

No `LICENSE` change is part of this roadmap PR.

## 12. Open decisions

1. Browser embedding: separate window first, then docked `WebContentsView`; decide after W1.
2. TLS impersonation dependency: `curl_cffi` vs `tls-client` vs staying on httpx with a documented gap. Needs license/dependency review.
3. History storage: keep SQLite default + PostgreSQL, or move large history to a separate store. Start with indexes/pagination.
4. Plugin API surface and sandboxing.
5. License: MIT vs GPL-2.0-only vs AGPL-after-Scapy-replacement.
6. Whether the top bar keeps a small set of pinned global actions or becomes workspace-tabs only.
7. Scanner unification: wrap existing engines first, then refactor the check interface.
8. IPv6 transparent MITM: current docs say IPv4-only for the transparent path; decide whether it belongs to W6 or a separate MITM workstream.

## 13. Explicitly out of scope

- Cloning Burp's UI, branding, terminology or paid-edition feature set.
- Adding scanner checks for the sake of a bigger number.
- Removing MITM, network capture, OAST or compliance to simplify the workbench.
- A license change without the contributor's written consent and an ADR.
- A big-bang rewrite of all 50 routes before the foundation and shell are stable.
- New cloud dependencies or telemetry.
