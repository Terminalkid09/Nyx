# Nyx architecture

## Overview

Nyx is a local-first web security testing platform.

- **Desktop**: Electron shell (`desktop/main.js`, `preload.js`, `browser-*.js`) spawns the packaged backend, picks ports, creates `NYX_HOME`, persists a per-boot session token, and loads packaged frontend assets.
- **Backend**: FastAPI (`backend/main.py`) + mitmproxy (`core.proxy.engine.ProxyEngine`) + SQLAlchemy async persistence (`core.storage`) + async event bus (`core.events.bus.EventBus`).
- **Frontend**: React/Vite (`frontend/src`) calls the API through `frontend/src/api`, receives WebSocket updates, renders proxy/scanner/MITM/tools pages.
- **OAST**: embedded Python collaborator (`backend/modules/collaborator/embedded.py`) for blind SSRF/XXE/DNS/HTTP interactions. It runs inside the backend process, so there is no third process to spawn, supervise or kill. The Go implementation in `collaborator/` is kept as a reference standalone server for remote deployments, not as a packaged runtime dependency.
- **Packaged backend**: PyInstaller (`desktop/nyx-backend.spec`) embeds backend, mitmproxy native transports, scanner checks, wordlists, templates, frontend dist is supplied by Electron as extra resource.

## Process model

A packaged Nyx run has two long-lived processes:

1. **Electron shell** (`Nyx.exe`): window, docked browser, terminal hand-off and
   lifecycle. Hardware acceleration is disabled because the UI is tables/forms
   and software compositing removes the GPU process from the idle footprint.
2. **Python backend** (`nyx-backend.exe`): FastAPI, proxy engine, database,
   scanner, crawler, fuzzer, collaborator listeners, scheduler and report
   generation.

The collaborator DNS/HTTP listeners are asyncio servers inside process 2. They
are started by the backend lifespan and stopped with it; binding DNS on port 53
may fail without privileges, in which case `/api/collaborator/health` reports a
degraded listener instead of crashing the app. No `nyx-collaborator` process is
spawned by the desktop shell.

Terminal hand-off is deliberately narrow: the renderer asks the backend for a
script, the backend validates the URL/parameter and HMAC-signs the script with
a per-boot secret shared only with the Electron main process, and main verifies
the signature before writing the file and opening the operator's terminal. The
renderer never supplies executable content and cannot forge the signature.

## Request flow

1. Browser/client uses Nyx proxy (`PROXY_HOST:PROXY_PORT`, default `127.0.0.1:8080`; set `PROXY_HOST=0.0.0.0` only for deliberate LAN capture).
2. `core.proxy.engine` forwards traffic, emits events, stores requests/responses in `nyx.db`, applies match-replace/interceptor/session-handling/stealth, and captures WebSockets.
3. Passive scanner analyzes captured traffic without sending probes (`modules.scanner.passive`).
4. Manual tools use the shared HTTP executor (`core.http.executor.HttpExecutor`): `httpx` by default, optional `curl_cffi` for browser TLS impersonation. It normalizes redirects, cookies, timing, TLS metadata, raw HTTP and error kinds. Workbench, Repeater and record replay call it; every result is saved through `core.workbench.records.save_execution` with `source` and `parent_id`. Release builds install `curl_cffi` through `backend/requirements-stealth.txt`; `install_deps.py` includes it unless `--without-stealth` is passed, and the PyInstaller spec collects its lazy `_wrapper` module explicitly.
5. Active scans are serialized by a persistent queue (`modules.scanner.queue.ScanQueue`): jobs survive a restart as `pending`, expose progress per check, support cancellation and store at most 200 results per job. `POST /api/active-scanner/queue` enqueues; the synchronous `/run` route remains for integrations.
6. Active scanner sends probes through scope/RoE/stealth gates (`modules.scanner.active.scanner.run_checks`), registers checks via `pkgutil.iter_modules`, runs concurrently with semaphore, applies per-check timeout, dedupes, maps CVSS, persists findings. Findings carry a persisted `dedupe_key` (module, CWE/title, parameter, URL) so the same issue is not inserted twice across scans.
7. Events flow over EventBus to persistence, WebSocket manager, recommender, live audit, automation, auto-report.
8. API persists sessions/projects/findings/requests; scanner results stored as findings; `GET /api/findings`, `GET /api/scanner`, `GET /api/findings/passive/stats`. The workbench API is `/api/workbench` (history, record detail, execute, replay, HAR and sitemap). The legacy `/api/requests` router was removed; no compatibility shim remains.

## Attack Path graph

`GET /api/attack-path/{session_id}` reads stored findings and returns a bounded graph (up to 500 nodes, 100 edges per host). The builder has two conservative rules: findings sharing a `request_id` are one exchange, and on one host a lower-severity exposure points at the most severe finding. It never invents a step and does not execute anything.

The UI groups nodes into five severity lanes, left to right: info, low, medium, high, critical. The lane is a severity axis, not an attack sequence; an arrow can point left. Purple edges mean same exchange, amber edges mean exposure precedes a severe finding. **Connected only** is the default view; **Show all** includes isolated findings. Selecting a node dims unrelated nodes and lists the reasons for its incoming/outgoing edges. The graph is capped to 100 rendered nodes, independent of the API cap.

## Scope and authorization

Two hard gates before traffic generation:

- **Engagement scope**: session scope rules; unsafe probes fail closed on missing/invalid session (`core.authorization.authorize(require_session=True)`, `core.scope`).
- **Rules of Engagement (RoE)**: allowed targets, time window, max RPS, no-destructive flags (`core.roe`, `api.routes.roe`). RoE pacing applies per probe.
- **Stealth**: per-host pacing + jitter, browser headers, backoff (`core.stealth`); Repeater and workbench requests opt in explicitly, Intruder defaults to stealth headers/pacing but exposes a per-attack toggle, and proxy capture never rewrites operator traffic. Browser profiles keep `User-Agent` and `Sec-CH-UA*` client hints consistent; Firefox profiles intentionally send no hints. `POST /api/stealth/preview` shows exactly what the profile would add, and the Settings panel renders it. `curl_cffi` impersonation is installed by default in release builds (`backend/requirements-stealth.txt`).
- **Remote interception (G0+G1+G2+G3+G4): `core.remote_interception.contract.RemoteInterceptionProvider` exposes only gated `start`/`stop`/`status` lifecycle methods; `start` calls `core.authorization.authorize_network_start` before the provider hook and receives a frozen `NetworkAuthorizationGrant`. The gate requires a valid engagement session, an explicit enabled `NetworkScopeRule` CIDR include, and an active signed `NetworkRoEProfile` with window, exclusions, port/protocol restrictions and peer/session limits; `/0` networks are rejected. `stop`/rollback stay available without an active RoE. Rollback state uses `remote_interception_sessions` and `remote_rollback_journal` (Alembic revision `d2f4a6b8c0e1`). `core.remote_interception.wireguard.WireGuardInterceptionProvider` (G1, Linux only) manages per-session keys in the owner-only `nyx.secret` store, creates a WireGuard interface with fixed-argv `wg`/`ip`/`iptables` commands, applies scope-limited forwarding, TCP 80/443 DNAT to the loopback transparent proxy and an always-on `DROP` kill switch, journals every resource, reverts in reverse order on stop/failure and recovers interrupted sessions at startup (`core.remote_interception.recovery`). `core.remote_interception.registry` + `core.proxy.addons.remote_scope` deny remote-peer proxy flows outside registered scopes. The G2 OpenWrt adapter (`core.remote_interception.openwrt.OpenWrtInterceptionProvider`) manages router profiles in owner-only `nyx.secret` records (`core.remote_interception.router_credentials`), connects over `asyncssh` with a pinned host key, runs only fixed allowlisted commands without a shell, detects `ubus`/`nft`/`tc` capabilities, applies scoped nftables redirect with an always-on kill switch and/or tc ingress SPAN filters from the frozen grant, and journals `router_nft_table`/`router_tc_qdisc` steps; stop and failed starts revert them automatically, while startup recovery leaves router steps for explicit `confirm_remote_rollback`. G3 adds `/api/remote-interception/*` (`backend/api/routes/remote_interception.py`) for providers/status/start/stop/rollback confirmation/peer config, network scope and signed RoE CRUD and router profile metadata/capabilities; router secrets are never returned, WireGuard peer config is `Cache-Control: no-store`, provider errors are sanitized and mapped fail-closed. The React page `frontend/src/components/RemoteInterception/` is registered at `/remote-interception` and the real Electron E2E starts and stops an OpenWrt redirect session through the real API against the AsyncSSH emulator. G4 documents the operator runbook and physical-lab validation checklist in [`REMOTE_INTERCEPTION_RUNBOOK.md`](REMOTE_INTERCEPTION_RUNBOOK.md). G2 is verified against a real AsyncSSH emulator on loopback. No HTTP route or UI exists yet; those are G3–G4. See [`MITM_BEYOND_LAN.md`](MITM_BEYOND_LAN.md) and [`docs/adr/`](adr/).

## API security

`core.api_auth`:

- loopback trust with strict Host/Origin validation;
- `X-API-Key` for non-loopback;
- `API_REQUIRE_SESSION_TOKEN=1` + per-boot `X-Nyx-Token` from `NYX_HOME/session.token`;
- WebSocket upgrade auth;
- rate limits.

Desktop packaged mode sets `API_REQUIRE_SESSION_TOKEN=1`.

## Scanner internals

- **Active**: `modules.scanner.active.registry` discovers `BaseCheck` subclasses in `modules.scanner.active.checks`; `scanner.run_checks` filters by checks/depth/fingerprint, enforces scope/RoE/stealth, `SCAN_MAX_CONCURRENCY`, `SCAN_CHECK_TIMEOUT_SECONDS`, payload budget, registration-order results, `remember_finding`, CVSS, `persist_results`. Checks that mutate non-query inputs declare `supported_locations` (form, JSON, XML, multipart, cookie, header); the scanner passes the selected input to them instead of the query-only list. `active_path_traversal` uses a baseline and a benign control and reports only when a decoded traversal sequence reaches a file-operation response.
- **Source-assisted**: `POST /api/source-scan` (`modules.scanner.source_scan`, `api.routes.source_scan`) analyzes source text supplied in the request, never a backend path. It supports weak hash, weak crypto, weak randomness and trust-boundary rules with property resolution (`hashAlg1`, `cryptoAlg1`), 1 MB/file, 50 files and 5 MB total caps. The endpoint returns findings, not stored traffic; the OWASP adapter uses it for hash/crypto cases whose output is written to a non-served file.
- **Passive**: `modules.scanner.passive.scanner` registers all passive checks, analyzes responses, deduplicates, counts `checks`, `responses_analysed`, `duplicates_skipped`, `checks_failed`, persists findings.
- **Custom**: regex/string checks (`api.routes.custom_scanner`).
- **Pipeline**: crawl → content discovery → param extraction → fuzz → active scan (`modules.pipeline.orchestrator`).
- **Crawler**: Playwright Chromium → system Edge/Chrome → BFS fallback; scope/RoE on every page; forms/sitemap/robots/login macros; `PLAYWRIGHT_BROWSERS_PATH`.
- **Content discovery**: concurrent wordlist probing, soft-404 filtering, recursion, sensitive files.
- **Fuzzer**: Sniper/Battering Ram/Cluster Bomb, wordlists, extractors, matchers, stealth, durable resume after a restart (completed payloads are skipped).
- **MITM**: regular/transparent proxies; ARP/DHCP/NDP/DNS spoofing; WiFi AP; CA portal; QUIC blocking; WinDivert on Windows; network capture; PCAP export; gRPC native module optional.

## Persistence

SQLite `nyx.db` default; PostgreSQL via `DATABASE_URL=postgresql+asyncpg://...`. Alembic migrations. `NYX_HOME` for packaged app. WAL + `busy_timeout=5000`. Optional SQLCipher `NYX_SQLCIPHER_KEY`. Remote interception contract tables (`network_scope_rules`, `network_roe_profiles`, `remote_interception_sessions`, `remote_rollback_journal`) are created by Alembic revision `d2f4a6b8c0e1`. `Request` is the shared traffic record for proxy and manual tools: `source`, optional soft `parent_id`, raw request/response, timing, redirect chain, `set_cookie`, TLS ALPN/SNI and per-job Intruder options. `Finding.dedupe_key` is indexed with the session for cross-scan deduplication. The history table is virtualized (`@tanstack/react-virtual`) and pages 100/250/500 rows at a time, so 100k+ row sessions do not create 100k DOM nodes. Full generated inventory in [MODULES.md](MODULES.md).

## Docked browser, capture state and shell persistence

- The docked `<webview>` uses the explicit proxy even for `127.0.0.1` and
  localhost targets. Chromium's default loopback bypass would hide those
  requests; the shell sets `proxyBypassRules: '<-loopback>'`.
- The shell calls the capture endpoint with the `X-Nyx-Token` header before
  the first navigation, and the renderer shows a `PROXIED` / `DIRECT` badge.
- Browser tabs survive Workbench tool switches: open tabs and their URL
  loading state are persisted (session storage in the renderer).
- Workbench tools (History, Repeater, Intruder, Scanner, Browser) stay mounted
  after the first open. Switching tools does not unmount the other panels, so
  selected rows, editor text and split sizes survive the switch.
- Local console windows are not flashed. Backend and helper subprocesses use
  hidden process helpers on Windows; the Electron shell also launches child
  processes with `windowsHide: true`.
- Browser provenance: the shell installs `X-Nyx-Browser-Token` on webRequests
  that actually traverse the proxy (never on paused/direct traffic). The
  logger compares it in constant time with the per-boot secret, tags the record
  `source=browser`, and strips the header before storage or forwarding. A page
  cannot spoof the facet because it does not know the secret.
- Pause capture stops the manual proxy logger; transparent MITM flows keep
  running because they are target-device traffic, not the docked browser.

## Packaging and demos

- `desktop/nyx-backend.spec` collects `curl_cffi` submodules and native libraries; the Docker image installs `requirements-stealth.txt`; CI verifies `import curl_cffi` before PyInstaller. The packaged resources contain the backend and frontend only: the embedded collaborator replaced the Go binary, so installers no longer ship an unused executable.
- `desktop/demo/run-demo.mjs` builds and serves the frontend, then `workbench-demo.mjs` mocks the API at the network layer and captures `workbench-history.png`, `workbench-repeater.png` and `settings-stealth-preview.png`. The release workflow runs it on every `v*` tag and attaches the screenshots to the GitHub release.
- `desktop/demo/browser-smoke.mjs` (npm run demo:browser) launches the real Electron shell in token mode, browses a local target, asserts the record is `source=browser`, records `browser-demo.webm`, and checks that the webview survives a Workbench tool switch. It is documented in [DEMO.md](DEMO.md).
- `desktop/demo/electron-smoke.mjs` (npm run demo:electron) launches the source Electron shell and captures a shell screenshot without a backend.
- Diagram sources and rendered PNG/SVG are embedded in [DIAGRAMS.md](DIAGRAMS.md); the delivered acceptance record is in [NEXT_PHASES.md](NEXT_PHASES.md).
