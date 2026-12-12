# Nyx architecture

## Overview

Nyx is a local-first web security testing platform.

- **Desktop**: Electron shell (`desktop/main.js`, `preload.js`, `browser-*.js`) spawns the packaged backend, picks ports, creates `NYX_HOME`, persists a per-boot session token, and loads packaged frontend assets.
- **Backend**: FastAPI (`backend/main.py`) + mitmproxy (`core.proxy.engine.ProxyEngine`) + SQLAlchemy async persistence (`core.storage`) + async event bus (`core.events.bus.EventBus`).
- **Frontend**: React/Vite (`frontend/src`) calls the API through `frontend/src/api`, receives WebSocket updates, renders proxy/scanner/MITM/tools pages.
- **OAST**: Go collaborator (`collaborator/`) for blind SSRF/XXE/DNS/HTTP interactions.
- **Packaged backend**: PyInstaller (`desktop/nyx-backend.spec`) embeds backend, mitmproxy native transports, scanner checks, wordlists, templates, frontend dist is supplied by Electron as extra resource.

## Request flow

1. Browser/client uses Nyx proxy (`PROXY_HOST:PROXY_PORT`, default `127.0.0.1:8080`; set `PROXY_HOST=0.0.0.0` only for deliberate LAN capture).
2. `core.proxy.engine` forwards traffic, emits events, stores requests/responses in `nyx.db`, applies match-replace/interceptor/session-handling/stealth, and captures WebSockets.
3. Passive scanner analyzes captured traffic without sending probes (`modules.scanner.passive`).
4. Manual tools use the shared HTTP executor (`core.http.executor.HttpExecutor`): `httpx` by default, optional `curl_cffi` for browser TLS impersonation. It normalizes redirects, cookies, timing, TLS metadata, raw HTTP and error kinds. Workbench, Repeater and record replay call it; every result is saved through `core.workbench.records.save_execution` with `source` and `parent_id`. Release builds install `curl_cffi` through `backend/requirements-stealth.txt`; `install_deps.py` includes it unless `--without-stealth` is passed, and the PyInstaller spec collects its lazy `_wrapper` module explicitly.
5. Active scans are serialized by a persistent queue (`modules.scanner.queue.ScanQueue`): jobs survive a restart as `pending`, expose progress per check, support cancellation and store at most 200 results per job. `POST /api/active-scanner/queue` enqueues; the synchronous `/run` route remains for integrations.
6. Active scanner sends probes through scope/RoE/stealth gates (`modules.scanner.active.scanner.run_checks`), registers checks via `pkgutil.iter_modules`, runs concurrently with semaphore, applies per-check timeout, dedupes, maps CVSS, persists findings. Findings carry a persisted `dedupe_key` (module, CWE/title, parameter, URL) so the same issue is not inserted twice across scans.
7. Events flow over EventBus to persistence, WebSocket manager, recommender, live audit, automation, auto-report.
8. API persists sessions/projects/findings/requests; scanner results stored as findings; `GET /api/findings`, `GET /api/scanner`, `GET /api/findings/passive/stats`. The workbench API is `/api/workbench` (history, record detail, execute, replay, HAR and sitemap). The legacy `/api/requests` router was removed; no compatibility shim remains.

## Scope and authorization

Two hard gates before traffic generation:

- **Engagement scope**: session scope rules; unsafe probes fail closed on missing/invalid session (`core.authorization.authorize(require_session=True)`, `core.scope`).
- **Rules of Engagement (RoE)**: allowed targets, time window, max RPS, no-destructive flags (`core.roe`, `api.routes.roe`). RoE pacing applies per probe.
- **Stealth**: per-host pacing + jitter, browser headers, backoff (`core.stealth`); Repeater and workbench requests opt in explicitly, Intruder defaults to stealth headers/pacing but exposes a per-attack toggle, and proxy capture never rewrites operator traffic. Browser profiles keep `User-Agent` and `Sec-CH-UA*` client hints consistent; Firefox profiles intentionally send no hints. `POST /api/stealth/preview` shows exactly what the profile would add, and the Settings panel renders it. `curl_cffi` impersonation is installed by default in release builds (`backend/requirements-stealth.txt`).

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

SQLite `nyx.db` default; PostgreSQL via `DATABASE_URL=postgresql+asyncpg://...`. Alembic migrations. `NYX_HOME` for packaged app. WAL + `busy_timeout=5000`. Optional SQLCipher `NYX_SQLCIPHER_KEY`. `Request` is the shared traffic record for proxy and manual tools: `source`, optional soft `parent_id`, raw request/response, timing, redirect chain, `set_cookie`, TLS ALPN/SNI and per-job Intruder options. `Finding.dedupe_key` is indexed with the session for cross-scan deduplication. The history table is virtualized (`@tanstack/react-virtual`) and pages 100/250/500 rows at a time, so 100k+ row sessions do not create 100k DOM nodes. Full generated inventory in [MODULES.md](MODULES.md).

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

- `desktop/nyx-backend.spec` collects `curl_cffi` submodules and native libraries; the Docker image installs `requirements-stealth.txt`; CI verifies `import curl_cffi` before PyInstaller.
- `desktop/demo/run-demo.mjs` builds and serves the frontend, then `workbench-demo.mjs` mocks the API at the network layer and captures `workbench-history.png`, `workbench-repeater.png` and `settings-stealth-preview.png`. The release workflow runs it on every `v*` tag and attaches the screenshots to the GitHub release.
- `desktop/demo/browser-smoke.mjs` (npm run demo:browser) launches the real Electron shell in token mode, browses a local target, asserts the record is `source=browser`, records `browser-demo.webm`, and checks that the webview survives a Workbench tool switch. It is documented in [DEMO.md](DEMO.md).
- `desktop/demo/electron-smoke.mjs` (npm run demo:electron) launches the source Electron shell and captures a shell screenshot without a backend.
- Diagram sources and rendered PNG/SVG are embedded in [DIAGRAMS.md](DIAGRAMS.md); the delivered acceptance record is in [NEXT_PHASES.md](NEXT_PHASES.md).
