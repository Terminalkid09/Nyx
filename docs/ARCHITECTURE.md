# Nyx architecture

## Overview

Nyx is a local-first web security testing platform.

- **Desktop**: Electron shell (`desktop/main.js`, `preload.js`, `browser-*.js`) spawns the packaged backend, picks ports, creates `NYX_HOME`, persists a per-boot session token, and loads packaged frontend assets.
- **Backend**: FastAPI (`backend/main.py`) + mitmproxy (`core.proxy.engine.ProxyEngine`) + SQLAlchemy async persistence (`core.storage`) + async event bus (`core.events.bus.EventBus`).
- **Frontend**: React/Vite (`frontend/src`) calls the API through `frontend/src/api`, receives WebSocket updates, renders proxy/scanner/MITM/tools pages.
- **OAST**: Go collaborator (`collaborator/`) for blind SSRF/XXE/DNS/HTTP interactions.
- **Packaged backend**: PyInstaller (`desktop/nyx-backend.spec`) embeds backend, mitmproxy native transports, scanner checks, wordlists, templates, frontend dist is supplied by Electron as extra resource.

## Request flow

1. Browser/client uses Nyx proxy (`PROXY_HOST:PROXY_PORT`, default `0.0.0.0:8080`; **set `PROXY_HOST=127.0.0.1` to bind loopback**; README historically said 127.0.0.1 but code defaults to `0.0.0.0`).
2. `core.proxy.engine` forwards traffic, emits events, stores requests/responses in `nyx.db`, applies match-replace/interceptor/session-handling/stealth, and captures WebSockets.
3. Passive scanner analyzes captured traffic without sending probes (`modules.scanner.passive`).
4. Active scanner sends probes through scope/RoE/stealth gates (`modules.scanner.active.scanner.run_checks`), registers checks via `pkgutil.iter_modules`, runs concurrently with semaphore, applies per-check timeout, dedupes, maps CVSS, persists findings.
5. Events flow over EventBus to persistence, WebSocket manager, recommender, live audit, automation, auto-report.
6. API persists sessions/projects/findings/requests; scanner results stored as findings; `GET /api/findings`, `GET /api/scanner`, `GET /api/findings/passive/stats`.

## Scope and authorization

Two hard gates before traffic generation:

- **Engagement scope**: session scope rules; unsafe probes fail closed on missing/invalid session (`core.authorization.authorize(require_session=True)`, `core.scope`).
- **Rules of Engagement (RoE)**: allowed targets, time window, max RPS, no-destructive flags (`core.roe`, `api.routes.roe`). RoE pacing applies per probe.
- **Stealth**: per-host pacing + jitter, browser headers, backoff (`core.stealth`); Repeater/proxy do not rewrite operator requests.

## API security

`core.api_auth`:

- loopback trust with strict Host/Origin validation;
- `X-API-Key` for non-loopback;
- `API_REQUIRE_SESSION_TOKEN=1` + per-boot `X-Nyx-Token` from `NYX_HOME/session.token`;
- WebSocket upgrade auth;
- rate limits.

Desktop packaged mode sets `API_REQUIRE_SESSION_TOKEN=1`.

## Scanner internals

- **Active**: `modules.scanner.active.registry` discovers `BaseCheck` subclasses in `modules.scanner.active.checks`; `scanner.run_checks` filters by checks/depth/fingerprint, enforces scope/RoE/stealth, `SCAN_MAX_CONCURRENCY`, `SCAN_CHECK_TIMEOUT_SECONDS`, payload budget, registration-order results, `remember_finding`, CVSS, `persist_results`.
- **Passive**: `modules.scanner.passive.scanner` registers all passive checks, analyzes responses, deduplicates, counts `checks`, `responses_analysed`, `duplicates_skipped`, `checks_failed`, persists findings.
- **Custom**: regex/string checks (`api.routes.custom_scanner`).
- **Pipeline**: crawl → content discovery → param extraction → fuzz → active scan (`modules.pipeline.orchestrator`).
- **Crawler**: Playwright Chromium → system Edge/Chrome → BFS fallback; scope/RoE on every page; forms/sitemap/robots/login macros; `PLAYWRIGHT_BROWSERS_PATH`.
- **Content discovery**: concurrent wordlist probing, soft-404 filtering, recursion, sensitive files.
- **Fuzzer**: Sniper/Battering Ram/Cluster Bomb, wordlists, extractors, matchers, stealth.
- **MITM**: regular/transparent proxies; ARP/DHCP/NDP/DNS spoofing; WiFi AP; CA portal; QUIC blocking; WinDivert on Windows; network capture; PCAP export; gRPC native module optional.

## Persistence

SQLite `nyx.db` default; PostgreSQL via `DATABASE_URL=postgresql+asyncpg://...`. Alembic migrations. `NYX_HOME` for packaged app. WAL + `busy_timeout=5000`. Optional SQLCipher `NYX_SQLCIPHER_KEY`. Full generated inventory in [MODULES.md](MODULES.md).
