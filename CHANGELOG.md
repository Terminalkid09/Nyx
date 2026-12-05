# Changelog

All notable, user-visible changes to Nyx. Format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- **Site Map** (`/sitemap`): every host and path captured in the current
  session, aggregated with methods, status codes and hit counts, with a text
  filter and copy-to-clipboard — the target tree Burp users expect.
- Embedded browser: find-in-page (`Ctrl+F`), zoom (`Ctrl +/-/0`), page
  favicon, explicit HTTPS/HTTP indicator and a dedicated DevTools button.
- Passive scanner counters (`GET /api/findings/passive/stats`): responses
  analysed, duplicate responses skipped, checks run/failed, findings emitted,
  shown live in the Passive Findings header.
- Passive Findings now shows a loading state and a retryable error banner
  instead of an empty list when the backend is slow or unreachable.
- MITM status now reports the proxy engine lifecycle (`starting`, `running`,
  `stopping`, `error`), the measured startup time and the last startup error.
- `GET /api/version` returns the release version (`name`, `version`) for
  CI/E2E version checks; previously only `/health`, `/healthz`, `/metrics`.
- **Scan stealth profiles** (`off`, `balanced`, `paranoid`): per-host pacing
  with jitter, browser-like headers when the caller did not set them, and
  adaptive backoff on 403/429/503. Active scans, fuzzing, content discovery,
  automation and the CLI use it; Repeater and the proxy never alter the
  operator's request. `GET/PUT /api/stealth` and a Settings panel expose the
  profile and live counters.
- `docs/MITM_BEYOND_LAN.md`: technical analysis of the 4 ways to extend MITM
  beyond LAN (remote sensor, WireGuard/Nyx-as-server, upstream router, cloud
  relay), prerequisites, no-extra-device/free clarity, and scope/RoE.

### Changed

- **Python 3.15 is now the primary runtime** (3.12–3.15 supported). mitmproxy
  was upgraded to 12.3.1, which supports 3.15 and uses the standard-library
  Zstandard module on 3.14+, removing the Microsoft C++ Build Tools
  requirement from clean installs. WeasyPrint moved to 70.0.
- CI runs the full backend suite on 3.15, verifies installs on 3.12 and 3.14,
  and keeps the fresh Windows install job on 3.15. The Docker image is 3.15.
- Passive scanning skips byte-identical repeated responses and bounds its
  dedup caches, so long engagements no longer grow memory without limit.
- The embedded browser was rebuilt: less animation work per navigation,
  clearer per-error guidance, and a working abort/error split so cancelled
  navigations never cover a loaded page.
- Route-level error screens now show a readable message, a collapsible stack
  and a reload action instead of a bare exception string.
- Crawler jobs follow the proxy port the engine actually bound instead of a
  hardcoded 8080, so a crawl no longer hangs when the proxy moved.
- Every response now carries `X-Frame-Options`, `X-Content-Type-Options` and a
  `frame-ancestors` CSP header. The document's meta CSP keeps only directives
  browsers honor there, removing a console error.

### Fixed

- A clean source install on Windows failed with `ResolutionImpossible`
  (pydivert bound wider than mitmproxy's) and on 3.13+ tried to compile
  `zstandard` from source.
- The embedded browser reported `ERR_ABORTED` navigation cancellations as
  page failures and could leave the error overlay above a working page.
- PDF report export on Windows without GTK/Pango escaped as an opaque 500;
  it now returns a 400 that names the missing native libraries.
- Pages crashed when `localStorage` was unavailable (sandboxed renderer, test
  runner); tutorial/onboarding flags now degrade to "not set" instead.
- Settings no longer silently swallows load failures; it shows a readable
  error instead of a `catch(() => {})`.
- Python 3.15 compatibility: `asyncio.iscoroutinefunction` →
  `inspect.iscoroutinefunction`, and no reliance on `sqlite3`'s removed default
  datetime adapter.
- Test isolation: CLI tests no longer run real Alembic migrations on the shared
  hermetic test DB; `pytest-asyncio` fixture loop scope is explicit.
- The Windows release build failed in PyInstaller Analysis on Python 3.15
  (`distutils`/`wheel` alias conflicts) and, once built, the packaged backend
  stopped at startup because `unittest` was excluded (`pyparsing` imports it).
  The spec now keeps those modules, and the packaged backend starts and serves
  the API.

### Removed

- `backend/constraints-py310.txt`, the era-pinned 3.10 constraint file. It is
  incompatible with mitmproxy 12 and no longer referenced by the docs or CI.
