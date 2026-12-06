# Changelog

All notable, user-visible changes to Nyx. Format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Fixed

- The collaborator no longer exits when its HTTP, DNS or API port is taken. Each
  listener falls back to the next free port (DNS: 53 → 5353 → 15353), reports
  the port it actually owns, and a failure in one listener keeps the other
  running instead of killing the helper. The desktop shell now also picks free
  collaborator ports before launch.
- Collaborator callbacks now carry the per-boot `X-Nyx-Token` when the webhook is
  loopback. In the packaged app the backend requires that token, so every OOB
  interaction used to be rejected with 403 and never reached the database.
- The OOB/auto-exploit API URL now follows the port the backend actually binds
  (`python main.py` with 8000 busy, or the desktop's chosen port) instead of
  staying on the 8000 default.
- Packaged desktop backend now ships **every** active scanner check. The
  PyInstaller bundle previously included only 4 of ~150 active checks because
  checks are discovered at runtime with `pkgutil`, so packaged active scans and
  auth scans returned no findings. `desktop/nyx-backend.spec` now lists every
  module in `modules.scanner.active.checks` / `modules.scanner.passive.checks`.
- Packaged crawler no longer fails when Playwright's Chromium is not present.
  It tries Playwright's bundled Chromium, then a system Edge/Chrome
  (`channel="msedge"`/`channel="chrome"`), then falls back to plain-HTTP BFS
  instead of marking the job failed. `PLAYWRIGHT_BROWSERS_PATH` can point at a
  bundled browser directory.

### Changed

- CI now runs on **every branch** (`push.branches=['**']`) and on pull
  requests to any target branch, so a PR can't skip the full backend/frontend/
  desktop gates just because the base is `dev-web`, `dev-network`, a feature
  branch, or a release branch.

### Security

- Frontend production dependencies are patched to **0 known vulnerabilities**:
  `axios`, `follow-redirects`, `react-router`, `react-router-dom`. React Router
  upgraded to v7 (no API break in tests/build).
- Desktop production `js-yaml` patched; `electron-updater` tree has **0 known
  vulnerabilities** on `npm audit --omit=dev`.
- **Tornado upgraded to `6.6.1`**, patching CVE-2026-116577, CVE-2026-115927,
  CVE-2026-116578, CVE-2026-126347. `backend/scripts/install_deps.py` installs
  it with `--no-deps` and reconciles `mitmproxy 12.3.1`'s stale
  `tornado<=6.5.10` installed-metadata upper bound (code is not modified); CI
  and release use it; `pip check` and `pip-audit` are green.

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
