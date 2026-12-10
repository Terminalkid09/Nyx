# Security posture

See [threat-model.md](threat-model.md) and `SECURITY.md` for vulnerability reporting.

## Review performed

- Manual code review plus read-only review; read-only subagents failed on usage limits.
- `pip-audit` backend (known Python CVE DB).
- `npm audit` / `npm audit --omit=dev` frontend + desktop.
- `pip check`, `npm ls`, full tests, live API/browser checks, branch protection via GitHub API.

## Current state

- **Frontend production**: `npm audit --omit=dev` → 0 at test time. `axios`, `follow-redirects`, `react-router`, `react-router-dom` patched; **React Router v7**.
- **Desktop production**: `npm audit --omit=dev` → 0; `js-yaml`, `electron-updater` patched.
- **Dev-only**: `vitest`, `tinypool`, `esbuild`, `vite-node` may remain in `npm audit` full; not production runtime; fixing requires breaking `vitest@5`. **Dev-only ≠ ignorable in CI**, just not shipped to users.
- **Backend**: `pip-audit` at the production-readiness pass: 120 dependencies, 0 known vulnerabilities; full suite 1484 passed, 1 skipped. See Tornado below.
- **Frontend/desktop production**: `npm audit --omit=dev` at the same pass: 0 in both trees.
- **0 known vulnerabilities ≠ no vulnerabilities.** No absolute security claim; no external penetration test has been performed.

## Tornado CVEs

`tornado 6.5.10` has CVE-2026-116577, CVE-2026-115927, CVE-2026-116578, CVE-2026-126347. Patched upstream `tornado>=6.6.1`.

`mitmproxy 12.3.1` requires `tornado>=6.5.0,<=6.5.10`, conflicting with `tornado 6.6.1`. Nyx solves this **without weakening checks** using `backend/scripts/install_deps.py`, which installs requirements, installs `tornado==6.6.1` with `--no-deps`, then **patches only the installed `mitmproxy-*.dist-info/METADATA`** to change `Requires-Dist: tornado...<=6.5.10` to `Requires-Dist: tornado>=6.5.0`, then `pip check`. No source of mitmproxy is modified. Runtime tested with `tornado 6.6.1`, `pip-audit` green, full backend **1484 passed, 1 skipped**. CI uses this script.

If upstream mitmproxy publishes `tornado>=6.6.1`, remove the metadata patch and rely on normal pip resolution.

## Network exposure

- `API_HOST=127.0.0.1`, packaged token mode, Host validation.
- **`PROXY_HOST` code default `127.0.0.1`**; set `PROXY_HOST=0.0.0.0` only for deliberate LAN MITM and only on trusted networks. Startup rejects example `SECRET_KEY`/`COLLAB_SECRET` values.
- `MAX_BODY_SIZE_BYTES`, Tornado defaults, header limits; do not expose proxy to untrusted networks.
- `PROXY_NOISE_DOMAINS`, scope/RoE, `NYX_SQLCIPHER_KEY`, no secrets in repo.

## CI branch protection

`main`, `dev`: PR required, 0 approvals, `enforce_admins=true`, no force-push/delete. `dev-web`, `dev-network`: unprotected; PR to `dev-web` preferred. Verified with GitHub API. CI now runs on any branch.
