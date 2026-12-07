# Testing Nyx

## Three independent tracks

1. **Track 1 — offline CI** (no live target): backend full pytest, compileall, Python compatibility, frontend `npm ci`, `tsc`, ESLint, Vitest, build, desktop `npm ci`, Node syntax. `.github/workflows/ci.yml` runs on **every branch** and PR (`branches: ['**']`).
2. **Track 2 — current build live/direct**: real `uvicorn`, production `frontend/dist`, real proxy, real local target. `.live_test/e2e_flows.py` (17), `.live_test/live_extra.py` (12), `.live_test/frontend_smoke.py` (25), `.live_test/browser_smoke.js` (7).
3. **Track 3 — cold-start packaged**: rebuilt `dist/nyx-backend.exe` from HEAD, fresh `NYX_HOME`, `API_REQUIRE_SESSION_TOKEN=1`, `X-Nyx-Token`, packaged backend + Electron from source. Same live checks. No push/tag ⇒ no literal CI 2.0.0 installer; no UAC in this shell.

## What "every module" means

- `docs/MODULES.md` lists every shipped module/check.
- `python .live_test/build_matrix.py` regenerates `docs/NYX_TEST_MATRIX.md` API coverage.
- Backend full suite covers modules; live tests cover real end-to-end; not every module has a distinct live action. **Do not claim every module was exercised live unless a live matrix says so.**

## Dedicated real test targets

- **Local deliberately vulnerable app**: `python .live_test/target.py` on `0.0.0.0:8099` (Flask; SQLi, XSS, `.env`, Flask debug, etc.). Not a mock.
- **External test sites**: use only sites meant for testing, e.g. **OWASP Testfire / Altoro Mutual** (`http://testfire.net`), **OWASP Juice Shop**, **DVWA**, **WebGoat**, **PortSwigger Academy** labs. Not a full live matrix.
  - Verified reachable `http://testfire.net` → 200.
  - `nyx scan --url http://testfire.net --params q,uid,username,password --checks sqli,xss,fuzz --depth fast` → 0 findings on homepage.
  - `nyx scan --url 'http://testfire.net/search.jsp?query=test' --params query --checks sqli,xss --depth balanced` → **1 high `active_xss_context` reflected XSS**.
  - `nyx scan --url 'http://testfire.net/search.jsp?query=test' --params query --depth fast` (all active checks, `fail-on critical`) → **25 findings**: 5 critical, 10 high, 9 medium, 1 low; exit 1 on critical.
- **MITM simulation**: see `docs/TESTING_MITM.md`.

## Commands

```bash
# Track 1
cd backend && python -m pytest -q
python -m compileall backend/ -q
cd frontend && npm ci && npx tsc --noEmit && npx eslint src --ext .ts,.tsx --max-warnings 10000 && npm test && npm run build
cd desktop && npm ci && node --check main.js && node --check preload.js && node --check browser-preload.js && node --check browser-renderer.js

# Track 2
python .live_test/target.py
python .live_test/e2e_flows.py
python .live_test/live_extra.py
python .live_test/frontend_smoke.py
python .live_test/browser_smoke.js  # via electron

# Track 3
pyinstaller --noconfirm desktop/nyx-backend.spec
# start dist/nyx-backend.exe with fresh NYX_HOME + API_REQUIRE_SESSION_TOKEN=1
```

Environment for `.live_test`: `NYX_BASE`, `NYX_PROXY`, `NYX_PROXY_PORT`, `NYX_TOKEN`, `NYX_BASE` for UI smoke; target `http://127.0.0.1:8099`.
