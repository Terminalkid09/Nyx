# Security review results

## Tools run

- `pip-audit` backend → **No known vulnerabilities found** after Tornado 6.6.1 + mitmproxy metadata reconciliation.
- `npm audit --omit=dev` frontend → **0**.
- `npm audit --omit=dev` desktop → **0**.
- `npm audit` full frontend → **dev-only** remains (`vitest`/`tinypool`/`esbuild`/`vite-node`); not production.
- `pip check` → no broken requirements.
- `bandit -r backend` → noisy; triage below.
- `go vet ./...` collaborator → clean.
- Full backend **1,653 passed, 59 skipped** on 14 December 2026 (58 Docker tests skipped without the lab).

## Current gate (14 December 2026)

- `pip-audit` → no known vulnerabilities; `npm audit --omit=dev` → 0 for frontend and desktop.
- Changed modules `modules/wifi_ap.py` and `modules/scanner/context.py` → Bandit reports **no medium or high** issues. `wifi_ap.py` has 23 low findings (subprocess import/argv calls, the documented default passphrase, and best-effort cleanup `except: pass`). The remaining global B501 `verify=False` hits are the intentional scanner TLS behaviour described below.
- Backend full suite: **1,653 passed, 59 skipped**. Electron E2E: **27 passed, 1 skipped, 0 failed**; the skip is the external testfire.net check when the host has no internet.

## Fixed in this pass

- Tornado CVEs via **6.6.1** + `backend/scripts/install_deps.py`; CI/release use it.
- XML untrusted parsing → **defusedxml** for crawler sitemap + Burp import; `DefusedXmlException` handled. The scanner context (`modules/scanner/context.py`) now also parses captured XML bodies with defusedxml and rejects entity expansion (billion-laughs regression test).
- WiFi AP teardown no longer runs `pkill -f hostapd`/`pkill -f dnsmasq`; it stops only its own processes, removes its AP address and restores the previous IP-forwarding and `route_localnet` values. The generated configs live in a 0700 directory and are written 0600 because they contain the WPA passphrase; dnsmasq has no query log and writes no lease file, and hostapd does not log to syslog. dnsmasq no longer forwards DNS to itself, and macOS reports the manual Internet Sharing requirement instead of advertising a mode that cannot start.
- Weak hash calls in Decoder/Fuzzer/SQLi-blind marked **`usedforsecurity=False`** (not security hashes).
- Frontend/desktop production vulns patched; React Router v7.
- Packaged scanner check inclusion + Playwright fallback.

## Bandit triage (not automatically vulnerabilities)

482 raw findings. Production-relevant considered:

- **B501 `verify=False`**: Nyx is a security testing tool; scanning self-signed/untrusted targets intentionally ignores TLS. **CA-trusted vs CA-untrusted paths tested** (`docs/TESTING_MITM.md`). Not a web-app vulnerability by itself; risk is operator trust. Keep scoped to testing targets; API/proxy auth separate.
- **B104 bind `0.0.0.0`**: proxy/MITM/LAN capture require an explicit opt-in; **code default is `PROXY_HOST=127.0.0.1`**, and LAN capture sets `0.0.0.0` deliberately. `API_HOST=127.0.0.1`; token auth stays on.
- **B324 MD5/SHA1**: remaining uses are **non-security** (Decoder, fuzzing comparison); marked `usedforsecurity=False`. No security auth uses MD5/SHA1.
- **B314 XML**: fixed with defusedxml.
- **B310 URL open**: fixed HTTPS hosts; not arbitrary user scheme after normalization; scope/RoE for scanner.
- **B602/B603/B607 subprocess**: shell commands are admin-only MITM operations; not automatically user-web input. Should still sandbox elevated app.
- **B108 temp**: normal.
- **B105 hardcoded password**: CSRF regex examples/test strings, not secrets.
- **B110/B112 try/except pass**: robustness noise, not automatically security.

**No absolute 0-vulnerability claim.** Review is evidence, not proof. Production hardening still needed for deployment.
