# Testing Nyx

## Three independent tracks

1. **Track 1 — offline CI** (no live target): backend full pytest, compileall, Python compatibility, frontend `npm ci`, `tsc`, ESLint, Vitest, build, desktop `npm ci`, Node syntax. The **Format lab (Docker)** job additionally builds the disposable local lab and runs the 58 format/exploit/hand-off tests; the **AP Redirect Simulation** job runs the network-namespace AP test as root. `.github/workflows/ci.yml` runs on **every branch** and PR (`branches: ['**']`).
2. **Track 2 — current build live/direct**: real `uvicorn`, production `frontend/dist`, real proxy, real local target. `.live_test/e2e_flows.py` (17), `.live_test/live_extra.py` (12), `.live_test/frontend_smoke.py` (25), `.live_test/browser_smoke.js` (7).
3. **Track 3 — cold-start packaged**: rebuilt `dist/nyx-backend.exe` from HEAD, fresh `NYX_HOME`, `API_REQUIRE_SESSION_TOKEN=1`, `X-Nyx-Token`, packaged backend + Electron from source. Same live checks. No push/tag ⇒ no literal CI 2.0.0 installer; no UAC in this shell.

## What "every module" means

- `docs/MODULES.md` lists every shipped module/check.
- `python .live_test/build_matrix.py` regenerates `docs/NYX_TEST_MATRIX.md` API coverage.
- Backend full suite covers modules; live tests cover real end-to-end; not every module has a distinct live action. **Do not claim every module was exercised live unless a live matrix says so.**
- The detection benchmark measures the eleven OWASP Benchmark categories; the lab suite measures four third-party targets and their CWE families. A check outside those families is covered by the registry/index and unit tests, not by a fabricated percentage. [MODULE_READINESS.md](MODULE_READINESS.md) records which families clear 85% and which are documented black-box limits.

## Dedicated real test targets

- **Local deliberately vulnerable app**: `python .live_test/target.py` on `0.0.0.0:8099` (Flask; SQLi, XSS, `.env`, Flask debug, etc.). Not a mock.
- **Format/exploit/hand-off lab**: `benchmarks/lab/` (Python stdlib, only `127.0.0.1:18099`, private network `nyx-format-lab`). It covers CMDi, SQLi and path traversal over nine input locations and executes the signed hand-off only inside `nyx-lab-runner`. The app is intentionally vulnerable and disposable; it is not a product component.
- **Lab targets actually exercised (12 Dec 2026)**: local DVWA 1.10 on `:4280`, bWAPP 2.2 on `:4281`, OWASP Juice Shop on `:3000`, and WebGoat on `:4282` as an authenticated smoke. `benchmarks/run-lab.mjs` logs in, parses the live forms/query string, and scans every discovered input with a fixed web-injection profile; it does **not** read target source. Results and limitations are in [MODULE_READINESS.md](MODULE_READINESS.md).
- **Not used as evidence**: OWASP Testfire/Altoro (historical manual run, not repeated on this tree), PortSwigger Academy (per-lesson temporary instances behind an account, not one reproducible target), and any target not listed above. Do not quote a target as tested unless its report is in `benchmarks/results/`.
- **MITM simulation**: see `docs/TESTING_MITM.md`.

## Desktop functional E2E and soak

`cd desktop && npm run e2e` is the real-shell functional suite: real Electron,
real backend, real proxy and `desktop/demo/target_server.py`. The current suite
has **28 checks** covering version/executor contracts, per-window token, signed
RoE and scope fail-closed, all 42 sidebar routes, docked browser provenance,
WebSocket capture and edit, Repeater, History→Verifier, active
scanner, Crawler (7 URLs/3 forms), Site Map directory
discovery (3 paths), Attack Path (graph nodes and edges render; the first
node selects its finding), Intruder (45/45 requests), Recommendations
prefill, Reporter (98 stored findings), terminal
hand-off, differential verifier, Auto Exploit
(8 probes), A/B Test, OpenAPI import, Match & Replace,
paused Interceptor, QUIC policy, an external
testfire.net request and live RoE deactivation. CI reaches **28/28** when the
network can reach testfire.net. The 14 December 2026 local run was
**27 passed, 1 skipped, 0 failed**: the external testfire.net check was skipped
because the host could not reach the internet. This proves feature wiring, not
detection coverage.

`cd desktop && NYX_SOAK_MINUTES=2 npm run soak` is a diagnostic. It cycles the
same 42 routes as the E2E suite, probes the version, proxy capture, MITM,
network, sensors, interceptor and active-scanner APIs at every sample, and records
backend RSS/CPU plus the Electron working set/CPU. The release gate is **6
hours** (`NYX_SOAK_MINUTES=360`) and fails when any route or component API was
not covered. A 72-hour run is optional. The last six-hour attempt was partial
and must not be quoted as a pass. A short run also shows why the 350 MB total
target is a stack limit: Electron is ~500 MiB and the backend ~172 MiB even
when idle.

## AP traffic-path simulation (no WiFi hardware)

The complete feature, its limits and the live-hardware procedure are in
[`WIFI_AP_JOIN.md`](WIFI_AP_JOIN.md). This section records the test contract.

`backend/tests/test_wifi_ap_netns.py` creates two network namespaces joined by
veth pairs, applies the exact rules `WiFiAPManager._nat_commands()` generates,
and proves on the real Linux kernel that:

1. a client TCP connection to port 80 reaches a stub proxy on 127.0.0.1, and
   `SO_ORIGINAL_DST` still returns the site the client asked for;
2. forwarded traffic reaches the uplink masqueraded with the uplink address;
3. UDP/443 is rejected before the generic forwarding ACCEPT;
4. a request to the AP gateway on port 80 reaches a stub captive portal, not
   the proxy DNAT (the sign-in page must stay local).

The **AP Redirect Simulation** job in `.github/workflows/ci.yml` runs it with
`sudo` on `ubuntu-latest`. It is skipped on Windows and without root. It does
**not** start hostapd, does not use a WiFi adapter and does not associate a
real client: the WiFi layer and a live AP remain untested. Offline unit tests
cover validation, subnet selection, rule generation, file permissions, skip of
DHCP/ARP spoofing when the AP is active, cleanup, the open/cloned SSID config,
the dnsmasq probe hijack and the SSID-scan parsers. The captive portal has a
real-socket test: it starts on loopback and checks the Android/Apple/Windows
probe redirects, the CA download, the escaped SSID and the busy-port fallback.

## Measured baseline (14 December 2026)

- Backend full suite: **1,689 passed, 64 skipped** (~3 min). The AP-related
  skips are the four Linux-only network-namespace tests and the POSIX file-mode
  check on Windows. The 58 Docker
  integration tests are skipped unless `NYX_DOCKER_LAB` is set; they pass when
  the lab is running (58/58, 25.9 s).
- Frontend: **75 passed** across 17 files; `tsc --noEmit` and production build
  pass.
- Desktop E2E: **27 passed, 1 skipped** locally when testfire.net is
  unreachable; CI reaches **28/28** when it is reachable. Node syntax checks
  pass.
- Format/exploit/hand-off lab: **58/58**; the interactive hand-off accepted
  typed `id`, `pwd`, `recon`, `cd files`/`ls` and returned
  `uid=0(root)`/`/app`/`readme.txt` only inside the disposable container. One
  raw-payload hand-off is exercised for every terminal mode.
- OWASP Benchmark: **89.54%** TPR, **0.00%** FPR on 2,740 cases (hybrid
  hash/crypto); lab: 10 TP / 0 FN / 0 FP / 3 TN over 13 cases. See
  [BENCHMARKS.md](BENCHMARKS.md) for the interpretation and limits.

### Expanded passive capture verification (23 December 2026)

- Local isolated backend full suite (Python 3.14.5, Scapy 2.7.0):
  **1,918 passed, 71 skipped**; focused passive-coverage suite: **47 passed**
  with Scapy 2.7.0 and 2.8.0 (Scapy 2.8 is installed by CI).
- Frontend: **85 passed** across 18 files; `tsc --noEmit`, ESLint (0 errors)
  and production build pass. Network UI file: **30 passed**.
- New decoders are covered by Scapy-crafted packet/flow tests, engine/API
  tests and React tests. Real STP/IGMP/SMB/DHCPv6/ICMPv6 traffic and
  libpcap/Npcap compilation of the new BPF expressions were not exercised live;
  see the Issue #7 traceability matrix in [network-layer.md](network-layer.md).

## Commands

```bash
# Track 1
cd backend && python -m pytest -q
python -m compileall backend/ -q
cd frontend && npm ci && npx tsc --noEmit && npx eslint src --ext .ts,.tsx --max-warnings 10000 && npm test && npm run build
cd desktop && npm ci && node --check main.js && node --check preload.js && node --check browser-preload.js && node --check browser-renderer.js

# Format/exploit/hand-off lab (Docker required)
docker compose -f benchmarks/lab/docker-compose.yml build lab runner
docker compose -f benchmarks/lab/docker-compose.yml up -d lab
NYX_DOCKER_LAB=http://127.0.0.1:18099 PYTHONPATH=backend \
  python -m pytest backend/tests/integration/test_format_matrix_docker.py -q
docker compose -f benchmarks/lab/docker-compose.yml down -v

# Functional E2E and short resource smoke
cd desktop && npm run e2e
cd desktop && NYX_SOAK_MINUTES=2 npm run soak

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
