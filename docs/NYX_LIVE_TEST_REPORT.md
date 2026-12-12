# Nyx 2.0.0 — Live Verification Report

> **Historical snapshot (6 December 2026).** The current release-candidate suite
> is **1487 passed, 1 skipped**; this report is kept as the record of that live
> session, not as the current test count.

**Date:** 6 December 2026
**Version:** 2.0.0
**Branch:** `feat/mitm` (PR into `dev-web`)
**Environment:** Windows 11 (10.0.26300), Python 3.15.2, Node.js + Vite frontend,
Electron 43.1.1, Go 1.27.4, PyInstaller 6.22.3, electron-builder 26.15.3.
**Scope:** the shipped desktop product on Windows, from source and from a clean
clone, plus the packaged backend and installer artifacts. No external host was
scanned; all traffic went to `127.0.0.1:8099` or the local LAN address.

This report records what was actually executed. Where something could not be
tested on this machine, it says so instead of implying coverage.

---

## 1. Summary

| Area | Result |
|---|---|
| Backend test suite (Python 3.15) | **1396 passed, 1 skipped** |
| Cold start from a clean `git clone` | **pass** — venv, pip install, import, `npm ci`, 43 frontend tests, production build |
| End-to-end API flows (cold clone) | **17/17 passed** |
| Extended live flows (repeater, interceptor, stealth, capture) | **12/12 passed** |
| Frontend type check / unit tests / build | **0 errors / 43 passed / build OK** |
| Browser smoke over every primary route | **25/25 routes, 0 console errors** |
| Packaged backend (PyInstaller, Python 3.15) | **starts, health/version/stealth/passive/sitemap/repeater 200, clean shutdown** |
| Windows installer (NSIS + MSI) | **built for 2.0.0; app executable requests administrator; signing skipped (no certificate)** |
| Port-conflict fallback (API, proxy, CA portal, collaborator) | **pass** — every listener moved and reported its real port |
| MITM proxy TLS simulation (CA trust ON/OFF) | **6/6 passed** |
| Transparent LAN MITM (Docker lab: redirect + ARP + TLS) | **10/10 checks passed**; reactive ARP/libpcap path re-validated in a libpcap-enabled container; Windows WinDivert on a physical LAN not executed |
| Installed app UI launch | **not executed** — UAC prompt cannot be automated from a non-elevated shell |

---

## 2. Backend suite

```bash
NYX_SKIP_OS_CLEANUP=1 .venv315/Scripts/python.exe -m pytest backend/tests -q --tb=short --timeout=60
```

Result on Python 3.15.2: **1396 passed, 1 skipped** (112.11 s, exit 0). The
skip is the platform-gated test declared in the suite, not a disabled
regression test.

New regression tests added during this campaign:

- `backend/tests/test_crawler_proxy_port.py` — the crawler uses the proxy port
  the engine actually bound, and falls back to 8080 without an engine.
- `backend/tests/test_security_headers.py` — every response carries
  `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff` and a
  `frame-ancestors 'none'` CSP header.
- `backend/tests/test_stealth_api.py` — profile round-trip, profile listing and
  rejection of an unknown profile with 422.

The full suite was re-run after these changes; the count above is the final run.

---

## 3. Cold start (as a first-time user)

A fresh `git clone` into `.coldstart/repo` was used, with no reuse of the
development virtualenv or `node_modules`.

| Step | Result |
|---|---|
| `git clone` | OK |
| `python -m venv` (3.15.2) | OK |
| `pip install -r backend/requirements-dev.txt` | OK, no compiler needed |
| `python -c "import main"` (from `backend/`) | OK |
| `npm ci` (from `frontend/`) | OK |
| `npm test` | **43/43 passed** |
| `npm run build` | OK (`dist/index.html` + assets) |

The fresh backend was started on port 8030 with an empty database. It ran
migrations, created the default session and interceptor rules, and started the
proxy on **8081** because 8080 was already occupied — the automatic port
selection worked and `/health` reported the real port.

`NYX_BASE=http://127.0.0.1:8030 NYX_PROXY=http://<lan>:8081 python
.live_test/e2e_flows.py` → **17/17 checks passed**, including:

- scope decision and request capture through the proxy;
- passive findings (13) and persisted active findings;
- repeater, custom scanner match, auth scan;
- crawler `completed` and content discovery `done`;
- fuzzer completed (69 results, all 200);
- decoder, comparer and organizer.

This is the strongest evidence for the crawler fix: the old route hardcoded
8080 and would have left the job `running` on this port-8081 instance.

---

## 4. Extended live flows (development backend, port 8010)

`python .live_test/live_extra.py` → **12/12 passed**, against the local target:

| Flow | Observed |
|---|---|
| Repeater header edit | target received the modified header |
| Repeater body edit | target received the modified body |
| Match & Replace on a header | rewritten value reached the target |
| Interceptor pause → modify → forward | paused request carried `X-Injected: live` to the target |
| Site Map | 1 host, 2 paths for the session |
| Passive scanner | 211 checks registered and running |
| Fuzzer with stealth `balanced` | outbound `User-Agent` was a browser string, not `Nyx` |
| Packet capture | live packets/frames; TCP and UDP flows reassembled |
| PCAP export | file written (43 KB in the earlier ARP/ICMP run) |
| UDP policy endpoint | configured and read back |
| Session isolation | new session did not inherit another session's map/findings |

The separate ARP/ICMP capture run produced **134 packets / 14 frames** with
`ping -n 3 192.168.1.1`; the TCP/UDP run produced 568 packets / 13 frames.

Frontend live checks:

- `npx tsc --noEmit` → 0 errors.
- `npm test` → **43/43 passed**.
- `npm run build` → OK.
- Playwright smoke over **25 routes** → all rendered, zero console errors.
- Settings screenshot verified: Scan Stealth panel shows the active profile,
  Apply control and counters.
- Site Map screenshot verified: empty state reports 0 hosts for the session
  instead of a blank panel.

---

## 4b. MITM proxy (TLS interception)

`.live_test/mitm_simulation.py` ran against a live backend on 8011 and proxy on
8181 with a real HTTPS target and the downloaded Nyx CA:

| Check | Result |
|---|---|
| Download Nyx CA | 200, 1172-byte certificate |
| CA status endpoint | 200, stores queried |
| `POST /api/mitm/start` from a non-elevated shell | **400** with an explicit "requires Administrator" message (no 500) |
| HTTPS through the proxy with `verify=NyxCA` | **200**, `NYX-MITM-SECRET` read and decrypted |
| HTTPS with the system trust store only | rejected (`CERTIFICATE_VERIFY_FAILED`) |
| HTTPS with `verify=False` | 200, body read (proves no trust, as expected) |

**6/6 checks passed.** This is real TLS interception through Nyx's proxy, not a
mock. The transparent LAN path was then exercised end to end in a Docker lab
(§4d); the reactive ARP/libpcap gap is closed (§4d follow-up). WinDivert on a
physical Windows LAN still requires an elevated host and a second device (see §8).

---

## 4c. Port conflicts and collaborator

Each listener was tested with its preferred port really occupied (dual-stack
socket, not just `SO_REUSEADDR`):

| Scenario | Result |
|---|---|
| API 8000 busy, launched as `python main.py` | bound **8001**, logged the fallback, `/health` 200 |
| Proxy 8080 busy | bound **8081**, `/health` reported 8081, traffic still captured |
| CA portal 18081 busy (and 18082/18083 stale) | portal bound **18084**, `/api/ca-qr` 200, QR built from the active port |
| Collaborator HTTP 9999 + DNS 53 busy | process **stayed alive**: HTTP on **10000**, DNS on **15353**, `/health` returned `{"http_port":10000}` |
| One permanent listener failure (`COLLAB_HTTP_PORT=70000`) | logged the error and kept DNS serving (`timeout` exit 124, i.e. alive) |
| OOB callback URL after API fallback | `generate-token` returned `api_callback_url` on **8001**, not the dead 8000 |
| Packaged collaborator, 9999 + 53 busy | same fallback to 10000/15353; `/health` 200 |
| Package backend, 8000/8080 busy | bound 8001/8081, health/version/token endpoint 200 |

The Webhook path was also tested in token-enforcing mode
(`API_REQUIRE_SESSION_TOKEN=1`):

- without `X-Nyx-Token`: **403** (the old behavior for every OOB hit);
- with the token: **200**, row persisted;
- collaborator → backend end-to-end: a real HTTP callback on `tok.localhost`
  produced a `token: "tok"` row in `/api/collaborator/interactions`.

Go regression tests cover TCP/UDP fallback, explicit DNS candidates, a
permanently failing listener, and the webhook token header.

---

## 4d. Transparent LAN MITM (Docker lab)

The Windows shell was not elevated and no second physical device was attached,
so the transparent path was exercised with three real Docker nodes on two
bridge networks:

| Node | Address | Role |
|---|---|---|
| Victim | `172.31.77.20` | separate container; default route via Nyx |
| Nyx gateway | `172.31.77.10` / `172.31.88.10` | backend + transparent proxy, `NET_ADMIN`, `ip_forward=1` |
| Target | `172.31.88.30` | nginx TLS with a self-signed certificate |

Traffic crossed both bridges and was forwarded by Nyx; the victim never used a
manual proxy. `POST /api/mitm/start` installed the redirect rules, and the
backend ran with `API_REQUIRE_SESSION_TOKEN=1`.

| Check | Result |
|---|---|
| `GET /api/mitm/status` without `X-Nyx-Token` | **403** |
| Same call with the per-boot token | **200**, `admin_mode=true`, `proxy_mode=transparent`, `transport_ready=true` |
| `POST /api/mitm/start` | **200**, session active; `iptables -t nat PREROUTING` contains 80/443 → 8082 on `eth0` |
| Victim HTTP | **200**, `NYX-LAB-HTTP-OK`, captured |
| Victim HTTPS with the Nyx CA | **200**, `NYX-LAB-TLS-SECRET`, `ssl_verify_result=0`, issuer `CN=mitmproxy` |
| Victim HTTPS with the system store only | rejected (`unable to get local issuer certificate`) |
| Captured flows | 3 rows with `host=target.nyxlab`, `path=/`, status 200; activity monitor shows the victim IP |
| ARP poisoning | while active the victim's gateway entry was Nyx's MAC; after stop it returned to the bridge MAC |
| `POST /api/mitm/stop` | **200**, rules removed, `active=false`; HTTPS falls back to the target's self-signed cert |

Follow-up (fixed and re-tested): `ARPSpoofer._get_local_mac()` now reads the
interface table via psutil instead of probing our own IP with ARP, and the
backend image installs `libpcap0.8`. In a libpcap-enabled container the
reactive sniffer compiled its `arp` filter, resolved the container's MAC
(`7a:81:53:b4:ab:a6`) and started without the previous
"Could not determine local MAC" / "libpcap is not available" warnings; a
forced-ARP run (`spoof_method=arp`, `arp_mode=reactive`) brought the spoofer
up in reactive mode cleanly. The redirect/TLS result of the original 10/10
lab run is unchanged.

---

## 5. Packaged backend

Built with:

```bash
.venv315/Scripts/python.exe -m PyInstaller --noconfirm desktop/nyx-backend.spec
```

Result: `dist/nyx-backend.exe`, **105,117,134 bytes**. Started standalone:

- `/health` → 200, version 2.0.0, database OK, proxy alive;
- `/api/version`, `/api/stealth`, passive stats, Site Map and Repeater → 200;
- clean shutdown via the API.

Development backend baseline for comparison: startup ≈ 8.2 s and RSS
≈ 155 MB on this machine.

The first release build failed twice and both causes were fixed rather than
worked around:

1. PyInstaller Analysis aborted because `distutils`/`wheel` were excluded while
   already imported (Python 3.15 packaging changes).
2. The built executable stopped at startup because `unittest` was excluded;
   `pyparsing` imports it. Keeping the module fixed the start.

---

## 6. Windows installer (NSIS + MSI)

```bash
cd desktop
npm run dist -- --win --publish never
```

| Artifact | Size | Notes |
|---|---|---|
| `Nyx-Setup-2.0.0.exe` | 220,181,491 B | NSIS, one-click, per-user |
| `Nyx 2.0.0.msi` | 226,168,832 B | MSI for managed/GPO deployment |
| `latest.yml` | — | `version: 2.0.0`, SHA-512 and size recorded |

The portable target is no longer built; the release ships the NSIS installer
and the MSI. Both were built after the collaborator port fix, from the same
`win-unpacked/` tree whose backend and collaborator hashes match `dist/`.

`win-unpacked/` contains:

- `Nyx.exe` — its embedded manifest contains `requireAdministrator`;
- `resources/backend/nyx-backend.exe` — 105,117,134 B;
- `resources/backend/nyx-collaborator.exe` — 7,447,552 B;
- `resources/frontend/index.html` + `assets/`.

electron-builder reported **no code-signing certificate configured** and skipped
signing. The artifacts are functional but not publisher-signed; treat them as
test builds, not a signed public release.

---

---

## 7. Defects found and fixed during the campaign

| Defect | Fix |
|---|---|
| Crawler hung on `running` when the proxy was not on 8080 | route reads `proxy_engine.port`; regression test added |
| Packaged backend exited at startup (`unittest` excluded) | spec keeps the module; release build verified |
| PyInstaller Analysis failed on 3.15 (`distutils`/`wheel`) | conflicting excludes removed |
| Browser console error: `frame-ancestors` ignored in meta CSP | moved to a response header; test added |
| Dashboard counters were O(n) over all requests | SQL aggregate, O(1) |
| MITM start/stop could overlap | explicit lifecycle states + lock |
| Passive scan re-analysed identical responses and grew caches | bounded dedup cache + stats |
| Site Map was missing the target tree | new view and aggregation endpoint |
| PDF export failed with an opaque 500 without Pango | typed 400 naming the native dependency |
| XXE payload escaping broke valid requests | correct entity escaping |
| UI error states hid backend failures | readable error + retry on Settings, Passive, routes |
| Fuzzer results came back as `1,3,2` when workers finished out of order | `seq` is assigned from payload position, not completion |
| Embedded browser reported `ERR_ABORTED` as a page failure | abort/error split and overlay fix |
| Collaborator exited on a busy 9999/53/9090 | per-listener fallback; process stays alive (Go tests + live) |
| Packaged OOB callbacks were 403 (missing session token) | webhook sends `X-Nyx-Token` to loopback; end-to-end verified |
| OOB/auto-exploit URL cached the 8000 default | runtime URL/port follows the bound API; test added |

---

## 8. What was not verified

- **WinDivert transparent interception on a physical LAN** and **DHCP/NDP/
  WiFi AP mode/QUIC blocking**: the Linux transparent path (iptables redirect,
  forwarding, ARP poisoning, TLS decryption) is now verified in the Docker lab
  (§4d). WinDivert still needs an elevated Windows host and a second physical
  device; the other interception modes were not exercised.
- **Installed app launch**: the app requests administrator and opens a GUI;
  the UAC prompt cannot be accepted from this non-elevated shell.
- **PDF export with native Pango**: the error path is tested; a successful PDF
  render needs GTK/Pango installed on the host.
- **External targets**: no third-party host was contacted. All scans used the
  local target; authorization, scope and RoE were exercised against it.
- **Linux/macOS runtime**: no local Linux host. CI covers installs on 3.12 and
  3.14 and the full suite on 3.15; Linux-specific transparent interception was
  not run on hardware here.
- **Code signing**: electron-builder skipped signing because no certificate
  is configured. The artifacts are not publisher-signed.

---

## 9. Reproduce

```bash
# backend
NYX_SKIP_OS_CLEANUP=1 .venv315/Scripts/python.exe -m pytest backend/tests -q

# frontend
cd frontend && npx tsc --noEmit && npm test && npm run build

# live (local target on 8099 first)
python .live_test/target.py &
python .live_test/e2e_flows.py
python .live_test/live_extra.py
python .live_test/frontend_smoke.py
python .live_test/mitm_simulation.py

# collaborator
cd collaborator && go test ./...

# matrix
NYX_BASE=http://127.0.0.1:8010 python .live_test/build_matrix.py

# packaged backend
.venv315/Scripts/python.exe -m PyInstaller --noconfirm desktop/nyx-backend.spec

# installer
cd desktop && npm run dist -- --win --publish never
```
