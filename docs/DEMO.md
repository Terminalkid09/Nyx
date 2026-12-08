# Demo, screenshots and real E2E

Nyx has two recorded tours, both driven by Playwright against the real Electron
shell, the real FastAPI backend and mitmproxy. Nothing in these recordings is a
mocked screen: the target, the proxy, the findings and the rewrites are live.

All commands run from `desktop/`.

## Quick tour — about one minute

```bash
cd desktop
npm run demo:quick
```

This opens Nyx, captures real traffic from the local Acme target, sends a
request from Repeater, shows testfire.net when it is reachable, runs the active
scanner, and closes on the evidence. It writes:

- video: `docs/assets/demo/nyx-quick.webm`
- screenshots: `docs/assets/demo/tour/*.png`

The quick cut is meant for a README or a first look. Use the full tour when you
need to show the actual workflow.

## Full tour — about six to seven minutes

```bash
cd desktop
npm run demo:tour
```

The full tour walks through, in order:

1. **Dashboard and Workbench** — browser traffic and proxy traffic in one
   history, with source, status and timing.
2. **Docked browser** — the page is loaded through the Nyx proxy (`PROXIED`,
   `source=browser`), not directly.
3. **Repeater** — a real local request, then `https://testfire.net` as an
   external target. If testfire is unreachable, the local segment stays and the
   caption says so; the run does not pretend the external check passed.
4. **Intruder** — a real Sniper run against the local lab, with status, length,
   timing and baseline results.
5. **Interceptor** — a live HTTP request is paused, its URL is edited, and it is
   forwarded to a different endpoint.
6. **Match & Replace** — a form body is rewritten in flight and the
   before/after trace is persisted.
7. **Active scanner and Triage** — SQLi and reflected XSS confirmed on the lab,
   then the grouped findings with CWE, CVSS, evidence and retest.
8. **WebSocket** — text and binary frames captured, then a real sent frame is
   paused, replaced and forwarded while the socket stays open. The replacement
   is visible both in the browser echo and in the persisted frame evidence.
9. **Advanced tools** — Exploit Verifier, Auto Exploit, A/B Test and Import API.
10. **MITM, Network and Rules of Engagement** — the third primary diagram
    (MITM), passive network evidence, and the signed RoE that gates every probe.
11. **Evidence and close** — local SQLite persistence and the authorization
    warning.

The output is:

- video: `docs/assets/demo/nyx-tour.webm`
- screenshots: `docs/assets/demo/tour/` (`00-dashboard.png` through
  `11-roe.png`, including `04b-intruder-results.png`,
  `08b-websocket-edited.png` and `08c-websocket-edited-evidence.png`)

The tour is intentionally slow: captions stay on screen long enough to read, and
each screenshot is taken while the relevant panel is in a useful state. It is a
recording, not a replacement for the test suite.

## Real E2E suite

```bash
cd desktop
node e2e/run.mjs
```

The suite starts the vulnerable local target itself, launches the real Electron
app with `API_REQUIRE_SESSION_TOKEN=1` and random API/proxy ports, and asserts
21 checks. Current result: **21 passed, 0 skipped, 0 failed**. It covers:

- version and executor capabilities;
- the per-window child token (the boot token stays in the main process);
- signed RoE creation, scope/exclusion rejection and live deactivation;
- all 40 sidebar routes render without the error boundary;
- docked browser traffic is proxied and tagged `source=browser`;
- WebSocket text/binary capture and frame pause/edit/forward;
- Repeater round trip;
- history-record handoff to Exploit Verifier through the shared **Send to**
  menu, with no copy/paste;
- active SQLi and XSS detection, persisted findings;
- differential verifier, Auto Exploit probes, A/B IDOR replay, OpenAPI import;
- Match & Replace form rewrite and persistent trace;
- HTTP interception with an edited URL;
- QUIC/HTTP/3 support matrix (drop by default, no decryption);
- an external `http://testfire.net` request returning HTTP 200 over HTTP/1.1.

The external testfire check can fail on a machine with no network; the suite
then reports it as skipped rather than silently passing it. All other checks are
local and deterministic.

## Other demos

The older deterministic and browser-only demos are still available:

```bash
npm run demo            # mocked Workbench screenshots, no backend
npm run demo:browser    # docked browser + proxy capture video
npm run demo:electron   # source Electron shell screenshot
```

They are useful for UI-only screenshots, but the tours above are the current
product walkthrough. `demo:browser` proves loopback HTTP capture and tool-switch
persistence; it does not cover HTTPS MITM, LAN devices, WebSocket or the full
workflow.

## Installed build

The NSIS install requires UAC, so it is a manual smoke test, not a CI job. Start
Nyx with a debugging port and attach:

```bash
"C:\Users\<you>\AppData\Local\Programs\nyx-desktop\Nyx.exe" --remote-debugging-port=9222
cd desktop
npm run demo:installed
```

`installed-smoke.mjs` connects over CDP, opens Workbench, checks the `HTTP/2`
and `curl_cffi ready` badges, and writes `demo/screenshots/installed-workbench.png`.
It does not drive the installer or the UAC prompt.

## What these recordings do not prove

- The full tour proves the recorded flow, not every feature or every active
  check against every target.
- External testfire can be unavailable; the suite marks that check skipped.
- Installer/UAC/CA/LAN behavior is not exercised from a clean virtual machine in
  this repository. The installed smoke attaches to an already-running build.
- Paused WebSocket frames live in memory. Once the socket or app closes, the
  capture remains but the live pause cannot be forwarded.
