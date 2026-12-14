# Demo, screenshots and real E2E

Nyx has two recorded tours, both driven by Playwright against the real Electron
shell, the real FastAPI backend and mitmproxy. Nothing in these recordings is a
mocked screen: the target, the proxy, the findings and the rewrites are live.

All commands run from `desktop/`.

## Quick tour — about 50 seconds

```bash
cd desktop
npm run demo:quick
```

This opens Nyx, captures real traffic from the local Acme target, sends a
request from Repeater, shows testfire.net when it is reachable, runs the active
scanner, and closes on the evidence. It writes:

- raw recording: `docs/assets/demo/nyx-quick.webm` (generated, not versioned)
- published video: `docs/assets/demo/nyx-quick.mp4` (H.264, 36 seconds)
- inline preview: `docs/assets/demo/nyx-quick.gif`
- screenshots: `docs/assets/demo/tour/*.png`

The quick cut is meant for a README or a first look. Use the full tour when you
need to show the actual workflow.

## Full tour — about three minutes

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

- raw recording: `docs/assets/demo/nyx-tour.webm` (generated, not versioned)
- published video: `docs/assets/demo/nyx-tour.mp4` (H.264, 2 minutes 24 seconds)
- screenshots: `docs/assets/demo/tour/` (`00-dashboard.png` through
  `11-roe.png`, including `04b-intruder-results.png`,
  `08b-websocket-edited.png`, `08c-websocket-edited-evidence.png` and
  `10a-mitm-ap.png`)

All route changes are in-app SPA transitions, including Workbench `?tool=` switches, so the recording does not flash through a blank reload between segments. Hold durations are 2–3 seconds, and a segment waits for the real operation to finish when one is still running. Each screenshot is taken while the relevant panel is in a useful state. It is a recording, not a replacement for the test suite.

## Publishing the video for GitHub

GitHub renders a committed video as a download link, and mobile browsers are
unreliable with VP9 WebM. The versioned demos are therefore H.264 MP4, with a
small GIF preview that renders inline. After recording a new tour:

```bash
ffmpeg -i docs/assets/demo/nyx-quick.webm \
  -c:v libx264 -preset slow -crf 28 -pix_fmt yuv420p \
  -movflags +faststart -an docs/assets/demo/nyx-quick.mp4
ffmpeg -i docs/assets/demo/nyx-tour.webm \
  -c:v libx264 -preset slow -crf 30 -pix_fmt yuv420p \
  -movflags +faststart -an docs/assets/demo/nyx-tour.mp4
```

Both MP4 files stay under 1.2 MB, below GitHub's 10 MB attachment limit. The raw
`.webm` files stay local and are uploaded as CI artifacts; they are not
committed. `docs/assets/demo/nyx-quick.gif` is regenerated from the quick cut
when the opening screens change.


## Screenshot gallery

| File | What it shows |
|---|---|
| `00-dashboard.png` | Dashboard after real local traffic |
| `01-history.png` | Workbench history with unified proxy/browser/Repeater records |
| `02-browser.png` | Docked browser with the page loaded through the proxy |
| `03-repeater-local.png` | Repeater response for a local target request |
| `03b-repeater-testfire.png` | Repeater response for `testfire.net` when reachable |
| `04-intruder-setup.png` | Intruder template and run options |
| `04b-intruder-results.png` | Intruder baseline and result rows |
| `05-interceptor-paused.png` | HTTP request paused in the Interceptor |
| `05b-interceptor-forwarded.png` | Forwarded edited request reaching the target |
| `06-match-replace.png` | Match & Replace rewrite in flight |
| `07-scanner-setup.png` | Active Scanner setup for SQLi/XSS checks |
| `07b-findings.png` | Triage findings with evidence |
| `08-websocket-messages.png` | Captured WebSocket text and binary messages |
| `08b-websocket-edited.png` | WebSocket frame paused, replaced and forwarded |
| `08c-websocket-edited-evidence.png` | Persisted edited WebSocket frame |
| `09-verifier.png` | Exploit Verifier |
| `09b-auto-exploit.png` | Auto Exploit probes |
| `09c-ab-test.png` | A/B Test authorization diff |
| `09d-import.png` | Import API endpoint inventory |
| `10-mitm.png` | MITM tools and controls |
| `10a-mitm-ap.png` | WiFi AP join panel in the real shell, fields revealed but AP not started |
| `captive-portal.png` | Real captive portal page served on loopback, with a test SSID |
| `10b-network.png` | Network and passive capture |
| `11-roe.png` | Rules of Engagement |

## Real E2E suite

```bash
cd desktop
node e2e/run.mjs
```

The suite starts the vulnerable local target itself, launches the real Electron
app with `API_REQUIRE_SESSION_TOKEN=1` and random API/proxy ports, and asserts
28 checks. Current result: **28/28 in CI**; the local run is 27 passed and 1
skipped when testfire.net is unreachable. It covers:

- version and executor capabilities;
- the per-window child token (the boot token stays in the main process);
- signed RoE creation, scope/exclusion rejection and live deactivation;
- all 41 routes in the smoke map render without the error boundary (37
  sidebar entries plus the Workbench tools);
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

## CI-generated screenshots and videos

The tours are not only local scripts:

- **Every push/PR:** `.github/workflows/ci.yml` runs the real 28-check E2E
  suite in `desktop-e2e` and the quick tour in `desktop-tour` on
  `windows-latest`, as two isolated jobs. Each uploads its own screenshots;
  the tour does not record video on the hosted runner.
- **Every `v*` tag:** `.github/workflows/release.yml` job `demo-real` records
  both the quick and full tours from the real app and attaches the published
  MP4 files, the raw WebM recordings and screenshots to the GitHub release.
  The older mocked `demo` job remains as a fast, deterministic fallback.

The files committed under `docs/assets/demo/` are the H.264 MP4/GIF snapshots
used by Markdown previews and the README. CI artifacts are the current evidence
for a given commit; they are not auto-committed back to the branch.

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
- The published MP4 tour predates the **WiFi AP join** panel (`Scan nearby`,
  open clone, captive portal). The fresh `10a-mitm-ap.png` screenshot shows the
  panel in the real shell, but no recording starts the AP and no radio or phone
  join is shown. The portal image is a real server response. Behavior is
  documented in [`WIFI_AP_JOIN.md`](WIFI_AP_JOIN.md) and covered by unit tests,
  not by the recording.
- External testfire can be unavailable; the suite marks that check skipped.
- Installer/UAC/CA/LAN behavior is not exercised from a clean virtual machine in
  this repository. The installed smoke attaches to an already-running build.
- Paused WebSocket frames live in memory. Once the socket or app closes, the
  capture remains but the live pause cannot be forwarded.
