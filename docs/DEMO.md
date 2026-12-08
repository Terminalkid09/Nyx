# Demo and screenshots

There are four demos, from cheapest to most real. The first produces
deterministic screenshots; the browser demo produces a **real video recording**
of the running app, a screenshot and hard assertions. The third covers the
source Electron shell and the fourth an installed build.

All commands run from `desktop/`.

## 1. Deterministic Workbench demo (mocked API)

```bash
cd desktop
npm run demo
```

`run-demo.mjs` builds the frontend, serves `frontend/dist` with `vite preview`
on a free port, and `workbench-demo.mjs` mocks `/api/**` at the Playwright
network layer. No backend, database, OAST collaborator or live target is
needed. It writes:

- `demo/screenshots/workbench-history.png`
- `demo/screenshots/workbench-repeater.png`
- `demo/screenshots/settings-stealth-preview.png`

Set `NYX_DEMO_SKIP_BUILD=1` to reuse the current frontend build while editing
the demo. Set `NYX_DEMO_OUT` to change the output directory or `NYX_DEMO_URL`
to point at an already-running preview.

![Workbench history](assets/demo/workbench-history.png)

The mock history uses `shop.acme.test`, five sources (`proxy`, `repeater`,
`scanner`, `browser`, `intruder`), realistic status/timing/header data and a
parent record. The Repeater screenshot is produced by clicking **Send** and
rendering a mocked response, not by leaving the panel empty.

![Repeater with a response](assets/demo/workbench-repeater.png)

This demo is intentionally deterministic. It is not an end-to-end test: the API
is mocked, there is no proxy, and the WebSocket reconnect banner is hidden. The
`ws://.../ws/traffic` console errors during the run are expected because the
preview server has no backend WebSocket endpoint.

## 2. Real browser + local target (Electron, token mode)

```bash
cd desktop
npm run demo:browser
```

This is the regression demo for the issues found in the installed app. It:

1. starts a local HTTP target on a random port;
2. launches the real `desktop/main.js` with the repository virtualenv on
   `PATH`, a temporary `--user-data-dir`, and random API/proxy ports;
3. forces `API_REQUIRE_SESSION_TOKEN=1`, the same gate the packaged app uses;
4. opens **Workbench → Browser**, navigates to `http://127.0.0.1:<port>/`, and
   waits for the guest document to finish loading;
5. polls the **real** `/api/workbench/history` with `X-Nyx-Token` until the
   target is present with `response_status: 200`;
6. switches to History and back to Browser, then asserts the `<webview>` still
   has the same URL;
7. asserts the captured record is tagged `source=browser` (not `proxy`), writes
   `demo/screenshots/browser-local-target.png`, and records
   `demo/screenshots/browser-demo.webm` with Playwright while the flow runs;
8. prints one JSON line.

Expected output:

```json
[browser-demo] {"target":"http://127.0.0.1:.../","captured":{"method":"GET","status":200,"source":"browser"},"survivedToolSwitch":true,"screenshot":"...browser-local-target.png","video":"...browser-demo.webm"}
```

[![Local browser traffic captured through the proxy](assets/demo/browser-local-target.png)](assets/demo/browser-demo.webm)

▶ [Watch the real browser demo video (WebM, 1280×720)](assets/demo/browser-demo.webm)

The video is captured by Playwright from the real Electron window: it shows the
local target loading in the docked browser, the `PROXIED` badge, the switch to
History and back. It is not a mocked screen recording. Set `NYX_NO_VIDEO=1` to
skip recording or `NYX_BROWSER_VIDEO` to change the output path.

The badge in the bottom-right of the browser panel must read `PROXIED`, not
`DIRECT`. This is the check that would have caught the original bug: the page
loaded, but the proxy never saw the request and history stayed empty.

Requirements: Windows or a machine with Electron's runtime libraries, the repo
virtualenv at `.venv315`, and Playwright installed in `desktop/`. The script
uses random free ports; do not hard-code `8080`/`8000` in a CI job.

## 3. Source Electron shell

```bash
cd desktop
npm run demo:electron
```

Launches the real main process with the backend and captures the shell after
the dashboard loads. It does not exercise the browser/proxy flow; use
`demo:browser` for that. The screenshot is written to
`demo/screenshots/electron-shell.png`.

## 4. Installed build over CDP

The installed Windows app requires UAC, so this is a manual smoke test rather
than a CI job. Start Nyx with a debugging port, then attach:

```bash
"C:\Users\<you>\AppData\Local\Programs\nyx-desktop\Nyx.exe" --remote-debugging-port=9222
cd desktop
npm run demo:installed
```

`installed-smoke.mjs` uses `chromium.connectOverCDP('http://127.0.0.1:9222')`,
opens Workbench, checks the `HTTP/2` and `curl_cffi ready` badges, and writes
`demo/screenshots/installed-workbench.png`. It does not close the app; exit the
script with `Ctrl+C` or let it call `process.exit(0)` as it does now.

Override `NYX_CDP_URL` or `NYX_INSTALLED_SCREENSHOT` if needed. This smoke test
does not prove that the installer, CA trust, LAN capture or UAC path works on a
clean VM; those remain release-checklist items.

## Release screenshots and video

The release workflow runs the deterministic demo on every `v*` tag and attaches
the three screenshots to the GitHub release. The browser demo produces the
`browser-demo.webm` recording; the copies under `docs/assets/demo/` are the
stable documentation assets, while `demo/screenshots/` is gitignored and can be
regenerated at any time. The deterministic screenshots are documentation; the
browser video is real evidence of the capture path.

## What the demo does not cover

- The mocked demo cannot catch backend, migration, proxy or database bugs.
- The browser demo covers loopback HTTP, the token gate, capture and tool-switch
  persistence. It does not cover HTTPS MITM, CA trust, LAN devices, transparent
  mode, WebSocket capture or long-running sessions.
- There is no full installer E2E yet. The installed smoke attaches to a running
  app and checks the UI; it does not drive an install/UAC/CA flow.
- The recorded video is only as broad as the scripted flow: it does not click
  every burp-style panel or prove scanner detection quality.
- The demo is not a substitute for the backend/frontend test suites.
