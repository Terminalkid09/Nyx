# Packaging

## Backend

`desktop/nyx-backend.spec` builds `dist/nyx-backend.exe` (PyInstaller 3.15).

```bash
python backend/scripts/install_deps.py
pyinstaller --noconfirm desktop/nyx-backend.spec
```

`install_deps.py` installs `backend/requirements-stealth.txt` by default, so
`curl_cffi` is in the packaged backend. The spec collects its lazy submodules and
native libraries explicitly; CI verifies `import curl_cffi` before PyInstaller
runs. Pass `--without-stealth` only for a deliberately httpx-only install. The
Docker image installs the same two requirements files.

**Scanner checks are discovered at runtime with `pkgutil.iter_modules`.** PyInstaller cannot infer that. `nyx-backend.spec` explicitly adds every module in `modules.scanner.active.checks` + `modules.scanner.passive.checks`. Packaged active scan/auth scan must show full checks; regression was 4 vs ~150. `desktop/dist` rebuild after spec changes; kill any running packaged backend before rebuilding Windows exe.

## Playwright

Crawler tries Playwright Chromium, then system Edge/Chrome, then BFS. `PLAYWRIGHT_BROWSERS_PATH` points to browser dir. Packaged backend may look at `.local-browsers`, but fallback works. No Playwright browser shipped currently.

## Demo screenshots

```bash
cd desktop && npm ci && npx playwright install chromium && npm run demo
```

`demo/run-demo.mjs` builds the frontend (skip with `NYX_DEMO_SKIP_BUILD=1`),
serves `frontend/dist` with `vite preview` on a dynamically chosen free port, then
`demo/workbench-demo.mjs` mocks the API at the network layer and captures
`workbench-history.png`, `workbench-repeater.png` and
`settings-stealth-preview.png` under `desktop/demo/screenshots/`. The release
workflow runs this on every `v*` tag and attaches the PNGs to the GitHub release.

For a real shell check without elevation:

```bash
cd desktop && npm run demo:electron   # launches main.js with .venv315 on PATH
```

For the installed packaged app, start it with remote debugging and attach:

```bash
"$LOCALAPPDATA/Programs/nyx-desktop/Nyx.exe" --remote-debugging-port=9222
cd desktop && npm run demo:installed  # captures installed-workbench.png
```

`demo:installed` verifies the packaged renderer, `HTTP/2` and `curl_cffi ready`
badges and exits without closing the running app.

## Electron

`desktop/package.json` electron-builder. `extraResources` backend + frontend. Packaged `API_REQUIRE_SESSION_TOKEN=1`, `NYX_HOME`, per-boot token. `requireAdministrator` Windows. **NSIS/UAC not tested in non-elevated shell.** Updating `%LOCALAPPDATA%\\Programs\\nyx-desktop` in place needs the running Nyx windows closed first: an elevated Nyx cannot be terminated from a non-elevated agent shell, and its executables are locked. No push ⇒ no CI 2.0.0 installer; local artifacts tested from HEAD.
