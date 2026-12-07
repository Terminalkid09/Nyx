# Packaging

## Backend

`desktop/nyx-backend.spec` builds `dist/nyx-backend.exe` (PyInstaller 3.15).

```bash
python backend/scripts/install_deps.py
pyinstaller --noconfirm desktop/nyx-backend.spec
```

**Scanner checks are discovered at runtime with `pkgutil.iter_modules`.** PyInstaller cannot infer that. `nyx-backend.spec` explicitly adds every module in `modules.scanner.active.checks` + `modules.scanner.passive.checks`. Packaged active scan/auth scan must show full checks; regression was 4 vs ~150. `desktop/dist` rebuild after spec changes; kill any running packaged backend before rebuilding Windows exe.

## Playwright

Crawler tries Playwright Chromium, then system Edge/Chrome, then BFS. `PLAYWRIGHT_BROWSERS_PATH` points to browser dir. Packaged backend may look at `.local-browsers`, but fallback works. No Playwright browser shipped currently.

## Electron

`desktop/package.json` electron-builder. `extraResources` backend + frontend. Packaged `API_REQUIRE_SESSION_TOKEN=1`, `NYX_HOME`, per-boot token. `requireAdministrator` Windows. **NSIS/UAC not tested in non-elevated shell.** No push ⇒ no CI 2.0.0 installer; local artifacts tested from HEAD.
