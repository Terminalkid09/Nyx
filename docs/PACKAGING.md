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

`desktop/package.json` electron-builder. `extraResources` backend + frontend. Packaged `API_REQUIRE_SESSION_TOKEN=1`, `NYX_HOME`, per-boot token. `requireAdministrator` Windows. Updating `%LOCALAPPDATA%\\Programs\\nyx-desktop` in place needs the running Nyx windows closed first: an elevated Nyx cannot be terminated from a non-elevated agent shell, and its executables are locked.

### Build the Windows artifacts

Build the backend and collaborator first, then the frontend and the installer:

```bash
python backend/scripts/install_deps.py
pyinstaller --noconfirm desktop/nyx-backend.spec
cd collaborator && go build -ldflags="-s -w" -o ../dist/nyx-collaborator.exe .
cd ../frontend && npm ci && npm run build
cd ../desktop && npm ci && npm run dist -- --win --publish never
npm run packaging:check
npm run packaging:checksums
```

`packaging:check` verifies the installer, MSI, update metadata, unpacked
backend/frontend resources and version agreement. It does not install anything.
`packaging:checksums` writes `SHA256SUMS-<OS>.txt`; the release workflow
attaches it next to the installers.

## Windows clean-machine checklist

Run this on a fresh Windows 11 VM with no Python, Node, Git or previous Nyx
install. It is the test that decides whether the release is downloadable.

1. Verify the downloaded installer against `SHA256SUMS-Windows.txt`.
2. Run `Nyx-Setup-<version>.exe` as a standard user. Confirm the UAC prompt and
   accept it.
3. Confirm the Start-menu shortcut, the desktop shortcut and the install path
   (`%LOCALAPPDATA%\Programs\nyx-desktop`).
4. Launch Nyx. Check the dashboard, the proxy port, `PROXIED` browser traffic,
   History and a Repeater request against a local target.
5. Quit Nyx. Confirm no `Nyx.exe`, `nyx-backend.exe` or `nyx-collaborator.exe`
   remains, the Windows system proxy is clear and IP forwarding is off.
6. Reinstall over the previous version with Nyx closed. Confirm the data
   directory survives and the app starts.
7. Uninstall from Settings → Apps. Confirm the program directory is removed and
   `%LOCALAPPDATA%\nyx-desktop` data is retained (`deleteAppDataOnUninstall`
   is false).

Repeat the launch/quit step once as a **non-elevated** user: the current
manifest requests administrator, so Windows shows UAC; declining it exits the
app.

## Unsigned builds, SmartScreen and UAC

The published installers are currently **unsigned**. Windows SmartScreen may
show “Windows protected your PC”; choose **More info → Run anyway** only after
verifying the SHA256. The MSI and NSIS installers are both affected.

The Windows manifest uses `requestedExecutionLevel: requireAdministrator`
because WinDivert, ARP/NDP spoofing and firewall changes need elevation. There
is no partial-elevation build yet. Declining UAC means Nyx cannot start; that is
a known limitation, not a bug in the installer.

macOS builds are unsigned too. Gatekeeper warns on first launch; right-click →
Open is the documented workaround. Notarization is not configured.

## Linux

The release publishes an AppImage and a `.deb`. Both are unsigned. Live capture
and MITM need elevated network capabilities:

```bash
sudo setcap cap_net_raw,cap_net_admin+eip /path/to/nyx-backend
# or run the app as root for a lab-only session
```

`libpcap` and `nftables`/`iptables` must be present; Playwright is optional and
falls back to system Edge/Chrome or BFS. Test on Ubuntu 24.04 before publishing;
the CI build proves the artifact exists, not that capture works on the distro.

## Checksums

Each release job uploads `SHA256SUMS-Windows.txt`, `SHA256SUMS-macOS.txt` or
`SHA256SUMS-Linux.txt`. Verify with:

```bash
sha256sum -c SHA256SUMS-Linux.txt
```

```powershell
Get-FileHash .\Nyx-Setup-2.0.0.exe -Algorithm SHA256
```

## Known limitations

- NSIS/UAC has not been exercised in a non-elevated shell on a clean machine.
- macOS is unsigned and not notarized.
- Auto-update has not been tested end to end; `latest.yml` is generated.
- The hosted Windows runner runs the tour without video capture; the published
  MP4s are recorded locally and reviewed before the release.
- No SBOM is published yet.
