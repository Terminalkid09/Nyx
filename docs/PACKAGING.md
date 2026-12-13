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

Build the backend first, then the frontend and the installer. The collaborator
is embedded in the backend; no separate Go binary is packaged:

```bash
python backend/scripts/install_deps.py
pyinstaller --noconfirm desktop/nyx-backend.spec
cd frontend && npm ci && npm run build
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
5. Quit Nyx. Confirm no `Nyx.exe` or `nyx-backend.exe` remains, the Windows
   system proxy is clear and IP forwarding is off. The collaborator has no
   process of its own.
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

The release publishes an AppImage and a `.deb` for Ubuntu 24.04 x86_64. Both
are unsigned. Build them with the same backend/frontend steps as Windows:

```bash
python backend/scripts/install_deps.py --no-dev
pip install pyinstaller
pyinstaller --noconfirm desktop/nyx-backend.spec
cd collaborator && go build -ldflags="-s -w" -o ../dist/nyx-collaborator .
cd ../frontend && npm ci && npm run build
cd ../desktop && npm ci && npm run dist -- --linux --publish never
npm run packaging:check
npm run packaging:checksums
```

`packaging:check` now inspects the payload: it extracts the AppImage and runs
`dpkg-deb -c` on the `.deb`, then requires `resources/backend/nyx-backend`,
`resources/frontend/index.html` and `resources/app.asar`. A zero-byte or
UI-less installer fails the check.

The AppImage needs the FUSE runtime (`libfuse2` on Ubuntu 24.04); the `.deb`
needs `libgtk-3-0`, `libnss3`, `libgbm1` and the usual Electron libraries.
`libpcap` and `nftables`/`iptables` are needed for capture. Playwright is
optional and falls back to system Edge/Chrome or BFS.

### Capabilities for capture

Live capture and transparent MITM need `CAP_NET_RAW` and `CAP_NET_ADMIN`.
Install the `.deb`, then run the helper once:

```bash
sudo ./desktop/scripts/linux-setup.sh /opt/Nyx/resources/backend/nyx-backend
```

The helper defaults to that path, refuses to run without `setcap`, elevates
itself with `sudo` when needed and prints `getcap` afterwards.

**AppImage capture:** file capabilities live on a file, and an AppImage is a
read-only squashfs. Nyx therefore ships `resources/linux-capture-helper.sh`.
On the first AppImage start, or after an update, Settings → Linux capture asks
once through polkit and installs a root-owned copy of the packaged backend at
`/opt/nyx/backend/nyx-backend` with
`cap_net_raw,cap_net_admin,cap_sys_ptrace+eip`. The ptrace capability is
required by PyInstaller's onefile parent validation when file capabilities are
present; removing it makes the packaged backend exit with code 255 on modern
Ubuntu. The app
keeps running as the user; the helper accepts no source or destination argument,
so it cannot be used to install an arbitrary binary. Regular proxy capture
works without the helper; decline it if you only need HTTP/S through the proxy.

### Ubuntu 24.04 clean-machine checklist

Run this on a fresh VM with no Node, Python, Git or previous Nyx install.

1. Verify the downloaded files against `SHA256SUMS-Linux.txt`.
2. `sudo apt install ./Nyx-*.deb`, then launch Nyx from the application menu.
3. Check the dashboard, proxy port and a Repeater request against a local target.
4. Run `linux-setup.sh`, restart Nyx and confirm raw capture starts; check
   `getcap` on the installed backend.
5. Quit. Confirm no `nyx-backend` or `nyx-collaborator` process remains and the
   system proxy and IP forwarding are clear.
6. Reinstall over the previous version; confirm the data directory survives.
7. Uninstall; confirm the program files are removed and the data directory is
   retained. Confirm `dpkg -l | grep -i nyx` is clean.
8. Repeat the launch with the AppImage. Accept the one-time polkit helper and
   confirm `getcap /opt/nyx/backend/nyx-backend` before testing transparent
   capture. Decline it once and confirm regular proxy capture still works.

The CI packaging workflow proves the artifacts build and contain the expected
payload; it does not prove capture works on a real distro. That is what this
checklist is for.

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

- NSIS/UAC has not been exercised in a non-elevated shell on a clean machine in
  this repository; the checklist above is the release gate.
- macOS is unsigned and not notarized.
- Auto-update has not been tested end to end; `latest.yml` is generated.
- Linux capture requires either the `.deb` plus `linux-setup.sh` or the
  AppImage one-time helper; the helper is re-prompted after an update.
- The hosted Windows runner runs the tour without video capture; the published
  MP4s are recorded locally and reviewed before the release.
- No SBOM is published yet.
