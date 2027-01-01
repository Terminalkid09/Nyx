# CI

`.github/workflows/ci.yml`.

## Trigger

```yaml
on:
  push:
    branches: ['**']
  pull_request:
  workflow_dispatch:

concurrency:
  group: ci-${{ github.workflow }}-${{ github.ref }}
  cancel-in-progress: true
```

Every branch push runs CI, including `feat/*`; a pull request gets its own run
as well. The concurrency group is per ref, so a newer push to the same ref
cancels the previous run, but a push and its pull request still produce two
runs on the same commit. Both report into the PR; if one of the duplicates is
cancelled, re-run its failed jobs instead of reading the cancellation as a
test failure.

## Gates

Backend full pytest, unit subset, compileall, Windows fresh install, Windows
DB/migration/evidence/AB smoke tests, Python 3.12/3.14/3.15, collaborator Go
tests/vet, frontend type/lint/test/build, desktop npm ci + Node syntax +
electron-builder, and the **Format lab (Docker)** job (58 format/exploit/hand-off
tests against the disposable `benchmarks/lab` target). Python primary 3.15;
supports 3.12–3.15.

The **Module Index Fresh** job regenerates `docs/MODULES.md` from the source
tree and fails when the committed file differs, so a new module or check cannot
ship with a stale index.

The **Docker stack E2E (SEC-07)** job builds and starts the production
`docker compose` stack with generated `SECRET_KEY`/`COLLAB_SECRET`, waits for
the backend health endpoint and the nginx-served UI, then runs
`backend/tests/integration/test_docker_stack.py`: the dashboard, `/health`,
`/api/sessions` and `/api/version` through nginx without an API key (trusted
proxy), plus a real `/ws/traffic` WebSocket connection with a ping/pong round
trip.

Remote interception gates: contract, API, WireGuard, OpenWrt emulator and
migration tests; Windows smoke includes the remote interception API and
provider suites; **Remote Interception WireGuard Lab** runs the real kernel
network-namespace peer-to-proxy path; **Electron E2E** starts and stops an
OpenWrt redirect session through the real UI and API against the standalone
loopback AsyncSSH emulator (no backend/API mocks).

There are two isolated Windows desktop jobs: the quick tour and the real
Electron E2E. They run in parallel because each Electron session leaves its own
firewall/proxy state; running them in one job made the second session flaky.
The hosted runner runs the tour without video capture, because Playwright's
recorder can hang the hidden Electron window there. The `demo-real` release job
refreshes screenshots; the MP4s published with a release are the reviewed
recordings committed to the repo.

## Dependency audit

`.github/workflows/security.yml` runs weekly or manually: it installs the
production backend set, runs `pip-audit`, and runs `npm audit --omit=dev` in
`frontend` and `desktop`. Dev-only advisories are still visible in a full
`npm audit`; this job gates what ships.

## Soak

`.github/workflows/soak.yml` runs the real Windows Electron shell for **60
minutes nightly** (or a manual duration up to 6 hours), visits every shipped
route, probes the component APIs, records health and memory, fails on an error
boundary or >1.25× RSS growth and uploads `desktop/soak-report.json`. The
**6-hour all-component run** is the release gate; it fails if any route or
component API was not covered. A 72-hour run is optional. Hosted jobs are
capped below the gate, so the gate needs a machine that stays up. See
[RELEASE_CHECKLIST.md](RELEASE_CHECKLIST.md).

## Packaging and clean install

`.github/workflows/packaging.yml` builds the real backend, frontend and desktop
installer on `windows-latest` and `ubuntu-latest`, runs `packaging:check`
(including AppImage extraction, `.deb` payload inspection and the Linux capture
helper), writes `SHA256SUMS-<OS>.txt` and uploads the artifacts. Two fresh-runner
jobs then install the actual package and smoke-test the installed renderer over
CDP; the Ubuntu job also sets capabilities and exercises the AppImage helper.

On a `v*` tag it creates a **draft** GitHub Release with the installers and
checksums after both clean-install jobs pass. It never publishes a release and
never publishes from a pull request. A human reviews the draft and publishes it.

## Dependency install

Backend uses `python backend/scripts/install_deps.py`, not bare `pip install -r`, to apply Tornado patched version + mitmproxy metadata reconciliation. See [SECURITY.md](SECURITY.md).
