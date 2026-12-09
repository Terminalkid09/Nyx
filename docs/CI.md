# CI

`.github/workflows/ci.yml`.

## Trigger

```yaml
on:
  push:
    branches: [main, dev, dev-web, dev-network]
  pull_request:
  workflow_dispatch:

concurrency:
  group: ci-${{ github.workflow }}-${{ github.ref }}
  cancel-in-progress: true
```

Feature branches are gated by their pull request; pushes to the integration
branches and tags still run CI directly. A newer push to the same ref cancels
the previous run, so a PR does not pay for two identical matrices.

## Gates

Backend full pytest, unit subset, compileall, Windows fresh install, Windows
DB/migration/evidence/AB smoke tests, Python 3.12/3.14/3.15, frontend
type/lint/test/build, desktop npm ci + Node syntax + electron-builder. Python
primary 3.15; supports 3.12–3.15.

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

`.github/workflows/soak.yml` runs the real Windows Electron shell for 15 minutes
weekly or manually, exercises the main routes, records health and memory and
uploads `desktop/soak-report.json`. The 72-hour run is local, because hosted
jobs are capped; see [RELEASE_CHECKLIST.md](RELEASE_CHECKLIST.md).

## Packaging dry run

`.github/workflows/packaging.yml` builds the real backend, frontend and desktop
installer on `windows-latest` and `ubuntu-latest`, runs `packaging:check`
(including AppImage extraction and `.deb` payload inspection), writes
`SHA256SUMS-<OS>.txt` and uploads the artifacts. It runs on manual dispatch and
on pull requests that change packaging inputs; it never publishes. The release
workflow remains the only publisher.

## Dependency install

Backend uses `python backend/scripts/install_deps.py`, not bare `pip install -r`, to apply Tornado patched version + mitmproxy metadata reconciliation. See [SECURITY.md](SECURITY.md).
