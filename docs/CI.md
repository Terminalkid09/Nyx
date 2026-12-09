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

The Windows desktop job runs the quick tour first, then the real Electron E2E
against the local target and proxy. The hosted runner runs the tour without
video capture, because Playwright's recorder can hang the hidden Electron
window there. The `demo-real` release job refreshes screenshots; the MP4s
published with a release are the reviewed recordings committed to the repo.

## Dependency install

Backend uses `python backend/scripts/install_deps.py`, not bare `pip install -r`, to apply Tornado patched version + mitmproxy metadata reconciliation. See [SECURITY.md](SECURITY.md).
