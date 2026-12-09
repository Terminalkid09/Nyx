# CI

`.github/workflows/ci.yml`.

## Trigger

```yaml
on:
  push:
    branches: ['**']
  pull_request:
    branches: ['**']
```

CI runs on **any branch** and PRs to any target. No skipped base.

## Gates

Backend full pytest, unit subset, compileall, Windows fresh install, Python 3.12/3.14/3.15, frontend type/lint/test/build, desktop npm ci + Node syntax + electron-builder. Python primary 3.15; supports 3.12–3.15.

The Windows desktop job runs the quick tour first, then the real Electron E2E
against the local target and proxy. The hosted runner runs the tour without
video capture, because Playwright's recorder can hang the hidden Electron
window there; the videos published with a release are recorded by the
`demo-real` release job.

## Dependency install

Backend uses `python backend/scripts/install_deps.py`, not bare `pip install -r`, to apply Tornado patched version + mitmproxy metadata reconciliation. See [SECURITY.md](SECURITY.md).
