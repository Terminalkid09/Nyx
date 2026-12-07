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

## Dependency install

Backend uses `python backend/scripts/install_deps.py`, not bare `pip install -r`, to apply Tornado patched version + mitmproxy metadata reconciliation. See [SECURITY.md](SECURITY.md).
