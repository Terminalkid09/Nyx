"""SEC-05 regression: the plugin code-execution subsystem is gone.

``api/routes/plugins.py`` used to call ``spec.loader.exec_module()`` on any
``.py`` file inside ``backend/plugins/``, in-process, in a backend that runs as
Administrator during MITM sessions. Nothing ever invoked a plugin hook, so the
code execution bought no functionality. The route, loader, DB model, page,
navigation entries and API client are removed; these tests fail if any of the
backend pieces is reintroduced.
"""
import importlib.util
import uuid
from pathlib import Path

import pytest
from httpx import ASGITransport, AsyncClient

BACKEND_ROOT = Path(__file__).resolve().parents[1]


def test_plugin_route_module_does_not_exist():
    assert importlib.util.find_spec("api.routes.plugins") is None
    assert not (BACKEND_ROOT / "api" / "routes" / "plugins.py").exists()


def test_plugin_model_is_not_registered():
    import core.storage.models as models

    assert not hasattr(models, "Plugin")
    assert "plugins" not in models.Base.metadata.tables


def test_no_plugin_path_in_openapi_schema():
    from main import app

    mounted = [path for path in app.openapi()["paths"] if path.startswith("/api/plugins")]
    assert mounted == []


@pytest.mark.asyncio
async def test_plugin_endpoints_are_not_served():
    from main import app

    plugin_id = uuid.uuid4()
    requests = [
        ("GET", "/api/plugins"),
        ("POST", "/api/plugins"),
        ("POST", "/api/plugins/reload"),
        ("PUT", f"/api/plugins/{plugin_id}"),
        ("DELETE", f"/api/plugins/{plugin_id}"),
        ("POST", f"/api/plugins/{plugin_id}/toggle"),
    ]

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        for method, path in requests:
            response = await client.request(method, path)
            # The SPA is mounted at "/", so a removed API path comes back as 404
            # for GET and 405 for other methods (the static handler rejects the
            # verb). What matters is that nothing executes it: no 2xx.
            assert response.status_code in (404, 405), f"{method} {path} -> {response.status_code}"


def test_no_runtime_module_loading_left_in_backend():
    """Guard against reintroducing an in-process file loader under another name."""
    offenders = []
    for path in BACKEND_ROOT.rglob("*.py"):
        if "tests" in path.parts:
            continue
        source = path.read_text(encoding="utf-8", errors="ignore")
        if "exec_module" in source or "spec_from_file_location" in source:
            offenders.append(path.relative_to(BACKEND_ROOT).as_posix())
    assert offenders == []
