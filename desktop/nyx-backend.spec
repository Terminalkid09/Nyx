# -*- mode: python ; coding: utf-8 -*-
import sys
import os
from pathlib import Path
import site

ROOT = Path(os.getcwd())
BACKEND = ROOT / "backend"

# curl_cffi is the optional TLS/HTTP2 impersonation backend. Its compiled
# ``_wrapper.pyd`` is loaded lazily, so PyInstaller cannot discover it from the
# imports in executor.py. Collect the package explicitly or the packaged backend
# silently reports impersonation as unavailable.
from PyInstaller.utils.hooks import collect_dynamic_libs, collect_submodules

_CURL_CFFI_HIDDEN = collect_submodules("curl_cffi")
_CURL_CFFI_BINARIES = collect_dynamic_libs("curl_cffi")


def _modules_in(package_rel: str, prefix: str) -> list[str]:
    """Every top-level module in a package, for PyInstaller hiddenimports.

    Several packages are discovered at runtime with ``pkgutil.iter_modules``
    (e.g. ``modules.scanner.active.registry``); PyInstaller cannot see that, so
    every module must be listed explicitly or the packaged backend silently
    ships only a subset. ``__init__.py`` is skipped: importing the package
    itself is always done by its importer.
    """
    package_dir = BACKEND / package_rel
    if not package_dir.is_dir():
        return [prefix]
    modules = [prefix]
    for py in sorted(package_dir.glob("*.py")):
        if py.name == "__init__.py":
            continue
        modules.append(f"{prefix}.{py.stem}")
    return modules

# Find asyncpg.pgproto .pyd file for bundled inclusion
_asyncpg_pgproto_pyd = None
for _dir in site.getsitepackages():
    _p = Path(_dir) / "asyncpg" / "pgproto"
    if _p.is_dir():
        for _f in _p.iterdir():
            if _f.suffix == ".pyd" and _f.name.startswith("pgproto"):
                _asyncpg_pgproto_pyd = str(_f)
                break
    if _asyncpg_pgproto_pyd:
        break

# Find pydivert windivert_dll files for bundled inclusion (Windows only)
_pydivert_binaries = []
_site_pkgs = site.getsitepackages()
if hasattr(site, "getusersitepackages"):
    _site_pkgs.append(site.getusersitepackages())

for _dir in _site_pkgs:
    _p = Path(_dir) / "pydivert" / "windivert_dll"
    if _p.is_dir():
        for _f in _p.iterdir():
            if _f.suffix in [".dll", ".sys"]:
                _pydivert_binaries.append((str(_f), "pydivert/windivert_dll"))
        break

block_cipher = None

a = Analysis(
    [str(BACKEND / "main.py")],
    pathex=[str(BACKEND)],
    binaries=(
        [(_asyncpg_pgproto_pyd, "asyncpg/pgproto")] if _asyncpg_pgproto_pyd else []
    ) + _pydivert_binaries + _CURL_CFFI_BINARIES,
    datas=[
        # NOTE: backend/data/ is intentionally NOT bundled. It is gitignored
        # (contains nyx.secret and machine-local state) and every consumer
        # self-heals it at runtime (mkdir + defaults). Bundling it crashed
        # PyInstaller on clean checkouts (release CI) and would risk leaking
        # local secrets into distributed binaries.
        (str(BACKEND / "alembic.ini"), "."),
        (str(BACKEND / "alembic"), "alembic"),
        (str(BACKEND / "wordlists"), "wordlists"),
        (str(BACKEND / "modules/fuzzer/wordlists"), "modules/fuzzer/wordlists"),
        (str(BACKEND / "reporter/templates"), "reporter/templates"),
    ],
    hiddenimports=[
        "uvicorn",
        "uvicorn.logging",
        "uvicorn.loops.auto",
        "uvicorn.protocols.http.auto",
        "uvicorn.protocols.websockets.auto",
        "sqlalchemy",
        "sqlalchemy.ext.asyncio",
        "sqlalchemy.sql",
        "sqlalchemy.dialects.sqlite",
        "aiosqlite",
        "httpx",
        "curl_cffi",
        "curl_cffi.requests",
        "pydantic",
        "pydantic_settings",
        "jinja2",
        "mitmproxy",
        "mitmproxy.tools.dump",
        # mitmproxy 12 ships its native transports in separate distributions.
        # Without them the packaged backend starts but transparent mode and
        # HTTP/3 support are missing at runtime.
        "mitmproxy_rs",
        "mitmproxy_windows",
        "mitmproxy.platform.windows",
        "mitmproxy.proxy.layers.tls",
        "mitmproxy.addons.proxyauth",
        "scapy",
        "scapy.all",
        "modules.scanner.passive.scanner",
        "modules.scanner.active.scanner",
        "modules.scanner.scan_depth",
        "modules.scanner.context",
        "modules.scanner.finding_metadata",
        "modules.scanner.active.matrix",
        "modules.crawler.checkpoints",
        "modules.wordlists.catalog",
        "modules.scanner.active.checks.active_oast",
        "modules.scanner.active.checks.active_xss_context",
        "modules.scanner.active.checks.active_sqli_blind",
        "modules.scanner.active.checks.active_time_blind",
        "modules.scanner.passive.checks.passive_info_disclosure",
        "modules.scanner.passive.checks.passive_tech_fingerprint",
        "modules.fuzzer.service",
        "modules.decoder.service",
        "modules.sequencer.service",
        "modules.interceptor.engine",
        "modules.session_handling.engine",
        "modules.match_replace.engine",
        "modules.automation.engine",
        "modules.pipeline.orchestrator",
        "modules.live_audit.service",
        "modules.automations.scheduled_scans",
        "modules.automations.webhooks",
        "modules.automations.scan_templates",
        "modules.proxy_config.service",
        "modules.arp_spoof",
        "modules.ndp_spoof",
        "modules.dns_spoof",
        "modules.dhcp_spoof",
        "modules.vendor_lookup",
        "modules.clickbandit.service",
        "modules.auth.models",
        "modules.auth.store",
        "reporter.service",
        "modules.content_discovery.service",
        "modules.fuzzer.wordlists",
        "modules.crawler.service",
        "modules.http_client",
        "modules.auto_exploit.engine",
        "core.proxy.addons.logger",
        "core.events.bus",
        "core.storage.database",
        "core.storage.models",
        "core.storage.traffic",
        "core.storage.finding_events",
        "core.scope",
        "api.routes",
        "api.routes.mitm",
        "api.routes.settings",
        "api.routes.auth_scan",
        "api.websocket.manager",
        "api.deps",
        "core.proxy.addons",
        "core.proxy.addons.logger",
        "pydivert",
        "pydivert.windivert_dll",
        "pydivert.windivert_dll.structs",
        "core.proxy.addons.logger",
        "core.proxy.addons.activity",
        "core.api_auth",
        "qrcode",
    ]
    # ``modules.scanner.active.registry`` discovers checks with
    # ``pkgutil.iter_modules`` at runtime; list every module explicitly so the
    # packaged backend ships every check, not just the hand-picked ones above.
    + _modules_in("modules/scanner/active/checks", "modules.scanner.active.checks")
    + _modules_in("modules/scanner/passive/checks", "modules.scanner.passive.checks")
    + _CURL_CFFI_HIDDEN,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[
        "tkinter",
        "PyQt5",
        "PySide2",
        "PySide6",
        "numpy",
        "matplotlib",
        "scipy",
        "pandas",
        "cv2",
        "IPython",
        "jupyter",
        "notebook",
        "test",
        # unittest must stay: pyparsing.testing (imported by mitmproxy's
        # flow filter) imports it, and excluding it makes the packaged
        # backend fail at startup with ModuleNotFoundError.
        "pytest",
        # Do NOT exclude distutils, setuptools, wheel or pip: PyInstaller's
        # setuptools hook aliases its vendored copies under those names, and
        # excluding the target aborts Analysis on Python 3.15.
    ],
    win_no_prefer_redirects=False,
    win_private_assemblies=False,
    cipher=block_cipher,
    noarchive=False,
)

pyz = PYZ(a.pure, a.zipped_data, cipher=block_cipher)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.zipfiles,
    a.datas,
    [],
    name="nyx-backend",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)
