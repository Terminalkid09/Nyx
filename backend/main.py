import asyncio
import logging
import os
import threading
import time as _time
from datetime import datetime, timezone
from contextlib import asynccontextmanager

# A windowed PyInstaller build (console=False) has no stdout/stderr streams.
# uvicorn and the logging handlers write to them, and on Windows a write to a
# closed stream raises OSError — the packaged backend then exits silently
# before binding its port (the desktop window stays black). Bind the real
# streams to a log file under NYX_HOME so the app keeps working and the log is
# still inspectable.
if getattr(__import__("sys"), "frozen", False) and (__import__("sys").stdout is None or __import__("sys").stderr is None):
    import sys as _sys
    from pathlib import Path as _Path

    _log_dir = _Path(os.environ.get("NYX_HOME") or os.environ.get("LOCALAPPDATA") or os.getcwd())
    try:
        _log_dir.mkdir(parents=True, exist_ok=True)
        _log_file = open(_log_dir / "nyx-backend.log", "a", encoding="utf-8", buffering=1)
    except OSError:
        _log_file = open(os.devnull, "w", encoding="utf-8")
    if _sys.stdout is None:
        _sys.stdout = _log_file
    if _sys.stderr is None:
        _sys.stderr = _log_file

from fastapi import FastAPI, HTTPException, Request, WebSocket, WebSocketDisconnect
from core.config import settings
from core.events.bus import EventBus
from core.proxy.engine import ProxyEngine
from core.storage.database import init_db
from core.storage.traffic import TrafficStorageService, ensure_default_session, DEFAULT_SESSION_ID
from core.version import VERSION
from api.websocket.manager import WebSocketManager

# Structured JSON logging (env LOG_FORMAT=json). Plain text by default.
if os.environ.get("LOG_FORMAT", "").lower() == "json":
    import json as _json
    from datetime import timezone as _tz

    class _JsonFormatter(logging.Formatter):
        def format(self, record):
            return _json.dumps({
                "ts": datetime.fromtimestamp(record.created, tz=_tz.utc).isoformat(),
                "level": record.levelname,
                "logger": record.name,
                "msg": record.getMessage(),
            }, default=str)

    _handler = logging.StreamHandler()
    _handler.setFormatter(_JsonFormatter())
    logging.basicConfig(level=logging.INFO, handlers=[_handler])
else:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s")
logger = logging.getLogger(__name__)

# Used by the /health endpoint for uptime reporting.
_START_TIME = _time.time()

event_bus = EventBus()
proxy_engine = ProxyEngine(event_bus, host=settings.PROXY_HOST, port=settings.PROXY_PORT, mode=settings.PROXY_MODE)
ws_manager: WebSocketManager | None = None
_shutdown_event = threading.Event()
# Defined at the top of the module: the lifespan, request_shutdown and the
# atexit/signal handlers all reference it, and module-level functions resolve
# globals at CALL time — but keeping the definition above every consumer
# removes any ordering doubt (a handler invoked while the module is still
# importing would otherwise NameError).
_shutdown_started = threading.Event()

_ca_portal = None


def _ensure_ca_portal():
    """Start the CA portal server on demand (lazily, never at boot).

    The CA portal is a separate server (bound to 0.0.0.0) so LAN targets can
    download/remove the CA without touching the localhost-only API.
    """
    global _ca_portal
    from pathlib import Path
    from modules.ca_portal import CAPortalManager
    ca_path = Path.home() / ".mitmproxy" / "mitmproxy-ca-cert.pem"
    if not ca_path.exists():
        return None
    if _ca_portal is None or not getattr(_ca_portal, "running", False):
        mgr = CAPortalManager(cert_path=str(ca_path))
        if mgr.start() is None:
            return None
        _ca_portal = mgr
    return _ca_portal


@asynccontextmanager
async def lifespan(app: FastAPI):
    global ws_manager
    # Import core.audit BEFORE init_db() so its AuditRecord model is
    # registered on Base.metadata — otherwise create_all won't create the
    # audit_trail table and the audit worker fails with "no such table".
    import core.audit  # noqa: F401

    logger.info("Initializing database...")
    try:
        await init_db()
        await ensure_default_session()
    except Exception as e:
        logger.critical("Database initialization failed: %s", e)
        raise
    TrafficStorageService(event_bus, settings.MAX_BODY_SIZE_BYTES)

    # The collaborator used to be a third OS process (a Go helper). Its DNS
    # and HTTP listeners now run on this event loop; a privileged DNS bind may
    # fail, in which case OAST is reported as degraded instead of crashing.
    app.state.collaborator = None
    if settings.COLLABORATOR_EMBEDDED:
        from modules.collaborator.embedded import EmbeddedCollaborator

        collaborator = EmbeddedCollaborator(
            http_port=settings.COLLABORATOR_HTTP_PORT,
            dns_port=settings.COLLABORATOR_DNS_PORT,
        )
        await collaborator.start()
        app.state.collaborator = collaborator

    ws_manager = WebSocketManager(event_bus)
    app.state.ws_manager = ws_manager
    app.state.event_bus = event_bus
    app.state.proxy_engine = proxy_engine

    # Intruder jobs survive a restart as paused rows; the UI can resume them
    # from the persisted template, positions and options.
    from modules.fuzzer.service import FuzzerService
    fuzzer_service = FuzzerService(event_bus, wordlists_dir=Path(__file__).parent / "wordlists")
    app.state.fuzzer_service = fuzzer_service
    try:
        recovered = await fuzzer_service.recover_jobs()
        if recovered:
            logger.info("Recovered %d interrupted Intruder job(s) as paused", recovered)
    except Exception as e:
        logger.error("Intruder job recovery failed: %s", e)

    from modules.interceptor.engine import InterceptorEngine
    from modules.session_handling.engine import SessionHandlingEngine
    from modules.automation.engine import AutoScanEngine
    from modules.live_audit.service import LiveAuditService
    from modules.pipeline.orchestrator import ScanPipeline
    from modules.scanner.passive.scanner import PassiveScanner
    from modules.scanner.active.scanner import ActiveScanner
    from modules.match_replace.engine import MatchReplaceEngine
    from modules.proxy_config.service import ProxyConfigService
    from modules.api_inspector.service import ApiInspector
    from core.proxy_utils import set_proxy_config_service

    interceptor_engine = InterceptorEngine(event_bus, proxy_engine)
    session_handling_engine = SessionHandlingEngine(event_bus)
    match_replace_engine = MatchReplaceEngine(event_bus)

    proxy_config_service = ProxyConfigService(event_bus)
    await proxy_config_service.get_active()
    set_proxy_config_service(proxy_config_service)
    app.state.proxy_config_service = proxy_config_service

    passive_scanner = PassiveScanner(event_bus)
    passive_scanner.register()
    app.state.passive_scanner = passive_scanner
    from api.routes.scanner import init_passive_scanner
    init_passive_scanner(passive_scanner)
    active_scanner = ActiveScanner(event_bus)
    app.state.active_scanner = active_scanner

    # One sequential queue owns active scans. Pending work survives a backend
    # restart; per-finding dedupe is enforced when results are persisted.
    from modules.scanner.queue import ScanQueue
    scan_queue = ScanQueue(active_scanner)
    app.state.scan_queue = scan_queue
    try:
        recovered_scans = await scan_queue.recover()
        await scan_queue.start()
        if recovered_scans:
            logger.info("Recovered %d interrupted scan job(s)", recovered_scans)
    except Exception as e:
        logger.error("Active scan queue startup failed: %s", e)

    from api.routes.auth_scan import init_auth_scanner

    api_inspector = ApiInspector(event_bus)
    api_inspector.register()
    app.state.api_inspector = api_inspector
    init_auth_scanner(active_scanner)

    # ── Auto-Auth Keeper (zero-config session recovery) ──────────────────
    from modules.scanner.auth_keeper import AuthKeeper
    auth_keeper = AuthKeeper(event_bus)
    app.state.auth_keeper = auth_keeper
    logger.info("Auth Keeper initialized — will auto-detect login flows and refresh sessions on 401")

    auto_scan_engine = AutoScanEngine(event_bus, passive_scanner, active_scanner)
    app.state.auto_scan_engine = auto_scan_engine
    await auto_scan_engine.start()

    live_audit_service = LiveAuditService(event_bus, auto_scan_engine)
    app.state.live_audit_service = live_audit_service

    app.state.interceptor_engine = interceptor_engine
    app.state.session_handling_engine = session_handling_engine

    proxy_engine.register_addon(interceptor_engine)
    proxy_engine.register_addon(match_replace_engine)
    app.state.match_replace_engine = match_replace_engine

    pipeline_service = ScanPipeline(event_bus)
    app.state.pipeline_service = pipeline_service

    loop = asyncio.get_event_loop()
    # The Match & Replace addon runs on the mitmproxy thread; give it the
    # FastAPI loop so each applied change can be written to the durable trace.
    match_replace_engine.attach_loop(loop)
    try:
        await match_replace_engine.prune_now()
    except Exception as e:
        logger.warning("Match & Replace trace pruning failed: %s", e)
    proxy_engine.current_session_id = str(DEFAULT_SESSION_ID)
    ok, msg = proxy_engine.start(fastapi_loop=loop)
    if not ok:
        logger.critical("Proxy engine failed to start: %s", msg)
        raise RuntimeError(f"Proxy engine failed to start: {msg}")

    # Firewall rules are an OS mutation: create them only in a real app boot,
    # never as a side effect of importing this module.
    from api.routes.mitm import startup_mitm
    startup_mitm()

    # Start the CA portal now that the proxy has generated the CA — targets can
    # reach http://<nyx-ip>:18081/ to install/remove the CA without touching
    # the app UI. A keep-alive thread prevents the idle watchdog from stopping
    # it while Nyx is open; it exits cleanly on shutdown via _shutdown_event.
    from modules.ca_portal import CAPortalManager
    _ca_portal = _ensure_ca_portal()
    app.state.ca_portal = _ca_portal
    if _ca_portal is not None:
        def _portal_keepalive():
            while not _shutdown_event.wait(timeout=30):
                try:
                    _ca_portal.bump()
                except Exception:
                    return
        threading.Thread(target=_portal_keepalive, name="ca-portal-keepalive", daemon=True).start()
        logger.info("CA portal listening on 0.0.0.0:%s (LAN targets can install/remove the CA anytime)", _ca_portal.lan_port)

    try:
        await session_handling_engine.start()
    except Exception as e:
        logger.error("Session handling engine start failed: %s", e)
    try:
        await interceptor_engine.refresh_rules_cache()
    except Exception as e:
        logger.error("Interceptor rules refresh failed: %s", e)
    try:
        await match_replace_engine.refresh_rules()
        match_replace_engine.start_refresh_task()
    except Exception as e:
        logger.error("Match/replace rules refresh failed: %s", e)

    from modules.automations.scheduled_scans import ScheduledScanService
    from modules.automations.webhooks import WebhookService

    recommender_engine = RecommendationEngine(event_bus)
    app.state.recommender_engine = recommender_engine
    init_recommender(recommender_engine)

    # ── Network layer (passive packet capture) ─────────────────────────
    # Starts only when an interface is configured (NETWORK_IFACE). The sniffer
    # is scapy-based (works on Windows/Linux/macOS); frames/stats are pushed
    # to the UI via /api/network/ws/live.
    from api.routes.network import init_network as _init_network_api
    from api.routes.network import shutdown_network as _shutdown_network_api
    network_task = None
    if settings.NETWORK_IFACE:
        from core.network.pcap import PCAPWriter
        from modules.network.engine import NetworkEngine
        _network_engine = NetworkEngine(
            settings.NETWORK_IFACE,
            settings.NETWORK_BPF_FILTER,
            event_bus=event_bus,
        )
        if settings.NETWORK_PCAP_PATH:
            _network_writer = PCAPWriter(settings.NETWORK_PCAP_PATH)
            _network_writer.open()
            _network_engine.set_pcap_output(_network_writer)
        # Subscribe the live feed / event-bus publisher BEFORE starting the
        # capture: frames emitted before any subscriber is registered are
        # silently dropped, so starting the engine first would lose the very
        # first frames (and the WebSocket live feed would never see them).
        _init_network_api(event_bus, _network_engine)
        try:
            await _network_engine.start()
            network_task = asyncio.create_task(_network_engine.run_async())
            app.state.network_engine = _network_engine
            logger.info("Network capture engine started on %s", settings.NETWORK_IFACE)

            # Wire the stats aggregation task to the engine's live collector
            from modules.network.tasks import StatsAggregationTask
            _stats_task = StatsAggregationTask(
                stats_collector=_network_engine.stats_collector,
                output_dir="stats",
            )
            await _stats_task.start()
            app.state.stats_task = _stats_task
        except Exception as _net_err:
            logger.warning("Network capture engine failed to start: %s", _net_err)
            app.state.network_engine = None
            try:
                await _shutdown_network_api()
            except Exception:
                pass
    else:
        app.state.network_engine = None
        _init_network_api(event_bus, None)

    # ── Audit trail ───────────────────────────────────────────────────
    from core.audit import start_audit_trail, log_audit
    start_audit_trail()
    log_audit(action="nyx.started", detail=f"Version {VERSION} — proxy {settings.PROXY_HOST}:{settings.PROXY_PORT}")
    app.state.log_audit = log_audit

    try:
        from core.remote_interception.recovery import recover_interrupted_sessions

        recovery = await recover_interrupted_sessions()
        if recovery.get("recovered"):
            logger.warning(
                "Recovered %d interrupted remote interception session(s)",
                recovery["recovered"],
            )
    except Exception as exc:
        logger.error("Remote interception recovery failed: %s", exc)

    scheduled_scan_service = ScheduledScanService(event_bus)
    scheduled_scan_service.start()
    app.state.scheduled_scan_service = scheduled_scan_service

    webhook_service = WebhookService(event_bus)
    await webhook_service.subscribe_to_events()
    app.state.webhook_service = webhook_service

    try:
        await repeater_service.startup()
    except Exception as e:
        logger.error("Repeater service startup failed: %s", e)

    logger.info("Proxy engine started on %s:%d", settings.PROXY_HOST, settings.PROXY_PORT)

    yield

    logger.info("Shutting down...")
    _shutdown_event.set()
    _shutdown_started.set()
    collaborator = getattr(app.state, "collaborator", None)
    if collaborator is not None:
        await collaborator.stop()
    auto_scan_engine.stop()
    scheduled_scan_service.stop()
    await session_handling_engine.stop()
    await match_replace_engine.stop_refresh_task()
    interceptor_engine.clear_paused_flows()
    # Stop the network capture engine + live feed.
    if network_task is not None:
        network_task.cancel()
        try:
            await network_task
        except asyncio.CancelledError:
            pass
    # Stop the stats aggregation task
    if hasattr(app.state, 'stats_task') and app.state.stats_task:
        try:
            await app.state.stats_task.stop()
        except Exception:
            pass
    try:
        await _shutdown_network_api()
    except Exception as _net_err:
        logger.warning("Network engine shutdown error: %s", _net_err)
    try:
        from api.routes.sensors import shutdown_sensors
        await shutdown_sensors()
    except Exception as _sensor_err:
        logger.warning("Sensor engine shutdown error: %s", _sensor_err)
    # Release MITM resources (firewall rules + any live spoofers/redirects)
    # only now — they must persist for manual-proxy (Stealth) devices for the
    # whole backend lifetime, not just until "Stop" is pressed.
    from api.routes.mitm import shutdown_mitm
    await shutdown_mitm()
    try:
        await scan_queue.stop()
    except Exception as e:
        logger.warning("Active scan queue shutdown failed: %s", e)
    proxy_engine.stop()
    # Dispose the SQLAlchemy async engine pool — without this, repeated
    # restarts accumulate file descriptors until the OS runs out.
    from core.storage.database import engine as _db_engine
    try:
        await _db_engine.dispose()
        logger.info("Database engine pool disposed")
    except Exception as e:
        logger.warning("Database engine disposal failed: %s", e)
    from core.audit import stop_audit_trail, log_audit
    log_audit(action="nyx.stopped", result="success")
    stop_audit_trail()
    logger.info("Shutdown complete.")


app = FastAPI(lifespan=lifespan)
app.state._start_time = _START_TIME

# ── Guaranteed network-state cleanup ─────────────────────────────────────────
# The OS-level state Nyx touches (IP forwarding, WinDivert driver, firewall
# rules, system proxy) MUST never outlive the process — a force-killed backend
# that leaves IP forwarding enabled blackholes the machine's own traffic and
# keeps targets routed into a dead gateway. Three independent safety nets:
#   1. POST /api/shutdown  → graceful path used by the Electron shell on quit
#   2. signal handlers     → Ctrl+C / SIGTERM (console close)
#   3. atexit              → normal interpreter exit
# (_shutdown_started itself is defined at the top of the module, above every
# consumer — see the note next to _shutdown_event.)


def _emergency_cleanup() -> None:
    """Synchronous best-effort cleanup of everything that touches the OS."""
    if _shutdown_started.is_set():
        return
    _shutdown_started.set()
    logger.warning("Emergency cleanup: stopping WinDivert, disabling IP forwarding, clearing system proxy")
    try:
        proxy_engine.stop()
    except Exception as e:
        logger.error("Emergency cleanup failed for the proxy engine: %s", e)
    # Synchronous engine disposal (atexit/signal cannot await). This leaks
    # a handful of file descriptors on emergency exit but prevents a full
    # crash-loop fd exhaustion on normal restart cycles.
    from core.storage.database import engine as _db_engine
    try:
        import asyncio as _asyncio
        _loop = _asyncio.new_event_loop()
        _loop.run_until_complete(_db_engine.dispose())
        _loop.close()
    except Exception as _e:
        pass
    # Flush any pending audit records so they are not lost on crash/force-kill.
    from core.audit import flush_audit_sync
    flush_audit_sync()


async def _full_shutdown_cleanup() -> None:
    """Graceful teardown of MITM resources + OS state (idempotent)."""
    if _shutdown_started.is_set():
        return
    _shutdown_started.set()
    from api.routes.mitm import shutdown_mitm

    try:
        await shutdown_mitm()
    except Exception as e:
        logger.warning("shutdown_mitm during app shutdown failed: %s", e)
    proxy_engine.stop()


def _begin_delayed_exit(delay: float = 0.5) -> None:
    """Schedule a delayed graceful shutdown then exit.

    Must be called from within a running asyncio event loop (e.g. from an
    async FastAPI handler).
    """
    async def _exit_soon():
        await asyncio.sleep(delay)
        try:
            await _full_shutdown_cleanup()
        finally:
            os._exit(0)

    try:
        loop = asyncio.get_running_loop()
        loop.create_task(_exit_soon())
    except RuntimeError:
        # Called from a non-async context (e.g. signal handler or thread).
        # Fall back to emergency synchronous cleanup.
        logger.warning("Delayed exit called without a running event loop — using emergency cleanup")
        _emergency_cleanup()
        os._exit(0)


@app.post("/api/shutdown")
async def request_shutdown(request: Request):
    """Ask the backend to flush all network state and exit.

    Localhost-only: the Electron shell calls this on quit so the backend can
    release IP forwarding / firewall rules cleanly instead of being killed.
    """
    client_host = request.client.host if request.client else ""
    if client_host not in ("127.0.0.1", "::1", "localhost"):
        raise HTTPException(status_code=403, detail="Shutdown endpoint is localhost-only")
    logger.info("Shutdown requested via API — flushing network state and exiting")
    _begin_delayed_exit()
    return {"status": "shutting_down"}


def _signal_handler(signum, _frame):
    logger.warning("Received signal %s — running emergency cleanup", signum)
    _emergency_cleanup()
    os._exit(0)


import atexit as _atexit
import signal as _signal

# Records which signals got a cleanup handler — lets tests verify wiring
# without poking the live handler registry (pytest owns SIGINT too).
_SIGNAL_HANDLERS_REGISTERED: list[str] = []

# The test suite imports this module, so the *implicit* atexit cleanup used to
# clear the developer's Windows system proxy on every pytest run. Tests set
# NYX_SKIP_OS_CLEANUP; explicit calls (shutdown API, signal handler) still run.
if not os.environ.get("NYX_SKIP_OS_CLEANUP"):
    _atexit.register(_emergency_cleanup)
for _sig_name in ("SIGINT", "SIGTERM", "SIGBREAK"):
    _sig = getattr(_signal, _sig_name, None)
    if _sig is not None:
        try:
            _signal.signal(_sig, _signal_handler)
            _SIGNAL_HANDLERS_REGISTERED.append(_sig_name)
        except (ValueError, OSError):
            pass

from core.api_auth import verify_api_key
app.middleware("http")(verify_api_key)


@app.middleware("http")
async def add_security_headers(request, call_next):
    """Headers that browsers only honor outside a meta tag.

    ``frame-ancestors`` is ignored when delivered through
    ``<meta http-equiv>`` (Chrome logs a console error), so the clickjacking
    guard is sent as a response header. A CSP header and the document's meta
    policy are both enforced; they do not replace each other.
    """
    response = await call_next(request)
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    if "content-security-policy" not in response.headers:
        response.headers["Content-Security-Policy"] = "frame-ancestors 'none'"
    return response

from fastapi.responses import HTMLResponse, PlainTextResponse, Response

from api.routes.system import router as system_router
app.include_router(system_router)

# Keep a reference to the CA portal manager for system.py to use
_ca_portal = None


@app.exception_handler(Exception)
async def global_exception_handler(request, exc):
    import traceback
    import uuid as _uuid

    from core.metrics import registry as _metrics
    _metrics.inc("http_errors_5xx_total")

    request_id = str(_uuid.uuid4())[:8]
    logger.error(
        "Unhandled exception [%s] %s %s: %s\n%s",
        request_id,
        request.method,
        request.url.path,
        exc,
        traceback.format_exc(),
    )
    from fastapi.responses import JSONResponse

    # Never leak internal exception details to the client — they can expose
    # filesystem paths, SQL fragments and library versions. The full traceback
    # is in the server log, correlated by request_id.
    return JSONResponse(
        status_code=500,
        content={"detail": "Internal server error", "request_id": request_id},
    )

from starlette.exceptions import HTTPException as StarletteHTTPException
@app.exception_handler(StarletteHTTPException)
async def http_exception_handler(request, exc):
    from fastapi.responses import JSONResponse, FileResponse
    if exc.status_code == 404:
        if request.url.path.startswith("/api/") or request.url.path.startswith("/ws/"):
            return JSONResponse(status_code=404, content={"detail": "Not found"})
        index_path = FRONTEND_DIST / "index.html"
        if index_path.exists():
            return FileResponse(str(index_path))
    return JSONResponse(status_code=exc.status_code, content={"detail": str(exc.detail)})


@app.websocket("/ws/traffic")
async def traffic_websocket(ws: WebSocket):
    from core.api_auth import validate_ws_origin, validate_ws_token

    if not validate_ws_origin(ws):
        # Foreign origin (another web page scripting this socket) - refuse the
        # upgrade before accepting, so no traffic is ever streamed to it.
        logger.warning("Rejected WebSocket connection from foreign origin: %s", ws.headers.get("origin", ""))
        await ws.close(code=1008)
        return
    if not validate_ws_token(ws):
        # Token mode: no Origin is not proof of trust. A local process that did
        # not read NYX_HOME/session.token must not stream captured traffic.
        logger.warning("Rejected WebSocket connection without a valid session token")
        await ws.close(code=1008)
        return
    if ws_manager:
        await ws_manager.connect(ws)
        try:
            while True:
                await ws.receive_text()
        except WebSocketDisconnect:
            await ws_manager.disconnect(ws)


from api.routes.sessions import router as sessions_router
from api.routes.workbench import router as workbench_router
from api.routes.repeater import router as repeater_router, service as repeater_service
from api.routes.scanner import router as scanner_router
from api.routes.decoder import router as decoder_router
from api.routes.match_replace import router as match_replace_router
from api.routes.collaborator import router as collaborator_router
from api.routes.reporter import router as reporter_router
from api.routes.fuzzer import router as fuzzer_router
from api.routes.crawler import router as crawler_router
from api.routes.sequencer import router as sequencer_router
from api.routes.api_inspector import router as api_inspector_router
from api.routes.active_scanner import router as active_scanner_router
from api.routes.source_scan import router as source_scan_router
from api.routes.interceptor import router as interceptor_router
from api.routes.session_handling import router as session_handling_router
from api.routes.comparer import router as comparer_router
from api.routes.search import router as search_router
from api.routes.auth_testing import router as auth_testing_router
from api.routes.websocket_intercept import router as websocket_intercept_router
from api.routes.ws_replay import router as ws_replay_router
from api.routes.attack_path import router as attack_path_router
from api.routes.roe import router as roe_router
from api.routes.verifier import router as verifier_router
from api.routes.imports import router as imports_router
from api.routes.ab_test import router as ab_test_router
from api.routes.projects import router as projects_router
from api.routes.scan_jobs import router as scan_jobs_router
from api.routes.automation import router as automation_router
from api.routes.content_discovery import router as content_discovery_router
from api.routes.wordlists import router as wordlists_router
from api.routes.organizer import router as organizer_router
from api.routes.inspector import router as inspector_router
from api.routes.clickbandit import router as clickbandit_router
from api.routes.target_scope import router as scope_router
from api.routes.proxy_config import router as proxy_config_router
from api.routes.pipeline import router as pipeline_router
from api.routes.smart_triage import router as triage_router
from api.routes.automations import router as automations_router
from api.routes.live_audit import router as live_audit_router
from api.routes.dashboard import router as dashboard_router
from api.routes.scan_policies import router as scan_policies_router
from api.routes.settings import router as settings_router
from api.routes.stealth import router as stealth_router
from api.routes.mitm import router as mitm_router, init_mitm
from api.routes.proxy import router as proxy_router, init_proxy
from api.routes.auth_scan import router as auth_scan_router
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pathlib import Path
import sys

from api.routes.auto_exploit import router as auto_exploit_router
from api.routes.custom_scanner import router as custom_scanner_router
from api.routes.recommendations import router as recommendations_router, init_recommender
from api.routes.compliance import router as compliance_router
from api.routes.network import router as network_router
from api.routes.sensors import router as sensors_router
from api.routes.remote_interception import router as remote_interception_router
from core.recommender.engine import RecommendationEngine

_env_frontend = os.environ.get("NYX_FRONTEND_DIST")
if _env_frontend:
    FRONTEND_DIST = Path(_env_frontend)
elif getattr(sys, 'frozen', False):
    FRONTEND_DIST = Path(sys.executable).parent.parent / "frontend"
else:
    FRONTEND_DIST = Path(__file__).parent.parent / "frontend" / "dist"

app.include_router(sessions_router)
app.include_router(workbench_router)
app.include_router(repeater_router)
app.include_router(scanner_router)
app.include_router(decoder_router)
app.include_router(match_replace_router)
app.include_router(collaborator_router)
app.include_router(reporter_router)
app.include_router(fuzzer_router)
app.include_router(crawler_router)
app.include_router(sequencer_router)
app.include_router(api_inspector_router)
app.include_router(active_scanner_router)
app.include_router(source_scan_router)
app.include_router(interceptor_router)
app.include_router(session_handling_router)
app.include_router(comparer_router)
app.include_router(search_router)
app.include_router(auth_testing_router)
app.include_router(websocket_intercept_router)
app.include_router(ws_replay_router)
app.include_router(attack_path_router)
app.include_router(roe_router)
app.include_router(verifier_router)
app.include_router(imports_router)
app.include_router(ab_test_router)
app.include_router(projects_router)
app.include_router(scan_jobs_router)
app.include_router(automation_router)
app.include_router(content_discovery_router)
app.include_router(wordlists_router)
app.include_router(organizer_router)
app.include_router(inspector_router)
app.include_router(clickbandit_router)
app.include_router(scope_router)
app.include_router(proxy_config_router)
app.include_router(pipeline_router)
app.include_router(triage_router)
app.include_router(automations_router)
app.include_router(live_audit_router)
app.include_router(dashboard_router)
app.include_router(scan_policies_router)
app.include_router(settings_router)
app.include_router(stealth_router)
app.include_router(mitm_router)
app.include_router(proxy_router)
app.include_router(auth_scan_router)
app.include_router(auto_exploit_router)
app.include_router(custom_scanner_router)
app.include_router(recommendations_router)
app.include_router(compliance_router)
app.include_router(network_router)
app.include_router(sensors_router)
app.include_router(remote_interception_router)

from api.routes.backup import router as backup_router
from api.routes.session_tokens import router as session_tokens_router
app.include_router(backup_router)
app.include_router(session_tokens_router)

init_mitm(proxy_engine)
init_proxy(proxy_engine)


class SPAStaticFiles(StaticFiles):
    """Static mount with BrowserRouter fallback.

    ``createBrowserRouter`` uses real paths (``/workbench?tool=repeater``).
    Plain ``StaticFiles`` answers those with its own 404 before FastAPI's
    exception handler can return index.html, so a reload or a deep link showed
    "Not Found". Serve the shell for unknown non-API paths instead.
    """

    async def get_response(self, path: str, scope):
        response = await super().get_response(path, scope)
        if response.status_code == 404:
            return await super().get_response("index.html", scope)
        return response


if FRONTEND_DIST.exists():
    app.mount("/", SPAStaticFiles(directory=str(FRONTEND_DIST), html=True), name="frontend")

if __name__ == "__main__":
    import uvicorn

    # The shell picks a free port and passes it in API_PORT, then loads the
    # window on exactly that port. When API_PORT was given explicitly we MUST
    # bind it: silently moving to another port left the window pointing at a
    # port nothing listens on, which is the black screen users saw. Only a
    # direct manual launch (no API_PORT in the environment) is allowed to
    # walk to the next free port.
    _api_port = settings.API_PORT
    _port_was_forced = bool(os.environ.get("API_PORT"))
    if not _port_was_forced:
        from core.netports import pick_free_port

        _api_port = pick_free_port(settings.API_PORT, host=settings.API_HOST or "127.0.0.1")
        if _api_port != settings.API_PORT:
            logger.warning(
                "API port %d is busy; listening on %d instead",
                settings.API_PORT,
                _api_port,
            )
            settings.API_PORT = _api_port

    # The OOB checks and the auto-exploit engine call the API through this URL.
    # When the API moves (busy 8000, or a port chosen by the desktop shell) the
    # default would keep pointing at the old port and every collaborator call
    # would fail. Follow the bound port for the built-in local default; keep an
    # operator's environment/.env override untouched.
    _collab_default = settings.COLLABORATOR_URL.rstrip("/")
    if not os.environ.get("COLLABORATOR_URL") and _collab_default in (
        "http://localhost:8000",
        "http://127.0.0.1:8000",
    ):
        settings.COLLABORATOR_URL = f"http://127.0.0.1:{_api_port}"

    uvicorn.run(app, host=settings.API_HOST, port=_api_port)
