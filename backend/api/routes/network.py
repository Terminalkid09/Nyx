"""REST API routes for the network layer.

Endpoints:
  GET  /api/network/status              — engine state + live stats
  POST /api/network/capture/start       — start capture on an interface
  POST /api/network/capture/stop        — stop and report packet count
  GET  /api/network/packets             — recent packet summaries
  GET  /api/network/frames              — recent protocol frames
  GET  /api/network/streams             — TCP streams + UDP flows
  GET  /api/network/streams/{id}/frames — frames of one stream
  GET  /api/network/export              — download recent packets as .pcap or .pcapng
  WS   /api/network/ws/live             — live stats + frames

HTTP/TLS streams carry a `link` hint pointing at the Proxy tab: the packet
view intentionally does NOT parse HTTP/TLS — mitmproxy (LoggerAddon) already
captures those flows, so the UI links to them instead.
"""
import asyncio
import logging
import os
import re
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal, Optional

from fastapi import (
    APIRouter,
    HTTPException,
    Query,
    Request,
    WebSocket,
    WebSocketDisconnect,
)
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field, field_validator
from starlette.background import BackgroundTask

from core.network.capture import MAX_SNAPLEN, MIN_SNAPLEN
from core.network.pcap import PCAPNGWriter, PCAPWriter
from core.network.protocols.base import FiveTuple
from core.network.stats import StatsCollector

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/network", tags=["network"])

_network_engine = None
# The last stopped capture. Its bounded buffers stay readable (packets,
# frames, streams, QUIC, .pcap export) until a new capture starts, so Stop no
# longer wipes the capture the user just made.
_last_engine = None
_last_meta: Optional[dict] = None
_capture_task: Optional[asyncio.Task] = None
_event_bus = None
_stats_collector = StatsCollector()
_stats_task = None
_pcap_rotation_task = None
_cleanup_task = None
# Serialises start/stop: two concurrent POST /capture/start requests would
# otherwise BOTH pass the ``if not _network_engine`` guard and create two
# orphaned engines (the second overwrites the global, the first keeps
# sniffing with no handle). Python 3.10+ locks are loop-agnostic, so a
# module-level asyncio.Lock is safe.
_capture_lock = asyncio.Lock()

_TLS_PORTS = (443, 8443, 9443, 993, 995, 5223, 8883)
_HTTP_PORTS = (80, 8080, 8000, 8888)

# Response windows must match NetworkEngine's default bounded buffers
# (max_packets=1000, max_frames=500). Without an explicit ceiling a "limit"
# of 0 or a negative number broadens the slice instead of narrowing it:
# items[-0:] and items[-(-1):] both return (almost) the whole buffer.
MAX_PACKET_LIMIT = 1000
MAX_FRAME_LIMIT = 500
MAX_STREAM_FRAME_LIMIT = 1000

# BPF filters are compiled by libpcap/Npcap, a C parser. Keep that attack
# surface small: 512 chars is ~20x the default filter, and the allowlist
# rejects control characters/NUL (a NUL silently truncates the C string),
# quotes, backslashes and shell punctuation that the BPF grammar never needs.
MAX_BPF_FILTER_LEN = 512
_BPF_ALLOWED = re.compile(r"^[A-Za-z0-9 \t()\[\]!<>=&|+\-*/.:_%]*$")

# User-supplied PCAP targets are bare filenames inside this directory. The
# API used to hand ``pcap_path`` straight to ``open(path, "wb")``, so an
# authenticated caller could truncate/overwrite any file the process can
# write (SSH keys, the SQLite DB, source files) or point the capture at a
# device/file that fills the disk.
CAPTURE_DIR = Path("captures")
MAX_PCAP_NAME_LEN = 128
_PCAP_NAME_ALLOWED = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._-]*\.pcap$")

# Offline PCAP import: a separate engine so a replayed file never mixes with a
# live capture. Read endpoints fall back to it when no capture is running.
_import_engine = None
_import_meta: Optional[dict] = None
_import_lock = asyncio.Lock()
MAX_IMPORT_BYTES = 50 * 1024 * 1024
MAX_IMPORT_FILENAME_LEN = 128


class _LiveFeed:
    """Pushes periodic stats + live frames to per-connection queues."""

    def __init__(self, collector: StatsCollector, interval: float = 1.0):
        self._collector = collector
        self._interval = interval
        self._queues: list[asyncio.Queue] = []
        self._task: Optional[asyncio.Task] = None
        self._running = False

    def start(self):
        if self._running:
            return
        self._running = True
        self._task = asyncio.create_task(self._loop())

    def stop(self):
        self._running = False
        if self._task:
            self._task.cancel()
            self._task = None

    def subscribe(self) -> asyncio.Queue:
        q: asyncio.Queue = asyncio.Queue(maxsize=100)
        self._queues.append(q)
        return q

    def unsubscribe(self, q: asyncio.Queue):
        if q in self._queues:
            self._queues.remove(q)

    def _put(self, q: asyncio.Queue, msg: dict):
        try:
            q.put_nowait(msg)
        except asyncio.QueueFull:
            # Consumer is behind — drop the stale entry, keep the newest.
            try:
                q.get_nowait()
                q.put_nowait(msg)
            except asyncio.QueueEmpty:
                pass

    def push_frame(self, frame_dict: dict):
        for q in list(self._queues):
            self._put(q, {"type": "frame", "data": frame_dict})

    async def _loop(self):
        while self._running:
            try:
                stats = self._current_stats()
                for q in list(self._queues):
                    self._put(q, {"type": "stats", "data": stats.to_dict()})
                await asyncio.sleep(self._interval)
            except asyncio.CancelledError:
                break
            except Exception as e:
                logger.debug("Live feed error: %s", e)
                await asyncio.sleep(self._interval)

    def _current_stats(self):
        tcp = udp = 0
        if _network_engine is not None:
            tcp = len(_network_engine.tcp_reassembler.get_all_streams())
            udp = len(_network_engine.udp_tracker.get_all_flows())
        return self._collector.get_stats(tcp, udp)


_live_feed = _LiveFeed(_stats_collector)


def init_network(event_bus=None, engine=None):
    """Wire the capture engine + event bus (called from main.py)."""
    global _event_bus, _network_engine
    _event_bus = event_bus
    if engine is not None:
        _network_engine = engine
        engine.on_frame(_live_feed.push_frame)
    _live_feed.start()


async def shutdown_network():
    """Stop the live feed and the engine (called from main.py lifespan)."""
    global _network_engine, _capture_task
    _live_feed.stop()
    _clear_import()
    engine = _network_engine
    _network_engine = None
    if engine is not None:
        try:
            await engine.stop()
        except Exception as e:
            logger.warning("Network engine stop during shutdown failed: %s", e)
    if _capture_task is not None:
        _capture_task.cancel()
        try:
            await _capture_task
        except asyncio.CancelledError:
            pass
        _capture_task = None


# ── models ──────────────────────────────────────────────────────────────────


class NetworkStatus(BaseModel):
    running: bool
    interface: str
    bpf_filter: str
    pcap_path: Optional[str]
    stats: dict
    tcp_streams: int
    udp_flows: int
    packets_buffered: int
    frames_buffered: int
    interface_changes: int = 0  # watchdog rebinds this session (adaptive capture)
    # Network-layer defenses/tooling status (absent-safe for older engines).
    udp_modifier: Optional[dict] = None
    icmp_detector: Optional[dict] = None
    arp_detector: Optional[dict] = None
    # Aggregated QUIC connection summaries (one row per DCID, not per datagram).
    quic_connections: int = 0
    smb_connections: int = 0
    # "live" | "stopped" | "import" | "idle" — the read endpoints serve the
    # last stopped capture or the import engine while no capture is running.
    mode: str = "idle"
    import_file: Optional[str] = None
    import_packets: int = 0
    # Present in "stopped": when the snapshot was taken and what it holds.
    last_capture: Optional[dict] = None


class CaptureStartRequest(BaseModel):
    interface: str
    # Matches core.config's NETWORK_BPF_FILTER default: a narrower "tcp or
    # udp" silently drops ARP/ICMP frames the UI advertises support for.
    bpf_filter: str = "tcp or udp or arp or icmp"
    # Bounds: 64 bytes is one minimum Ethernet frame, 262144 is libpcap's
    # MAXIMUM_SNAPLEN. Anything else is rejected/clamped by the backend.
    snaplen: int = Field(default=65535, ge=MIN_SNAPLEN, le=MAX_SNAPLEN)
    promisc: bool = True
    # Bare filename under CAPTURE_DIR — see _safe_pcap_path.
    pcap_path: Optional[str] = None

    @field_validator("bpf_filter")
    @classmethod
    def _validate_bpf_filter(cls, value: str) -> str:
        # Check the raw string first: stripping a multi-megabyte run of spaces
        # must not turn an oversized payload into an accepted filter.
        if len(value) > MAX_BPF_FILTER_LEN:
            raise ValueError(
                f"BPF filter too long (max {MAX_BPF_FILTER_LEN} characters)"
            )
        value = value.strip()
        if not _BPF_ALLOWED.fullmatch(value):
            raise ValueError(
                "BPF filter contains unsupported characters (allowed: "
                "letters, digits, spaces and ()[]!<>=&|+-*/.:_%)"
            )
        return value

    @field_validator("pcap_path")
    @classmethod
    def _validate_pcap_path(cls, value: Optional[str]) -> Optional[str]:
        if value is None:
            return None
        # Store the resolved absolute path so the handler writes exactly the
        # file that was validated (no second resolution against CWD).
        return str(_safe_pcap_path(value))


class CaptureStopResponse(BaseModel):
    packets_captured: int
    pcap_path: Optional[str]


class StreamSummary(BaseModel):
    stream_id: str
    five_tuple: dict
    transport: str  # "tcp" | "udp"
    frame_count: int
    start_time: datetime
    last_seen: datetime
    bytes_total: int
    sni: Optional[str] = None
    link: Optional[dict] = None  # {"type": "proxy", "protocol": "http"|"tls"}


class FrameSummary(BaseModel):
    frame_type: str
    timestamp: datetime
    data: dict


# ── helpers ─────────────────────────────────────────────────────────────────


def _stream_id(ft: FiveTuple) -> str:
    return f"{ft.src_ip}-{ft.dst_ip}-{ft.src_port}-{ft.dst_port}-{ft.protocol}"


def _five_tuple_to_dict(ft: FiveTuple) -> dict:
    return {
        "src_ip": ft.src_ip,
        "dst_ip": ft.dst_ip,
        "src_port": ft.src_port,
        "dst_port": ft.dst_port,
        "protocol": ft.protocol,
    }


def _proxy_link(ft: FiveTuple) -> Optional[dict]:
    """Hint for the UI: HTTP/TLS flows live in the mitmproxy Proxy tab."""
    if ft.protocol != 6:
        return None
    if ft.dst_port in _HTTP_PORTS:
        return {"type": "proxy", "protocol": "http"}
    if ft.dst_port in _TLS_PORTS:
        return {"type": "proxy", "protocol": "tls"}
    return None


def _read_engine():
    """Engine served by read-only endpoints: live, import, else last stopped.

    Keeping the stopped engine referenced preserves its bounded buffers: the
    old code dropped it, so the packets/frames/streams and the .pcap export
    vanished the moment Stop completed.
    """
    return _network_engine or _import_engine or _last_engine


def _clear_import() -> None:
    """Drop the offline import (it owns no sniffer or writer)."""
    global _import_engine, _import_meta
    _import_engine = None
    _import_meta = None


def _safe_import_filename(value: str) -> str:
    """Display-only label for an import; never used as a filesystem path."""
    name = str(value or "").replace("\\", "/").split("/")[-1].strip()
    name = "".join(ch for ch in name if ch.isprintable())
    name = name[:MAX_IMPORT_FILENAME_LEN].strip()
    return name or "capture.pcap"


def _safe_pcap_path(value: str) -> Path:
    """Resolve a user-supplied PCAP filename inside :data:`CAPTURE_DIR`.

    ``pcap_path`` is a name, never a path: absolute paths, directory
    separators, drive letters/ADS colons and ``..`` are rejected, and the
    resolved target must stay under the capture directory — a planted symlink
    cannot redirect the write either. Raises ValueError with a user-safe
    message (surfaced as a 422 by the request model).
    """
    name = value.strip()
    if not name or len(name) > MAX_PCAP_NAME_LEN:
        raise ValueError(
            f"pcap_path must be a filename of at most {MAX_PCAP_NAME_LEN} "
            "characters"
        )
    if "/" in name or "\\" in name or ":" in name or ".." in name:
        raise ValueError(
            "pcap_path must be a bare filename inside the captures directory"
        )
    if not _PCAP_NAME_ALLOWED.fullmatch(name):
        raise ValueError(
            "pcap_path must end in .pcap and contain only letters, digits, "
            "'.', '_' or '-'"
        )
    base = CAPTURE_DIR.resolve()
    candidate = (base / name).resolve()
    if not candidate.is_relative_to(base):
        raise ValueError("pcap_path escapes the captures directory")
    return candidate


# ── endpoints ───────────────────────────────────────────────────────────────


@router.get("/status", response_model=NetworkStatus)
async def get_status():
    engine = _network_engine
    read_engine = _read_engine()
    if not read_engine:
        return NetworkStatus(
            running=False,
            interface="",
            bpf_filter="",
            pcap_path=None,
            stats=_stats_collector.get_stats(0, 0).to_dict(),
            tcp_streams=0,
            udp_flows=0,
            packets_buffered=0,
            frames_buffered=0,
            interface_changes=0,
            mode="idle",
        )

    tcp_count = len(read_engine.tcp_reassembler.get_all_streams())
    udp_count = len(read_engine.udp_tracker.get_all_flows())
    if engine is not None:
        stats = _stats_collector.get_stats(tcp_count, udp_count)
    else:
        # Offline import: keep its own collector so live counters are untouched
        # and switching back to a capture does not mix the two.
        collector = getattr(read_engine, "stats_collector", None) or _stats_collector
        stats = collector.get_stats(tcp_count, udp_count)

    stopped = engine is None and read_engine is _last_engine
    mode = (
        "live" if engine is not None
        else "import" if read_engine is _import_engine
        else "stopped"
    )
    meta = _last_meta or {}

    return NetworkStatus(
        running=engine is not None,
        interface=engine.interface if engine is not None else meta.get("interface", ""),
        bpf_filter=engine.bpf_filter if engine is not None else meta.get("bpf_filter", ""),
        pcap_path=engine.pcap_path if engine is not None else meta.get("pcap_path"),
        stats=stats.to_dict(),
        tcp_streams=tcp_count,
        udp_flows=udp_count,
        packets_buffered=len(read_engine.recent_packets),
        frames_buffered=len(read_engine.recent_frames),
        interface_changes=getattr(engine, "interface_changes", 0) if engine else 0,
        udp_modifier=(
            engine.udp_modifier.status()
            if engine is not None and hasattr(engine, "udp_modifier") else None
        ),
        icmp_detector=(
            engine.icmp_detector.status()
            if engine is not None and hasattr(engine, "icmp_detector") else None
        ),
        arp_detector=(
            engine.arp_detector.status()
            if engine is not None and hasattr(engine, "arp_detector") else None
        ),
        quic_connections=len(getattr(read_engine, "quic_connections", {}) or {}),
        smb_connections=len(getattr(read_engine, "smb_connections", {}) or {}),
        mode=mode,
        import_file=(_import_meta or {}).get("filename"),
        import_packets=(_import_meta or {}).get("packets", 0),
        last_capture=meta if stopped else None,
    )


@router.get("/quic")
async def get_quic_connections():
    """Aggregated QUIC connection summaries — one entry per connection ID."""
    engine = _read_engine()
    if not engine:
        return []
    conns = getattr(engine, "quic_connections", None) or {}
    return sorted(
        conns.values(),
        key=lambda c: c.get("last_seen") or c.get("first_seen") or "",
        reverse=True,
    )


@router.get("/smb")
async def get_smb_connections():
    """Aggregated SMB connection summaries — metadata only, one entry per TCP connection."""
    engine = _read_engine()
    if not engine:
        return []
    conns = getattr(engine, "smb_connections", None) or {}
    return sorted(
        conns.values(),
        key=lambda c: c.get("last_seen") or c.get("first_seen") or "",
        reverse=True,
    )


@router.get("/interfaces")
async def list_interfaces():
    """Capturable interfaces for the UI dropdown.

    Each entry: {name, is_up, is_loopback, ipv4, is_default} — is_default
    marks the interface owning the default route (what "auto" would pick).
    """
    from core.network.capture import list_capture_interfaces
    # Enumeration calls resolve_active_interface() (scapy routing resync +
    # psutil polling) — seconds on Windows with VPN adapters. Never on the
    # event loop, or it freezes every other request behind it.
    return await asyncio.to_thread(list_capture_interfaces)


@router.post("/import", response_model=dict)
async def import_pcap(
    request: Request,
    filename: str = Query("capture.pcap", max_length=MAX_IMPORT_FILENAME_LEN),
):
    """Load a PCAP/PCAPNG file into the offline engine.

    The body is the raw file (no multipart dependency). The upload is streamed
    to a private temp file with a hard byte cap, parsed in a worker thread and
    then swapped in; read-only endpoints serve it while no live capture runs.
    """
    global _import_engine, _import_meta

    if _network_engine:
        raise HTTPException(
            status_code=409,
            detail="Stop the live capture before importing a PCAP",
        )

    content_length = request.headers.get("content-length")
    if content_length:
        try:
            if int(content_length) > MAX_IMPORT_BYTES:
                raise HTTPException(
                    status_code=413,
                    detail=(
                        "PCAP too large "
                        f"(max {MAX_IMPORT_BYTES // (1024 * 1024)} MB)"
                    ),
                )
        except ValueError:
            pass  # chunked/invalid header: the streaming cap still applies

    safe_name = _safe_import_filename(filename)

    async with _import_lock:
        if _network_engine:
            raise HTTPException(
                status_code=409,
                detail="A live capture started during the import",
            )

        fd, tmp_path = tempfile.mkstemp(suffix=".pcap", prefix="nyx-import-")
        size = 0
        try:
            with os.fdopen(fd, "wb") as fh:
                async for chunk in request.stream():
                    if not chunk:
                        continue
                    size += len(chunk)
                    if size > MAX_IMPORT_BYTES:
                        raise HTTPException(
                            status_code=413,
                            detail=(
                                "PCAP too large "
                                f"(max {MAX_IMPORT_BYTES // (1024 * 1024)} MB)"
                            ),
                        )
                    fh.write(chunk)

            if size == 0:
                raise HTTPException(status_code=422, detail="Empty PCAP upload")

            from modules.network.import_service import (
                PCAPImportError,
                PCAPImportService,
                PCAPTooLargeError,
            )

            service = PCAPImportService(max_file_bytes=MAX_IMPORT_BYTES)
            try:
                result = await asyncio.to_thread(
                    service.import_file, Path(tmp_path), safe_name
                )
            except PCAPTooLargeError as e:
                raise HTTPException(status_code=413, detail=str(e)) from e
            except PCAPImportError as e:
                raise HTTPException(status_code=422, detail=str(e)) from e

            _import_engine = result.engine
            _import_meta = {
                "filename": result.filename,
                "packets": result.packets,
                "frames": result.frames,
                "streams": result.streams,
                "udp_flows": result.udp_flows,
                "duration_ms": result.duration_ms,
            }
            return {"status": "imported", **_import_meta}
        finally:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


@router.delete("/import", response_model=dict)
async def clear_import():
    """Drop the offline import so the lists return to live/idle."""
    async with _import_lock:
        _clear_import()
    return {"status": "cleared"}


@router.post("/capture/start", response_model=dict)
async def start_capture(request: CaptureStartRequest):
    global _network_engine, _capture_task, _last_engine, _last_meta

    async with _capture_lock:
        if _network_engine:
            raise HTTPException(status_code=409, detail="Capture already running")

        # A live capture replaces any offline import.
        async with _import_lock:
            _clear_import()

        from modules.network.engine import NetworkEngine

        engine = NetworkEngine(
            interface=request.interface,
            bpf_filter=request.bpf_filter,
            snaplen=request.snaplen,
            promisc=request.promisc,
            event_bus=_event_bus,
            stats_collector=_stats_collector,
        )

        pcap_path = request.pcap_path
        if pcap_path:
            # The model guarantees a bare name under CAPTURE_DIR; create the
            # directory on first use and translate the remaining filesystem
            # errors (permissions, disk) into a sanitised 500.
            try:
                Path(pcap_path).parent.mkdir(parents=True, exist_ok=True)
                writer = PCAPWriter(pcap_path)
                writer.open()
            except OSError as e:
                logger.warning("Cannot open pcap output %r: %s", pcap_path, e)
                raise HTTPException(
                    status_code=500,
                    detail="Could not open the pcap output file",
                ) from e
            engine.set_pcap_output(writer)

        _stats_collector.reset()
        _network_engine = engine
        engine.on_frame(_live_feed.push_frame)
        # Idempotent: normally started at boot by init_network(); restarting
        # here makes start_capture self-sufficient (e.g. after a failed boot
        # start stopped the feed).
        _live_feed.start()

        try:
            await engine.start()
        except Exception as e:
            _network_engine = None
            # Release the sniffer (if partially started) and the pcap file
            # descriptor — a failed start must not leak either.
            try:
                await engine.stop()
            except Exception:
                pass
            # Keep the raw exception (libpcap messages can include paths and
            # interface details) in the local log, not in the HTTP response.
            logger.warning(
                "Capture start failed on %r (BPF %r): %s",
                request.interface, request.bpf_filter, e,
            )
            raise HTTPException(
                status_code=500,
                detail="Capture start failed — check the interface and BPF filter",
            ) from e

        # The new capture replaces the previous snapshot only now that the
        # sniffer is actually running: a failed start keeps the last capture.
        _last_engine = None
        _last_meta = None

        _capture_task = asyncio.create_task(engine.run_async())

        # Wire the stats aggregation task to the engine's live collector
        from modules.network.tasks import StatsAggregationTask
        global _stats_task
        _stats_task = StatsAggregationTask(
            stats_collector=_stats_collector,
            output_dir="stats",
        )
        await _stats_task.start()

        # Wire the PCAP rotation task to receive every captured packet
        from modules.network.tasks import PCAPRotationTask
        global _pcap_rotation_task
        _pcap_rotation_task = PCAPRotationTask(
            base_path="captures/capture.pcap",
            max_size_mb=100,
            max_duration_seconds=3600,
        )
        await _pcap_rotation_task.start()
        engine.on_packet(_pcap_rotation_task.write_packet)

        # Wire the capture cleanup task (deletes old/oversized pcap files)
        from modules.network.tasks import CaptureCleanupTask
        global _cleanup_task
        _cleanup_task = CaptureCleanupTask(
            capture_dir="captures",
            max_age_days=7,
            max_size_mb=1024,
            interval_hours=6,
        )
        await _cleanup_task.start()

        return {
            "status": "started",
            "interface": request.interface,
            "pcap_path": request.pcap_path,
        }


@router.post("/capture/stop", response_model=CaptureStopResponse)
async def stop_capture():
    global _network_engine, _capture_task, _last_engine, _last_meta

    async with _capture_lock:
        if not _network_engine:
            return CaptureStopResponse(packets_captured=0, pcap_path=None)

        engine = _network_engine
        pcap_path = engine.pcap_path
        packet_count = _stats_collector._stats.packets_total

        # Stop the stats aggregation task
        global _stats_task, _pcap_rotation_task
        if _stats_task is not None:
            try:
                await _stats_task.stop()
            except Exception:
                pass
            _stats_task = None

        # Stop the PCAP rotation task
        global _pcap_rotation_task, _cleanup_task
        if _pcap_rotation_task is not None:
            try:
                await _pcap_rotation_task.stop()
            except Exception:
                pass
            _pcap_rotation_task = None

        # Stop the capture cleanup task
        if _cleanup_task is not None:
            try:
                await _cleanup_task.stop()
            except Exception:
                pass
            _cleanup_task = None

        await engine.stop()
        # Keep the stopped engine readable instead of dropping its buffers.
        _last_engine = engine
        _last_meta = {
            "stopped_at": datetime.now(timezone.utc).isoformat(),
            "packets": packet_count,
            "frames": len(engine.recent_frames),
            "interface": engine.interface,
            "bpf_filter": engine.bpf_filter,
            "pcap_path": pcap_path,
        }
        _network_engine = None

        task, _capture_task = _capture_task, None
        if task is not None:
            # Let the drain loop hand the packets already queued to the
            # decoders before cancelling: cancelling first threw away the
            # last moments of the capture. Await only on our own loop: a task
            # created by another loop (test hosts, embedded use) raises
            # "The future belongs to a different loop".
            try:
                same_loop = task.get_loop() is asyncio.get_running_loop()
            except RuntimeError:
                same_loop = False
            if same_loop and not task.done():
                try:
                    await asyncio.wait_for(task, timeout=2.0)
                except (asyncio.TimeoutError, asyncio.CancelledError):
                    pass
                except Exception:
                    pass
            if not task.done():
                try:
                    task.cancel()
                except RuntimeError:
                    pass  # its loop is gone; nothing left to cancel
                if same_loop:
                    try:
                        await task
                    except (asyncio.CancelledError, Exception):
                        pass

        return CaptureStopResponse(
            packets_captured=packet_count,
            pcap_path=pcap_path,
        )


@router.get("/packets")
async def get_packets(limit: int = Query(200, ge=1, le=MAX_PACKET_LIMIT)):
    engine = _read_engine()
    if not engine:
        return []
    return engine.get_packet_list(limit=limit)


@router.get("/packets/{seq}")
async def get_packet_detail(seq: int):
    """Wireshark-style dissection of one buffered packet (layer tree + hexdump).

    404 when there is no engine or the seq left the bounded packet buffer.
    """
    engine = _read_engine()
    if not engine:
        raise HTTPException(status_code=404, detail="No capture running")
    detail = engine.get_packet_detail(seq)
    if detail is None:
        raise HTTPException(status_code=404, detail=f"Packet {seq} not in buffer")
    return detail


@router.get("/frames")
async def get_frames(limit: int = Query(200, ge=1, le=MAX_FRAME_LIMIT)):
    engine = _read_engine()
    if not engine:
        return []
    return engine.get_frame_list(limit=limit)


@router.get("/streams", response_model=list[StreamSummary])
async def get_streams():
    engine = _read_engine()
    if not engine:
        return []

    summaries = []
    for stream in engine.tcp_reassembler.get_all_streams():
        ft = stream.five_tuple
        summaries.append(StreamSummary(
            stream_id=_stream_id(ft),
            five_tuple=_five_tuple_to_dict(ft),
            transport="tcp",
            frame_count=len(stream.frames),
            start_time=stream.start_time or datetime.now(),
            last_seen=stream.last_seen or datetime.now(),
            # Maintained incrementally at capture time (O(1)/frame) — the old
            # per-request sum() made /streams O(total frames) every 2s tick.
            bytes_total=getattr(stream, "bytes_total", 0),
            sni=stream.metadata.get("sni"),
            link=_proxy_link(ft),
        ))

    for flow in engine.udp_tracker.get_all_flows():
        ft = flow.five_tuple
        summaries.append(StreamSummary(
            stream_id=_stream_id(ft),
            five_tuple=_five_tuple_to_dict(ft),
            transport="udp",
            frame_count=len(flow.packets),
            start_time=flow.start_time or datetime.now(),
            last_seen=flow.last_seen or datetime.now(),
            bytes_total=getattr(flow, "bytes_total", 0),
            link=_proxy_link(ft),
        ))

    return summaries


@router.get("/streams/{stream_id}/frames", response_model=list[FrameSummary])
async def get_stream_frames(
    stream_id: str,
    limit: int = Query(100, ge=1, le=MAX_STREAM_FRAME_LIMIT),
):
    engine = _read_engine()
    if not engine:
        return []

    parts = stream_id.split("-")
    if len(parts) != 5:
        return []

    # Client-controlled path segment: int() used to raise (500) on anything
    # that was not numeric, and ports/protocols off the wire ranges were
    # accepted. Malformed ids are simply "no such stream".
    try:
        src_port, dst_port, protocol = int(parts[2]), int(parts[3]), int(parts[4])
    except ValueError:
        return []
    if (
        not (0 <= src_port <= 65535 and 0 <= dst_port <= 65535)
        or protocol not in (6, 17)
    ):
        return []

    five_tuple = FiveTuple(
        src_ip=parts[0],
        dst_ip=parts[1],
        src_port=src_port,
        dst_port=dst_port,
        protocol=protocol
    )

    stream = engine.tcp_reassembler.get_stream(five_tuple)
    if not stream:
        flow = engine.udp_tracker.get_flow(five_tuple)
        if not flow:
            return []
        frames = []
        for pkt in flow.packets[-limit:]:
            frames.append(FrameSummary(
                frame_type="udp_packet",
                timestamp=pkt.timestamp,
                data={"length": pkt.length, "payload": pkt.payload[:100].hex()}
            ))
        return frames

    frames = []
    for f in stream.frames[-limit:]:
        frames.append(FrameSummary(
            frame_type="tcp_frame",
            timestamp=f.timestamp,
            data={
                "seq": f.seq_start,
                "end_seq": f.seq_end,
                "flags": f.flags,
                "payload_length": len(f.payload),
                "is_client": f.is_client,
                "payload": f.payload[:100].hex(),
            }
        ))
    return frames


@router.get("/export")
async def export_pcap(format: Literal["pcap", "pcapng"] = Query("pcap")):
    """Download the buffered packets as a .pcap or .pcapng file."""
    engine = _read_engine()
    if not engine or not engine.recent_raw_packets:
        raise HTTPException(status_code=404, detail="Nothing to export — start a capture first")

    suffix = ".pcapng" if format == "pcapng" else ".pcap"
    fd, path = tempfile.mkstemp(suffix=suffix, prefix="nyx-network-")
    os.close(fd)

    writer = PCAPNGWriter(path) if format == "pcapng" else PCAPWriter(path)
    try:
        writer.open()
        for pkt in engine.recent_raw_packets:
            writer.write_packet(pkt)
    finally:
        # Never leak the temp file/fd if a packet write fails mid-export.
        writer.close()

    return FileResponse(
        path,
        filename=f"nyx-network-capture{suffix}",
        media_type=(
            "application/x-pcapng"
            if format == "pcapng"
            else "application/vnd.tcpdump.pcap"
        ),
        background=BackgroundTask(os.unlink, path),
    )


@router.websocket("/ws/live")
async def websocket_live(websocket: WebSocket):
    from core.api_auth import validate_ws_origin, validate_ws_token

    if not validate_ws_origin(websocket):
        logger.warning("Rejected network WebSocket from foreign origin")
        await websocket.close(code=1008)
        return
    if not validate_ws_token(websocket):
        logger.warning("Rejected network WebSocket without a valid session token")
        await websocket.close(code=1008)
        return

    await websocket.accept()

    # Immediate snapshot so the UI renders before the first tick.
    await websocket.send_json({
        "type": "stats",
        "data": _live_feed._current_stats().to_dict(),
    })

    queue = _live_feed.subscribe()
    try:
        while True:
            msg = await queue.get()
            await websocket.send_json(msg)
    except WebSocketDisconnect:
        pass
    except Exception as e:
        logger.debug("Network WebSocket error: %s", e)
    finally:
        _live_feed.unsubscribe(queue)
