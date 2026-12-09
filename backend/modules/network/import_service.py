"""Offline PCAP/PCAPNG import.

Replays a capture file through the normal ``NetworkEngine`` pipeline (packet
summaries, TCP/UDP reassembly, protocol decoders, QUIC aggregation) without
starting a sniffer. The engine is created in offline mode so wall-clock idle
eviction never drops historical streams, and the whole replay runs in the
caller's worker thread (the service is synchronous; the route calls it via
``asyncio.to_thread``).
"""
import asyncio
import logging
import time
from dataclasses import dataclass
from pathlib import Path

from core.network.pcap import PCAPFormatError, open_capture_reader
from modules.network.engine import NetworkEngine

logger = logging.getLogger(__name__)

DEFAULT_MAX_FILE_BYTES = 50 * 1024 * 1024
DEFAULT_MAX_PACKETS = 200_000
DEFAULT_MAX_SECONDS = 30.0


class PCAPImportError(ValueError):
    """Base error for a rejected offline import (mapped to HTTP 4xx)."""


class PCAPTooLargeError(PCAPImportError):
    """The uploaded file exceeds the import size cap."""


class PCAPLimitError(PCAPImportError):
    """The capture exceeds the packet or time budget."""


@dataclass
class PCAPImportResult:
    engine: NetworkEngine
    filename: str
    packets: int
    frames: int
    streams: int
    udp_flows: int
    duration_ms: int


class PCAPImportService:
    """Parse a capture file into a populated, offline NetworkEngine."""

    def __init__(
        self,
        max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
        max_packets: int = DEFAULT_MAX_PACKETS,
        max_seconds: float = DEFAULT_MAX_SECONDS,
    ):
        self.max_file_bytes = max_file_bytes
        self.max_packets = max_packets
        self.max_seconds = max_seconds

    def import_file(self, path: Path, filename: str = "capture.pcap") -> PCAPImportResult:
        path = Path(path)
        try:
            size = path.stat().st_size
        except OSError as e:
            raise PCAPImportError("cannot read the uploaded capture file") from e
        if size <= 0:
            raise PCAPImportError("empty capture file")
        if size > self.max_file_bytes:
            raise PCAPTooLargeError(
                f"capture file too large (max {self.max_file_bytes // (1024 * 1024)} MB)"
            )

        try:
            reader = open_capture_reader(path)
        except PCAPFormatError as e:
            raise PCAPImportError(str(e)) from e

        engine = NetworkEngine(
            interface="offline-import",
            adaptive=False,
            offline=True,
        )
        started = time.monotonic()
        count = 0

        async def _drain() -> None:
            nonlocal count
            for pkt in reader.packets():
                if count >= self.max_packets:
                    raise PCAPLimitError(
                        f"too many packets (max {self.max_packets})"
                    )
                if time.monotonic() - started > self.max_seconds:
                    raise PCAPLimitError(
                        f"import exceeded the {self.max_seconds:.0f}s budget"
                    )
                await engine._handle_packet(pkt)
                count += 1

        try:
            asyncio.run(_drain())
        except PCAPFormatError as e:
            raise PCAPImportError(str(e)) from e
        finally:
            reader.close()

        result = PCAPImportResult(
            engine=engine,
            filename=filename,
            packets=count,
            frames=engine.frames_emitted,
            streams=len(engine.tcp_reassembler.get_all_streams()),
            udp_flows=len(engine.udp_tracker.get_all_flows()),
            duration_ms=int((time.monotonic() - started) * 1000),
        )
        logger.info(
            "Imported %s: %d packets, %d frames, %d streams, %d UDP flows in %dms",
            filename, result.packets, result.frames, result.streams,
            result.udp_flows, result.duration_ms,
        )
        return result
