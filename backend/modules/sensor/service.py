"""Controller-side ingestion of Nyx Sensor events.

Each paired sensor gets its own NetworkEngine pipeline, so forwarded frames go
through the exact same decoders (DNS, DHCP, ARP, ICMP, QUIC, TCP reassembly)
and expose the same packet/frame/QUIC shapes as local capture and PCAP import.
The controller re-checks the sensor scope before decoding (defence in depth):
a sensor bug or a stolen token cannot inject traffic outside the allowlist.
"""
from __future__ import annotations

import asyncio
import base64
import logging
from datetime import datetime, timezone
from typing import Any, Callable, Optional

from core.network.capture import MAX_SNAPLEN, RawPacket
from modules.sensor.registry import SensorRegistry
from modules.sensor.wire import (
    SUPPORTED_LINKTYPES,
    endpoints_in_scope,
    extract_endpoints,
)

logger = logging.getLogger(__name__)

ONLINE_WINDOW_SECONDS = 30.0


def _parse_timestamp(value: Any) -> datetime:
    """Accept RFC3339 strings or Unix epoch seconds; return local-naive UTC."""
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return datetime.fromtimestamp(float(value), timezone.utc).replace(
            tzinfo=None
        ).astimezone().replace(tzinfo=None)
    if not isinstance(value, str) or not value.strip():
        raise ValueError("timestamp is required")
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    parsed = datetime.fromisoformat(text)
    if parsed.tzinfo is not None:
        # Engine timestamps are naive local wall-clock times (datetime.now()).
        parsed = parsed.astimezone().replace(tzinfo=None)
    return parsed


class SensorManager:
    """Owns per-sensor decode engines and runtime counters."""

    def __init__(
        self,
        registry: SensorRegistry,
        engine_factory: Optional[Callable[[str], Any]] = None,
    ):
        self.registry = registry
        self._engine_factory = engine_factory
        self._engines: dict[str, Any] = {}
        self._stats: dict[str, dict] = {}
        self._locks: dict[str, asyncio.Lock] = {}

    # ── internals ────────────────────────────────────────────────────────
    def _new_engine(self, sensor_id: str):
        if self._engine_factory is not None:
            return self._engine_factory(sensor_id)
        from modules.network.engine import NetworkEngine

        return NetworkEngine(
            interface=f"sensor:{sensor_id}",
            adaptive=False,
            offline=False,
        )

    def _get_engine(self, sensor_id: str):
        engine = self._engines.get(sensor_id)
        if engine is None:
            engine = self._new_engine(sensor_id)
            self._engines[sensor_id] = engine
        return engine

    def _get_stats(self, sensor_id: str) -> dict:
        stats = self._stats.get(sensor_id)
        if stats is None:
            stats = {
                "packets_received": 0,
                "packets_accepted": 0,
                "packets_dropped_out_of_scope": 0,
                "packets_dropped_invalid": 0,
                "bytes_received": 0,
                "batches": 0,
                "last_seen": None,
            }
            self._stats[sensor_id] = stats
        return stats

    @staticmethod
    def _lock_for(sensor_id: str, locks: dict[str, asyncio.Lock]) -> asyncio.Lock:
        lock = locks.get(sensor_id)
        if lock is None:
            lock = asyncio.Lock()
            locks[sensor_id] = lock
        return lock

    # ── ingestion ────────────────────────────────────────────────────────
    async def ingest(self, sensor_id: str, packets: list[dict]) -> dict:
        record = self.registry.get(sensor_id)
        if record is None:
            raise KeyError(sensor_id)
        stats = self._get_stats(sensor_id)
        engine = self._get_engine(sensor_id)
        lock = self._lock_for(sensor_id, self._locks)

        accepted = dropped_scope = dropped_invalid = 0
        async with lock:
            for item in packets:
                raw_b64 = item.get("data")
                if not isinstance(raw_b64, str) or not raw_b64:
                    dropped_invalid += 1
                    continue
                try:
                    raw = base64.b64decode(raw_b64, validate=True)
                except Exception:
                    dropped_invalid += 1
                    continue
                if not raw or len(raw) > MAX_SNAPLEN:
                    dropped_invalid += 1
                    continue
                linktype = item.get("linktype", 1)
                if not isinstance(linktype, int) or linktype not in SUPPORTED_LINKTYPES:
                    dropped_invalid += 1
                    continue
                endpoints = extract_endpoints(raw, linktype)
                if endpoints is None:
                    dropped_invalid += 1
                    continue
                if not endpoints_in_scope(
                    endpoints, record["scope_cidrs"], record["ports"]
                ):
                    dropped_scope += 1
                    continue
                try:
                    timestamp = _parse_timestamp(item.get("timestamp"))
                except (TypeError, ValueError, OverflowError):
                    dropped_invalid += 1
                    continue
                await engine.ingest_packet(
                    RawPacket(
                        timestamp=timestamp,
                        raw_bytes=raw,
                        interface=f"sensor:{sensor_id}",
                    )
                )
                accepted += 1
                stats["bytes_received"] += len(raw)

            stats["packets_received"] += len(packets)
            stats["packets_accepted"] += accepted
            stats["packets_dropped_out_of_scope"] += dropped_scope
            stats["packets_dropped_invalid"] += dropped_invalid
            stats["batches"] += 1
            stats["last_seen"] = datetime.now(timezone.utc).isoformat()

        return {
            "sensor_id": sensor_id,
            "accepted": accepted,
            "dropped_out_of_scope": dropped_scope,
            "dropped_invalid": dropped_invalid,
            "packets_received": len(packets),
        }

    # ── queries ──────────────────────────────────────────────────────────
    def list_sensors(self) -> list[dict]:
        now = datetime.now(timezone.utc)
        result = []
        for record in self.registry.list_sensors():
            sensor_id = record["sensor_id"]
            stats = self._stats.get(sensor_id, {})
            engine = self._engines.get(sensor_id)
            last_seen = stats.get("last_seen")
            online = False
            if last_seen:
                try:
                    seen = datetime.fromisoformat(last_seen)
                    online = (now - seen).total_seconds() <= ONLINE_WINDOW_SECONDS
                except ValueError:
                    online = False
            result.append({
                **record,
                "online": online,
                "last_seen": last_seen,
                "packets_received": stats.get("packets_received", 0),
                "packets_accepted": stats.get("packets_accepted", 0),
                "packets_dropped_out_of_scope": stats.get(
                    "packets_dropped_out_of_scope", 0
                ),
                "packets_dropped_invalid": stats.get("packets_dropped_invalid", 0),
                "bytes_received": stats.get("bytes_received", 0),
                "batches": stats.get("batches", 0),
                "packets_buffered": len(engine.recent_packets) if engine else 0,
                "frames_buffered": len(engine.recent_frames) if engine else 0,
                "quic_connections": (
                    len(getattr(engine, "quic_connections", {}) or {})
                    if engine else 0
                ),
            })
        return result

    def get_engine(self, sensor_id: str):
        if self.registry.get(sensor_id) is None:
            return None
        return self._engines.get(sensor_id)

    def revoke(self, sensor_id: str) -> bool:
        removed = self.registry.revoke(sensor_id)
        self._engines.pop(sensor_id, None)
        self._stats.pop(sensor_id, None)
        self._locks.pop(sensor_id, None)
        return removed
