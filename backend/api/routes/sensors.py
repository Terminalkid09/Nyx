"""REST API routes for Nyx Sensor (F-05).

Endpoints:
  POST   /api/sensors/enrollments       — create a one-time pairing code (operator API)
  GET    /api/sensors                   — paired sensors + forwarding counters (operator API)
  DELETE /api/sensors/{sensor_id}       — revoke a sensor token (operator API)
  GET    /api/sensors/{sensor_id}/packets — recent packets forwarded by a sensor
  GET    /api/sensors/{sensor_id}/frames  — decoded frames from the shared decoders
  GET    /api/sensors/{sensor_id}/quic    — aggregated QUIC connections
  GET    /api/sensors/{sensor_id}/smb     — aggregated SMB connections

  POST   /api/sensors/pair              — exchange a pairing code for a sensor token
  POST   /api/sensors/ingest            — sensor-authenticated packet batches

The two sensor-facing endpoints authenticate themselves (one-time pairing code
or X-Sensor-Token) and are exempt from the operator API key, so a sensor on a
different LAN segment can reach the controller. Every other route keeps the
normal API authentication.
"""
from __future__ import annotations

import logging
import os
import threading
from pathlib import Path
from typing import Optional

from fastapi import APIRouter, Header, HTTPException, Query
from pydantic import BaseModel, Field, field_validator

from modules.sensor.registry import (
    PairingError,
    ScopeError,
    SensorRegistry,
)
from modules.sensor.service import SensorManager
from modules.sensor.wire import SUPPORTED_LINKTYPES

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/sensors", tags=["sensors"])

MAX_PACKET_LIMIT = 1000
MAX_FRAME_LIMIT = 1000
MAX_INGEST_PACKETS = 512
MAX_INGEST_CHARS = 3_000_000  # ~2.2 MiB decoded; matches the 2 MiB decoded cap

_registry: Optional[SensorRegistry] = None
_manager: Optional[SensorManager] = None
_init_lock = threading.Lock()


def _default_store_path() -> Path:
    override = os.environ.get("NYX_SENSOR_STORE", "").strip()
    if override:
        return Path(override)
    home = os.environ.get("NYX_HOME")
    base = Path(home) if home else Path(__file__).resolve().parents[2] / "data"
    return base / "sensors.json"


def get_registry() -> SensorRegistry:
    global _registry
    if _registry is None:
        with _init_lock:
            if _registry is None:
                _registry = SensorRegistry(_default_store_path())
    return _registry


def get_manager() -> SensorManager:
    global _manager
    registry = get_registry()
    if _manager is None or _manager.registry is not registry:
        with _init_lock:
            if _manager is None or _manager.registry is not registry:
                _manager = SensorManager(registry)
    return _manager


async def shutdown_sensors() -> None:
    """Drop sensor engine references on application shutdown."""
    global _manager
    manager, _manager = _manager, None
    if manager is not None:
        for engine in list(manager._engines.values()):
            try:
                await engine.stop()
            except Exception as exc:
                logger.debug("Sensor engine stop failed: %s", exc)


# ── models ──────────────────────────────────────────────────────────────────


class EnrollmentRequest(BaseModel):
    name: str = Field(min_length=1, max_length=64)
    scope_cidrs: list[str] = Field(min_length=1, max_length=64)
    ports: list[int] = Field(default_factory=list, max_length=64)


class PairRequest(BaseModel):
    code: str = Field(min_length=1, max_length=128)
    agent_version: str = Field(default="", max_length=64)


class IngestPacket(BaseModel):
    timestamp: str | float | int
    data: str = Field(min_length=1, max_length=400_000)
    linktype: int = 1

    @field_validator("linktype")
    @classmethod
    def _check_linktype(cls, value: int) -> int:
        if value not in SUPPORTED_LINKTYPES:
            raise ValueError(
                f"unsupported linktype {value}; expected one of {SUPPORTED_LINKTYPES}"
            )
        return value


class IngestBatch(BaseModel):
    agent_version: str = Field(default="", max_length=64)
    packets: list[IngestPacket] = Field(default_factory=list, max_length=MAX_INGEST_PACKETS)


# ── operator endpoints ──────────────────────────────────────────────────────


@router.post("/enrollments")
async def create_enrollment(request: EnrollmentRequest):
    """Create a one-time pairing code bound to an engagement scope."""
    try:
        return get_registry().create_enrollment(
            request.name, request.scope_cidrs, request.ports
        )
    except ScopeError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.get("")
async def list_sensors():
    """List paired sensors with forwarding counters and buffer sizes."""
    return get_manager().list_sensors()


@router.delete("/{sensor_id}")
async def revoke_sensor(sensor_id: str):
    """Revoke a sensor token and its in-memory decode engine."""
    if len(sensor_id) > 128:
        raise HTTPException(status_code=404, detail="Sensor not found")
    if not get_manager().revoke(sensor_id):
        raise HTTPException(status_code=404, detail="Sensor not found")
    return {"status": "revoked", "sensor_id": sensor_id}


# ── sensor-facing endpoints (self-authenticated) ────────────────────────────


@router.post("/pair")
async def pair_sensor(request: PairRequest):
    """Exchange a one-time pairing code for a per-sensor token."""
    try:
        return get_registry().pair(request.code, request.agent_version)
    except PairingError as exc:
        raise HTTPException(status_code=401, detail=str(exc)) from exc


@router.post("/ingest")
async def ingest_packets(
    batch: IngestBatch,
    x_sensor_token: Optional[str] = Header(default=None),
):
    """Accept a batch of raw frames from a paired sensor."""
    registry = get_registry()
    sensor = registry.authenticate(x_sensor_token or "")
    if sensor is None:
        raise HTTPException(status_code=401, detail="Invalid or missing sensor token")

    if len(batch.packets) > MAX_INGEST_PACKETS:
        raise HTTPException(status_code=413, detail="Sensor batch too large")
    total_chars = sum(len(packet.data) for packet in batch.packets)
    if total_chars > MAX_INGEST_CHARS:
        raise HTTPException(status_code=413, detail="Sensor batch too large")

    payload = [
        {
            "timestamp": packet.timestamp,
            "data": packet.data,
            "linktype": packet.linktype,
        }
        for packet in batch.packets
    ]
    try:
        return await get_manager().ingest(sensor["sensor_id"], payload)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail="Sensor not found") from exc


# ── per-sensor read endpoints ───────────────────────────────────────────────


def _engine_for(sensor_id: str):
    engine = get_manager().get_engine(sensor_id)
    if get_registry().get(sensor_id) is None:
        raise HTTPException(status_code=404, detail="Sensor not found")
    return engine


@router.get("/{sensor_id}/packets")
async def sensor_packets(
    sensor_id: str,
    limit: int = Query(200, ge=1, le=MAX_PACKET_LIMIT),
):
    engine = _engine_for(sensor_id)
    if engine is None:
        return []
    return engine.get_packet_list(limit=limit)


@router.get("/{sensor_id}/frames")
async def sensor_frames(
    sensor_id: str,
    limit: int = Query(200, ge=1, le=MAX_FRAME_LIMIT),
):
    engine = _engine_for(sensor_id)
    if engine is None:
        return []
    return engine.get_frame_list(limit=limit)


@router.get("/{sensor_id}/quic")
async def sensor_quic(sensor_id: str):
    engine = _engine_for(sensor_id)
    if engine is None:
        return []
    conns = getattr(engine, "quic_connections", None) or {}
    return sorted(
        conns.values(),
        key=lambda conn: conn.get("last_seen") or conn.get("first_seen") or "",
        reverse=True,
    )


@router.get("/{sensor_id}/smb")
async def sensor_smb(sensor_id: str):
    engine = _engine_for(sensor_id)
    if engine is None:
        return []
    conns = getattr(engine, "smb_connections", None) or {}
    return sorted(
        conns.values(),
        key=lambda conn: conn.get("last_seen") or conn.get("first_seen") or "",
        reverse=True,
    )
