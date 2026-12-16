"""Sensor enrollment registry and pairing tokens.

Pairing is a one-time code created by the controller (authenticated operator)
and exchanged by the sensor for a long-lived per-sensor token. Only token
hashes are persisted; the plaintext token is returned once at pairing time.
Sensor records carry the scope (CIDRs and optional ports) that both the sensor
and the controller enforce.
"""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import logging
import os
import secrets
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from core.secrets_store import restrict_to_owner

logger = logging.getLogger(__name__)

PAIRING_TTL_SECONDS = 600
MAX_PENDING_ENROLLMENTS = 32
MAX_SCOPE_CIDRS = 64
MAX_SCOPE_PORTS = 64
MAX_SENSORS = 64
_STORE_VERSION = 1


class PairingError(Exception):
    """Invalid, expired or already used pairing code."""


class ScopeError(ValueError):
    """Invalid enrollment name, CIDR or port list."""


def _hash(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _validate_name(value: Any) -> str:
    if not isinstance(value, str):
        raise ScopeError("name must be a string")
    name = value.strip()
    if not name or len(name) > 64:
        raise ScopeError("name must be 1-64 characters")
    if not all(ch.isprintable() for ch in name):
        raise ScopeError("name must not contain control characters")
    return name


def normalize_scope(
    scope_cidrs: Any, ports: Any = None
) -> tuple[list[str], list[int]]:
    """Validate and normalise the engagement scope."""
    if not isinstance(scope_cidrs, list) or not scope_cidrs:
        raise ScopeError("scope_cidrs must contain at least one CIDR")
    if len(scope_cidrs) > MAX_SCOPE_CIDRS:
        raise ScopeError(f"scope_cidrs accepts at most {MAX_SCOPE_CIDRS} entries")
    networks: list[str] = []
    for raw in scope_cidrs:
        if not isinstance(raw, str) or not raw.strip() or len(raw) > 64:
            raise ScopeError(f"invalid CIDR: {raw!r}")
        try:
            network = ipaddress.ip_network(raw.strip(), strict=False)
        except ValueError as exc:
            raise ScopeError(f"invalid CIDR: {raw!r}") from exc
        # /0 would authorise the whole internet; an engagement scope must be
        # narrower than "everything".
        if network.prefixlen == 0:
            raise ScopeError("scope_cidrs must not include a /0 network")
        text = str(network)
        if text not in networks:
            networks.append(text)

    port_list = [] if ports is None else ports
    if not isinstance(port_list, list):
        raise ScopeError("ports must be a list of integers")
    if len(port_list) > MAX_SCOPE_PORTS:
        raise ScopeError(f"ports accepts at most {MAX_SCOPE_PORTS} entries")
    normalised_ports: set[int] = set()
    for port in port_list:
        if isinstance(port, bool) or not isinstance(port, int):
            raise ScopeError("ports must be integers between 1 and 65535")
        if not 1 <= port <= 65535:
            raise ScopeError("ports must be integers between 1 and 65535")
        normalised_ports.add(port)
    return networks, sorted(normalised_ports)


class SensorRegistry:
    """Thread-safe registry of paired sensors and pending pairing codes."""

    def __init__(self, path: Optional[Path | str] = None):
        self._path = Path(path) if path else None
        self._lock = threading.Lock()
        self._sensors: dict[str, dict] = {}
        self._enrollments: dict[str, dict] = {}
        self._load()

    # ── persistence ──────────────────────────────────────────────────────
    def _load(self) -> None:
        if self._path is None or not self._path.exists():
            return
        try:
            data = json.loads(self._path.read_text(encoding="utf-8"))
        except Exception as exc:
            logger.warning("Ignoring unreadable sensor registry %s: %s", self._path, exc)
            return
        sensors = data.get("sensors") if isinstance(data, dict) else None
        if not isinstance(sensors, dict):
            return
        for sensor_id, record in sensors.items():
            if not isinstance(sensor_id, str) or not isinstance(record, dict):
                continue
            try:
                cidrs, ports = normalize_scope(
                    record.get("scope_cidrs"), record.get("ports", [])
                )
                token_hash = record.get("token_hash")
                name = _validate_name(record.get("name"))
                if not isinstance(token_hash, str) or len(token_hash) != 64:
                    continue
            except ScopeError:
                continue
            self._sensors[sensor_id] = {
                "sensor_id": sensor_id,
                "name": name,
                "token_hash": token_hash,
                "scope_cidrs": cidrs,
                "ports": ports,
                "created_at": str(record.get("created_at") or _now_iso()),
                "agent_version": str(record.get("agent_version") or ""),
            }

    def _save_locked(self) -> None:
        if self._path is None:
            return
        try:
            self._path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self._path.with_name(self._path.name + ".tmp")
            payload = {
                "version": _STORE_VERSION,
                "sensors": self._sensors,
            }
            tmp.write_text(json.dumps(payload, indent=2, sort_keys=True), encoding="utf-8")
            restrict_to_owner(tmp)
            os.replace(tmp, self._path)
        except Exception as exc:
            logger.warning("Could not persist sensor registry %s: %s", self._path, exc)

    # ── enrollment / pairing ─────────────────────────────────────────────
    def _prune_enrollments_locked(self, now: float) -> None:
        expired = [
            key for key, item in self._enrollments.items()
            if item.get("expires_at", 0) <= now
        ]
        for key in expired:
            self._enrollments.pop(key, None)

    def create_enrollment(
        self,
        name: str,
        scope_cidrs: list[str],
        ports: Optional[list[int]] = None,
        ttl_seconds: int = PAIRING_TTL_SECONDS,
    ) -> dict:
        clean_name = _validate_name(name)
        cidrs, port_list = normalize_scope(scope_cidrs, ports)
        code = secrets.token_urlsafe(18)
        now = time.time()
        expires_at = now + max(30, int(ttl_seconds))
        with self._lock:
            self._prune_enrollments_locked(now)
            if len(self._enrollments) >= MAX_PENDING_ENROLLMENTS:
                oldest = min(
                    self._enrollments,
                    key=lambda key: self._enrollments[key].get("created_at", 0),
                )
                self._enrollments.pop(oldest, None)
            if len(self._sensors) >= MAX_SENSORS:
                raise ScopeError(f"sensor limit reached ({MAX_SENSORS})")
            self._enrollments[_hash(code)] = {
                "name": clean_name,
                "scope_cidrs": cidrs,
                "ports": port_list,
                "created_at": now,
                "expires_at": expires_at,
            }
        return {
            "code": code,
            "name": clean_name,
            "scope_cidrs": cidrs,
            "ports": port_list,
            "expires_at": datetime.fromtimestamp(expires_at, timezone.utc).isoformat(),
        }

    def pair(self, code: str, agent_version: str = "") -> dict:
        if not isinstance(code, str) or not code or len(code) > 128:
            raise PairingError("Invalid or expired pairing code")
        now = time.time()
        with self._lock:
            self._prune_enrollments_locked(now)
            enrollment = self._enrollments.pop(_hash(code), None)
            if enrollment is None:
                raise PairingError("Invalid or expired pairing code")
            if len(self._sensors) >= MAX_SENSORS:
                raise PairingError("Sensor limit reached")
            sensor_id = "sensor-" + secrets.token_hex(6)
            token = "nyxs_" + secrets.token_urlsafe(32)
            version = str(agent_version or "")[:64]
            record = {
                "sensor_id": sensor_id,
                "name": enrollment["name"],
                "token_hash": _hash(token),
                "scope_cidrs": enrollment["scope_cidrs"],
                "ports": enrollment["ports"],
                "created_at": _now_iso(),
                "agent_version": version,
            }
            self._sensors[sensor_id] = record
            self._save_locked()
        return {
            "sensor_id": sensor_id,
            "token": token,
            "name": record["name"],
            "scope_cidrs": list(record["scope_cidrs"]),
            "ports": list(record["ports"]),
            "ingest_path": "/api/sensors/ingest",
        }

    # ── runtime lookup ───────────────────────────────────────────────────
    def authenticate(self, token: str) -> Optional[dict]:
        if not token or not isinstance(token, str) or len(token) > 256:
            return None
        digest = _hash(token)
        with self._lock:
            for record in self._sensors.values():
                if hmac.compare_digest(record["token_hash"], digest):
                    return self._public(record)
        return None

    def get(self, sensor_id: str) -> Optional[dict]:
        with self._lock:
            record = self._sensors.get(sensor_id)
            return self._public(record) if record else None

    def list_sensors(self) -> list[dict]:
        with self._lock:
            records = [self._public(record) for record in self._sensors.values()]
        return sorted(records, key=lambda item: item["created_at"])

    def revoke(self, sensor_id: str) -> bool:
        with self._lock:
            removed = self._sensors.pop(sensor_id, None)
            if removed is not None:
                self._save_locked()
            return removed is not None

    @staticmethod
    def _public(record: dict) -> dict:
        return {
            "sensor_id": record["sensor_id"],
            "name": record["name"],
            "scope_cidrs": list(record["scope_cidrs"]),
            "ports": list(record["ports"]),
            "created_at": record["created_at"],
            "agent_version": record.get("agent_version", ""),
        }
