"""HTTP API for remote interception (G3: scope, network RoE, router profiles, lifecycle)."""
from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from fastapi import APIRouter, HTTPException, Response
from pydantic import BaseModel, Field, ValidationError
from sqlalchemy import select

from core.config import settings
from core.remote_interception.contract import (
    RemoteInterceptionAuthorizationError,
    RemoteInterceptionError,
    RemoteInterceptionStatus,
    RemoteStartRequest,
    RemoteStopRequest,
)
from core.remote_interception.openwrt import OpenWrtInterceptionProvider
from core.remote_interception.recovery import (
    confirm_remote_rollback,
    default_providers,
)
from core.remote_interception.router_credentials import (
    OpenWrtCredentialStore,
    RouterCredentialError,
)
from core.remote_interception.runner import sanitize_text
from core.roe import (
    network_policy_from_model,
    sign_network_policy,
    verify_network_policy,
)
from core.scope import (
    NetworkScopeError,
    normalize_network_cidrs,
    normalize_network_ports,
    normalize_network_protocols,
    parse_network_target,
)
from core.storage.database import AsyncSessionLocal
from core.storage.models import (
    NetworkRoEProfile,
    NetworkScopeRule,
    RemoteInterceptionSession,
    RemoteRollbackJournal,
    Session,
)

router = APIRouter(prefix="/api/remote-interception", tags=["remote-interception"])

_providers_cache: dict | None = None
_router_store_cache: OpenWrtCredentialStore | None = None

_SAFE_CONFIG_KEYS = (
    "mode",
    "interface",
    "listen_port",
    "mtu",
    "proxy_port",
    "overlay_cidr",
    "server_ip",
    "peer_ip",
    "peer_endpoint",
    "dns",
    "uplink_interface",
    "router_ref",
    "lan_interface",
    "nyx_endpoint",
    "redirect_port",
    "span_target",
    "nft_table",
    "router_release",
    "redirect_ports",
    "span_filters",
    "kill_switch",
    "authorized_targets",
    "proxy_ports",
    "needs_forwarding",
)
_AUTH_BAD_REQUEST_CODES = frozenset(
    {
        "missing_session",
        "invalid_session",
        "missing_roe_profile",
        "invalid_roe_profile",
        "invalid_request",
        "invalid_target",
    }
)
_CONFLICT_CODES = frozenset({"interface_in_use", "firewall_conflict", "router_conflict"})
_UPSTREAM_CODES = frozenset(
    {
        "ssh_auth_failed",
        "ssh_host_key_mismatch",
        "ssh_connect_failed",
        "router_connection_failed",
        "router_command_failed",
        "router_command_timeout",
        "router_health_failed",
    }
)


def get_providers() -> dict:
    global _providers_cache
    if _providers_cache is None:
        _providers_cache = default_providers()
    return _providers_cache


def get_router_store() -> OpenWrtCredentialStore:
    global _router_store_cache
    if _router_store_cache is None:
        _router_store_cache = OpenWrtCredentialStore()
    return _router_store_cache


def _now_iso(value: datetime | None) -> str | None:
    return value.isoformat() if value is not None else None


def _error_detail(message: object, fallback: str) -> str:
    return sanitize_text(message or fallback)[:512] or fallback


def _provider_error(exc: RemoteInterceptionError, *, authorization: bool = False) -> HTTPException:
    code = exc.code
    message = exc.args[0] if exc.args else code
    if authorization:
        status_code = 400 if code in _AUTH_BAD_REQUEST_CODES else 403
    elif code == "session_not_found":
        status_code = 404
    elif code in _CONFLICT_CODES:
        status_code = 409
    elif code in _UPSTREAM_CODES:
        status_code = 502
    elif code == "provider_error":
        status_code = 500
    else:
        status_code = 400
    return HTTPException(status_code=status_code, detail=_error_detail(message, code))


def _require_provider(provider_id: str):
    provider = get_providers().get(provider_id)
    if provider is None:
        raise HTTPException(status_code=404, detail=f"unknown provider: {provider_id}")
    return provider


def _validation_message(exc: ValidationError) -> str:
    errors = exc.errors()
    if errors:
        first = errors[0]
        location = ".".join(str(part) for part in first.get("loc", ()))
        message = str(first.get("msg", "invalid value"))
        return f"{location}: {message}" if location else message
    return "invalid request"


def _serialize_status(status: RemoteInterceptionStatus) -> dict[str, Any]:
    return status.model_dump(mode="json")


def _serialize_scope_rule(row: NetworkScopeRule) -> dict[str, Any]:
    return {
        "id": str(row.id),
        "session_id": str(row.session_id) if row.session_id else None,
        "enabled": bool(row.enabled),
        "name": row.name,
        "rule_type": row.rule_type,
        "cidr": row.cidr,
        "ports": list(row.ports or []),
        "protocols": list(row.protocols or []),
        "order": row.order,
        "created_at": _now_iso(row.created_at),
    }


def _serialize_network_roe(row: NetworkRoEProfile) -> dict[str, Any]:
    policy = network_policy_from_model(row)
    return {
        "id": str(row.id),
        "name": row.name,
        "targets": list(row.targets or []),
        "exclusions": list(row.exclusions or []),
        "ports": list(row.ports or []),
        "protocols": list(row.protocols or []),
        "window_start": _now_iso(row.window_start),
        "window_end": _now_iso(row.window_end),
        "max_peers": int(row.max_peers or 0),
        "max_sessions": int(row.max_sessions or 0),
        "active": bool(row.active),
        "signature_valid": verify_network_policy(policy, settings.secret_key),
        "created_at": _now_iso(row.created_at),
    }


def _serialize_router_metadata(store: OpenWrtCredentialStore, name: str) -> dict[str, Any]:
    profile = store.get_profile(name)
    if profile.password and profile.private_key:
        auth_mode = "password+private_key"
    elif profile.private_key:
        auth_mode = "private_key"
    else:
        auth_mode = "password"
    return {
        "name": profile.name,
        "host": profile.host,
        "port": profile.port,
        "username": profile.username,
        "auth_mode": auth_mode,
        "has_password": profile.password is not None,
        "has_private_key": profile.private_key is not None,
    }


def _serialize_remote_session(
    row: RemoteInterceptionSession, journal_rows: list[RemoteRollbackJournal]
) -> dict[str, Any]:
    config = row.provider_config if isinstance(row.provider_config, dict) else {}
    safe_config = {key: config[key] for key in _SAFE_CONFIG_KEYS if key in config}
    snapshot = (
        row.authorization_snapshot if isinstance(row.authorization_snapshot, dict) else {}
    )
    targets = snapshot.get("targets") if isinstance(snapshot.get("targets"), list) else []
    journal = [
        {
            "resource_type": step.resource_type,
            "status": step.status,
            "error": step.error,
        }
        for step in journal_rows
    ]
    pending = bool(journal_rows) and row.status not in ("starting", "active")
    return {
        "id": str(row.id),
        "provider_id": row.provider_id,
        "session_id": str(row.session_id),
        "roe_profile_id": str(row.roe_profile_id) if row.roe_profile_id else None,
        "status": row.status,
        "targets": list(targets),
        "provider_config": safe_config,
        "error_code": row.error_code,
        "error": row.error_detail,
        "rollback_pending": pending,
        "journal": journal,
        "created_at": _now_iso(row.created_at),
        "started_at": _now_iso(row.started_at),
        "stopped_at": _now_iso(row.stopped_at),
    }


class NetworkScopeRuleCreate(BaseModel):
    session_id: uuid.UUID
    name: str = Field(min_length=1, max_length=120)
    rule_type: str = "include"
    cidr: str
    ports: list[int] = Field(default_factory=list, max_length=64)
    protocols: list[str] = Field(default_factory=list, max_length=16)
    enabled: bool = True
    order: int = Field(default=0, ge=0, le=1000)


class NetworkRoECreate(BaseModel):
    name: str = Field(min_length=1, max_length=255)
    targets: list[str] = Field(min_length=1, max_length=64)
    exclusions: list[str] = Field(default_factory=list, max_length=64)
    ports: list[int] = Field(default_factory=list, max_length=64)
    protocols: list[str] = Field(default_factory=list, max_length=16)
    window_start: datetime | None = None
    window_end: datetime | None = None
    max_peers: int = Field(default=1, ge=1, le=4096)
    max_sessions: int = Field(default=1, ge=1, le=4096)


class RouterProfileCreate(BaseModel):
    name: str = Field(min_length=1, max_length=32)
    host: str = Field(min_length=1, max_length=253)
    port: int = Field(default=22, ge=1, le=65535)
    username: str = Field(min_length=1, max_length=32)
    host_key: str = Field(min_length=1, max_length=1024)
    password: str | None = None
    private_key: str | None = None


class RouterProfileUpdate(BaseModel):
    host: str = Field(min_length=1, max_length=253)
    port: int = Field(default=22, ge=1, le=65535)
    username: str = Field(min_length=1, max_length=32)
    host_key: str = Field(min_length=1, max_length=1024)
    password: str | None = None
    private_key: str | None = None


class RemoteStartBody(BaseModel):
    session_id: uuid.UUID
    roe_profile_id: uuid.UUID
    provider_id: str = "wireguard"
    targets: list[str] = Field(min_length=1, max_length=64)
    ports: list[int] | None = Field(default=None, max_length=64)
    protocols: list[str] | None = Field(default=None, max_length=16)
    peer_count: int = Field(default=1, ge=1, le=4096)
    options: dict[str, Any] = Field(default_factory=dict)


class RemoteStopBody(BaseModel):
    session_id: uuid.UUID
    provider_id: str = "wireguard"
    remote_session_id: uuid.UUID | None = None
    reason: str | None = Field(default=None, max_length=128)


@router.get("/providers")
async def list_providers():
    providers = []
    for provider_id, provider in get_providers().items():
        entry: dict[str, Any] = {
            "provider_id": provider_id,
            "state": "idle",
            "active": False,
            "capabilities": {},
            "rollback_pending": False,
            "warnings": [],
            "targets": [],
        }
        try:
            status = await provider.status(None)
        except Exception:
            entry["capabilities"] = {"supported": False, "reason": "provider unavailable"}
        else:
            entry.update(_serialize_status(status))
            entry["provider_id"] = provider_id
        providers.append(entry)
    return {"providers": providers}


@router.get("/status")
async def remote_status(
    provider_id: str = "wireguard", session_id: uuid.UUID | None = None
):
    provider = _require_provider(provider_id)
    try:
        status = await provider.status(session_id)
    except RemoteInterceptionError as exc:
        raise _provider_error(exc) from None
    return _serialize_status(status)


@router.post("/start")
async def remote_start(body: RemoteStartBody):
    provider = _require_provider(body.provider_id)
    try:
        request = RemoteStartRequest(
            session_id=body.session_id,
            roe_profile_id=body.roe_profile_id,
            targets=body.targets,
            ports=body.ports,
            protocols=body.protocols,
            peer_count=body.peer_count,
            options=body.options,
        )
    except ValidationError as exc:
        raise HTTPException(status_code=422, detail=_validation_message(exc)) from None
    try:
        status = await provider.start(request)
    except RemoteInterceptionAuthorizationError as exc:
        raise _provider_error(exc, authorization=True) from None
    except RemoteInterceptionError as exc:
        raise _provider_error(exc) from None
    return _serialize_status(status)


@router.post("/stop")
async def remote_stop(body: RemoteStopBody):
    provider = _require_provider(body.provider_id)
    try:
        request = RemoteStopRequest(
            session_id=body.session_id,
            remote_session_id=body.remote_session_id,
            reason=body.reason,
        )
    except ValidationError as exc:
        raise HTTPException(status_code=422, detail=_validation_message(exc)) from None
    try:
        status = await provider.stop(request)
    except RemoteInterceptionError as exc:
        raise _provider_error(exc) from None
    return _serialize_status(status)


@router.get("/sessions")
async def list_remote_sessions(
    session_id: uuid.UUID | None = None, limit: int = 20
):
    limit = max(1, min(limit, 100))
    async with AsyncSessionLocal() as db:
        query = select(RemoteInterceptionSession).order_by(
            RemoteInterceptionSession.created_at.desc(),
            RemoteInterceptionSession.id.desc(),
        )
        if session_id is not None:
            query = query.where(RemoteInterceptionSession.session_id == session_id)
        rows = list((await db.execute(query.limit(limit))).scalars().all())
        ids = [row.id for row in rows]
        journal_rows = (
            list(
                (
                    await db.execute(
                        select(RemoteRollbackJournal)
                        .where(RemoteRollbackJournal.remote_session_id.in_(ids))
                        .order_by(RemoteRollbackJournal.step_order)
                    )
                )
                .scalars()
                .all()
            )
            if ids
            else []
        )
    grouped: dict[uuid.UUID, list[RemoteRollbackJournal]] = {}
    for step in journal_rows:
        grouped.setdefault(step.remote_session_id, []).append(step)
    return {
        "sessions": [
            _serialize_remote_session(row, grouped.get(row.id, []))
            for row in rows
        ]
    }


@router.post("/rollback/{remote_session_id}/confirm")
async def confirm_rollback(remote_session_id: uuid.UUID):
    async with AsyncSessionLocal() as db:
        row = await db.get(RemoteInterceptionSession, remote_session_id)
    if row is None:
        raise HTTPException(status_code=404, detail="remote session not found")
    provider = get_providers().get(row.provider_id)
    if provider is None:
        raise HTTPException(status_code=400, detail="provider unavailable")
    try:
        result = await confirm_remote_rollback(remote_session_id, provider=provider)
    except RemoteInterceptionError as exc:
        raise _provider_error(exc) from None
    if result.get("reason") == "session_not_found":
        raise HTTPException(status_code=404, detail="remote session not found")
    if result.get("reason") == "provider_unavailable":
        raise HTTPException(status_code=400, detail="provider unavailable")
    return result


@router.get("/sessions/{remote_session_id}/peer-config")
async def remote_peer_config(remote_session_id: uuid.UUID, response: Response):
    async with AsyncSessionLocal() as db:
        row = await db.get(RemoteInterceptionSession, remote_session_id)
    if row is None:
        raise HTTPException(status_code=404, detail="remote session not found")
    provider = get_providers().get(row.provider_id)
    builder = getattr(provider, "build_peer_config", None)
    if provider is None or builder is None:
        raise HTTPException(
            status_code=400,
            detail="peer config is only available for the WireGuard provider",
        )
    try:
        config_text = await builder(remote_session_id)
    except RemoteInterceptionError as exc:
        raise _provider_error(exc) from None
    response.headers["Cache-Control"] = "no-store"
    return {
        "remote_session_id": str(remote_session_id),
        "provider_id": row.provider_id,
        "config": config_text,
    }


@router.get("/scope")
async def list_scope_rules(session_id: uuid.UUID):
    async with AsyncSessionLocal() as db:
        rows = list(
            (
                await db.execute(
                    select(NetworkScopeRule)
                    .where(NetworkScopeRule.session_id == session_id)
                    .order_by(NetworkScopeRule.order, NetworkScopeRule.created_at)
                )
            )
            .scalars()
            .all()
        )
    return {"rules": [_serialize_scope_rule(row) for row in rows]}


@router.post("/scope", status_code=201)
async def create_scope_rule(body: NetworkScopeRuleCreate):
    rule_type = body.rule_type.strip().lower()
    if rule_type not in ("include", "exclude"):
        raise HTTPException(status_code=400, detail="rule_type must be include or exclude")
    name = body.name.strip()
    if not name:
        raise HTTPException(status_code=400, detail="rule name is required")
    try:
        cidr = str(parse_network_target(body.cidr))
        ports = normalize_network_ports(body.ports, field_name="ports")
        protocols = normalize_network_protocols(body.protocols, field_name="protocols")
    except NetworkScopeError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None
    async with AsyncSessionLocal() as db:
        session_row = await db.get(Session, body.session_id)
        if session_row is None:
            raise HTTPException(status_code=404, detail="engagement session not found")
        row = NetworkScopeRule(
            id=uuid.uuid4(),
            session_id=body.session_id,
            enabled=bool(body.enabled),
            name=name,
            rule_type=rule_type,
            cidr=cidr,
            ports=ports,
            protocols=protocols,
            order=body.order,
        )
        db.add(row)
        await db.commit()
        await db.refresh(row)
    return _serialize_scope_rule(row)


@router.delete("/scope/{rule_id}", status_code=204)
async def delete_scope_rule(rule_id: uuid.UUID):
    async with AsyncSessionLocal() as db:
        row = await db.get(NetworkScopeRule, rule_id)
        if row is None:
            raise HTTPException(status_code=404, detail="scope rule not found")
        await db.delete(row)
        await db.commit()
    return Response(status_code=204)


@router.get("/roe")
async def list_network_roe():
    async with AsyncSessionLocal() as db:
        rows = list(
            (
                await db.execute(
                    select(NetworkRoEProfile).order_by(NetworkRoEProfile.created_at)
                )
            )
            .scalars()
            .all()
        )
    return {"profiles": [_serialize_network_roe(row) for row in rows]}


@router.post("/roe", status_code=201)
async def create_network_roe(body: NetworkRoECreate):
    name = body.name.strip()
    if not name:
        raise HTTPException(status_code=400, detail="profile name is required")
    if (
        body.window_start is not None
        and body.window_end is not None
        and body.window_end < body.window_start
    ):
        raise HTTPException(
            status_code=400, detail="window_end must not precede window_start"
        )
    try:
        targets = normalize_network_cidrs(body.targets, field_name="targets")
        exclusions = normalize_network_cidrs(
            body.exclusions, field_name="exclusions", required=False
        )
        ports = normalize_network_ports(body.ports, field_name="ports")
        protocols = normalize_network_protocols(body.protocols, field_name="protocols")
    except NetworkScopeError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None
    signature = sign_network_policy(
        settings.secret_key,
        name=name,
        targets=targets,
        exclusions=exclusions,
        ports=ports,
        protocols=protocols,
        window_start=body.window_start,
        window_end=body.window_end,
        max_peers=body.max_peers,
        max_sessions=body.max_sessions,
    )
    async with AsyncSessionLocal() as db:
        row = NetworkRoEProfile(
            id=uuid.uuid4(),
            name=name,
            targets=targets,
            exclusions=exclusions,
            ports=ports,
            protocols=protocols,
            window_start=body.window_start,
            window_end=body.window_end,
            max_peers=body.max_peers,
            max_sessions=body.max_sessions,
            signature=signature,
            active=True,
        )
        db.add(row)
        await db.commit()
        await db.refresh(row)
    return _serialize_network_roe(row)


async def _set_network_roe_active(profile_id: uuid.UUID, active: bool):
    async with AsyncSessionLocal() as db:
        row = await db.get(NetworkRoEProfile, profile_id)
        if row is None:
            raise HTTPException(status_code=404, detail="network RoE profile not found")
        row.active = active
        await db.commit()
        await db.refresh(row)
    return _serialize_network_roe(row)


@router.post("/roe/{profile_id}/activate")
async def activate_network_roe(profile_id: uuid.UUID):
    return await _set_network_roe_active(profile_id, True)


@router.post("/roe/{profile_id}/deactivate")
async def deactivate_network_roe(profile_id: uuid.UUID):
    return await _set_network_roe_active(profile_id, False)


@router.delete("/roe/{profile_id}", status_code=204)
async def delete_network_roe(profile_id: uuid.UUID):
    async with AsyncSessionLocal() as db:
        row = await db.get(NetworkRoEProfile, profile_id)
        if row is None:
            raise HTTPException(status_code=404, detail="network RoE profile not found")
        await db.delete(row)
        await db.commit()
    return Response(status_code=204)


@router.get("/routers")
async def list_routers():
    store = get_router_store()
    routers = []
    for name in store.list_profiles():
        try:
            routers.append(_serialize_router_metadata(store, name))
        except RouterCredentialError:
            continue
    return {"routers": routers}


@router.post("/routers", status_code=201)
async def create_router_profile(body: RouterProfileCreate):
    store = get_router_store()
    try:
        store.store_profile(
            body.name,
            host=body.host,
            port=body.port,
            username=body.username,
            host_key=body.host_key,
            password=body.password,
            private_key=body.private_key,
        )
        return _serialize_router_metadata(store, body.name)
    except RouterCredentialError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None


@router.put("/routers/{name}")
async def update_router_profile(name: str, body: RouterProfileUpdate):
    store = get_router_store()
    try:
        store.rotate_profile(
            name,
            host=body.host,
            port=body.port,
            username=body.username,
            host_key=body.host_key,
            password=body.password,
            private_key=body.private_key,
        )
        return _serialize_router_metadata(store, name)
    except RouterCredentialError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None


@router.delete("/routers/{name}", status_code=204)
async def delete_router_profile(name: str):
    store = get_router_store()
    try:
        removed = store.revoke_profile(name)
    except RouterCredentialError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None
    if removed == 0:
        raise HTTPException(status_code=404, detail="router profile not found")
    return Response(status_code=204)


@router.post("/routers/{name}/capabilities")
async def router_capabilities(name: str):
    provider = _require_provider("openwrt")
    if not isinstance(provider, OpenWrtInterceptionProvider):
        raise HTTPException(status_code=400, detail="OpenWrt provider is unavailable")
    return await provider.detect_capabilities(name)
