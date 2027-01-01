"""Remote interception provider contract and gated lifecycle entry points."""
from __future__ import annotations

import enum
import uuid
from abc import ABC, abstractmethod
from typing import Any

from pydantic import BaseModel, Field, field_validator

from core.audit import log_audit
from core.authorization import NetworkAuthorizationGrant, authorize_network_start
from core.scope import (
    NetworkScopeError,
    normalize_network_cidrs,
    normalize_network_ports,
    normalize_network_protocols,
)

_SECRET_KEY_PARTS = (
    "password",
    "passphrase",
    "private_key",
    "preshared_key",
    "secret",
    "token",
    "credential",
)
_GATED_METHODS = frozenset({"start", "stop", "status"})


def _reject_secret_material(value: Any) -> None:
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise ValueError("options keys must be strings")
            lowered = key.lower()
            if any(part in lowered for part in _SECRET_KEY_PARTS):
                raise ValueError("options must not contain credentials or secret material")
            _reject_secret_material(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            _reject_secret_material(item)


class RemoteSessionState(str, enum.Enum):
    IDLE = "idle"
    STARTING = "starting"
    ACTIVE = "active"
    STOPPING = "stopping"
    STOPPED = "stopped"
    FAILED = "failed"
    INTERRUPTED = "interrupted"
    NEEDS_ROLLBACK = "needs_rollback"


class RemoteStartRequest(BaseModel):
    session_id: uuid.UUID
    roe_profile_id: uuid.UUID
    targets: list[str] = Field(min_length=1, max_length=64)
    ports: list[int] | None = Field(default=None, max_length=64)
    protocols: list[str] | None = Field(default=None, max_length=16)
    peer_count: int = Field(default=1, ge=1, le=4096)
    options: dict[str, Any] = Field(default_factory=dict)

    @field_validator("targets")
    @classmethod
    def _validate_targets(cls, value):
        try:
            return normalize_network_cidrs(value, field_name="targets")
        except NetworkScopeError as exc:
            raise ValueError(str(exc)) from exc

    @field_validator("ports")
    @classmethod
    def _validate_ports(cls, value):
        if value is None:
            return None
        try:
            return normalize_network_ports(value, field_name="ports")
        except NetworkScopeError as exc:
            raise ValueError(str(exc)) from exc

    @field_validator("protocols")
    @classmethod
    def _validate_protocols(cls, value):
        if value is None:
            return None
        try:
            return normalize_network_protocols(value, field_name="protocols")
        except NetworkScopeError as exc:
            raise ValueError(str(exc)) from exc

    @field_validator("options")
    @classmethod
    def _validate_options(cls, value):
        _reject_secret_material(value)
        return value


class RemoteStopRequest(BaseModel):
    session_id: uuid.UUID
    remote_session_id: uuid.UUID | None = None
    reason: str | None = Field(default=None, max_length=128)


class RemoteInterceptionStatus(BaseModel):
    provider_id: str
    state: RemoteSessionState = RemoteSessionState.IDLE
    session_id: uuid.UUID | None = None
    remote_session_id: uuid.UUID | None = None
    active: bool = False
    targets: list[str] = Field(default_factory=list)
    capabilities: dict[str, bool | str] = Field(default_factory=dict)
    rollback_pending: bool = False
    warnings: list[str] = Field(default_factory=list)
    error_code: str | None = None
    error: str | None = None


class RemoteInterceptionError(Exception):
    def __init__(self, code: str, message: str = ""):
        self.code = code or "provider_error"
        super().__init__(message or self.code)


class RemoteInterceptionAuthorizationError(RemoteInterceptionError):
    pass


class RemoteInterceptionProvider(ABC):
    """Fail-closed lifecycle gate around concrete remote interception providers."""

    def __init_subclass__(cls, **kwargs):
        super().__init_subclass__(**kwargs)
        for name in _GATED_METHODS:
            if name in cls.__dict__:
                raise TypeError(
                    f"{cls.__name__} must implement _{name} instead of overriding {name}"
                )

    def __setattr__(self, name, value):
        if name in _GATED_METHODS:
            raise AttributeError(f"{type(self).__name__}.{name} is not assignable")
        super().__setattr__(name, value)

    @property
    @abstractmethod
    def provider_id(self) -> str:
        pass

    async def start(self, request: RemoteStartRequest) -> RemoteInterceptionStatus:
        if not isinstance(request, RemoteStartRequest):
            raise TypeError("request must be a RemoteStartRequest")
        try:
            decision = await authorize_network_start(
                session_id=request.session_id,
                roe_profile_id=request.roe_profile_id,
                targets=request.targets,
                ports=request.ports,
                protocols=request.protocols,
                peer_count=request.peer_count,
            )
        except Exception:
            log_audit(
                action="remote_interception.start",
                target=self.provider_id,
                result="denied",
                detail="authorization_error",
            )
            raise RemoteInterceptionAuthorizationError(
                "authorization_error", "authorization check failed"
            ) from None
        if not decision.allowed or decision.grant is None:
            reason = decision.reason or "not_authorized"
            log_audit(
                action="remote_interception.start",
                target=self.provider_id,
                result="denied",
                detail=reason,
            )
            raise RemoteInterceptionAuthorizationError(reason, decision.detail or reason)
        log_audit(
            action="remote_interception.start",
            target=self.provider_id,
            result="authorized",
            detail=decision.grant.roe_profile_name,
        )
        try:
            status = await self._start(request, decision.grant)
        except RemoteInterceptionError as exc:
            log_audit(
                action="remote_interception.start",
                target=self.provider_id,
                result="failed",
                detail=exc.code,
            )
            raise
        except Exception:
            log_audit(
                action="remote_interception.start",
                target=self.provider_id,
                result="failed",
                detail="provider_error",
            )
            raise RemoteInterceptionError(
                "provider_error", "provider start failed"
            ) from None
        self._validate_status(status)
        log_audit(
            action="remote_interception.start",
            target=self.provider_id,
            result="success",
            detail=status.state.value,
        )
        return status

    async def stop(self, request: RemoteStopRequest) -> RemoteInterceptionStatus:
        if not isinstance(request, RemoteStopRequest):
            raise TypeError("request must be a RemoteStopRequest")
        try:
            status = await self._stop(request)
        except RemoteInterceptionError as exc:
            log_audit(
                action="remote_interception.stop",
                target=self.provider_id,
                result="failed",
                detail=exc.code,
            )
            raise
        except Exception:
            log_audit(
                action="remote_interception.stop",
                target=self.provider_id,
                result="failed",
                detail="provider_error",
            )
            raise RemoteInterceptionError(
                "provider_error", "provider stop failed"
            ) from None
        self._validate_status(status)
        log_audit(
            action="remote_interception.stop",
            target=self.provider_id,
            result="success",
            detail=status.state.value,
        )
        return status

    async def status(
        self, session_id: uuid.UUID | None = None
    ) -> RemoteInterceptionStatus:
        try:
            status = await self._status(session_id)
        except RemoteInterceptionError:
            raise
        except Exception:
            raise RemoteInterceptionError(
                "provider_error", "provider status failed"
            ) from None
        self._validate_status(status)
        return status

    def _validate_status(self, status: RemoteInterceptionStatus) -> None:
        if not isinstance(status, RemoteInterceptionStatus):
            raise TypeError("provider must return RemoteInterceptionStatus")
        if status.provider_id != self.provider_id:
            raise ValueError("provider status has a mismatched provider_id")

    @abstractmethod
    async def _start(
        self, request: RemoteStartRequest, grant: NetworkAuthorizationGrant
    ) -> RemoteInterceptionStatus:
        pass

    @abstractmethod
    async def _stop(self, request: RemoteStopRequest) -> RemoteInterceptionStatus:
        pass

    @abstractmethod
    async def _status(
        self, session_id: uuid.UUID | None
    ) -> RemoteInterceptionStatus:
        pass
