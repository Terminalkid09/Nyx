"""Startup recovery for interrupted remote interception sessions."""
from __future__ import annotations

import logging
import uuid
from datetime import datetime, timezone

from sqlalchemy import select

from core.storage.database import AsyncSessionLocal
from core.storage.models import (
    RemoteInterceptionSession,
    RemoteRollbackJournal,
)

logger = logging.getLogger(__name__)


def _now() -> datetime:
    return datetime.now(timezone.utc)


def default_providers() -> dict:
    from core.remote_interception.wireguard import WireGuardInterceptionProvider

    providers: dict = {"wireguard": WireGuardInterceptionProvider()}
    try:
        from core.remote_interception.openwrt import OpenWrtInterceptionProvider

        providers["openwrt"] = OpenWrtInterceptionProvider()
    except Exception:
        logger.debug("OpenWrt provider is not available for recovery", exc_info=True)
    return providers


async def recover_interrupted_sessions(providers: dict | None = None) -> dict:
    registry = default_providers() if providers is None else providers
    async with AsyncSessionLocal() as db:
        rows = list(
            (
                await db.execute(
                    select(RemoteInterceptionSession)
                    .where(
                        RemoteInterceptionSession.status.in_(("starting", "active"))
                    )
                    .order_by(RemoteInterceptionSession.created_at)
                )
            )
            .scalars()
            .all()
        )
        pending_sessions = [row.id for row in rows]
    results = []
    for remote_id in pending_sessions:
        await _recover_one(remote_id, registry, results)
    return {"recovered": len(results), "sessions": results}


async def _recover_one(remote_id: uuid.UUID, providers: dict, results: list) -> None:
    async with AsyncSessionLocal() as db:
        row = await db.get(RemoteInterceptionSession, remote_id)
        if row is None:
            return
        provider_id = row.provider_id
        journal_rows = list(
            (
                await db.execute(
                    select(RemoteRollbackJournal).where(
                        RemoteRollbackJournal.remote_session_id == remote_id,
                        RemoteRollbackJournal.status.in_(("pending", "applied")),
                    )
                )
            )
            .scalars()
            .all()
        )
    provider = providers.get(provider_id)
    failures: list[str] = []
    pending_local: list[str] = []
    if provider is None:
        pending_local = [
            step.resource_type
            for step in journal_rows
            if not step.resource_type.startswith("router_")
        ]
        pending_remote = any(
            step.resource_type.startswith("router_") for step in journal_rows
        )
        if pending_local:
            failures.append("provider_unavailable: local rollback steps are pending")
    else:
        try:
            failures, pending_remote = await provider.recover_session(remote_id)
        except Exception as exc:
            failures = [f"recovery_failed: {type(exc).__name__}"]
            pending_remote = any(
                step.resource_type.startswith("router_") for step in journal_rows
            )
    if failures:
        status = "needs_rollback"
        error_code = "rollback_failed"
    elif pending_remote:
        status = "needs_rollback"
        error_code = "remote_rollback_required"
    else:
        status = "interrupted"
        error_code = None
    async with AsyncSessionLocal() as db:
        row = await db.get(RemoteInterceptionSession, remote_id)
        if row is not None:
            row.status = status
            row.error_code = error_code
            row.error_detail = ("; ".join(failures))[:512] if failures else None
            row.stopped_at = row.stopped_at or _now()
            await db.commit()
    results.append(
        {
            "remote_session_id": str(remote_id),
            "provider_id": provider_id,
            "status": status,
            "failures": failures,
            "remote_rollback_pending": bool(pending_remote),
        }
    )


async def confirm_remote_rollback(remote_session_id: uuid.UUID, provider=None) -> dict:
    providers = default_providers() if provider is None else None
    async with AsyncSessionLocal() as db:
        row = await db.get(RemoteInterceptionSession, remote_session_id)
    if row is None:
        return {"confirmed": False, "reason": "session_not_found"}
    if provider is None:
        provider = providers.get(row.provider_id) if providers else None
    if provider is None:
        return {"confirmed": False, "reason": "provider_unavailable"}
    failures = await provider.rollback_session(remote_session_id, allow_router=True)
    async with AsyncSessionLocal() as db:
        stored = await db.get(RemoteInterceptionSession, remote_session_id)
        pending = 0
        if stored is not None:
            stored.status = "needs_rollback" if failures else "interrupted"
            stored.error_code = "rollback_failed" if failures else None
            stored.error_detail = ("; ".join(failures))[:512] if failures else None
            await db.commit()
            journal_rows = list(
                (
                    await db.execute(
                        select(RemoteRollbackJournal).where(
                            RemoteRollbackJournal.remote_session_id == remote_session_id,
                            RemoteRollbackJournal.status.in_(
                                ("pending", "applied", "failed")
                            ),
                        )
                    )
                )
                .scalars()
                .all()
            )
            pending = len(journal_rows)
    return {
        "confirmed": not failures and pending == 0,
        "failures": failures,
        "pending_steps": pending,
    }
