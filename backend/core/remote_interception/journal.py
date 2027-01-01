"""Rollback journal writer shared by remote interception providers."""
from __future__ import annotations

import uuid

from core.storage.database import AsyncSessionLocal
from core.storage.models import RemoteRollbackJournal


class RollbackJournalWriter:
    def __init__(self, remote_session_id: uuid.UUID, start_order: int = 0):
        self.remote_session_id = remote_session_id
        self._order = start_order

    async def begin(
        self,
        resource_type: str,
        resource_ref: str | None,
        *,
        operation: str = "create",
        before_state: dict | None = None,
        applied_state: dict | None = None,
    ) -> uuid.UUID:
        self._order += 1
        step_id = uuid.uuid4()
        async with AsyncSessionLocal() as db:
            db.add(
                RemoteRollbackJournal(
                    id=step_id,
                    remote_session_id=self.remote_session_id,
                    step_order=self._order,
                    operation=operation,
                    resource_type=resource_type,
                    resource_ref=resource_ref[:255] if resource_ref else None,
                    before_state=before_state,
                    applied_state=applied_state,
                    status="pending",
                )
            )
            await db.commit()
        return step_id

    async def finish(
        self,
        step_id: uuid.UUID,
        *,
        applied_state: dict | None = None,
        status: str = "applied",
    ) -> None:
        async with AsyncSessionLocal() as db:
            row = await db.get(RemoteRollbackJournal, step_id)
            if row is None:
                return
            row.status = status
            if applied_state is not None:
                row.applied_state = applied_state
            await db.commit()
