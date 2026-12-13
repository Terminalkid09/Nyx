"""Persist out-of-band collaborator interactions.

Both the HTTP receiver used by the API route and the embedded DNS/HTTP
listener call this function. Keeping one write path means a DNS callback and a
manually posted webhook have the same columns, timestamps and validation.
"""
from __future__ import annotations

import logging

from core.storage.database import AsyncSessionLocal
from core.storage.models import CollaboratorInteraction, InteractionTypeEnum

logger = logging.getLogger(__name__)


async def record_interaction(
    *,
    token: str,
    interaction_type: str,
    source_ip: str,
    raw_payload: str | None = None,
    method: str | None = None,
    url: str | None = None,
    request_headers: dict | None = None,
    body: str | None = None,
    user_agent: str | None = None,
    query_type: str | None = None,
    query_name: str | None = None,
) -> str:
    """Insert one interaction and return its id (empty string on failure)."""
    try:
        kind = InteractionTypeEnum(interaction_type)
    except ValueError:
        kind = InteractionTypeEnum.HTTP

    try:
        async with AsyncSessionLocal() as db:
            row = CollaboratorInteraction(
                token=(token or "unknown")[:64],
                interaction_type=kind,
                source_ip=(source_ip or "unknown")[:64],
                raw_payload=(raw_payload or "")[:10_000] or None,
                method=(method or None),
                url=(url or None),
                request_headers=request_headers or None,
                body=(body or "")[:50_000] or None,
                user_agent=(user_agent or "")[:512] or None,
                query_type=query_type,
                query_name=(query_name or "")[:512] or None,
            )
            db.add(row)
            await db.commit()
            await db.refresh(row)
            return str(row.id)
    except Exception as exc:  # noqa: BLE001 - a lost callback must not kill the listener
        logger.warning("Could not persist collaborator interaction: %s", exc)
        return ""
