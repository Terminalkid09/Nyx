"""Durably store scanner results and announce them to the UI/automations."""
import logging
import uuid

from core.events.bus import EventBus
from core.storage.database import AsyncSessionLocal
from core.storage.models import Finding, SeverityEnum
from core.storage.traffic import DEFAULT_SESSION_ID

logger = logging.getLogger(__name__)


def _parse_uuid(value, default=None):
    """Parse an optional UUID, falling back to ``default`` for bad input."""
    if value in (None, ""):
        return default
    try:
        return uuid.UUID(str(value))
    except (AttributeError, TypeError, ValueError):
        return default


def _parse_severity(value) -> SeverityEnum | None:
    """Return the enum member, or ``None`` if the check emitted a bad value."""
    if isinstance(value, SeverityEnum):
        return value
    try:
        return SeverityEnum(str(value).strip().lower())
    except (AttributeError, TypeError, ValueError):
        return None


def _finding_event(finding: Finding, module: str, source: str) -> dict:
    return {
        "type": "finding.created",
        "id": str(finding.id),
        "session_id": str(finding.session_id),
        "request_id": str(finding.request_id) if finding.request_id else None,
        "module": module,
        "source": source,
        "severity": finding.severity.value,
        "title": finding.title,
        "description": finding.description,
        "evidence": finding.evidence,
        "cwe": finding.cwe,
        "cvss_score": finding.cvss_score,
        "cvss_vector": finding.cvss_vector,
    }


async def _commit_then_publish(event_bus: EventBus, drafts: list[dict], source: str) -> set[int]:
    """Persist drafts and publish their events only after a successful commit.

    Consumers must never see ``finding.created`` for a row that a rollback can
    still erase, and a slow handler must not keep the SQLite writer lock open.
    Returns the indexes of the drafts that were committed; invalid severities
    are skipped instead of aborting the whole batch.
    """
    async with AsyncSessionLocal() as db:
        pending: list[tuple[int, Finding, str]] = []
        for index, draft in enumerate(drafts):
            severity = _parse_severity(draft.get("severity"))
            if severity is None:
                logger.warning(
                    "Dropping finding %r from %s: invalid severity %r",
                    draft.get("title"), draft.get("module"), draft.get("severity"),
                )
                continue
            finding = Finding(
                session_id=draft["session_id"],
                request_id=draft.get("request_id"),
                module=draft["module"],
                severity=severity,
                title=draft["title"],
                description=draft["description"],
                evidence=draft.get("evidence"),
                remediation=draft.get("remediation"),
                cwe=draft.get("cwe"),
                cvss_score=draft.get("cvss_score"),
                cvss_vector=draft.get("cvss_vector"),
            )
            db.add(finding)
            pending.append((index, finding, draft["module"]))

        if not pending:
            return set()

        await db.flush()  # assigns finding.id
        events = [_finding_event(finding, module, source) for _, finding, module in pending]
        await db.commit()

    committed = {index for index, _, _ in pending}
    for event in events:
        await event_bus.publish(event)
    return committed


async def persist_results(event_bus: EventBus, results: list, event: dict, module: str, source: str = "passive") -> list:
    """Persist scanner results and publish ``finding.created`` events.

    ``source`` marks the scan family that produced the finding ("passive" or
    "active") so consumers (live audit stats, triage) can route them without
    guessing from check names.

    Returns only the results that were committed, so callers can keep their
    response payload in sync with the database.
    """
    session_id = _parse_uuid(event.get("session_id"), DEFAULT_SESSION_ID) or DEFAULT_SESSION_ID
    request_id = _parse_uuid(event.get("request_id"))

    candidates = []
    drafts = []
    for result in results:
        if not result.triggered:
            continue
        candidates.append(result)
        drafts.append({
            "session_id": session_id,
            "request_id": request_id,
            "module": module,
            "severity": result.severity,
            "title": result.title,
            "description": result.description,
            "evidence": result.evidence,
            "remediation": result.remediation,
            "cwe": result.cwe,
            "cvss_score": getattr(result, "cvss_score", None),
            "cvss_vector": getattr(result, "cvss_vector", None),
        })

    if not drafts:
        return []
    committed = await _commit_then_publish(event_bus, drafts, source)
    return [result for index, result in enumerate(candidates) if index in committed]


async def persist_finding(
    event_bus: EventBus,
    *,
    session_id,
    module: str,
    severity,
    title: str,
    description: str,
    evidence: str | None = None,
    remediation: str | None = None,
    cwe: str | None = None,
    cvss_score: float | None = None,
    cvss_vector: str | None = None,
    request_id=None,
    source: str = "passive",
) -> bool:
    """Persist a single finding, then publish it; never publish a rollback."""
    draft = {
        "session_id": _parse_uuid(session_id, DEFAULT_SESSION_ID) or DEFAULT_SESSION_ID,
        "request_id": _parse_uuid(request_id),
        "module": module,
        "severity": severity,
        "title": title,
        "description": description,
        "evidence": evidence,
        "remediation": remediation,
        "cwe": cwe,
        "cvss_score": cvss_score,
        "cvss_vector": cvss_vector,
    }
    return bool(await _commit_then_publish(event_bus, [draft], source))
