"""Persist proxy events as durable request history."""
import asyncio
import logging
import uuid
from datetime import datetime, timezone, timedelta
from urllib.parse import urlsplit

from sqlalchemy import delete, select, func, update
from sqlalchemy.exc import IntegrityError

from core.events.bus import EventBus
from core.storage.database import AsyncSessionLocal
from core.storage.models import FuzzJob, Request, Session
from core.config import settings

# Delete in bounded chunks: a large backlog must not hold the database writer
# lock for the whole purge.
_PURGE_BATCH_SIZE = 5000
DEFAULT_SESSION_ID = uuid.UUID("00000000-0000-0000-0000-000000000001")
KNOWN_CAPTURE_SOURCES = {"proxy", "browser"}


def _source(event: dict) -> str:
    """Capture provenance from the proxy logger; never trust arbitrary values."""
    source = str(event.get("source") or "proxy").lower()
    return source if source in KNOWN_CAPTURE_SOURCES else "proxy"
# Dedicated session for MITM-captured traffic. MITM start stamps the proxy
# with this fixed ID and the frontend switches the active session to it, so
# intercepted traffic is always visible in the Proxy tab — independent of
# whatever session the user last had persisted in the UI (the source of the
# "MITM traffic never appears" bug: UI on Test_session, proxy stamping
# Default Session).
MITM_SESSION_ID = uuid.UUID("11111111-1111-1111-1111-111111111111")
logger = logging.getLogger(__name__)


def _raw_request(event: dict) -> str:
    """Readable request view for records captured by the proxy.

    The proxy hands us the parsed fields, not the original bytes. Rebuilding the
    request line and headers still gives history a stable representation (and
    keeps active-tool records in the same shape).
    """
    parsed = urlsplit(event.get("url") or "")
    path = event.get("path") or parsed.path or "/"
    query = event.get("query")
    if query:
        path = f"{path}?{query}"
    headers = {str(k): str(v) for k, v in (event.get("request_headers") or {}).items()}
    if not any(k.lower() == "host" for k in headers) and parsed.netloc:
        headers["Host"] = parsed.netloc
    version = event.get("http_version") or "HTTP/1.1"
    body = event.get("request_body") or ""
    lines = [f"{event.get('method', 'GET')} {path} {version}"]
    lines.extend(f"{k}: {v}" for k, v in headers.items())
    return "\r\n".join(lines) + "\r\n\r\n" + body


def _raw_response(event: dict) -> str:
    status = event.get("status")
    if status is None:
        return ""
    reason = event.get("reason") or ""
    version = event.get("http_version") or "HTTP/1.1"
    headers = {str(k): str(v) for k, v in (event.get("headers") or {}).items()}
    body = event.get("body") or ""
    lines = [f"{version} {status}{f' {reason}' if reason else ''}"]
    lines.extend(f"{k}: {v}" for k, v in headers.items())
    return "\r\n".join(lines) + "\r\n\r\n" + body


class TrafficStorageService:
    def __init__(self, event_bus: EventBus, max_body_size: int):
        self.max_body_size = max_body_size
        self._event_bus = event_bus
        self._janitor_task: asyncio.Task | None = None
        event_bus.subscribe("request.captured", self._on_request)
        event_bus.subscribe("response.received", self._on_response)
        self._start_janitor()

    def _start_janitor(self):
        max_req = settings.MAX_STORED_REQUESTS
        max_hours = settings.REQUEST_RETENTION_HOURS
        if max_req <= 0 and max_hours <= 0:
            return
        try:
            loop = asyncio.get_running_loop()
            self._janitor_task = loop.create_task(self._janitor_loop())
        except RuntimeError:
            # No running event loop (test context or early import). The janitor
            # will not start — this is fine, retention enforcement only matters
            # at steady state, not in unit tests.
            pass

    def stop(self):
        self._event_bus.unsubscribe("request.captured", self._on_request)
        self._event_bus.unsubscribe("response.received", self._on_response)
        if self._janitor_task:
            self._janitor_task.cancel()
            self._janitor_task = None

    async def _janitor_loop(self):
        """Periodically purge old requests to keep the DB from growing unbounded."""
        max_req = settings.MAX_STORED_REQUESTS
        max_hours = settings.REQUEST_RETENTION_HOURS
        while True:
            try:
                await asyncio.sleep(600)  # every 10 minutes
                await self._purge_old_requests(max_req, max_hours)
            except asyncio.CancelledError:
                break
            except Exception as exc:
                logger.warning("Traffic janitor error: %s", exc)

    @staticmethod
    async def _purge_old_requests(max_req: int, max_hours: int):
        """Enforce the row cap and the age limit, each independently.

        A failure in one phase must not skip the other: an FK error while
        trimming the cap used to roll back the TTL purge sharing the
        transaction, so retention could stop completely.
        """
        try:
            await TrafficStorageService._purge_excess_requests(max_req)
        except Exception:
            logger.exception("Traffic janitor: excess purge failed")
        try:
            await TrafficStorageService._purge_expired_requests(max_hours)
        except Exception:
            logger.exception("Traffic janitor: TTL purge failed")

    @staticmethod
    async def _purge_excess_requests(max_req: int) -> None:
        if max_req <= 0:
            return
        async with AsyncSessionLocal() as db:
            count = (await db.execute(select(func.count(Request.id)))).scalar() or 0
            excess = count - max_req
            if excess <= 0:
                return
            deleted = 0
            try:
                while excess > 0:
                    # Oldest first, with the id as a deterministic tiebreaker
                    # for requests sharing a millisecond. Ordering by
                    # Request.id was the bug: UUIDv4 values are random, so the
                    # janitor kept and deleted arbitrary rows instead of the
                    # oldest ones.
                    oldest_ids = (
                        select(Request.id)
                        .order_by(Request.timestamp.asc(), Request.id.asc())
                        .limit(min(excess, _PURGE_BATCH_SIZE))
                    )
                    # fuzz_jobs.base_request_id is NO ACTION: null the pointer
                    # before deleting or the whole batch fails and retention
                    # stops. The job keeps its template and results.
                    await db.execute(
                        update(FuzzJob)
                        .where(FuzzJob.base_request_id.in_(oldest_ids))
                        .values(base_request_id=None)
                    )
                    result = await db.execute(
                        delete(Request).where(Request.id.in_(oldest_ids))
                    )
                    removed = result.rowcount or 0
                    await db.commit()
                    if removed <= 0:
                        break
                    deleted += removed
                    excess -= removed
            except Exception:
                await db.rollback()
                raise
            if deleted:
                logger.info("Traffic janitor: purged %d excess requests", deleted)

    @staticmethod
    async def _purge_expired_requests(max_hours: int) -> None:
        if max_hours <= 0:
            return
        cutoff_time = datetime.now(timezone.utc) - timedelta(hours=max_hours)
        deleted = 0
        async with AsyncSessionLocal() as db:
            try:
                while True:
                    expired_ids = (
                        select(Request.id)
                        .where(Request.timestamp < cutoff_time)
                        .limit(_PURGE_BATCH_SIZE)
                    )
                    await db.execute(
                        update(FuzzJob)
                        .where(FuzzJob.base_request_id.in_(expired_ids))
                        .values(base_request_id=None)
                    )
                    result = await db.execute(
                        delete(Request).where(Request.id.in_(expired_ids))
                    )
                    removed = result.rowcount or 0
                    if removed <= 0:
                        await db.rollback()
                        break
                    await db.commit()
                    deleted += removed
            except Exception:
                await db.rollback()
                raise
            if deleted:
                logger.info("Traffic janitor: purged %d expired requests", deleted)

    def _body(self, value):
        if value is None:
            return None, False
        return value[:self.max_body_size], len(value) > self.max_body_size

    @staticmethod
    def _uuid(value, fallback):
        try:
            return uuid.UUID(str(value))
        except (TypeError, ValueError):
            return fallback

    async def _on_request(self, event: dict):
        request_id = self._uuid(event.get("request_id"), None)
        if not request_id:
            return
        body, truncated = self._body(event.get("request_body"))
        parsed = urlsplit(event.get("url") or "")
        async with AsyncSessionLocal() as db:
            existing = await db.get(Request, request_id)
            if existing:
                return
            try:
                db.add(Request(
                    id=request_id,
                    session_id=self._uuid(event.get("session_id"), DEFAULT_SESSION_ID),
                    source=_source(event),
                    method=(event.get("method") or "GET")[:16],
                    url=event.get("url") or "",
                    host=(event.get("host") or "")[:512],
                    path=event.get("path") or parsed.path or "/",
                    query=event.get("query") or parsed.query or None,
                    scheme=event.get("scheme") or parsed.scheme or None,
                    port=event.get("port") or parsed.port,
                    http_version=event.get("http_version") or "HTTP/1.1",
                    request_headers=event.get("request_headers") or {},
                    request_body=body,
                    is_body_truncated=truncated,
                    raw_request=_raw_request(event),
                    tls_version=event.get("tls_version"),
                    tls_cipher=event.get("tls_cipher"),
                    tls_alpn=event.get("tls_alpn"),
                    tls_sni=event.get("tls_sni") or event.get("host") or None,
                ))
                await db.commit()
            except IntegrityError:
                await db.rollback()

    async def _on_response(self, event: dict):
        request_id = self._uuid(event.get("request_id"), None)
        if not request_id:
            return
        body, truncated = self._body(event.get("body"))
        async with AsyncSessionLocal() as db:
            request = await db.get(Request, request_id)
            if not request:
                try:
                    parsed = urlsplit(event.get("url") or "")
                    request = Request(
                        id=request_id,
                        session_id=self._uuid(event.get("session_id"), DEFAULT_SESSION_ID),
                        source=_source(event),
                        method=(event.get("method") or "GET")[:16],
                        url=event.get("url") or "",
                        host=(event.get("host") or "")[:512],
                        path=event.get("path") or parsed.path or "/",
                        query=event.get("query") or parsed.query or None,
                        scheme=event.get("scheme") or parsed.scheme or None,
                        port=event.get("port") or parsed.port,
                        http_version=event.get("http_version") or "HTTP/1.1",
                        request_headers=event.get("request_headers") or {},
                        request_body=event.get("request_body"),
                        raw_request=_raw_request(event),
                        tls_version=event.get("tls_version"),
                        tls_cipher=event.get("tls_cipher"),
                        tls_alpn=event.get("tls_alpn"),
                        tls_sni=event.get("tls_sni") or event.get("host") or None,
                    )
                    db.add(request)
                    await db.commit()
                    await db.refresh(request)
                except IntegrityError:
                    await db.rollback()
                    request = await db.get(Request, request_id)
                    if not request:
                        return
            request.response_status = event.get("status")
            request.response_reason = event.get("reason")
            request.response_headers = event.get("headers") or {}
            request.response_body = body
            request.response_content_type = event.get("content_type")
            request.response_size_bytes = event.get("size_bytes")
            request.response_time_ms = event.get("response_time_ms")
            request.raw_response = _raw_response(event)
            request.response_http_version = event.get("http_version") or request.http_version
            request.timing = {"total_ms": event.get("response_time_ms") or 0}
            request.is_body_truncated = request.is_body_truncated or truncated
            await db.commit()


async def ensure_default_session():
    async with AsyncSessionLocal() as db:
        if not await db.get(Session, DEFAULT_SESSION_ID):
            db.add(Session(id=DEFAULT_SESSION_ID, name="Default Session"))
        if not await db.get(Session, MITM_SESSION_ID):
            db.add(Session(id=MITM_SESSION_ID, name="MITM Session"))
        await db.commit()
