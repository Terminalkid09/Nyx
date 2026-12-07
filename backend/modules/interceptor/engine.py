import asyncio
import logging
import re
import threading
import uuid
from datetime import datetime, timedelta, timezone

from mitmproxy import http
from sqlalchemy import select

from core.config import settings
from core.events.bus import EventBus
from core.storage.database import AsyncSessionLocal
from core.storage.models import InterceptorRule, InterceptedItem
from core.utils.text import safe_decode

logger = logging.getLogger(__name__)


class InvalidModificationError(ValueError):
    """Raised when a forward request contains modifications that cannot be applied."""


class InterceptorEngine:
    """Intercepts and pauses matching HTTP flows based on configurable rules.

    A paused flow holds a live client connection and mitmproxy state. To keep a
    target that emits many matching requests from exhausting memory, sockets or
    the operator's attention, pauses are bounded twice:

    * at most ``INTERCEPTOR_MAX_PAUSED_FLOWS`` flows may be paused; the oldest
      one is evicted (killed, never forwarded) to make room for a new one;
    * every pause expires after ``INTERCEPTOR_PAUSE_TTL_SECONDS`` and is killed.

    Expired and evicted flows are never forwarded: releasing unreviewed traffic
    would turn the interceptor into a bypass.
    """

    def __init__(
        self,
        event_bus: EventBus,
        proxy_engine,
        *,
        pause_ttl_seconds: float | None = None,
        max_paused_flows: int | None = None,
    ):
        """Initialise the interceptor with event bus and proxy engine reference."""
        self.event_bus = event_bus
        self.proxy_engine = proxy_engine
        self.enabled = False
        configured_ttl = (
            settings.INTERCEPTOR_PAUSE_TTL_SECONDS
            if pause_ttl_seconds is None
            else pause_ttl_seconds
        )
        configured_max = (
            settings.INTERCEPTOR_MAX_PAUSED_FLOWS
            if max_paused_flows is None
            else max_paused_flows
        )
        # Never allow either safeguard to be disabled by a zero/negative env
        # value: that would reintroduce the unbounded pause behaviour.
        self.pause_ttl_seconds = max(0.01, float(configured_ttl))
        self.max_paused_flows = max(1, int(configured_max))
        self._lock = threading.Lock()
        self._paused_flows: dict[str, http.HTTPFlow] = {}
        self.paused_items: dict[str, dict] = {}
        self._expiry_timers: dict[str, threading.Timer] = {}
        self._mitmproxy_loop: asyncio.AbstractEventLoop | None = None
        self._rules_cache: list[dict] = []
        self._cache_lock = threading.Lock()

    # --- mitmproxy addon hooks ---

    def request(self, flow: http.HTTPFlow):
        """mitmproxy hook called on each request — checks interception rules."""
        if not self.enabled:
            return
        if self._mitmproxy_loop is None:
            self._mitmproxy_loop = asyncio.get_event_loop()
        self._check_flow(flow, "request")

    def response(self, flow: http.HTTPFlow):
        """mitmproxy hook called on each response — checks interception rules."""
        if not self.enabled:
            return
        if self._mitmproxy_loop is None:
            self._mitmproxy_loop = asyncio.get_event_loop()
        self._check_flow(flow, "response")

    # --- core interception logic ---

    def _check_flow(self, flow: http.HTTPFlow, direction: str):
        """Evaluate all cached rules against a flow and pause if a rule matches."""
        rules = self._get_cached_rules(direction)
        for rule in rules:
            if self._match_rule(flow, rule, direction):
                if rule["intercept_on_match"]:
                    self._pause_flow(flow, direction)
                break

    def _pause_flow(self, flow: http.HTTPFlow, direction: str):
        """Pause a matching flow, enforcing the cap and starting its TTL timer."""
        with self._lock:
            if not self.enabled:
                return
        item_id = str(uuid.uuid4())
        created_at = datetime.now(timezone.utc)
        snapshot = {
            "method": flow.request.method,
            "url": flow.request.pretty_url,
            "headers": dict(flow.request.headers),
            "body": self._safe_decode(flow.request.content),
            "host": flow.request.pretty_host,
            "path": flow.request.path,
            "http_version": flow.request.http_version,
        }
        if direction == "response":
            if flow.response is not None:
                snapshot["status_code"] = flow.response.status_code
                snapshot["reason"] = flow.response.reason
                snapshot["response_headers"] = dict(flow.response.headers)
                snapshot["response_body"] = self._safe_decode(flow.response.content)
            else:
                snapshot["status_code"] = None

        item_info = {
            "id": item_id,
            "direction": direction,
            "status": "paused",
            "created_at": created_at.isoformat(),
            "expires_at": (
                created_at + timedelta(seconds=self.pause_ttl_seconds)
            ).isoformat(),
            **snapshot,
        }

        evicted: tuple[str, http.HTTPFlow] | None = None
        with self._lock:
            # Re-check under the lock: a concurrent toggle/clear may have
            # disabled interception after the hook entry check. Holding the
            # lock through intercept+install also prevents clear_paused_flows
            # from racing past an intercepted-but-not-yet-tracked flow.
            if not self.enabled:
                return
            if len(self._paused_flows) >= self.max_paused_flows:
                evicted = self._evict_oldest_locked()
            flow.intercept()
            flow.metadata["intercepted"] = True
            self._paused_flows[item_id] = flow
            self.paused_items[item_id] = item_info
            timer = threading.Timer(
                self.pause_ttl_seconds, self._expire_item, args=(item_id,)
            )
            timer.daemon = True
            self._expiry_timers[item_id] = timer
            # Start under the lock: the callback may block until the item is
            # fully installed, but it can no longer be cancelled before start.
            timer.start()

        if evicted is not None:
            evicted_id, evicted_flow = evicted
            logger.warning(
                "Interceptor pause cap (%d) reached; evicting oldest item %s",
                self.max_paused_flows,
                evicted_id,
            )
            self._release_flow(evicted_flow, kill=True)
            self._schedule_async(self._mark_status(evicted_id, "evicted", "evicted"))
            self._schedule_async(self._publish_event({
                "type": "interceptor.item.evicted",
                "item_id": evicted_id,
                "reason": "capacity",
            }))

        self._schedule_async(self._db_save_intercepted(item_id, flow, direction))

    def _evict_oldest_locked(self) -> tuple[str, http.HTTPFlow] | None:
        """Remove and return the oldest paused flow. Caller must hold ``_lock``."""
        if not self._paused_flows:
            return None
        item_id = next(iter(self._paused_flows))
        flow = self._paused_flows.pop(item_id)
        self.paused_items.pop(item_id, None)
        timer = self._expiry_timers.pop(item_id, None)
        if timer is not None:
            timer.cancel()
        return item_id, flow

    def _expire_item(self, item_id: str):
        """Kill a paused flow whose TTL elapsed. Never forwards it."""
        with self._lock:
            flow = self._paused_flows.pop(item_id, None)
            self.paused_items.pop(item_id, None)
            timer = self._expiry_timers.pop(item_id, None)
        if timer is not None:
            timer.cancel()
        if flow is None:
            return

        logger.warning(
            "Interceptor pause TTL (%.1fs) expired for item %s; dropping flow",
            self.pause_ttl_seconds,
            item_id,
        )
        self._release_flow(flow, kill=True)
        self._schedule_async(self._mark_status(item_id, "expired", "expired"))
        self._schedule_async(self._publish_event({
            "type": "interceptor.item.expired",
            "item_id": item_id,
            "reason": "ttl",
        }))

    async def _db_save_intercepted(self, item_id: str, flow: http.HTTPFlow, direction: str):
        """Persist an intercepted item when possible and publish the paused event.

        ``InterceptedItem.request_id`` is a NOT NULL foreign key. Older flows may
        not carry ``nyx_request_id``; a random UUID used to be generated here,
        which violated the FK and prevented the event from being published. In
        that case the item remains visible through the in-memory paused list and
        is still bounded by the TTL.
        """
        request_id = flow.metadata.get("nyx_request_id")
        valid_request_id: uuid.UUID | None = None
        if request_id:
            try:
                valid_request_id = uuid.UUID(str(request_id))
            except (TypeError, ValueError, AttributeError):
                logger.warning(
                    "Intercepted flow has invalid request_id %r; skipping DB row",
                    request_id,
                )

        if valid_request_id is not None:
            try:
                async with AsyncSessionLocal() as db:
                    db.add(InterceptedItem(
                        id=uuid.UUID(item_id),
                        request_id=valid_request_id,
                        direction=direction,
                        status="paused",
                    ))
                    await db.commit()
            except Exception as exc:
                # A database outage must not hide the pause from the UI or leave
                # an untracked flow behind; the TTL and cap still apply.
                logger.warning(
                    "Could not persist intercepted item %s: %s", item_id, exc
                )

        await self._publish_event({
            "type": f"interceptor.{direction}.paused",
            "item_id": item_id,
            "request_id": str(request_id) if request_id else None,
            "direction": direction,
            "method": flow.request.method,
            "url": flow.request.pretty_url,
        })

    async def _mark_status(
        self,
        item_id: str,
        status: str,
        action: str | None = None,
        modifications: dict | None = None,
    ):
        """Best-effort database status update; never raises to the caller."""
        try:
            item_uuid = uuid.UUID(str(item_id))
        except (TypeError, ValueError, AttributeError):
            return
        try:
            async with AsyncSessionLocal() as db:
                result = await db.execute(
                    select(InterceptedItem).where(InterceptedItem.id == item_uuid)
                )
                item = result.scalar_one_or_none()
                if item is None:
                    return
                item.status = status
                item.action = action or status
                if modifications:
                    if "method" in modifications:
                        item.modified_method = modifications.get("method")
                    if "url" in modifications:
                        item.modified_url = modifications.get("url")
                    if "headers" in modifications:
                        item.modified_headers = modifications.get("headers")
                    if "body" in modifications:
                        body = modifications.get("body")
                        item.modified_body = (
                            body.decode("utf-8", "replace")
                            if isinstance(body, (bytes, bytearray))
                            else body
                        )
                await db.commit()
        except Exception as exc:
            logger.warning(
                "Could not update intercepted item %s to %s: %s",
                item_id,
                status,
                exc,
            )

    async def _publish_event(self, event: dict):
        """Publish an event without letting a subscriber failure break release."""
        try:
            await self.event_bus.publish(event)
        except Exception as exc:
            logger.warning(
                "Could not publish %s: %s", event.get("type"), exc
            )

    def _get_cached_rules(self, direction: str) -> list[dict]:
        """Return enabled rules cached for the given direction scope."""
        with self._cache_lock:
            return [
                r for r in self._rules_cache
                if r["enabled"] and r["scope"] in (direction, "both")
            ]

    async def ensure_default_rules(self):
        """Create default catch-all rules if no interceptor rules exist."""
        async with AsyncSessionLocal() as db:
            result = await db.execute(select(InterceptorRule).limit(1))
            if result.scalar_one_or_none() is not None:
                return
            defaults = [
                InterceptorRule(
                    name="Intercept all requests",
                    scope="request",
                    intercept_on_match=True,
                    match_type="url",
                    match_pattern=".*",
                    is_regex=True,
                    enabled=True,
                    order=0,
                ),
                InterceptorRule(
                    name="Intercept all responses",
                    scope="response",
                    intercept_on_match=True,
                    match_type="url",
                    match_pattern=".*",
                    is_regex=True,
                    enabled=False,
                    order=1,
                ),
            ]
            for rule in defaults:
                db.add(rule)
            await db.commit()
            logger.info("Created %d default interceptor rules", len(defaults))

    async def refresh_rules_cache(self):
        """Reload interception rules from the database into memory."""
        await self.ensure_default_rules()
        async with AsyncSessionLocal() as db:
            result = await db.execute(
                select(InterceptorRule).order_by(InterceptorRule.order)
            )
            rules = result.scalars().all()
            with self._cache_lock:
                self._rules_cache = [
                    {
                        "id": str(r.id),
                        "enabled": r.enabled,
                        "scope": r.scope,
                        "intercept_on_match": r.intercept_on_match,
                        "match_type": r.match_type,
                        "match_pattern": r.match_pattern,
                        "is_regex": r.is_regex,
                        "order": r.order,
                    }
                    for r in rules
                ]

    def _match_rule(self, flow: http.HTTPFlow, rule: dict, direction: str) -> bool:
        """Check whether a flow matches a single rule's pattern."""
        match_type = rule.get("match_type")
        pattern = rule.get("match_pattern")
        if not pattern:
            return False

        if match_type == "url":
            text = flow.request.pretty_url
        elif match_type == "host":
            text = flow.request.pretty_host
        elif match_type == "path":
            text = flow.request.path
        elif match_type == "method":
            text = flow.request.method
        elif match_type == "body":
            text = self._safe_decode(flow.request.content) or ""
        elif match_type == "status" and flow.response:
            text = str(flow.response.status_code)
        elif match_type == "header":
            text = str(dict(flow.request.headers))
        elif match_type == "request_header":
            text = str(dict(flow.request.headers))
        elif match_type == "response_header" and flow.response:
            text = str(dict(flow.response.headers))
        elif match_type == "cookie":
            text = flow.request.headers.get("cookie", "")
        else:
            text = flow.request.pretty_url if direction == "request" else (
                str(flow.response.status_code) if flow.response else ""
            )

        if rule.get("is_regex"):
            try:
                return bool(re.search(pattern, text))
            except re.error:
                return False
        return pattern.lower() in text.lower()

    def _safe_decode(self, content: bytes | None) -> str | None:
        """Decode bytes to UTF-8, falling back to hex on failure."""
        return safe_decode(content, hex_limit=None)

    def _release_flow(self, flow: http.HTTPFlow, *, kill: bool):
        """Resume or kill a flow on mitmproxy's loop, with a direct fallback."""
        action = flow.kill if kill else flow.resume
        loop = self._mitmproxy_loop
        try:
            if loop is not None and loop.is_running():
                loop.call_soon_threadsafe(action)
                return
        except Exception as exc:
            logger.warning("Could not schedule flow release: %s", exc)
        try:
            action()
        except Exception as exc:
            logger.warning("Could not release flow directly: %s", exc)

    def _schedule_async(self, coro):
        """Run a coroutine on the FastAPI loop, or close it if no loop exists."""
        loop = getattr(self.proxy_engine, "fastapi_loop", None)
        try:
            running = loop is not None and loop.is_running()
        except Exception:
            running = False
        if running:
            try:
                asyncio.run_coroutine_threadsafe(coro, loop)
                return
            except Exception as exc:
                logger.warning("Could not schedule interceptor task: %s", exc)
        try:
            coro.close()
        except Exception:
            pass

    def clear_paused_flows(self):
        """Kill all paused flows and clear internal state (called before proxy stop/switch)."""
        self.enabled = False
        with self._lock:
            flows = list(self._paused_flows.values())
            timers = list(self._expiry_timers.values())
            self._paused_flows.clear()
            self.paused_items.clear()
            self._expiry_timers.clear()
        for timer in timers:
            timer.cancel()
        for flow in flows:
            self._release_flow(flow, kill=True)

    # --- API-facing methods ---

    def _claim_item(self, item_id: str) -> tuple[http.HTTPFlow | None, dict | None]:
        """Atomically remove an item from the paused set and cancel its timer."""
        with self._lock:
            flow = self._paused_flows.pop(item_id, None)
            item_info = self.paused_items.pop(item_id, None)
            timer = self._expiry_timers.pop(item_id, None)
            if timer is not None:
                timer.cancel()
        return flow, item_info

    @staticmethod
    def _apply_modifications(flow: http.HTTPFlow, modifications: dict):
        """Apply operator modifications; raises on invalid values."""
        if "method" in modifications:
            method = modifications["method"]
            if not isinstance(method, str) or not method.strip():
                raise ValueError("method must be a non-empty string")
            flow.request.method = method.strip().upper()
        if "url" in modifications:
            url = modifications["url"]
            if not isinstance(url, str) or not url.strip():
                raise ValueError("url must be a non-empty string")
            flow.request.url = url.strip()
        if "headers" in modifications:
            headers = modifications["headers"]
            if not isinstance(headers, dict):
                raise ValueError("headers must be an object")
            flow.request.headers.clear()
            for key, value in headers.items():
                flow.request.headers[str(key)] = str(value)
        if "body" in modifications:
            body = modifications["body"]
            if isinstance(body, str):
                body_bytes = body.encode("utf-8")
            elif isinstance(body, (bytes, bytearray)):
                body_bytes = bytes(body)
            else:
                raise ValueError("body must be a string or bytes")
            flow.request.content = body_bytes

    async def forward_item(self, item_id: str, modifications: dict | None = None):
        """Apply optional modifications to a paused flow and resume it."""
        flow, _item_info = self._claim_item(item_id)
        if flow is None:
            raise ValueError("Item not found or already handled")

        try:
            if modifications:
                self._apply_modifications(flow, modifications)
        except Exception as exc:
            logger.warning(
                "Invalid modifications for intercepted item %s: %s", item_id, exc
            )
            # Fail closed: the flow must never hang because a URL/header was
            # invalid. Killing it is safer than forwarding unreviewed changes.
            self._release_flow(flow, kill=True)
            await self._mark_status(item_id, "failed", "dropped")
            await self._publish_event({
                "type": "interceptor.item.failed",
                "item_id": item_id,
                "reason": "invalid_modifications",
            })
            raise InvalidModificationError(
                "Invalid modifications; the flow was dropped"
            ) from exc

        # Release before the database update: a slow/failed DB must not keep the
        # target connection hanging.
        self._release_flow(flow, kill=False)
        await self._mark_status(item_id, "forwarded", "forwarded", modifications)
        await self._publish_event({
            "type": "interceptor.item.forwarded",
            "item_id": item_id,
        })

    async def drop_item(self, item_id: str):
        """Kill a paused flow without forwarding it."""
        flow, _item_info = self._claim_item(item_id)
        if flow is None:
            raise ValueError("Item not found or already handled")

        # Release before the database update for the same reason as forward.
        self._release_flow(flow, kill=True)
        await self._mark_status(item_id, "dropped", "dropped")
        await self._publish_event({
            "type": "interceptor.item.dropped",
            "item_id": item_id,
        })

    def _release_all_paused(self):
        """Resume every paused flow (used when interception is explicitly disabled)."""
        with self._lock:
            flows = list(self._paused_flows.items())
            timers = list(self._expiry_timers.values())
            self._paused_flows.clear()
            self.paused_items.clear()
            self._expiry_timers.clear()
        for timer in timers:
            timer.cancel()
        for item_id, flow in flows:
            self._release_flow(flow, kill=False)
            self._schedule_async(self._mark_status(item_id, "released", "released"))
            self._schedule_async(self._publish_event({
                "type": "interceptor.item.released",
                "item_id": item_id,
                "reason": "interception_disabled",
            }))

    def pause_intercept(self):
        """Stop intercepting new flows and release every flow already paused."""
        self.enabled = False
        self._release_all_paused()

    def resume_intercept(self):
        """Resume intercepting new flows."""
        self.enabled = True

    def get_paused(self) -> list[dict]:
        """Return a snapshot of all currently paused items."""
        with self._lock:
            return [dict(item) for item in self.paused_items.values()]

    def get_status(self) -> dict:
        """Return operator-facing status including the pause safeguards."""
        with self._lock:
            paused_count = len(self._paused_flows)
        return {
            "enabled": self.enabled,
            "paused_count": paused_count,
            "max_paused": self.max_paused_flows,
            "pause_ttl_seconds": self.pause_ttl_seconds,
        }
