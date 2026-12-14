import asyncio
import uuid
import re
import threading
import logging
from datetime import datetime, timezone

from mitmproxy import http
from sqlalchemy import select

from core.config import settings
from core.events.bus import EventBus
from core.storage.models import InterceptorRule, InterceptedItem
from core.utils.text import safe_decode
from core.storage.database import AsyncSessionLocal

logger = logging.getLogger(__name__)


class InterceptorEngine:
    """Intercepts and pauses matching HTTP flows based on configurable rules."""
    def __init__(self, event_bus: EventBus, proxy_engine):
        """Initialise the interceptor with event bus and proxy engine reference."""
        self.event_bus = event_bus
        self.proxy_engine = proxy_engine
        self.enabled = False
        self._lock = threading.Lock()
        self._paused_flows: dict[str, http.HTTPFlow] = {}
        # WebSocket frames have their own pause state. mitmproxy's WS layer
        # does not wait on HTTPFlow.intercept() for individual frames, so a
        # paused frame is dropped and re-injected on forward (see
        # _inject_ws_message). Killing the HTTP flow would tear down the whole
        # socket instead of releasing one message.
        self._paused_ws: dict[str, dict] = {}
        self.paused_items: dict[str, dict] = {}
        self.ws_enabled = False
        self.ws_url_pattern = ""
        self._mitmproxy_loop: asyncio.AbstractEventLoop | None = None
        self._rules_cache: list[dict] = []
        self._cache_lock = threading.Lock()

    def _ensure_loop(self) -> None:
        """Capture the running mitmproxy loop without assuming one exists.

        Tests and CLI callers run these hooks synchronously; ``get_event_loop``
        raises on Python 3.15 when the thread has no loop, which would turn a
        diagnostic path into a 500. A missing loop only means the API cannot
        resume asynchronously, so the caller falls back to a direct resume.
        """
        if self._mitmproxy_loop is not None:
            return
        try:
            self._mitmproxy_loop = asyncio.get_running_loop()
        except RuntimeError:
            self._mitmproxy_loop = None

    def _resume(self, flow: http.HTTPFlow) -> None:
        if self._mitmproxy_loop is not None:
            try:
                self._mitmproxy_loop.call_soon_threadsafe(flow.resume)
                return
            except Exception:
                pass
        flow.resume()

    # --- mitmproxy addon hooks ---

    def request(self, flow: http.HTTPFlow):
        """mitmproxy hook called on each request — checks interception rules."""
        if not self.enabled:
            return
        self._ensure_loop()
        self._check_flow(flow, "request")

    def response(self, flow: http.HTTPFlow):
        """mitmproxy hook called on each response — checks interception rules."""
        if not self.enabled:
            return
        self._ensure_loop()
        self._check_flow(flow, "response")

    def websocket_message(self, flow: http.HTTPFlow):
        """Pause one WebSocket frame for edit/forward/drop.

        mitmproxy runs this hook after the frame has been read and before it is
        forwarded. Calling ``flow.intercept()`` here holds that frame; the API
        resumes the flow after applying the operator's edit or calls drop() on
        the frame.
        """
        # WebSocket pausing has its own toggle in the UI. Requiring the HTTP
        # interceptor to be on as well made the "Pausing frames" switch a no-op
        # whenever the operator only wanted to inspect WS traffic.
        if not self.ws_enabled:
            return
        if not flow.websocket or not flow.websocket.messages:
            return
        self._ensure_loop()

        url = flow.request.pretty_url
        pattern = (self.ws_url_pattern or "").strip()
        if pattern:
            try:
                if not re.search(pattern, url):
                    return
            except re.error:
                logger.warning("Invalid WebSocket interception pattern: %r", pattern)
                return

        message = flow.websocket.messages[-1]
        # An injected replacement (below) must flow through untouched,
        # otherwise forwarding would immediately pause its own edit again.
        if getattr(message, "injected", False):
            return

        item_id = str(uuid.uuid4())
        is_binary = not message.is_text
        content = message.content or b""
        if is_binary:
            payload = content.hex()
        else:
            payload = content.decode("utf-8", errors="replace")

        # mitmproxy relays a WebSocket message immediately after this hook; it
        # does not wait for HTTPFlow.resume(). Holding the frame therefore means
        # dropping the original and injecting the (possibly edited) copy when
        # the operator forwards it.
        message.drop()
        snapshot = {
            "id": item_id,
            "kind": "websocket",
            "direction": "ws_sent" if message.from_client else "ws_received",
            "status": "paused",
            "created_at": datetime.now(timezone.utc).isoformat(),
            "method": "WS",
            "url": url,
            "host": flow.request.pretty_host,
            "path": flow.request.path,
            "http_version": flow.request.http_version,
            "headers": {},
            "body": payload,
            "payload": payload,
            "payload_size": len(content),
            "is_binary": is_binary,
            "body_encoding": "hex" if is_binary else "text",
            "ws_message_index": len(flow.websocket.messages) - 1,
        }
        timer = None
        ttl = int(settings.INTERCEPTOR_PAUSE_TTL_SECONDS or 0)
        if ttl > 0:
            timer = threading.Timer(ttl, self._expire_ws_item, args=(item_id,))
            timer.daemon = True
            timer.start()

        with self._lock:
            self._paused_ws[item_id] = {
                "flow": flow,
                "index": len(flow.websocket.messages) - 1,
                "timer": timer,
                "direction": snapshot["direction"],
                "content": content,
                "from_client": message.from_client,
                "is_binary": is_binary,
            }
            self.paused_items[item_id] = snapshot

        self._publish_threadsafe({
            "type": "interceptor.websocket.paused",
            "item_id": item_id,
            "direction": snapshot["direction"],
            "url": url,
            "is_binary": is_binary,
        })

    # --- core interception logic ---

    def _check_flow(self, flow: http.HTTPFlow, direction: str):
        """Evaluate all cached rules against a flow and pause if a rule matches."""
        rules = self._get_cached_rules(direction)
        for rule in rules:
            if self._match_rule(flow, rule, direction):
                if rule["intercept_on_match"]:
                    item_id = str(uuid.uuid4())
                    flow.intercept()
                    flow.metadata["intercepted"] = True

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
                        "created_at": datetime.now(timezone.utc).isoformat(),
                        **snapshot,
                    }
                    with self._lock:
                        self._paused_flows[item_id] = flow
                        self.paused_items[item_id] = item_info

                    if self.proxy_engine and self.proxy_engine.fastapi_loop:
                        future = asyncio.run_coroutine_threadsafe(
                            self._db_save_intercepted(item_id, flow, direction),
                            self.proxy_engine.fastapi_loop,
                        )
                        future.add_done_callback(
                            lambda f: logger.error("DB save failed: %s", f.exception()) if f.exception() else None
                        )
                break

    async def _db_save_intercepted(self, item_id: str, flow: http.HTTPFlow, direction: str):
        """Persist an intercepted item to the database and publish a paused event."""
        request_id = flow.metadata.get("nyx_request_id")
        async with AsyncSessionLocal() as db:
            item = InterceptedItem(
                id=uuid.UUID(item_id),
                request_id=uuid.UUID(request_id) if request_id else uuid.uuid4(),
                direction=direction,
                status="paused",
            )
            db.add(item)
            await db.commit()

        # A paused flow holds the target's connection open. If the operator
        # closes the UI (or forgets the item), release it after a TTL instead of
        # hanging the client forever (BUG-09).
        if settings.INTERCEPTOR_PAUSE_TTL_SECONDS > 0:
            asyncio.create_task(self._expire_item(item_id))

        await self.event_bus.publish({
            "type": f"interceptor.{direction}.paused",
            "item_id": item_id,
            "request_id": request_id,
            "direction": direction,
            "method": flow.request.method,
            "url": flow.request.pretty_url,
        })

    async def _expire_item(self, item_id: str) -> None:
        """Resume a paused flow after the TTL, answering 504 if unresolved."""
        try:
            await asyncio.sleep(settings.INTERCEPTOR_PAUSE_TTL_SECONDS)
        except asyncio.CancelledError:
            return

        with self._lock:
            flow = self._paused_flows.pop(item_id, None)
            self.paused_items.pop(item_id, None)
        if not flow:
            return

        try:
            if flow.response is None:
                flow.response = http.Response.make(
                    504, b"Interceptor pause expired",
                    {"Content-Type": "text/plain"},
                )
        except Exception as exc:
            logger.debug("Could not attach expiry response to %s: %s", item_id, exc)

        try:
            async with AsyncSessionLocal() as db:
                result = await db.execute(
                    select(InterceptedItem).where(
                        InterceptedItem.id == uuid.UUID(item_id)
                    )
                )
                item = result.scalar_one_or_none()
                if item:
                    item.status = "expired"
                    item.action = "expired"
                    await db.commit()
        except Exception as exc:
            logger.warning("Could not mark intercepted item %s expired: %s", item_id, exc)

        if self._mitmproxy_loop:
            self._mitmproxy_loop.call_soon_threadsafe(flow.resume)

        await self.event_bus.publish({
            "type": "interceptor.item.expired",
            "item_id": item_id,
        })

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

    def clear_paused_flows(self):
        """Kill all paused flows and clear internal state (called before proxy stop/switch)."""
        with self._lock:
            for flow in self._paused_flows.values():
                try:
                    if self._mitmproxy_loop:
                        self._mitmproxy_loop.call_soon_threadsafe(flow.kill)
                except Exception:
                    pass
            # Paused WebSocket frames were already dropped when captured; the
            # live socket must stay open so later frames keep flowing.
            for item in self._paused_ws.values():
                timer = item.get("timer")
                if timer:
                    timer.cancel()
            self._paused_flows.clear()
            self._paused_ws.clear()
            self.paused_items.clear()

    def _publish_threadsafe(self, event: dict) -> None:
        if not self.event_bus or not self._mitmproxy_loop:
            return
        try:
            asyncio.run_coroutine_threadsafe(self.event_bus.publish(event), self._mitmproxy_loop)
        except Exception:
            logger.debug("Could not publish interceptor event", exc_info=True)

    def _expire_ws_item(self, item_id: str) -> None:
        """Forget an unanswered frame after the TTL (it was already dropped)."""
        with self._lock:
            item = self._paused_ws.pop(item_id, None)
            self.paused_items.pop(item_id, None)
        if not item:
            return
        self._publish_threadsafe({
            "type": "interceptor.websocket.expired",
            "item_id": item_id,
        })

    # --- API-facing methods ---

    async def forward_item(self, item_id: str, modifications: dict | None = None):
        """Apply optional modifications to a paused flow and resume it.

        Response items edit ``flow.response``: changing ``flow.request`` for a
        paused response would forward the original bytes back to the client and
        silently ignore the operator's edit.
        """
        with self._lock:
            ws_item = self._paused_ws.pop(item_id, None)
        if ws_item is not None:
            await self._forward_ws_item(item_id, ws_item, modifications)
            return

        with self._lock:
            flow = self._paused_flows.pop(item_id, None)
            paused_info = self.paused_items.get(item_id) or {}

        if not flow:
            raise ValueError("Item not found or already handled")
        direction = paused_info.get("direction", "request")

        if modifications:
            if direction == "response" and flow.response is not None:
                if "status" in modifications and modifications["status"] is not None:
                    flow.response.status_code = int(modifications["status"])
                if "headers" in modifications and isinstance(modifications["headers"], dict):
                    flow.response.headers.clear()
                    for k, v in modifications["headers"].items():
                        flow.response.headers[k] = str(v)
                if "body" in modifications:
                    body_bytes = modifications["body"]
                    if isinstance(body_bytes, str):
                        body_bytes = body_bytes.encode("utf-8")
                    flow.response.content = body_bytes
            else:
                if "method" in modifications:
                    flow.request.method = modifications["method"]
                if "url" in modifications:
                    flow.request.url = modifications["url"]
                if "headers" in modifications and isinstance(modifications["headers"], dict):
                    flow.request.headers.clear()
                    for k, v in modifications["headers"].items():
                        flow.request.headers[k] = str(v)
                if "body" in modifications:
                    body_bytes = modifications["body"]
                    if isinstance(body_bytes, str):
                        body_bytes = body_bytes.encode("utf-8")
                    flow.request.content = body_bytes

        async with AsyncSessionLocal() as db:
            result = await db.execute(
                select(InterceptedItem).where(InterceptedItem.id == uuid.UUID(item_id))
            )
            item = result.scalar_one_or_none()
            if item:
                if modifications:
                    item.modified_method = modifications.get("method")
                    item.modified_url = modifications.get("url")
                    item.modified_status = modifications.get("status")
                    item.modified_headers = modifications.get("headers")
                    item.modified_body = modifications.get("body")
                item.status = "forwarded"
                item.action = "forwarded"
                await db.commit()

        with self._lock:
            self.paused_items.pop(item_id, None)

        if self._mitmproxy_loop:
            self._mitmproxy_loop.call_soon_threadsafe(flow.resume)

        await self.event_bus.publish({
            "type": "interceptor.item.forwarded",
            "item_id": item_id,
        })

    def _inject_ws_message(self, flow, from_client: bool, content: bytes) -> None:
        """Send a replacement WebSocket message on the live connection.

        Called from the FastAPI thread, so the mitmproxy command is scheduled
        on the proxy loop. ``inject.websocket`` appends a real message and the
        WS layer relays it to the destination peer.
        """

        def deliver() -> None:
            from mitmproxy import ctx

            if flow.websocket is None or flow.websocket.timestamp_end is not None:
                raise ValueError("WebSocket is already closed")
            ctx.master.commands.call("inject.websocket", flow, from_client, content)

        if self._mitmproxy_loop is None:
            deliver()
            return
        done = threading.Event()
        errors: list[Exception] = []

        def deliver_on_loop() -> None:
            try:
                deliver()
            except Exception as exc:  # noqa: BLE001 — re-raised in the caller
                errors.append(exc)
            finally:
                done.set()

        self._mitmproxy_loop.call_soon_threadsafe(deliver_on_loop)
        if not done.wait(timeout=10):
            raise TimeoutError("Timed out injecting WebSocket frame")
        if errors:
            raise errors[0]

    async def _forward_ws_item(self, item_id: str, item: dict, modifications: dict | None) -> None:
        flow = item["flow"]
        content = item.get("content", b"")
        try:
            if modifications and modifications.get("body") is not None:
                raw = modifications["body"]
                if item.get("is_binary"):
                    # The UI edits binary frames as hex; reject malformed input
                    # instead of forwarding a half-decoded frame.
                    content = raw if isinstance(raw, bytes) else bytes.fromhex(str(raw).strip())
                else:
                    content = raw if isinstance(raw, bytes) else str(raw).encode("utf-8")
        except ValueError as exc:
            # Put the item back so the operator can correct the hex.
            with self._lock:
                self._paused_ws[item_id] = item
            raise ValueError(f"Invalid payload: {exc}") from exc

        timer = item.get("timer")
        if timer:
            timer.cancel()
        with self._lock:
            self.paused_items.pop(item_id, None)
        try:
            self._inject_ws_message(flow, item.get("from_client", True), content)
        except Exception as exc:
            # Keep the item so the operator can retry while the socket lives.
            with self._lock:
                self._paused_ws[item_id] = item
                self.paused_items[item_id] = self.paused_items.get(item_id) or {
                    "id": item_id,
                    "kind": "websocket",
                    "direction": item.get("direction", "ws_sent"),
                    "status": "paused",
                    "url": flow.request.pretty_url,
                    "body": item.get("content", b"").decode("utf-8", errors="replace"),
                    "payload": item.get("content", b"").decode("utf-8", errors="replace"),
                    "is_binary": bool(item.get("is_binary")),
                    "body_encoding": "hex" if item.get("is_binary") else "text",
                }
            raise ValueError(f"Could not forward WebSocket frame: {exc}") from exc
        self._publish_threadsafe({
            "type": "interceptor.item.forwarded",
            "item_id": item_id,
        })

    async def drop_item(self, item_id: str):
        """Kill a paused flow without forwarding it."""
        with self._lock:
            ws_item = self._paused_ws.pop(item_id, None)
        if ws_item is not None:
            timer = ws_item.get("timer")
            if timer:
                timer.cancel()
            # The original frame was already dropped when the pause started;
            # discarding the paused item simply withholds the replacement.
            with self._lock:
                self.paused_items.pop(item_id, None)
            self._publish_threadsafe({
                "type": "interceptor.item.dropped",
                "item_id": item_id,
            })
            return

        with self._lock:
            flow = self._paused_flows.pop(item_id, None)

        if not flow:
            raise ValueError("Item not found or already handled")

        async with AsyncSessionLocal() as db:
            result = await db.execute(
                select(InterceptedItem).where(InterceptedItem.id == uuid.UUID(item_id))
            )
            item = result.scalar_one_or_none()
            if item:
                item.status = "dropped"
                item.action = "dropped"
                await db.commit()

        with self._lock:
            self.paused_items.pop(item_id, None)

        if self._mitmproxy_loop:
            self._mitmproxy_loop.call_soon_threadsafe(flow.kill)

        await self.event_bus.publish({
            "type": "interceptor.item.dropped",
            "item_id": item_id,
        })

    async def forward_all(self, modifications: dict | None = None) -> int:
        """Forward every paused item; returns how many were released."""
        with self._lock:
            ids = list(self._paused_flows.keys()) + list(self._paused_ws.keys())
        forwarded = 0
        for item_id in ids:
            try:
                await self.forward_item(item_id, modifications)
                forwarded += 1
            except ValueError:
                continue
        return forwarded

    async def drop_all(self) -> int:
        """Drop every paused item; returns how many were released."""
        with self._lock:
            ids = list(self._paused_flows.keys()) + list(self._paused_ws.keys())
        dropped = 0
        for item_id in ids:
            try:
                await self.drop_item(item_id)
                dropped += 1
            except ValueError:
                continue
        return dropped

    def pause_intercept(self):
        """Temporarily stop intercepting new flows."""
        self.enabled = False

    def resume_intercept(self):
        """Resume intercepting new flows."""
        self.enabled = True

    def get_paused(self) -> list[dict]:
        """Return a snapshot of all currently paused items."""
        with self._lock:
            return list(self.paused_items.values())
