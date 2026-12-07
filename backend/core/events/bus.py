import asyncio
import logging
import time
from collections import defaultdict
from typing import Callable, Awaitable

from core.config import settings
from core.metrics import registry

Handler = Callable[[dict], Awaitable[None]]

# Prevent unbounded task creation when a handler is slow or blocked. Without
# this, a spike of proxy traffic could create thousands of concurrent
# ``asyncio.create_task`` calls, exhausting memory. ~50 concurrent handlers
# (DB writes, scanner checks, WebSocket broadcasts) is plenty.
_MAX_CONCURRENT_HANDLERS = 50

# Total time a single ``publish`` may wait for free dispatch slots. The old
# code waited 5 s *per handler*, so one publish with nine subscribers could
# block its caller for 45 s while more work piled up on the loop.
_ACQUIRE_TIMEOUT_SECONDS = 5.0

# How long the bus reports itself as degraded after a drop, timeout or error.
_DEGRADED_WINDOW_SECONDS = 60.0

# At most one saturation warning per this interval, with the suppressed count.
# One warning per dropped handler per event used to flood the log under load.
_DROP_LOG_INTERVAL_SECONDS = 10.0


def _handler_name(handler: Handler) -> str:
    return getattr(handler, "__qualname__", None) or repr(handler)


class EventBus:
    """An async publish-subscribe event bus."""

    def __init__(
        self,
        handler_timeout: float | None = None,
        acquire_timeout: float | None = None,
    ):
        """Initialise the event bus with an empty subscriber registry.

        ``handler_timeout`` bounds a single handler invocation. Without it a
        handler that hangs forever keeps its dispatch slot forever: after
        enough of them the bus silently stops delivering events until the
        process restarts. ``acquire_timeout`` bounds the *whole* wait of one
        ``publish`` call, not the wait per handler.
        """
        self._subscribers: dict[str, list[Handler]] = defaultdict(list)
        self._tasks: set[asyncio.Task] = set()
        self._semaphore = asyncio.Semaphore(_MAX_CONCURRENT_HANDLERS)
        self._logger = logging.getLogger(__name__)
        self._handler_timeout = max(
            0.1,
            handler_timeout
            if handler_timeout is not None
            else settings.EVENT_BUS_HANDLER_TIMEOUT_SECONDS,
        )
        self._acquire_timeout = max(
            0.0,
            acquire_timeout
            if acquire_timeout is not None
            else _ACQUIRE_TIMEOUT_SECONDS,
        )
        self._dropped = 0
        self._timed_out = 0
        self._errors = 0
        self._last_failure_at = 0.0
        self._drop_log_at = 0.0
        self._drop_log_suppressed = 0
        registry.set("event_bus_inflight_handlers", 0)

    def subscribe(self, event_type: str, handler: Handler):
        """Register a handler for a given event type."""
        self._subscribers[event_type].append(handler)

    def unsubscribe(self, event_type: str, handler: Handler):
        """Remove a previously registered handler. No-op if not found."""
        handlers = self._subscribers.get(event_type)
        if handlers:
            try:
                handlers.remove(handler)
            except ValueError:
                pass

    async def publish(self, event: dict):
        """Dispatch an event to all subscribed handlers concurrently.

        Handlers that cannot get a dispatch slot within the call's deadline
        are counted and logged instead of disappearing silently. A handler
        that never returns is cancelled by ``_safe_call`` after
        ``handler_timeout`` seconds, so saturation cannot become permanent.
        """
        event_type = event.get("type")
        handlers = list(self._subscribers.get(event_type, []))
        deadline = time.monotonic() + self._acquire_timeout
        for handler in handlers:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                self._drop(event_type, handler)
                continue
            try:
                await asyncio.wait_for(self._semaphore.acquire(), timeout=remaining)
            except asyncio.TimeoutError:
                self._drop(event_type, handler)
                continue
            task = asyncio.create_task(self._safe_call(handler, event))
            self._tasks.add(task)
            registry.set("event_bus_inflight_handlers", len(self._tasks))
            task.add_done_callback(self._on_task_done)

    def _on_task_done(self, task: asyncio.Task) -> None:
        self._semaphore.release()
        self._tasks.discard(task)
        registry.set("event_bus_inflight_handlers", len(self._tasks))

    def _drop(self, event_type: str | None, handler: Handler) -> None:
        """Account for a handler skipped because the bus is saturated."""
        self._dropped += 1
        self._mark_failure()
        registry.inc("event_bus_handlers_dropped")
        now = time.monotonic()
        if now - self._drop_log_at >= _DROP_LOG_INTERVAL_SECONDS:
            suppressed = self._drop_log_suppressed
            self._drop_log_suppressed = 0
            self._drop_log_at = now
            self._logger.warning(
                "EventBus saturated — dropped handler %s for event %s "
                "(%d total%s)",
                _handler_name(handler),
                event_type,
                self._dropped,
                f", {suppressed} suppressed" if suppressed else "",
            )
        else:
            self._drop_log_suppressed += 1

    async def _safe_call(self, handler: Handler, event: dict):
        """Call a handler with a timeout, logging failures without raising."""
        try:
            await asyncio.wait_for(handler(event), timeout=self._handler_timeout)
        except asyncio.TimeoutError:
            self._timed_out += 1
            self._mark_failure()
            registry.inc("event_bus_handler_timeouts")
            self._logger.error(
                "EventBus handler %s timed out after %.1fs for event %s",
                _handler_name(handler),
                self._handler_timeout,
                event.get("type"),
            )
        except Exception as exc:
            self._errors += 1
            self._mark_failure()
            registry.inc("event_bus_handler_errors")
            self._logger.error(
                "Handler error for %s: %s", event.get("type"), exc
            )

    def _mark_failure(self) -> None:
        self._last_failure_at = time.monotonic()

    def stats(self) -> dict:
        """Return delivery health for /health and diagnostics.

        ``dropped`` counts handler invocations skipped because no dispatch
        slot was free, not whole events: one event can lose several handlers.
        ``degraded`` stays true for a short window after the last failure so a
        momentary loss is still visible to the next health poll.
        """
        degraded = (
            bool(self._last_failure_at)
            and (time.monotonic() - self._last_failure_at) < _DEGRADED_WINDOW_SECONDS
        )
        return {
            "dropped": self._dropped,
            "timed_out": self._timed_out,
            "errors": self._errors,
            "inflight": len(self._tasks),
            "degraded": degraded,
        }
