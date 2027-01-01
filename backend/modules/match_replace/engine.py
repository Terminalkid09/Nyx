import re
import time
import uuid
import asyncio
import logging
from collections import deque
from datetime import datetime, timedelta, timezone

from mitmproxy import http
from sqlalchemy import delete, select

from core.config import settings
from core.events.bus import EventBus
from core.storage.database import AsyncSessionLocal
from core.storage.models import MatchReplaceRule, MatchReplaceTrace
from core.utils.text import is_text_content

logger = logging.getLogger(__name__)


class MatchReplaceEngine:
    def __init__(self, event_bus: EventBus):
        self.event_bus = event_bus
        self._rules: list[MatchReplaceRule] = []
        self._refresh_task: asyncio.Task | None = None
        # Bounded in-memory mirror of what actually changed. The durable copy
        # lives in ``match_replace_traces``; this deque keeps the panel useful
        # during the first milliseconds and in unit tests that do not run a DB.
        self._traces: deque[dict] = deque(maxlen=100)
        self._loop: asyncio.AbstractEventLoop | None = None
        self._persist_failures = 0

    def attach_loop(self, loop: asyncio.AbstractEventLoop) -> None:
        """Remember the FastAPI loop so addon hooks can write asynchronously."""
        self._loop = loop

    def start_refresh_task(self):
        self._refresh_task = asyncio.create_task(self._periodic_refresh())

    async def stop_refresh_task(self):
        if self._refresh_task:
            self._refresh_task.cancel()
            try:
                await self._refresh_task
            except asyncio.CancelledError:
                pass
            self._refresh_task = None

    async def _periodic_refresh(self):
        while True:
            try:
                await asyncio.sleep(30)
                await self.refresh_rules()
            except asyncio.CancelledError:
                break
            except Exception as e:
                logger.error("Periodic refresh error: %s", e)

    def request(self, flow: http.HTTPFlow):
        self.apply_rules_to_flow(flow, is_request=True)

    def response(self, flow: http.HTTPFlow):
        self.apply_rules_to_flow(flow, is_request=False)

    async def refresh_rules(self):
        async with AsyncSessionLocal() as db:
            result = await db.execute(
                select(MatchReplaceRule)
                .where(MatchReplaceRule.enabled == True)
                .order_by(MatchReplaceRule.order)
            )
            self._rules = list(result.scalars().all())

    def apply_rules_to_flow(self, flow: http.HTTPFlow, is_request: bool = True):
        for rule in self._rules:
            scope = rule.scope
            if is_request and scope not in ("request", "request_header", "request_body"):
                continue
            if not is_request and scope not in ("response", "response_header", "response_body"):
                continue
            try:
                changes = self._apply_rule(flow, rule)
                if changes:
                    entry = {
                        "ts": time.time(),
                        "rule_id": str(getattr(rule, "id", "")),
                        "rule": rule.name,
                        "scope": rule.scope,
                        "direction": "request" if is_request else "response",
                        "method": flow.request.method,
                        "url": flow.request.pretty_url,
                        "changes": changes,
                    }
                    self._traces.appendleft(entry)
                    self._schedule_persist(entry, flow)
            except Exception as e:
                logger.error("Error applying rule %s: %s", rule.name, e)

    def _schedule_persist(self, entry: dict, flow: http.HTTPFlow) -> None:
        """Write the trace from the mitmproxy thread onto the FastAPI loop."""
        loop = self._loop
        if loop is None or loop.is_closed():
            return
        session_id = flow.metadata.get("nyx_session_id")
        try:
            asyncio.run_coroutine_threadsafe(
                self._persist_trace(entry, session_id), loop
            )
        except RuntimeError:
            # The loop is shutting down: the in-memory trace is still valid for
            # the current request, and losing an audit row during shutdown is
            # better than blocking the proxy hook.
            logger.debug("Could not schedule Match & Replace trace persistence")

    async def _persist_trace(self, entry: dict, session_id: str | None = None) -> None:
        try:
            parsed_session = None
            if session_id:
                try:
                    parsed_session = uuid.UUID(str(session_id))
                except (TypeError, ValueError):
                    parsed_session = None
            parsed_rule = None
            raw_rule_id = entry.get("rule_id")
            if raw_rule_id:
                try:
                    parsed_rule = uuid.UUID(str(raw_rule_id))
                except (TypeError, ValueError):
                    parsed_rule = None

            row = MatchReplaceTrace(
                session_id=parsed_session,
                rule_id=parsed_rule,
                rule_name=str(entry.get("rule") or ""),
                scope=str(entry.get("scope") or ""),
                direction=str(entry.get("direction") or "request"),
                method=str(entry.get("method") or ""),
                url=str(entry.get("url") or ""),
                changes=list(entry.get("changes") or []),
                created_at=datetime.fromtimestamp(float(entry.get("ts") or time.time()), tz=timezone.utc),
            )
            async with AsyncSessionLocal() as db:
                db.add(row)
                await db.commit()
                await self.prune_traces(db)
            self._persist_failures = 0
        except Exception as exc:  # noqa: BLE001 — audit must not break traffic
            self._persist_failures += 1
            logger.warning("Could not persist Match & Replace trace: %s", exc)

    async def prune_now(self) -> int:
        """Apply the configured limits at startup, not only on the next write."""
        async with AsyncSessionLocal() as db:
            return await self.prune_traces(db)

    @staticmethod
    async def prune_traces(db) -> int:
        """Delete expired rows and keep only the newest N. Returns rows removed."""
        from sqlalchemy import func

        removed = 0
        retention = int(settings.MATCH_REPLACE_TRACE_RETENTION_DAYS or 0)
        if retention > 0:
            cutoff = datetime.now(timezone.utc) - timedelta(days=retention)
            result = await db.execute(
                delete(MatchReplaceTrace).where(MatchReplaceTrace.created_at < cutoff)
            )
            removed += int(result.rowcount or 0)

        limit = int(settings.MATCH_REPLACE_TRACE_LIMIT or 0)
        if limit > 0:
            total = (
                await db.execute(select(func.count()).select_from(MatchReplaceTrace))
            ).scalar_one()
            excess = int(total) - limit
            if excess > 0:
                ids = (
                    await db.execute(
                        select(MatchReplaceTrace.id)
                        .order_by(MatchReplaceTrace.created_at.asc())
                        .limit(excess)
                    )
                ).scalars().all()
                if ids:
                    result = await db.execute(
                        delete(MatchReplaceTrace).where(MatchReplaceTrace.id.in_(ids))
                    )
                    removed += int(result.rowcount or 0)
        if removed:
            await db.commit()
        return removed

    def _apply_rule(self, flow: http.HTTPFlow, rule: MatchReplaceRule) -> list[dict]:
        pattern = rule.match_pattern
        replacement = rule.replacement
        if not pattern:
            return []
        changes: list[dict] = []

        if rule.is_regex:
            def replacer(text: str) -> str:
                try:
                    return re.sub(pattern, replacement, text)
                except re.error:
                    return text
        else:
            def replacer(text: str) -> str:
                return text.replace(pattern, replacement)

        scope = rule.scope

        if scope in ("request", "request_header", "response", "response_header"):
            headers = flow.request.headers if scope.startswith("request") else flow.response.headers
            for key in list(headers.keys()):
                old = headers[key]
                new = replacer(old)
                if new != old:
                    headers[key] = new
                    changes.append({
                        "field": f"header:{key}",
                        "before": old[:300],
                        "after": new[:300],
                    })

        if scope in ("request", "request_body"):
            if flow.request.content:
                ct = flow.request.headers.get("content-type", "")
                if not is_text_content(ct):
                    return
                try:
                    text = flow.request.content.decode("utf-8", errors="replace")
                    new_text = replacer(text)
                    if new_text != text:
                        flow.request.content = new_text.encode("utf-8")
                        changes.append({"field": "body", "before": text[:300], "after": new_text[:300]})
                except Exception:
                    pass
        elif scope in ("response", "response_body"):
            if flow.response and flow.response.content:
                ct = flow.response.headers.get("content-type", "")
                if not is_text_content(ct):
                    return
                try:
                    text = flow.response.content.decode("utf-8", errors="replace")
                    new_text = replacer(text)
                    if new_text != text:
                        flow.response.content = new_text.encode("utf-8")
                        changes.append({"field": "body", "before": text[:300], "after": new_text[:300]})
                except Exception:
                    pass

        if scope == "request":
            url = flow.request.pretty_url
            new_url = replacer(url)
            if new_url != url:
                flow.request.url = new_url
                changes.append({"field": "url", "before": url[:300], "after": new_url[:300]})
        return changes

    def trace_snapshot(self) -> list[dict]:
        return list(self._traces)

    @staticmethod
    def preview(pattern: str, replacement: str, is_regex: bool, text: str) -> dict:
        """Apply one rule to a sample without touching live traffic."""
        if not pattern:
            return {"replaced_text": text, "match_count": 0, "error": None}
        try:
            if is_regex:
                replaced, count = re.subn(pattern, replacement, text)
            else:
                count = text.count(pattern)
                replaced = text.replace(pattern, replacement)
            return {"replaced_text": replaced, "match_count": count, "error": None}
        except re.error as exc:
            return {"replaced_text": text, "match_count": 0, "error": str(exc)}
