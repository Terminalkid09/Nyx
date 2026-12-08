import re
import time
import asyncio
import logging
from collections import deque
from mitmproxy import http
from sqlalchemy import select

from core.events.bus import EventBus
from core.storage.database import AsyncSessionLocal
from core.storage.models import MatchReplaceRule
from core.utils.text import is_text_content

logger = logging.getLogger(__name__)


class MatchReplaceEngine:
    def __init__(self, event_bus: EventBus):
        self.event_bus = event_bus
        self._rules: list[MatchReplaceRule] = []
        self._refresh_task: asyncio.Task | None = None
        # Bounded audit of what actually changed. Without this a rule can
        # silently rewrite traffic and the operator has no way to see it.
        self._traces: deque[dict] = deque(maxlen=100)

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
                    self._traces.appendleft({
                        "ts": time.time(),
                        "rule_id": str(getattr(rule, "id", "")),
                        "rule": rule.name,
                        "scope": rule.scope,
                        "direction": "request" if is_request else "response",
                        "method": flow.request.method,
                        "url": flow.request.pretty_url,
                        "changes": changes,
                    })
            except Exception as e:
                logger.error("Error applying rule %s: %s", rule.name, e)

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
