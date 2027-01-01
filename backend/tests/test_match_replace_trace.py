from types import SimpleNamespace

from modules.match_replace.engine import MatchReplaceEngine


class Headers(dict):
    pass


class Request:
    def __init__(self):
        self.method = "GET"
        self.url = "https://example.test/api?q=old"
        self.headers = Headers({"content-type": "application/json", "x-old": "old"})
        self.content = b'{"value":"old"}'

    @property
    def pretty_url(self):
        return self.url

    @pretty_url.setter
    def pretty_url(self, value):
        self.url = value


class Response:
    def __init__(self):
        self.status_code = 200
        self.headers = Headers({"content-type": "application/json"})
        self.content = b'{"value":"old"}'


class Flow:
    def __init__(self):
        self.request = Request()
        self.response = Response()


def make_rule(scope="request", pattern="old", replacement="new"):
    return SimpleNamespace(
        id="rule-1",
        name="replace old",
        scope=scope,
        match_pattern=pattern,
        replacement=replacement,
        is_regex=False,
        enabled=True,
    )


def test_request_rule_records_trace_and_rewrites():
    engine = MatchReplaceEngine(event_bus=None)
    flow = Flow()
    engine._rules = [make_rule()]

    engine.apply_rules_to_flow(flow, is_request=True)

    assert flow.request.pretty_url == "https://example.test/api?q=new"
    assert flow.request.headers["x-old"] == "new"
    assert flow.request.content == b'{"value":"new"}'
    trace = engine.trace_snapshot()
    assert trace
    assert trace[0]["rule"] == "replace old"
    assert {change["field"] for change in trace[0]["changes"]} >= {"header:x-old", "body"}


def test_trace_is_persisted_and_bounded(monkeypatch):
    """A trace survives the process, but the configured limits still apply."""
    import asyncio

    from sqlalchemy import delete, func, select

    from core.config import settings
    from core.storage.database import AsyncSessionLocal
    from core.storage.models import MatchReplaceTrace

    monkeypatch.setattr(settings, "MATCH_REPLACE_TRACE_LIMIT", 2)
    monkeypatch.setattr(settings, "MATCH_REPLACE_TRACE_RETENTION_DAYS", 30)

    async def scenario():
        async with AsyncSessionLocal() as db:
            await db.execute(delete(MatchReplaceTrace))
            await db.commit()

        engine = MatchReplaceEngine(event_bus=None)
        for index in range(3):
            await engine._persist_trace(
                {
                    "ts": 1_800_000_000 + index,
                    "rule_id": "rule-1",
                    "rule": "replace old",
                    "scope": "request",
                    "direction": "request",
                    "method": "GET",
                    "url": f"https://example.test/{index}?q=old",
                    "changes": [{"field": "body", "before": "old", "after": "new"}],
                }
            )

        async with AsyncSessionLocal() as db:
            count = (
                await db.execute(select(func.count()).select_from(MatchReplaceTrace))
            ).scalar_one()
            rows = (
                await db.execute(
                    select(MatchReplaceTrace).order_by(MatchReplaceTrace.created_at)
                )
            ).scalars().all()
        return count, rows

    count, rows = asyncio.run(scenario())
    assert count == 2
    assert rows[-1].url.endswith("/2?q=old")
    assert rows[-1].changes[0]["after"] == "new"


def test_response_rule_records_direction_and_preview_reports_errors():
    engine = MatchReplaceEngine(event_bus=None)
    flow = Flow()
    engine._rules = [make_rule(scope="response_body")]

    engine.apply_rules_to_flow(flow, is_request=False)

    assert flow.response.content == b'{"value":"new"}'
    assert engine.trace_snapshot()[0]["direction"] == "response"

    result = MatchReplaceEngine.preview("(", "x", True, "sample")
    assert result["error"]
    assert result["match_count"] == 0

    ok = MatchReplaceEngine.preview("old", "new", False, "old-old")
    assert ok["match_count"] == 2
    assert ok["replaced_text"] == "new-new"
