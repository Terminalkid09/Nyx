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
