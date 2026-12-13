import uuid
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from fastapi import HTTPException
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

import core.storage.database as database_module
from core.scope import ScopeViolation, check_scope, make_scope_checker
from core.storage.models import Base, Session, TargetScopeRule
from core.storage.traffic import DEFAULT_SESSION_ID
from modules.automation.engine import AutoScanEngine
from modules.pipeline.orchestrator import ScanPipeline
from modules.scanner.active.scanner import ActiveScanner


def _rule(
    pattern: str,
    rule_type: str = "include",
    *,
    is_regex: bool = False,
    protocols: list | None = None,
    enabled: bool = True,
    match_domain: bool = False,
) -> TargetScopeRule:
    return TargetScopeRule(
        name=f"{rule_type}:{pattern}",
        rule_type=rule_type,
        pattern=pattern,
        is_regex=is_regex,
        match_domain=match_domain,
        protocols=protocols if protocols is not None else [],
        enabled=enabled,
        order=0,
    )


class _RecordingCheck:
    name = "test_check"

    def __init__(self):
        self.calls = 0

    async def run(self, base_request, target_params):
        self.calls += 1
        return []


class _CapturingBus:
    def __init__(self):
        self.events: list[dict] = []

    async def publish(self, event: dict):
        self.events.append(event)

    def subscribe(self, event_type: str, handler):
        pass

    def unsubscribe(self, event_type: str, handler):
        pass


# ── Matcher ───────────────────────────────────────────────────────────────────


def test_host_include_blocks_lookalike_userinfo_and_query_bypass():
    rules = [_rule("example.com")]

    assert check_scope("https://example.com/", rules)[0] is True
    assert check_scope("https://api.example.com/x", rules)[0] is True
    assert check_scope("https://example.com.evil.test/", rules)[0] is False
    assert check_scope("https://example.com@evil.test/", rules)[0] is False
    assert check_scope("https://evil.test/?next=https://example.com/", rules)[0] is False


def test_path_include_does_not_match_query_or_plain_path_prefix():
    rules = [_rule("/api/")]

    assert check_scope("https://example.com/api/users", rules)[0] is True
    assert check_scope("https://example.com/login?next=/api/", rules)[0] is False
    assert check_scope("https://example.com/apix", rules)[0] is False


def test_protocols_are_enforced():
    rules = [_rule("example.com", protocols=["HTTPS"])]

    assert check_scope("https://example.com/", rules)[0] is True
    assert check_scope("http://example.com/", rules)[0] is False


def test_full_url_pattern_respects_host_port_and_path_boundary():
    rules = [_rule("http://127.0.0.1:8080/api")]

    assert check_scope("http://127.0.0.1:8080/api/users", rules)[0] is True
    assert check_scope("http://127.0.0.1:9090/api/users", rules)[0] is False
    assert check_scope("http://127.0.0.1:8080/apix", rules)[0] is False


def test_regex_match_domain_is_anchored_on_host():
    rules = [_rule(r"\.example\.com$", is_regex=True, match_domain=True)]

    assert check_scope("https://api.example.com/", rules)[0] is True
    assert check_scope("https://example.com.evil.test/", rules)[0] is False


def test_non_http_targets_are_out_of_scope_even_without_rules():
    assert check_scope("file:///etc/passwd", [])[0] is False
    assert check_scope("not a url", [])[0] is False
    assert check_scope("https://example.com/", [])[0] is True


def test_exclude_rule_wins_over_include():
    rules = [
        _rule("example.com", "include"),
        _rule("admin.example.com", "exclude"),
    ]

    assert check_scope("https://admin.example.com/", rules)[0] is False
    assert check_scope("https://www.example.com/", rules)[0] is True


@pytest.mark.asyncio
async def test_scope_checker_merges_global_and_session_rules(tmp_path, monkeypatch):
    db_path = tmp_path / "scope.db"
    engine = create_async_engine(f"sqlite+aiosqlite:///{db_path}")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    maker = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    other_session = uuid.UUID("00000000-0000-0000-0000-000000000002")

    async with maker() as db:
        db.add(Session(id=DEFAULT_SESSION_ID, name="Default"))
        db.add(Session(id=other_session, name="Other"))
        # The Target Scope UI creates rules without a session_id: they are
        # global and must apply to every session.
        db.add(TargetScopeRule(
            session_id=None,
            name="global",
            rule_type="include",
            pattern="global.example",
            protocols=[],
            order=0,
        ))
        db.add(TargetScopeRule(
            session_id=DEFAULT_SESSION_ID,
            name="session",
            rule_type="include",
            pattern="session.example",
            protocols=[],
            order=1,
        ))
        await db.commit()

    monkeypatch.setattr(database_module, "AsyncSessionLocal", maker)

    try:
        checker = make_scope_checker(DEFAULT_SESSION_ID)
        assert (await checker("https://global.example/"))[0] is True
        assert (await checker("https://session.example/"))[0] is True
        assert (await checker("https://other.example/"))[0] is False

        # A different session sees the global rule but not another session's.
        other_checker = make_scope_checker(other_session)
        assert (await other_checker("https://global.example/"))[0] is True
        assert (await other_checker("https://session.example/"))[0] is False

        global_only = make_scope_checker(None)
        assert (await global_only("https://global.example/"))[0] is True
        assert (await global_only("https://session.example/"))[0] is False
    finally:
        await engine.dispose()


# ── ActiveScanner choke point ─────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_run_checks_blocks_out_of_scope_before_any_probe():
    check = _RecordingCheck()
    scanner = ActiveScanner()
    scanner._checks = [check]
    seen_urls: list[str] = []

    async def deny(url: str):
        seen_urls.append(url)
        return False, "exclude-rule"

    with pytest.raises(ScopeViolation) as exc:
        await scanner.run_checks(
            {"method": "GET", "url": "https://out.example/", "headers": {}, "body": None},
            ["q"],
            scope_checker=deny,
        )

    assert check.calls == 0
    assert exc.value.rule == "exclude-rule"
    assert seen_urls == ["https://out.example/"]


@pytest.mark.asyncio
async def test_run_checks_runs_in_scope_target():
    check = _RecordingCheck()
    scanner = ActiveScanner()
    scanner._checks = [check]

    async def allow(url: str):
        return True, None

    results = await scanner.run_checks(
        {"method": "GET", "url": "https://in.example/", "headers": {}, "body": None},
        ["q"],
        scope_checker=allow,
    )

    assert results == []
    assert check.calls == 1


# ── AutoScan ─────────────────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_auto_scan_skips_out_of_scope_without_probing(monkeypatch):
    check = _RecordingCheck()
    active = ActiveScanner()
    active._checks = [check]
    bus = _CapturingBus()
    engine = AutoScanEngine(bus, AsyncMock(), active)

    async def deny(url: str):
        return False, "exclude-rule"

    monkeypatch.setattr("modules.automation.engine.make_scope_checker", lambda sid: deny)
    await engine._scan_url({
        "url": "https://out.example/?q=1",
        "params": ["q"],
        "session_id": str(DEFAULT_SESSION_ID),
    })

    assert check.calls == 0
    assert any(e.get("type") == "automation.scan_blocked" for e in bus.events)
    assert not any(e.get("type") == "automation.scan_started" for e in bus.events)


@pytest.mark.asyncio
async def test_auto_scan_fails_closed_when_scope_check_errors(monkeypatch):
    check = _RecordingCheck()
    active = ActiveScanner()
    active._checks = [check]
    bus = _CapturingBus()
    engine = AutoScanEngine(bus, AsyncMock(), active)

    async def boom(url: str):
        raise RuntimeError("scope database unavailable")

    monkeypatch.setattr("modules.automation.engine.make_scope_checker", lambda sid: boom)
    await engine._scan_url({
        "url": "https://out.example/?q=1",
        "params": ["q"],
        "session_id": str(DEFAULT_SESSION_ID),
    })

    assert check.calls == 0
    blocked = [e for e in bus.events if e.get("type") == "automation.scan_blocked"]
    assert blocked and blocked[0]["rule"] == "scope-check-failed"


# ── Pipeline ─────────────────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_pipeline_stops_before_crawl_when_target_is_out_of_scope(monkeypatch):
    bus = _CapturingBus()
    service = ScanPipeline(bus)
    pipeline_id = "pipeline-out-of-scope"
    pipeline = {
        "id": pipeline_id,
        "target_url": "https://out.example/",
        "session_id": str(DEFAULT_SESSION_ID),
        "status": "running",
        "current_step": None,
        "step_progress": 0,
        "steps": {step: {"status": "pending", "progress": 0} for step in ScanPipeline.STEPS},
        "results": {},
        "errors": [],
        "started_at": "",
        "completed_at": None,
    }
    service._pipelines[pipeline_id] = pipeline

    async def deny(url: str):
        return False, "exclude-rule"

    monkeypatch.setattr("modules.pipeline.orchestrator.make_scope_checker", lambda sid: deny)
    await service._run_pipeline(pipeline_id, {}, None)

    assert pipeline["status"] == "failed"
    assert "out of scope" in pipeline["errors"][0]
    assert pipeline["results"] == {}


# ── Manual scan API ──────────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_manual_scan_api_returns_403_for_out_of_scope(monkeypatch):
    from api.routes.active_scanner import ActiveScanRequest, run_active_scan

    check = _RecordingCheck()
    active = ActiveScanner()
    active._checks = [check]
    seen_sessions: list = []

    async def deny(url: str):
        return False, "exclude-rule"

    def factory(session_id):
        seen_sessions.append(session_id)
        return deny

    monkeypatch.setattr("api.routes.active_scanner.make_scope_checker", factory)
    request = SimpleNamespace(
        app=SimpleNamespace(state=SimpleNamespace(active_scanner=active))
    )
    body = ActiveScanRequest(
        base_request={"method": "GET", "url": "https://out.example/", "headers": {}, "body": None},
        target_params=["q"],
        checks=["test_check"],
        session_id=DEFAULT_SESSION_ID,
    )

    class _DB:
        async def get(self, model, key):
            return object()

    with pytest.raises(HTTPException) as exc:
        await run_active_scan(body, request, _DB())

    assert exc.value.status_code == 403
    assert check.calls == 0
    assert seen_sessions == [DEFAULT_SESSION_ID]


@pytest.mark.asyncio
async def test_manual_scan_api_runs_in_scope_target(monkeypatch):
    from api.routes.active_scanner import ActiveScanRequest, run_active_scan

    check = _RecordingCheck()
    active = ActiveScanner()
    active._checks = [check]

    async def allow(url: str):
        return True, None

    monkeypatch.setattr("api.routes.active_scanner.make_scope_checker", lambda sid: allow)
    request = SimpleNamespace(
        app=SimpleNamespace(state=SimpleNamespace(active_scanner=active))
    )
    body = ActiveScanRequest(
        base_request={"method": "GET", "url": "https://in.example/", "headers": {}, "body": None},
        target_params=["q"],
        checks=["test_check"],
        session_id=DEFAULT_SESSION_ID,
    )

    class _DB:
        async def get(self, model, key):
            return object()

    response = await run_active_scan(body, request, _DB())

    assert response.total == 0
    assert check.calls == 1
