"""BUG-03 regression: Live Audit must not expose controls it cannot honour.

The service used to advertise active scanning, param discovery, fuzzing and
scope enforcement while none of those settings were read. These tests pin the
reduced, honest contract and verify that removed controls are rejected rather
than silently ignored.
"""
import asyncio
import inspect

import pytest
from pydantic import ValidationError

from core.events.bus import EventBus
from modules.live_audit.service import LiveAuditService

EXPECTED_CONFIG = {"log_all"}
EXPECTED_STATS = {
    "requests_analyzed",
    "responses_analyzed",
    "passive_findings",
    "active_findings",
    "started_at",
}


async def _settle_event_bus(hops: int = 5) -> None:
    """Let EventBus background handlers run before asserting counters.

    ``publish`` dispatches handlers as tasks and the per-handler timeout adds
    one scheduling hop on Python < 3.12, where ``asyncio.wait_for`` always
    wraps its awaitable in a task. A single ``sleep(0)`` was not enough there.
    """
    for _ in range(hops):
        await asyncio.sleep(0)


def test_config_only_contains_settings_with_an_effect():
    service = LiveAuditService(EventBus())
    assert set(service.get_config()) == EXPECTED_CONFIG
    assert service.get_config() == {"log_all": False}


def test_service_does_not_hold_an_auto_scan_engine():
    parameters = inspect.signature(LiveAuditService.__init__).parameters
    assert "auto_scan_engine" not in parameters


def test_stats_do_not_advertise_scan_counters_that_never_move():
    service = LiveAuditService(EventBus())
    assert set(service.get_status()["stats"]) == EXPECTED_STATS
    assert "active_scans_queued" not in service.get_status()["stats"]
    assert "active_scans_completed" not in service.get_status()["stats"]
    assert "errors" not in service.get_status()["stats"]


@pytest.mark.asyncio
async def test_start_counts_traffic_and_findings_without_active_scanning():
    bus = EventBus()
    service = LiveAuditService(bus)
    await service.start()

    for i in range(3):
        await bus.publish({"type": "request.captured", "url": f"http://target.test/{i}"})
    for i in range(2):
        await bus.publish({"type": "response.received", "url": f"http://target.test/{i}"})
    await bus.publish({"type": "finding.created", "source": "passive", "id": "p1"})
    await bus.publish({"type": "finding.created", "source": "active", "id": "a1"})
    await _settle_event_bus()

    stats = service.get_status()["stats"]
    assert stats["requests_analyzed"] == 3
    assert stats["responses_analyzed"] == 2
    assert stats["passive_findings"] == 1
    assert stats["active_findings"] == 1
    assert stats["started_at"] is not None

    await service.stop()


@pytest.mark.asyncio
async def test_verbose_logging_still_works():
    bus = EventBus()
    service = LiveAuditService(bus)
    service.update_config({"log_all": True})
    await service.start()
    await bus.publish({"type": "request.captured", "url": "http://target.test/x"})
    await _settle_event_bus()

    status = service.get_status()
    assert status["audit_log_count"] == 1
    assert status["recent_log"][0]["type"] == "request_analyzed"

    service.clear_log()
    assert service.get_status()["audit_log_count"] == 0
    await service.stop()


def test_clear_stats_preserves_the_honest_contract():
    service = LiveAuditService(EventBus())
    service._stats["requests_analyzed"] = 7
    service._stats["started_at"] = "2026-01-01T00:00:00+00:00"
    service.clear_stats()

    stats = service.get_status()["stats"]
    assert set(stats) == EXPECTED_STATS
    assert stats["requests_analyzed"] == 0
    assert stats["started_at"] == "2026-01-01T00:00:00+00:00"


@pytest.mark.parametrize(
    "payload",
    [
        {"active_scan": True},
        {"scope_only": False},
        {"param_discovery": True},
        {"fuzz_discovered": True},
        {"max_concurrent_audits": 10},
        {"throttle_ms": 0},
        {"passive_scan": True},
    ],
)
def test_api_rejects_removed_controls(payload):
    from api.routes.live_audit import LiveAuditConfigUpdate

    with pytest.raises(ValidationError):
        LiveAuditConfigUpdate(**payload)


def test_api_accepts_the_remaining_setting():
    from api.routes.live_audit import LiveAuditConfigUpdate

    update = LiveAuditConfigUpdate(log_all=True)
    assert update.model_dump(exclude_none=True) == {"log_all": True}


def test_http_config_endpoint_rejects_removed_toggle():
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    from api.routes.live_audit import router

    app = FastAPI()
    app.include_router(router)
    app.state.live_audit_service = LiveAuditService(EventBus())
    client = TestClient(app)

    rejected = client.put("/api/live-audit/config", json={"active_scan": True})
    assert rejected.status_code == 422

    accepted = client.put("/api/live-audit/config", json={"log_all": True})
    assert accepted.status_code == 200
    assert accepted.json() == {"log_all": True}
