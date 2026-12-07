"""Regression tests for BUG-11: silent EventBus handler drops.

The bus must (a) never drop a handler without counting it, (b) never let a
hung handler occupy a dispatch slot forever, and (c) keep one ``publish``
call bounded even when every slot is busy. Before the fix a saturated bus
logged one line and then kept dropping forever, while /health stayed green.
"""
import asyncio
import logging

import pytest

from core.events.bus import EventBus
from core.metrics import registry

pytestmark = pytest.mark.asyncio


async def _drain(bus: EventBus, timeout: float = 2.0) -> None:
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    while bus._tasks and loop.time() < deadline:
        await asyncio.sleep(0.005)


async def _hold_all_slots(bus: EventBus) -> asyncio.Event:
    """Take the only dispatch slot with a handler that blocks on a gate."""
    bus._semaphore = asyncio.Semaphore(1)
    gate = asyncio.Event()

    async def blocker(event):
        await gate.wait()

    bus.subscribe("burst", blocker)
    await bus.publish({"type": "burst"})
    return gate


async def test_dispatch_still_works_and_releases_the_slot():
    bus = EventBus(handler_timeout=1.0, acquire_timeout=0.5)
    received = []

    async def handler(event):
        received.append(event["type"])

    bus.subscribe("ok", handler)
    await bus.publish({"type": "ok"})
    await _drain(bus)

    assert received == ["ok"]
    assert bus.stats() == {
        "dropped": 0,
        "timed_out": 0,
        "errors": 0,
        "inflight": 0,
        "degraded": False,
    }


async def test_saturated_bus_counts_drop_and_logs_handler_name(caplog):
    bus = EventBus(handler_timeout=5.0, acquire_timeout=0.02)
    gate = await _hold_all_slots(bus)
    baseline = registry.counter("event_bus_handlers_dropped")

    async def victim(event):
        raise AssertionError("a dropped handler must not run")

    bus.subscribe("finding.created", victim)
    with caplog.at_level(logging.WARNING, logger="core.events.bus"):
        await bus.publish({"type": "finding.created", "marker": "not-real"})

    stats = bus.stats()
    assert stats["dropped"] == 1
    assert stats["degraded"] is True
    assert registry.counter("event_bus_handlers_dropped") == baseline + 1

    warnings = [r for r in caplog.records if "saturated" in r.getMessage().lower()]
    assert len(warnings) == 1
    # The operator must be able to tell *which* consumer lost the event.
    assert "victim" in warnings[0].getMessage()

    gate.set()
    await _drain(bus)


async def test_bus_recovers_after_the_blocked_handler_finishes():
    bus = EventBus(handler_timeout=5.0, acquire_timeout=0.02)
    gate = await _hold_all_slots(bus)
    received = []

    async def victim(event):
        received.append("delivered")

    bus.subscribe("finding.created", victim)
    await bus.publish({"type": "finding.created"})
    assert bus.stats()["dropped"] == 1
    assert received == []

    gate.set()
    await _drain(bus)
    await bus.publish({"type": "finding.created"})
    await _drain(bus)

    assert received == ["delivered"]


async def test_hung_handler_is_cancelled_and_frees_its_slot():
    bus = EventBus(handler_timeout=0.05, acquire_timeout=0.5)
    started = asyncio.Event()
    baseline = registry.counter("event_bus_handler_timeouts")

    async def hung(event):
        started.set()
        await asyncio.sleep(30)

    bus.subscribe("hung", hung)
    await bus.publish({"type": "hung"})
    await asyncio.wait_for(started.wait(), timeout=1.0)
    await _drain(bus)

    stats = bus.stats()
    assert stats["timed_out"] == 1
    assert stats["inflight"] == 0
    assert stats["degraded"] is True
    assert registry.counter("event_bus_handler_timeouts") == baseline + 1

    received = []

    async def after(event):
        received.append("ok")

    bus.subscribe("after", after)
    await bus.publish({"type": "after"})
    await _drain(bus)
    assert received == ["ok"]


async def test_handler_errors_are_counted():
    bus = EventBus(handler_timeout=0.5)
    baseline = registry.counter("event_bus_handler_errors")

    async def boom(event):
        raise RuntimeError("boom")

    bus.subscribe("err", boom)
    await bus.publish({"type": "err"})
    await _drain(bus)

    stats = bus.stats()
    assert stats["errors"] == 1
    assert stats["degraded"] is True
    assert registry.counter("event_bus_handler_errors") == baseline + 1


async def test_one_publish_waits_at_most_the_acquire_timeout():
    bus = EventBus(handler_timeout=5.0, acquire_timeout=0.05)
    gate = await _hold_all_slots(bus)

    async def victim(event):
        pass

    for _ in range(5):
        bus.subscribe("flood", victim)

    loop = asyncio.get_running_loop()
    started = loop.time()
    await bus.publish({"type": "flood"})
    elapsed = loop.time() - started

    assert bus.stats()["dropped"] == 5
    # The old code waited up to 5 s per handler (25 s here).
    assert elapsed < 0.5

    gate.set()
    await _drain(bus)


async def test_drop_warnings_are_rate_limited(caplog):
    bus = EventBus(handler_timeout=5.0, acquire_timeout=0.01)
    gate = await _hold_all_slots(bus)

    async def victim(event):
        pass

    bus.subscribe("victim", victim)
    with caplog.at_level(logging.WARNING, logger="core.events.bus"):
        for _ in range(5):
            await bus.publish({"type": "victim"})

    assert bus.stats()["dropped"] == 5
    warnings = [r for r in caplog.records if "saturated" in r.getMessage().lower()]
    assert len(warnings) == 1

    gate.set()
    await _drain(bus)


async def test_metrics_endpoint_exposes_event_bus_counters():
    from api.routes.system import metrics as metrics_endpoint

    bus = EventBus(handler_timeout=5.0, acquire_timeout=0.01)
    gate = await _hold_all_slots(bus)

    async def victim(event):
        pass

    bus.subscribe("victim", victim)
    await bus.publish({"type": "victim"})
    gate.set()
    await _drain(bus)

    response = await metrics_endpoint()
    text = response.body.decode()
    assert "nyx_event_bus_handlers_dropped" in text
    assert "nyx_event_bus_inflight_handlers" in text


async def test_health_reports_the_event_bus_state():
    import time
    from types import SimpleNamespace

    from api.routes.system import health

    bus = EventBus(handler_timeout=5.0, acquire_timeout=0.01)
    gate = await _hold_all_slots(bus)

    async def victim(event):
        pass

    bus.subscribe("victim", victim)
    await bus.publish({"type": "victim"})
    gate.set()
    await _drain(bus)

    request = SimpleNamespace(
        app=SimpleNamespace(
            state=SimpleNamespace(
                event_bus=bus,
                proxy_engine=None,
                _start_time=time.time(),
            )
        )
    )
    data = await health(request)

    assert data["event_bus"]["dropped"] == 1
    assert data["event_bus"]["degraded"] is True
    assert data["status"] == "degraded"
