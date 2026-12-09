"""The stealth profile shapes traffic without changing what Nyx can detect."""

import asyncio

import pytest

from core.stealth import PROFILES, StealthController, stealth


@pytest.fixture
def controller():
    c = StealthController(profile="balanced")
    return c


def test_default_profile_is_balanced(monkeypatch):
    monkeypatch.delenv("NYX_STEALTH_PROFILE", raising=False)
    assert StealthController().profile.name == "balanced"


def test_unknown_env_profile_falls_back_to_default(monkeypatch):
    monkeypatch.setenv("NYX_STEALTH_PROFILE", "does-not-exist")
    assert StealthController().profile.name == "balanced"


def test_set_profile_rejects_unknown(controller):
    with pytest.raises(ValueError):
        controller.set_profile("invisible")


def test_off_profile_keeps_the_product_user_agent(controller):
    controller.set_profile("off")
    assert controller.user_agent().startswith("Nyx/")
    assert controller.headers({"X-Test": "1"}) == {"X-Test": "1"}


def test_balanced_headers_look_like_a_browser(controller):
    headers = controller.headers()
    assert headers["User-Agent"].startswith("Mozilla/5.0")
    assert "Nyx" not in headers["User-Agent"]
    assert "Accept" in headers
    assert "Accept-Language" in headers


def test_client_hints_stay_consistent_with_the_chosen_user_agent(controller):
    controller._random.choice = lambda values: values[0]
    headers = controller.headers()
    assert "Chrome/131" in headers["User-Agent"]
    assert headers["Sec-CH-UA-Platform"] == '"Windows"'
    assert headers["Sec-CH-UA-Mobile"] == "?0"
    assert 'Google Chrome";v="131"' in headers["Sec-CH-UA"]


def test_explicit_user_agent_does_not_get_mismatched_client_hints(controller):
    headers = controller.headers({"User-Agent": "Custom/1.0"})
    assert "Sec-CH-UA" not in headers
    assert "Sec-CH-UA-Platform" not in headers


def test_explicit_headers_are_never_overwritten(controller):
    headers = controller.headers({
        "User-Agent": "Custom/1.0",
        "Accept": "application/json",
        "Accept-Language": "it-IT",
    })
    assert headers == {
        "User-Agent": "Custom/1.0",
        "Accept": "application/json",
        "Accept-Language": "it-IT",
    }


def test_header_presence_check_is_case_insensitive(controller):
    headers = controller.headers({"user-agent": "Lower/1.0"})
    assert headers["user-agent"] == "Lower/1.0"
    assert "User-Agent" not in headers


def test_paranoid_profile_is_slower_than_balanced():
    assert PROFILES["paranoid"].min_interval > PROFILES["balanced"].min_interval
    assert PROFILES["paranoid"].jitter > PROFILES["balanced"].jitter


@pytest.mark.asyncio
async def test_pace_reserves_a_slot_per_host(controller):
    controller.set_profile("balanced")
    # Two calls for the same host must be serialized by at least the interval.
    loop = asyncio.get_running_loop()
    start = loop.time()
    await controller.pace("http://target.test/a")
    await controller.pace("http://target.test/b")
    elapsed = loop.time() - start
    assert elapsed >= PROFILES["balanced"].min_interval
    assert controller.snapshot()["stats"]["requests_paced"] == 2
    assert controller.snapshot()["hosts_tracked"] == 1


@pytest.mark.asyncio
async def test_different_hosts_do_not_wait_for_each_other(controller):
    controller.set_profile("paranoid")
    # Remove jitter so the assertion measures the per-host interval, not luck.
    controller._random.uniform = lambda _a, _b: 0.0
    loop = asyncio.get_running_loop()
    start = loop.time()
    await controller.pace("http://one.test/")
    await controller.pace("http://two.test/")
    # The 400 ms interval is per host: the second host starts immediately.
    assert loop.time() - start < PROFILES["paranoid"].min_interval
    assert controller.snapshot()["hosts_tracked"] == 2


@pytest.mark.asyncio
async def test_off_profile_does_not_sleep(controller):
    controller.set_profile("off")
    loop = asyncio.get_running_loop()
    start = loop.time()
    for _ in range(20):
        await controller.pace("http://target.test/")
    assert loop.time() - start < 0.2
    assert controller.snapshot()["stats"]["requests_paced"] == 0


def test_blocking_status_triggers_exponential_backoff(controller):
    first = controller.note_response("http://target.test/", 429)
    second = controller.note_response("http://target.test/", 429)
    assert first == 1.0
    assert second > first
    snapshot = controller.snapshot()
    assert snapshot["stats"]["blocked_responses"] == 2
    assert snapshot["stats"]["backoffs"] == 2


def test_success_decays_the_block_counter(controller):
    for _ in range(3):
        controller.note_response("http://target.test/", 403)
    delay = controller.note_response("http://target.test/", 200)
    assert delay == 0.0
    # One success only steps down; a noisy WAF is not treated as recovered.
    assert controller.note_response("http://target.test/", 429) > 0


def test_off_profile_ignores_blocking_status(controller):
    controller.set_profile("off")
    assert controller.note_response("http://target.test/", 429) == 0.0
    assert controller.snapshot()["stats"]["blocked_responses"] == 0


def test_snapshot_exposes_profiles_and_limits(controller):
    snapshot = controller.snapshot()
    assert snapshot["profile"] == "balanced"
    assert set(snapshot["available_profiles"]) == {"off", "balanced", "paranoid"}
    assert snapshot["available_profiles"]["off"]["min_interval_ms"] == 0
    assert snapshot["ua_client_hints"] == 4
    assert snapshot["browser_profiles"] == 6


def test_global_controller_reports_its_profile():
    assert stealth.snapshot()["profile"] in PROFILES


@pytest.mark.asyncio
async def test_api_roundtrip_changes_and_restores_the_profile():
    from api.routes.stealth import StealthUpdate, get_stealth, update_stealth

    original = (await get_stealth())["profile"]
    try:
        state = await update_stealth(StealthUpdate(profile="paranoid"))
        assert state["profile"] == "paranoid"
        assert state["available_profiles"]["paranoid"]["min_interval_ms"] == 400
    finally:
        await update_stealth(StealthUpdate(profile=original))
    with pytest.raises(Exception):
        await update_stealth(StealthUpdate(profile="nope"))
