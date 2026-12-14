"""AP mode must not run LAN spoofing, and must say what it cannot do."""
import pytest

import api.routes.mitm as mitm_route
from api.routes.mitm import MITMStartRequest


class FakeEngine:
    def __init__(self):
        self.mode = "regular"
        self.port = 8080
        self.transport_ready = False
        self.current_session_id = "default"
        self._start_error = None

    def reset_tls_failures(self):
        pass

    def reset_activity(self):
        pass

    def switch_to_transparent(self):
        self.mode = "transparent"
        return True, "ok"


class FakeAP:
    subnet = "192.168.42.0/24"
    gateway = "192.168.42.1"
    portal_url = "http://192.168.42.1/"
    open_network = False

    def __init__(self, **kwargs):
        self.ssid = kwargs["ssid"]
        self.started = False
        self.stopped = False

    async def start(self):
        self.started = True
        return {"status": "ok", "note": "test AP"}

    async def stop(self):
        self.stopped = True


class FakeSpoofer:
    gateway_ip = "192.168.1.1"

    def __init__(self):
        self.targets = []

    def add_target(self, ip):
        self.targets.append(ip)


@pytest.fixture(autouse=True)
def _isolate_mitm_state():
    saved_engine = mitm_route._engine
    mitm_route._spoofer = None
    mitm_route._dns_spoofer = None
    mitm_route._ndp_spoofer = None
    mitm_route._dhcp_spoofer = None
    mitm_route._wifi_ap_manager = None
    mitm_route._dhcp_fallback_task = None
    mitm_route._mitm_session_started_ts = None
    yield
    mitm_route._spoofer = None
    mitm_route._dns_spoofer = None
    mitm_route._ndp_spoofer = None
    mitm_route._dhcp_spoofer = None
    mitm_route._wifi_ap_manager = None
    mitm_route._dhcp_fallback_task = None
    mitm_route._engine = saved_engine


@pytest.fixture
def linux_route(monkeypatch):
    engine = FakeEngine()
    mitm_route.init_mitm(engine)
    monkeypatch.setattr(mitm_route, "_is_admin", lambda: True)
    monkeypatch.setattr(mitm_route.platform, "system", lambda: "Linux")
    monkeypatch.setattr(
        mitm_route, "_exec_admin_redirect", lambda *a, **k: ["iptables -t nat -A ..."]
    )
    monkeypatch.setattr(mitm_route, "ca_portal_active_port", lambda: 18081)
    monkeypatch.setattr(mitm_route, "dhcp_block_add", lambda ip: None)
    monkeypatch.setattr(mitm_route, "quic_block_set_targets", lambda *a, **k: None)

    async def fake_feed(*args, **kwargs):
        return None

    monkeypatch.setattr("modules.network.mitm_feed.start_feed", fake_feed)
    return engine


@pytest.mark.asyncio
async def test_ap_mode_skips_lan_spoofing(monkeypatch, linux_route):
    probe_calls = []
    dhcp_calls = []
    arp_calls = []

    async def fake_probe(ips):
        probe_calls.append(ips)
        return []

    async def fake_dhcp(*args, **kwargs):
        dhcp_calls.append((args, kwargs))
        return None

    async def fake_arp(*args, **kwargs):
        arp_calls.append((args, kwargs))
        return FakeSpoofer()

    monkeypatch.setattr(mitm_route, "_probe_target_reachability", fake_probe)
    monkeypatch.setattr(mitm_route, "_start_dhcp_spoofing", fake_dhcp)
    monkeypatch.setattr(mitm_route, "_make_arp_spoofer", fake_arp)
    monkeypatch.setattr(
        "modules.wifi_ap.is_supported", lambda: {"supported": True, "reason": "ok"}
    )
    monkeypatch.setattr("modules.wifi_ap.WiFiAPManager", FakeAP)

    req = MITMStartRequest(target_ips=["192.168.1.50"], enable_wifi_ap=True)
    response = await mitm_route._mitm_start_locked(req)

    assert response.status == "ok"
    assert dhcp_calls == []
    assert arp_calls == []
    assert probe_calls == [], "AP mode has no ARP step, so the probe is wasted"
    assert mitm_route._spoofer is None
    assert mitm_route._dhcp_spoofer is None
    assert isinstance(mitm_route._wifi_ap_manager, FakeAP)
    message = response.message.lower()
    assert "cannot force a device to join" in message
    assert "192.168.42.0/24" in message
    assert "wifi ap" in message
    assert "captive portal active" in message
    assert "http://192.168.42.1/" in message
    assert "no mac allowlist" in message


@pytest.mark.asyncio
async def test_without_ap_the_lan_path_still_runs(monkeypatch, linux_route):
    probe_calls = []
    arp_calls = []

    async def fake_probe(ips):
        probe_calls.append(ips)
        return []

    async def fake_dhcp(*args, **kwargs):
        return None

    async def fake_arp(target_v4, req):
        arp_calls.append(target_v4)
        return FakeSpoofer()

    monkeypatch.setattr(mitm_route, "_probe_target_reachability", fake_probe)
    monkeypatch.setattr(mitm_route, "_start_dhcp_spoofing", fake_dhcp)
    monkeypatch.setattr(mitm_route, "_make_arp_spoofer", fake_arp)

    req = MITMStartRequest(target_ips=["192.168.1.50"], enable_wifi_ap=False)
    response = await mitm_route._mitm_start_locked(req)

    assert response.status == "ok"
    assert arp_calls == [["192.168.1.50"]]
    assert probe_calls == [["192.168.1.50"]]
    assert isinstance(mitm_route._spoofer, FakeSpoofer)
    assert mitm_route._wifi_ap_manager is None
