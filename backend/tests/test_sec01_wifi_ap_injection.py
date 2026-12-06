"""SEC-01: no command injection through the WiFi AP SSID/passphrase.

``wifi_ap_ssid`` and ``wifi_ap_passphrase`` are the only user-controlled
strings that reach ``netsh`` (Windows) and ``hostapd.conf`` (Linux). These
tests replay the payloads an attacker would send and assert that they are
rejected before any subprocess is spawned, and that the surviving path uses
argv lists instead of a shell.
"""
import os

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from pydantic import ValidationError

# SSIDs a real attacker would try: close the netsh quote then run a command,
# inject a hostapd.conf line, or blow past the 32-byte 802.11 limit.
INJECTION_SSIDS = [
    'x" & calc & rem "',
    'x" & whoami & rem "',
    'x" & powershell -enc ZWNobyBwd25lZA== & rem "',
    'x"\ninterface=eth0',
    "x\rssid=evil",
    "x\x00y",
    'x"',
    "x" * 33,
]

BAD_PASSPHRASES = [
    "short",              # < 8 chars
    'pass"word',          # quote
    "pass word",          # space is outside the allowlist
    "pass\nword1",        # newline
    "p" * 64,             # > 63 chars
    "pässword1",          # non-ASCII
]

GOOD_VALUES = [
    ("Nyx", "nyxmitm2026"),
    ("TestAP", "testpass123"),
    ("café-guest", "P@ssw0rd!"),
    ("Nyx", "A" * 63),
]


class TestRequestModel:
    @pytest.mark.parametrize("ssid", INJECTION_SSIDS)
    def test_rejects_injection_ssid(self, ssid):
        from api.routes.mitm import MITMStartRequest

        with pytest.raises(ValidationError):
            MITMStartRequest(
                target_ips=["192.168.1.50"],
                enable_wifi_ap=True,
                wifi_ap_ssid=ssid,
            )

    @pytest.mark.parametrize("passphrase", BAD_PASSPHRASES)
    def test_rejects_bad_passphrase(self, passphrase):
        from api.routes.mitm import MITMStartRequest

        with pytest.raises(ValidationError):
            MITMStartRequest(
                target_ips=["192.168.1.50"],
                enable_wifi_ap=True,
                wifi_ap_passphrase=passphrase,
            )

    @pytest.mark.parametrize("ssid,passphrase", GOOD_VALUES)
    def test_accepts_legal_values(self, ssid, passphrase):
        from api.routes.mitm import MITMStartRequest

        req = MITMStartRequest(
            target_ips=["192.168.1.50"],
            enable_wifi_ap=True,
            wifi_ap_ssid=ssid,
            wifi_ap_passphrase=passphrase,
        )
        assert req.wifi_ap_ssid == ssid
        assert req.wifi_ap_passphrase == passphrase

    def test_defaults_still_pass_validation(self):
        from api.routes.mitm import MITMStartRequest

        req = MITMStartRequest(
            target_ips=["192.168.1.50"],
            wifi_ap_ssid="Nyx",
            wifi_ap_passphrase="nyxmitm2026",
        )
        assert req.enable_wifi_ap is False


class TestDirectManager:
    """Defense in depth: constructing the manager directly must also fail."""

    @pytest.mark.parametrize("ssid", INJECTION_SSIDS)
    def test_manager_rejects_injection_ssid(self, ssid):
        from modules.wifi_ap import WiFiAPManager, WiFiAPValidationError

        with pytest.raises(WiFiAPValidationError):
            WiFiAPManager(ssid=ssid, passphrase="testpass123")

    @pytest.mark.parametrize("passphrase", BAD_PASSPHRASES)
    def test_manager_rejects_bad_passphrase(self, passphrase):
        from modules.wifi_ap import WiFiAPManager, WiFiAPValidationError

        with pytest.raises(WiFiAPValidationError):
            WiFiAPManager(ssid="Nyx", passphrase=passphrase)


class TestHTTPEndpoint:
    @pytest.fixture
    def client(self):
        from api.routes.mitm import router

        app = FastAPI()
        app.include_router(router)
        return TestClient(app)

    @pytest.mark.parametrize("ssid", INJECTION_SSIDS)
    def test_post_start_returns_422_without_running_anything(self, client, monkeypatch, ssid):
        import modules.wifi_ap as wifi_ap

        spawned = []
        monkeypatch.setattr(
            wifi_ap.subprocess, "run", lambda *a, **k: spawned.append((a, k))
        )
        r = client.post(
            "/api/mitm/start",
            json={
                "target_ips": ["192.168.1.50"],
                "enable_wifi_ap": True,
                "wifi_ap_ssid": ssid,
            },
        )
        assert r.status_code == 422, r.text
        assert spawned == []

    def test_post_start_rejects_bad_passphrase(self, client):
        r = client.post(
            "/api/mitm/start",
            json={
                "target_ips": ["192.168.1.50"],
                "enable_wifi_ap": True,
                "wifi_ap_passphrase": "short",
            },
        )
        assert r.status_code == 422
        assert "Passphrase" in r.text


class TestNoShell:
    def test_module_never_uses_shell_true(self):
        import inspect

        import modules.wifi_ap as wifi_ap

        assert "shell=True" not in inspect.getsource(wifi_ap)

    @pytest.mark.asyncio
    async def test_windows_metacharacters_stay_in_one_argument(self, monkeypatch):
        import modules.wifi_ap as wifi_ap

        calls = []

        class _Result:
            returncode = 0
            stdout = b""
            stderr = b""

        def fake_run(args, **kwargs):
            calls.append((args, kwargs))
            return _Result()

        monkeypatch.setattr(wifi_ap.subprocess, "run", fake_run)
        monkeypatch.setattr(wifi_ap.platform, "system", lambda: "Windows")

        # Legal SSID (no quotes/newlines) that is still full of cmd.exe
        # metacharacters: it must arrive as a single, inert argv element.
        mgr = wifi_ap.WiFiAPManager(ssid="x & calc", passphrase="testpass123")
        await mgr._start_windows()

        set_args, set_kwargs = calls[0]
        assert isinstance(set_args, list)
        assert set_kwargs.get("shell") is not True
        assert "ssid=x & calc" in set_args
        assert set_args[0] == "netsh"
        # No call in the sequence may hand the value to a shell.
        assert all(kwargs.get("shell") is not True for _, kwargs in calls)

    @pytest.mark.asyncio
    async def test_linux_config_is_line_safe(self, monkeypatch, tmp_path):
        import modules.wifi_ap as wifi_ap

        monkeypatch.setattr(wifi_ap.platform, "system", lambda: "Linux")
        monkeypatch.setattr(os, "geteuid", lambda: 0, raising=False)
        monkeypatch.setattr(wifi_ap.tempfile, "gettempdir", lambda: str(tmp_path))
        monkeypatch.setattr(
            wifi_ap.WiFiAPManager,
            "_find_wifi_iface_linux",
            staticmethod(lambda: "wlan0"),
        )

        calls = []

        class _Result:
            returncode = 0

        def fake_run(args, **kwargs):
            calls.append(args)
            return _Result()

        monkeypatch.setattr(wifi_ap.subprocess, "run", fake_run)
        monkeypatch.setattr(wifi_ap.subprocess, "Popen", lambda *a, **k: None)

        mgr = wifi_ap.WiFiAPManager(ssid="Legit AP", passphrase="testpass123")
        result = await mgr._start_linux()

        assert result["status"] == "ok"
        conf = (tmp_path / "nyx_hostapd.conf").read_text()
        ssid_lines = [line for line in conf.splitlines() if line.startswith("ssid=")]
        assert ssid_lines == ["ssid=Legit AP"]
        assert "wpa_passphrase=testpass123" in conf
        assert all(isinstance(args, list) for args in calls)
