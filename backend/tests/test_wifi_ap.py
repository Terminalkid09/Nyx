"""SEC-01 and AP Range: validation, rules, trace hygiene and rollback."""
import ipaddress
import os
import subprocess

import pytest

from modules import wifi_ap
from modules.wifi_ap import (
    WiFiAPError,
    WiFiAPManager,
    _hosted_network_supported,
    is_supported,
    validate_iface,
    validate_passphrase,
    validate_ssid,
)


class TestValidation:
    @pytest.mark.parametrize(
        "payload",
        [
            'x" & calc & rem "',
            "a\ninterface=eth0",
            "a\rb",
            "a\x00b",
            "",
            "x" * 33,
        ],
    )
    def test_rejects_ssid_injection(self, payload):
        with pytest.raises(ValueError):
            validate_ssid(payload)

    def test_accepts_normal_ssid(self):
        assert validate_ssid("Nyx-2.4") == "Nyx-2.4"

    @pytest.mark.parametrize(
        "payload",
        ["short", "a" * 64, 'pass"word', "pass word", "pass;rm", "pass`id`"],
    )
    def test_rejects_bad_passphrase(self, payload):
        with pytest.raises(ValueError):
            validate_passphrase(payload)

    def test_accepts_default_passphrase(self):
        assert validate_passphrase("nyxmitm2026") == "nyxmitm2026"

    def test_manager_rejects_injection(self):
        with pytest.raises(WiFiAPError):
            WiFiAPManager(ssid='x" & whoami & rem "', passphrase="nyxmitm2026")

    def test_manager_rejects_short_passphrase(self):
        with pytest.raises(WiFiAPError):
            WiFiAPManager(ssid="Nyx", passphrase="short")

    @pytest.mark.parametrize("iface", ["wlan0; rm -rf /", "wlan0 && id", "", "a" * 40])
    def test_rejects_bad_iface(self, iface):
        with pytest.raises(ValueError):
            validate_iface(iface)


class TestAPRange:
    def test_hostapd_isolates_clients(self):
        manager = WiFiAPManager(ssid="Nyx", passphrase="nyxmitm2026")
        assert "ap_isolate=1" in manager._hostapd_config("wlan0")

    def test_hostapd_does_not_log_to_syslog(self):
        manager = WiFiAPManager(ssid="Nyx", passphrase="nyxmitm2026")
        assert "logger_syslog=0" in manager._hostapd_config("wlan0")

    def test_net_rules_share_the_ap_subnet(self):
        rules = WiFiAPManager._nat_commands("wlan0", "eth0")
        assert any("MASQUERADE" in rule for rule in rules)
        assert any("FORWARD" in rule and "wlan0" in rule for rule in rules)
        assert any("RELATED,ESTABLISHED" in rule for rule in rules)

    def test_masquerade_leaves_through_the_uplink(self):
        rules = WiFiAPManager._nat_commands("wlan0", "eth0")
        masquerade = next(rule for rule in rules if "MASQUERADE" in rule)
        assert "!" not in masquerade, (
            "'! -o uplink' NATs everything except the internet route"
        )
        assert masquerade[masquerade.index("-o") + 1] == "eth0"

    def test_http_and_https_are_dnat_to_loopback(self):
        rules = WiFiAPManager._nat_commands("wlan0", "eth0")
        redirects = [
            rule for rule in rules if "PREROUTING" in rule and "DNAT" in rule
        ]
        assert len(redirects) == 2
        assert all(rule[-1] == "127.0.0.1:8082" for rule in redirects)
        assert all("REDIRECT" not in rule for rule in rules)

    def test_dnat_port_is_accepted_on_input(self):
        rules = WiFiAPManager._nat_commands("wlan0", "eth0")
        input_rules = [
            rule for rule in rules
            if "INPUT" in rule and "wlan0" in rule and "8082" in rule
        ]
        assert input_rules, "DNATed traffic passes INPUT, not FORWARD"

    def test_quic_is_rejected_before_the_generic_forward_accept(self):
        rules = WiFiAPManager._nat_commands("wlan0", "eth0")
        reject_index = next(
            i for i, rule in enumerate(rules)
            if "udp" in rule and "REJECT" in rule
        )
        accept_index = next(
            i for i, rule in enumerate(rules)
            if "FORWARD" in rule and "wlan0" in rule and "ACCEPT" in rule
        )
        assert reject_index < accept_index

    def test_subnet_avoids_the_uplink_subnet(self):
        subnet = WiFiAPManager._pick_subnet(
            [ipaddress.IPv4Network("192.168.42.0/24")]
        )
        assert subnet == "10.42.42.0/24"

    def test_subnet_falls_back_when_all_candidates_overlap(self):
        occupied = [
            ipaddress.IPv4Network(candidate)
            for candidate in wifi_ap._SUBNET_CANDIDATES
        ] + [ipaddress.IPv4Network("10.200.0.0/24")]
        assert WiFiAPManager._pick_subnet(occupied) == "10.200.1.0/24"

    def test_gateway_and_lease_range_follow_the_subnet(self):
        assert wifi_ap._gateway_for("10.42.42.0/24") == "10.42.42.1"
        assert (
            wifi_ap._dhcp_range_for("10.42.42.0/24")
            == "10.42.42.10,10.42.42.100,12h"
        )

    def test_linux_support_requires_iptables(self, monkeypatch):
        monkeypatch.setattr("modules.wifi_ap.platform.system", lambda: "Linux")
        monkeypatch.setattr(
            "modules.wifi_ap.shutil.which",
            lambda name: None if name == "iptables" else f"/usr/sbin/{name}",
        )
        result = is_supported()
        assert result["supported"] is False
        assert "iptables" in result["reason"]

    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            ("    Hosted network supported  : Yes\n", True),
            ("    Hosted network supported  : No\n", False),
            ("    Rete ospitata supportata  : Sì\n", True),
            ("    Rete ospitata supportata  : No\n", False),
            ("", False),
        ],
    )
    def test_hosted_network_detection_is_localized(self, text, expected):
        assert _hosted_network_supported(text) is expected


class TestLifecycle:
    def test_dnsmasq_uses_host_resolver_not_itself(self):
        manager = WiFiAPManager(ssid="Nyx", passphrase="nyxmitm2026")
        config = manager._dnsmasq_config("wlan0")
        assert "no-resolv" not in config
        assert "server=192.168.42.1" not in config

    def test_dnsmasq_keeps_no_trace_of_queries_or_leases(self):
        manager = WiFiAPManager(ssid="Nyx", passphrase="nyxmitm2026")
        config = manager._dnsmasq_config("wlan0")
        assert "log-queries" not in config
        assert "dhcp-leasefile=/dev/null" in config
        assert "bind-interfaces" in config

    def test_dnsmasq_stays_in_the_foreground(self):
        manager = WiFiAPManager(ssid="Nyx", passphrase="nyxmitm2026")
        manager._dnsmasq_conf = "/tmp/x.conf"
        assert "--keep-in-foreground" in manager._dnsmasq_command()

    @pytest.mark.skipif(os.name == "nt", reason="POSIX file modes")
    def test_config_files_are_owner_only(self, tmp_path):
        path = tmp_path / "hostapd.conf"
        wifi_ap._write_private(str(path), "wpa_passphrase=secret\n")
        assert path.stat().st_mode & 0o777 == 0o600

    @pytest.mark.asyncio
    async def test_linux_stop_does_not_kill_unrelated_services(self, monkeypatch):
        calls = []
        monkeypatch.setattr("modules.wifi_ap.platform.system", lambda: "Linux")
        monkeypatch.setattr(
            subprocess, "run", lambda *args, **kwargs: calls.append(args[0])
        )
        manager = WiFiAPManager(ssid="Nyx", passphrase="nyxmitm2026")
        manager._started = True
        manager._iface = "wlan0"
        await manager.stop()
        assert calls, "Linux teardown should still run its own cleanup"
        assert not any("pkill" in str(call) for call in calls)

    @pytest.mark.asyncio
    async def test_stop_restores_route_localnet_and_removes_rules(
        self, monkeypatch, tmp_path
    ):
        calls = []
        monkeypatch.setattr("modules.wifi_ap.platform.system", lambda: "Linux")
        monkeypatch.setattr(
            subprocess, "run", lambda *args, **kwargs: calls.append(args[0])
        )
        route_localnet = tmp_path / "route_localnet"
        route_localnet.write_text("1")
        manager = WiFiAPManager(ssid="Nyx", passphrase="nyxmitm2026")
        manager._started = True
        manager._iface = "wlan0"
        manager._route_localnet_path = route_localnet
        manager._route_localnet_before = "0"
        manager._ip_forward_before = "1"
        manager._nat_rules = [
            ["iptables", "-t", "nat", "-A", "PREROUTING", "-i", "wlan0"],
        ]
        await manager.stop()
        assert route_localnet.read_text().strip() == "0"
        assert any("-D" in str(call) for call in calls)
        assert any("addr" in str(call) and "del" in str(call) for call in calls)

    @pytest.mark.asyncio
    async def test_start_refuses_when_the_only_wifi_card_is_the_uplink(
        self, monkeypatch
    ):
        monkeypatch.setattr("modules.wifi_ap.platform.system", lambda: "Linux")
        monkeypatch.setattr("modules.wifi_ap.os.geteuid", lambda: 0, raising=False)
        monkeypatch.setattr("modules.wifi_ap.shutil.which", lambda name: f"/usr/bin/{name}")
        monkeypatch.setattr(
            WiFiAPManager, "_find_uplink_iface", staticmethod(lambda: "wlan0")
        )
        monkeypatch.setattr(
            WiFiAPManager, "_find_wifi_iface_linux", staticmethod(lambda exclude=None: None)
        )
        manager = WiFiAPManager(ssid="Nyx", passphrase="nyxmitm2026")
        with pytest.raises(WiFiAPError, match="second WiFi adapter"):
            await manager._start_linux()

    def test_macos_requires_manual_setup(self, monkeypatch):
        from modules.wifi_ap import is_supported

        monkeypatch.setattr("modules.wifi_ap.platform.system", lambda: "Darwin")
        result = is_supported()
        assert result["supported"] is False
        assert "manual" in result["reason"].lower()


class TestWindowsCommand:
    @pytest.mark.asyncio
    async def test_start_uses_argv_without_shell(self, monkeypatch):
        calls = []

        class FakeResult:
            returncode = 0

        def fake_run(*args, **kwargs):
            calls.append((args, kwargs))
            return FakeResult()

        monkeypatch.setattr(subprocess, "run", fake_run)
        manager = WiFiAPManager(ssid="Nyx", passphrase="nyxmitm2026")

        result = await manager._start_windows()

        assert result["status"] == "ok"
        assert len(calls) == 2
        for args, kwargs in calls:
            assert kwargs.get("shell") is False
            assert isinstance(args[0], list)
        assert calls[0][0][0] == [
            "netsh", "wlan", "set", "hostednetwork", "mode=allow",
            "ssid=Nyx", "key=nyxmitm2026",
        ]
        assert calls[1][0][0] == ["netsh", "wlan", "start", "hostednetwork"]
