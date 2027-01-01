"""AP join path: open/cloned SSID, sign-in portal wiring and SSID scan."""
import pytest
from pydantic import ValidationError

from api.routes.mitm import MITMStartRequest
from modules.wifi_ap import (
    WiFiAPError,
    WiFiAPManager,
    parse_iw_scan,
    parse_netsh_networks,
)

IW_SCAN = """
BSS 02:00:00:00:00:01(on wlan0)
        freq: 2437
        signal: -52.00 dBm
        SSID: Cafe Free
        RSN:     * Version: 1
                 * Group cipher: CCMP
BSS 02:00:00:00:00:02(on wlan0)
        freq: 2412
        signal: -80.00 dBm
        SSID: OpenNet
BSS 02:00:00:00:00:03(on wlan0)
        freq: 5180
        signal: -61.00 dBm
        SSID: Home5G
        RSN:     * Version: 1
                 * Authentication suites: SAE
"""

NETSH = """
Interface name : Wi-Fi
There are 2 networks currently visible.

SSID 1 : Office-Guest
    Network type            : Infrastructure
    Authentication          : WPA2-Personal
    Encryption              : CCMP
    BSSID 1                 : aa:bb:cc:dd:ee:ff
         Signal             : 85%

SSID 2 : Airport Free
    Network type            : Infrastructure
    Authentication          : Open
    Encryption              : None
    BSSID 1                 : 11:22:33:44:55:66
         Signal             : 40%
"""


class TestOpenNetwork:
    def test_open_hostapd_has_no_wpa_block(self):
        manager = WiFiAPManager(ssid="Cafe Free", open_network=True)
        config = manager._hostapd_config("wlan0")
        assert "ssid=Cafe Free" in config
        assert "wpa=2" not in config
        assert "wpa_passphrase" not in config
        assert "auth_algs=1" in config

    def test_closed_hostapd_still_uses_wpa2(self):
        manager = WiFiAPManager(ssid="Nyx", passphrase="nyxmitm2026")
        config = manager._hostapd_config("wlan0")
        assert "wpa=2" in config
        assert "wpa_passphrase=nyxmitm2026" in config

    def test_empty_passphrase_is_refused_for_a_closed_ap(self):
        with pytest.raises(WiFiAPError):
            WiFiAPManager(ssid="Nyx", passphrase="")

    @pytest.mark.asyncio
    async def test_windows_refuses_an_open_ap(self):
        manager = WiFiAPManager(ssid="Cafe", open_network=True)
        with pytest.raises(WiFiAPError, match="Linux"):
            await manager._start_windows()

    def test_request_allows_open_ap_without_a_passphrase(self):
        request = MITMStartRequest(
            target_ips=["192.168.1.10"],
            enable_wifi_ap=True,
            wifi_ap_open=True,
            wifi_ap_passphrase="",
        )
        assert request.wifi_ap_open is True
        assert request.wifi_ap_passphrase == ""

    def test_request_still_requires_a_key_for_a_closed_ap(self):
        with pytest.raises(ValidationError, match="required unless"):
            MITMStartRequest(
                target_ips=["192.168.1.10"],
                enable_wifi_ap=True,
                wifi_ap_passphrase="",
            )

    def test_captive_portal_is_on_by_default(self):
        assert MITMStartRequest(target_ips=["192.168.1.10"]).wifi_ap_captive_portal


class TestPortalWiring:
    def test_dnsmasq_points_os_probes_at_the_gateway(self):
        manager = WiFiAPManager(ssid="Nyx", passphrase="nyxmitm2026")
        config = manager._dnsmasq_config("wlan0")
        assert "address=/connectivitycheck.gstatic.com/192.168.42.1" in config
        assert "address=/captive.apple.com/192.168.42.1" in config
        # Normal DNS is not hijacked.
        assert "address=/#/" not in config

    def test_portal_can_be_disabled(self):
        manager = WiFiAPManager(
            ssid="Nyx", passphrase="nyxmitm2026", captive_portal=False
        )
        assert "address=/captive.apple.com" not in manager._dnsmasq_config("wlan0")

    def test_portal_traffic_bypasses_the_proxy_dnat(self):
        rules = WiFiAPManager._nat_commands(
            "wlan0", "eth0", captive_portal=True, gateway="192.168.42.1"
        )
        accept = next(
            index for index, rule in enumerate(rules)
            if "PREROUTING" in rule and "ACCEPT" in rule
        )
        dnat = next(
            index for index, rule in enumerate(rules)
            if "PREROUTING" in rule and "DNAT" in rule and "80" in rule
        )
        assert accept < dnat, "the portal ACCEPT must come before the DNAT"
        assert rules[accept][rules[accept].index("-d") + 1] == "192.168.42.1"
        assert any(
            "INPUT" in rule and "80" in rule and "ACCEPT" in rule
            for rule in rules
        )

    def test_no_portal_accept_when_disabled(self):
        rules = WiFiAPManager._nat_commands("wlan0", "eth0")
        assert not any(
            "PREROUTING" in rule and "ACCEPT" in rule for rule in rules
        )


class TestSsidScan:
    def test_iw_parser_reads_ssid_security_and_signal(self):
        networks = parse_iw_scan(IW_SCAN)
        by_ssid = {network["ssid"]: network for network in networks}
        assert by_ssid["Cafe Free"]["security"] == "wpa2"
        assert by_ssid["OpenNet"]["security"] == "open"
        assert by_ssid["Home5G"]["security"] == "wpa3"
        assert networks[0]["ssid"] == "Cafe Free", "strongest signal first"
        assert by_ssid["OpenNet"]["signal"] == 40

    def test_netsh_parser_reads_open_and_wpa2(self):
        networks = parse_netsh_networks(NETSH)
        by_ssid = {network["ssid"]: network for network in networks}
        assert by_ssid["Office-Guest"]["security"] == "wpa2"
        assert by_ssid["Office-Guest"]["signal"] == 85
        assert by_ssid["Airport Free"]["security"] == "open"
