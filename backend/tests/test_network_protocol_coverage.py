"""Coverage for expanded passive capture protocols (Issue #7)."""
import asyncio
from datetime import datetime

from fastapi.testclient import TestClient

from core.network.capture import RawPacket
from core.network.protocols.scapy_adapters import ICMPv6Decoder
from modules.network.engine import NetworkEngine


def _raw(pkt) -> RawPacket:
    return RawPacket(
        timestamp=datetime(2026, 1, 2, 3, 4, 5),
        raw_bytes=bytes(pkt),
        interface="eth0",
    )


def _ipv6_packet(icmpv6, src="fe80::1", dst="fe80::2"):
    from scapy.all import Ether, IPv6
    return Ether(src="aa:bb:cc:dd:ee:ff", dst="33:33:00:00:00:01") / IPv6(
        src=src, dst=dst
    ) / icmpv6


class TestICMPv6Decoder:
    def test_echo_request_decodes_metadata(self):
        from scapy.layers.inet6 import ICMPv6EchoRequest

        raw = _raw(_ipv6_packet(ICMPv6EchoRequest(id=0x1234, seq=7)))
        decoder = ICMPv6Decoder()
        assert decoder.can_decode_packet(raw) is True
        assert decoder.can_decode(raw) is False
        assert list(decoder.decode(raw)) == []

        frames = decoder.decode_packet(raw)
        assert len(frames) == 1
        assert frames[0].frame_type == "icmpv6"
        assert frames[0].data == {
            "type": 128,
            "code": 0,
            "type_name": "echo_request",
            "id": 0x1234,
            "seq": 7,
        }

    def test_neighbor_solicitation_extracts_target_and_option_types(self):
        from scapy.layers.inet6 import ICMPv6ND_NS, ICMPv6NDOptSrcLLAddr

        packet = _ipv6_packet(
            ICMPv6ND_NS(tgt="fe80::20") / ICMPv6NDOptSrcLLAddr(lladdr="aa:bb:cc:dd:ee:01")
        )
        frames = ICMPv6Decoder().decode_packet(_raw(packet))
        assert len(frames) == 1
        data = frames[0].data
        assert data["type_name"] == "neighbor_solicitation"
        assert data["target"] == "fe80::20"
        assert data["option_types"] == ["source_link_layer"]

    def test_neighbor_advertisement_extracts_flags(self):
        from scapy.layers.inet6 import ICMPv6ND_NA, ICMPv6NDOptDstLLAddr

        packet = _ipv6_packet(
            ICMPv6ND_NA(tgt="fe80::20", R=0, S=1, O=1)
            / ICMPv6NDOptDstLLAddr(lladdr="aa:bb:cc:dd:ee:02")
        )
        frames = ICMPv6Decoder().decode_packet(_raw(packet))
        data = frames[0].data
        assert data["type_name"] == "neighbor_advertisement"
        assert data["target"] == "fe80::20"
        assert data["flags"] == {
            "router": False,
            "solicited": True,
            "override": True,
        }
        assert data["option_types"] == ["target_link_layer"]

    def test_router_advertisement_extracts_prefix_mtu_flags_and_lifetime(self):
        from scapy.layers.inet6 import (
            ICMPv6ND_RA,
            ICMPv6NDOptMTU,
            ICMPv6NDOptPrefixInfo,
            ICMPv6NDOptSrcLLAddr,
        )

        packet = _ipv6_packet(
            ICMPv6ND_RA(M=1, O=1, H=0, P=1, routerlifetime=1800)
            / ICMPv6NDOptSrcLLAddr(lladdr="aa:bb:cc:dd:ee:01")
            / ICMPv6NDOptMTU(mtu=1500)
            / ICMPv6NDOptPrefixInfo(
                prefixlen=64,
                L=1,
                A=1,
                validlifetime=3600,
                preferredlifetime=1800,
                prefix="2001:db8:1::",
            )
        )
        frames = ICMPv6Decoder().decode_packet(_raw(packet))
        assert len(frames) == 1
        data = frames[0].data
        assert data["type"] == 134
        assert data["type_name"] == "router_advertisement"
        assert data["router_lifetime"] == 1800
        assert data["mtu"] == 1500
        assert data["prefix"] == "2001:db8:1::"
        assert data["prefix_length"] == 64
        assert data["flags"] == {
            "managed": True,
            "other": True,
            "home_agent": False,
            "proxy": True,
        }
        assert data["option_types"] == [
            "source_link_layer",
            "mtu",
            "prefix_information",
        ]

    def test_packet_too_big_has_mtu_and_no_echo_fields(self):
        from scapy.layers.inet6 import ICMPv6PacketTooBig

        packet = _ipv6_packet(ICMPv6PacketTooBig(mtu=1280))
        frames = ICMPv6Decoder().decode_packet(_raw(packet))
        data = frames[0].data
        assert data["type"] == 2
        assert data["type_name"] == "packet_too_big"
        assert data["mtu"] == 1280
        assert "id" not in data
        assert "seq" not in data

    def test_rejects_ipv4_icmp_and_ipv6_tcp(self):
        from scapy.all import Ether, ICMP, IP, IPv6, TCP

        ipv4_icmp = _raw(Ether() / IP(src="10.0.0.1", dst="10.0.0.2") / ICMP())
        ipv6_tcp = _raw(Ether() / IPv6(src="2001:db8::1", dst="2001:db8::2") / TCP())
        decoder = ICMPv6Decoder()
        assert decoder.can_decode_packet(ipv4_icmp) is False
        assert decoder.decode_packet(ipv4_icmp) == []
        assert decoder.can_decode_packet(ipv6_tcp) is False
        assert decoder.decode_packet(ipv6_tcp) == []

    def test_bare_ipv6_datagram_is_decoded(self):
        from scapy.all import IPv6
        from scapy.layers.inet6 import ICMPv6EchoReply

        raw = _raw(IPv6(src="2001:db8::2", dst="2001:db8::1") / ICMPv6EchoReply(id=9, seq=1))
        frames = ICMPv6Decoder().decode_packet(raw)
        assert len(frames) == 1
        assert frames[0].data["type_name"] == "echo_reply"
        assert frames[0].data["id"] == 9
        assert frames[0].data["seq"] == 1


class TestIPv6PacketSummaryAndEngine:
    def test_engine_summary_and_frame_for_icmpv6(self):
        from scapy.layers.inet6 import ICMPv6EchoRequest

        engine = NetworkEngine(interface="eth0")
        asyncio.run(engine._handle_packet(_raw(_ipv6_packet(ICMPv6EchoRequest(id=1, seq=1)))))

        summary = engine.recent_packets[-1]
        assert summary["proto"] == "icmpv6"
        assert summary["icmp_type"] == 128
        assert summary["src"] == "fe80::1"
        assert summary["dst"] == "fe80::2"
        frames = [frame for frame in engine.recent_frames if frame["frame_type"] == "icmpv6"]
        assert len(frames) == 1
        assert frames[0]["data"]["type_name"] == "echo_request"

    def test_ipv6_tcp_remains_transport_proto(self):
        from scapy.all import Ether, IPv6, TCP

        raw = _raw(
            Ether() / IPv6(src="2001:db8::1", dst="2001:db8::2")
            / TCP(sport=50000, dport=443)
        )
        summary = NetworkEngine._summarize(raw)
        assert summary["proto"] == "tcp"
        assert summary["sport"] == 50000
        assert summary["dport"] == 443
        assert "service" not in summary

    def test_default_bpf_filter_is_unchanged(self):
        engine = NetworkEngine(interface="eth0")
        assert engine.bpf_filter == "tcp or udp or arp or icmp"

    def test_capture_start_accepts_new_protocol_filters(self):
        from api.routes.network import CaptureStartRequest

        filters = [
            "tcp or udp or arp or icmp or icmp6",
            "udp port 53 or tcp port 53 or udp port 5353 or udp port 5355",
            "udp port 67 or udp port 68 or udp port 546 or udp port 547",
            "tcp port 139 or tcp port 445",
            "igmp",
            "ether[12:2] <= 1500 and ether[14] = 0x42 and ether[15] = 0x42 and ether[16] = 0x03",
        ]
        for value in filters:
            assert CaptureStartRequest(interface="eth0", bpf_filter=value).bpf_filter == value

    def test_packet_summary_service_labels(self):
        from scapy.all import Ether, IP, TCP, UDP

        cases = [
            (UDP(sport=53000, dport=53), "udp", "dns"),
            (UDP(sport=53000, dport=5353), "udp", "mdns"),
            (UDP(sport=53000, dport=5355), "udp", "llmnr"),
            (UDP(sport=68, dport=67), "udp", "dhcp"),
            (UDP(sport=50000, dport=443), "udp", "quic"),
            (UDP(sport=50000, dport=546), "udp", "dhcpv6"),
            (TCP(sport=50000, dport=53), "tcp", "dns"),
            (TCP(sport=50000, dport=445), "tcp", "smb"),
            (TCP(sport=50000, dport=139), "tcp", "smb"),
        ]
        for transport, proto, service in cases:
            raw = _raw(Ether() / IP(src="10.0.0.1", dst="10.0.0.2") / transport)
            summary = NetworkEngine._summarize(raw)
            assert summary["proto"] == proto
            assert summary["service"] == service

    def test_packet_summary_response_service_uses_source_port(self):
        from scapy.all import Ether, IP, UDP

        raw = _raw(Ether() / IP(src="8.8.8.8", dst="10.0.0.2") / UDP(sport=53, dport=53000))
        summary = NetworkEngine._summarize(raw)
        assert summary["proto"] == "udp"
        assert summary["service"] == "dns"


class TestNetworkProtocolCoverageAPI:
    def test_status_exposes_new_payload_fields(self):
        from main import app
        from core.api_auth import API_KEY

        client = TestClient(app, raise_server_exceptions=False)
        resp = client.get("/api/network/status", headers={"X-API-Key": API_KEY})
        assert resp.status_code == 200
        body = resp.json()
        assert body["running"] is False
        assert "frames_buffered" in body
