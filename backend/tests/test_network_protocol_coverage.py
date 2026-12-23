"""Coverage for expanded passive capture protocols (Issue #7)."""
import asyncio
from datetime import datetime, timedelta

from fastapi.testclient import TestClient

from core.network.capture import RawPacket
from core.network.protocols.base import FiveTuple, TCPStream, UDPFlow
from core.network.protocols.scapy_adapters import (
    DNSDecoder,
    DHCPv6Decoder,
    ICMPv6Decoder,
    STPDecoder,
    IGMPDecoder,
)
from core.network.protocols.smb import SMBDecoder
from core.network.reassemble import TCPFrame, UDPPacket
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
        assert summary["next_header"] == 58
        assert summary["hop_limit"] == 64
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
        assert summary["next_header"] == 6
        assert summary["hop_limit"] == 64
        assert "service" not in summary

    def test_raw_ipv6_summary_has_ipv6_proto_and_header_fields(self):
        from scapy.all import Ether, IPv6

        raw = _raw(
            Ether(src="aa:bb:cc:dd:ee:ff", dst="33:33:00:00:00:01")
            / IPv6(src="2001:db8::1", dst="2001:db8::2", nh=59, hlim=17)
        )
        summary = NetworkEngine._summarize(raw)
        assert summary["proto"] == "ipv6"
        assert summary["src"] == "2001:db8::1"
        assert summary["dst"] == "2001:db8::2"
        assert summary["next_header"] == 59
        assert summary["hop_limit"] == 17

    def test_default_bpf_filter_is_unchanged(self):
        engine = NetworkEngine(interface="eth0")
        assert engine.bpf_filter == "tcp or udp or arp or icmp"

    def test_capture_start_accepts_new_protocol_filters(self):
        from api.routes.network import CaptureStartRequest

        filters = [
            "tcp or udp or arp or icmp or ip6 or icmp6",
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


def _stp_frame(
    bpdu_type: int = 0,
    flags: int = 0,
    root_id: int = 0x8000,
    root_mac: str = "00:11:22:33:44:55",
    path_cost: int = 4,
    bridge_id: int = 0x8000,
    bridge_mac: str = "00:11:22:33:44:99",
    port_id: int = 0x8001,
):
    from scapy.all import Dot3, LLC, STP

    return (
        Dot3(src="00:11:22:33:44:55", dst="01:80:c2:00:00:00")
        / LLC(dsap=0x42, ssap=0x42, ctrl=3)
        / STP(
            proto=0,
            version=0,
            bpdutype=bpdu_type,
            bpduflags=flags,
            rootid=root_id,
            rootmac=root_mac,
            pathcost=path_cost,
            bridgeid=bridge_id,
            bridgemac=bridge_mac,
            portid=port_id,
            age=1,
            maxage=20,
            hellotime=2,
            fwddelay=15,
        )
    )


class TestSTPDecoder:
    def test_configuration_bpdu_decodes_bridge_priorities_costs_and_timers(self):
        raw = _raw(_stp_frame(flags=0x01))
        decoder = STPDecoder()
        assert decoder.can_decode_packet(raw) is True
        assert decoder.can_decode(raw) is False
        assert list(decoder.decode(raw)) == []

        frames = decoder.decode_packet(raw)
        assert len(frames) == 1
        frame = frames[0]
        assert frame.frame_type == "stp"
        assert frame.data == {
            "protocol_id": 0,
            "version": 0,
            "bpdu_type": 0,
            "bpdu_type_name": "configuration",
            "flags": {
                "topology_change": True,
                "topology_change_ack": False,
            },
            "root_priority": 32768,
            "root_mac": "00:11:22:33:44:55",
            "root_bridge_id": "8000.001122334455",
            "path_cost": 4,
            "bridge_priority": 32768,
            "bridge_mac": "00:11:22:33:44:99",
            "bridge_id": "8000.001122334499",
            "port_id": 32769,
            "port_priority": 128,
            "port_number": 1,
            "message_age": 1.0,
            "max_age": 20.0,
            "hello_time": 2.0,
            "forward_delay": 15.0,
        }

    def test_topology_change_notification_bpdu_is_4_bytes(self):
        from scapy.all import Dot3, LLC, Raw

        packet = (
            Dot3(src="00:11:22:33:44:55", dst="01:80:c2:00:00:00")
            / LLC(dsap=0x42, ssap=0x42, ctrl=3)
            / Raw(b"\x00\x00\x00\x80")
        )
        raw = _raw(packet)
        decoder = STPDecoder()
        assert decoder.can_decode_packet(raw) is True
        frames = decoder.decode_packet(raw)
        assert len(frames) == 1
        assert frames[0].data == {
            "protocol_id": 0,
            "version": 0,
            "bpdu_type": 128,
            "bpdu_type_name": "topology_change_notification",
        }

    def test_tcn_flag_bpdu_built_by_scapy_keeps_header_only(self):
        raw = _raw(_stp_frame(bpdu_type=0x80, flags=0x01))
        frames = STPDecoder().decode_packet(raw)
        assert len(frames) == 1
        assert frames[0].data["bpdu_type_name"] == "topology_change_notification"
        assert "root_bridge_id" not in frames[0].data
        assert "flags" not in frames[0].data

    def test_rejects_non_stp_llc_and_malformed_frames(self):
        from scapy.all import Dot3, Ether, IP, LLC, Raw, UDP

        decoder = STPDecoder()
        other_llc = _raw(
            Dot3(src="00:11:22:33:44:55", dst="01:80:c2:00:00:00")
            / LLC(dsap=0xAA, ssap=0xAA, ctrl=3)
            / Raw(b"\x00" * 32)
        )
        assert decoder.can_decode_packet(other_llc) is False
        assert decoder.decode_packet(other_llc) == []

        ip_packet = _raw(
            Ether() / IP(src="10.0.0.1", dst="10.0.0.2") / UDP(sport=50000, dport=53)
        )
        assert decoder.can_decode_packet(ip_packet) is False

        malformed_stp = _raw(
            Dot3(src="00:11:22:33:44:55", dst="01:80:c2:00:00:00")
            / LLC(dsap=0x42, ssap=0x42, ctrl=3)
            / Raw(b"\x00\x00")
        )
        assert decoder.can_decode_packet(malformed_stp) is False
        assert decoder.decode_packet(malformed_stp) == []

    def test_engine_emits_stp_frame_and_summary(self):
        engine = NetworkEngine(interface="eth0")
        asyncio.run(engine._handle_packet(_raw(_stp_frame())))

        summary = engine.recent_packets[-1]
        assert summary["proto"] == "stp"
        assert summary["eth_src"] == "00:11:22:33:44:55"
        assert summary["eth_dst"] == "01:80:c2:00:00:00"
        frames = [f for f in engine.recent_frames if f["frame_type"] == "stp"]
        assert len(frames) == 1
        assert frames[0]["data"]["root_bridge_id"] == "8000.001122334455"


def _igmp_ip_packet(layer, dst: str = "224.0.0.1"):
    from scapy.all import Ether, IP

    return Ether() / IP(src="10.0.0.5", dst=dst, proto=2, ttl=1) / layer


def _igmp_checksum(message: bytes) -> bytes:
    from scapy.utils import checksum

    raw = bytearray(message)
    raw[2:4] = b"\x00\x00"
    raw[2:4] = checksum(bytes(raw)).to_bytes(2, "big")
    return bytes(raw)


def _ipv4_packed(address: str) -> bytes:
    from ipaddress import IPv4Address

    return IPv4Address(address).packed


def _igmp_v3_query_bytes(
    gaddr: str = "239.1.2.5",
    sources=None,
    max_response_code: int = 10,
    qrv: int = 2,
    qqic: int = 10,
    suppress: bool = False,
) -> bytes:
    sources = list(sources or ["10.0.0.5"])
    flags = (0x08 if suppress else 0) | (qrv & 0x07)
    body = (
        bytes([0x11, max_response_code & 0xFF, 0, 0])
        + _ipv4_packed(gaddr)
        + bytes([flags, qqic & 0xFF])
        + len(sources).to_bytes(2, "big")
        + b"".join(_ipv4_packed(src) for src in sources)
    )
    return _igmp_checksum(body)


def _igmp_v3_record(rtype: int, group: str, sources=()) -> bytes:
    sources = list(sources)
    return (
        bytes([rtype, 0])
        + len(sources).to_bytes(2, "big")
        + _ipv4_packed(group)
        + b"".join(_ipv4_packed(src) for src in sources)
    )


def _igmp_v3_report_bytes(records) -> bytes:
    records = list(records)
    header = bytes([0x22, 0, 0, 0, 0, 0]) + len(records).to_bytes(2, "big")
    return _igmp_checksum(header + b"".join(records))


def _igmp_raw_packet(payload: bytes, dst: str = "224.0.0.1"):
    from scapy.all import Ether, IP, Raw

    return Ether() / IP(src="10.0.0.5", dst=dst, proto=2, ttl=1) / Raw(payload)


def _igmp_query_v3(gaddr: str = "239.1.2.5", sources=None):
    return _igmp_v3_query_bytes(gaddr=gaddr, sources=sources)


def _igmp_report_v3(records):
    return _igmp_v3_report_bytes(records)


def _igmp_layer():
    try:
        from scapy.layers import igmp as module
    except ImportError:
        from scapy.contrib import igmp as module
    return module


class TestIGMPDecoder:
    def test_v1_and_v2_queries(self):
        IGMP = _igmp_layer().IGMP

        decoder = IGMPDecoder()
        raw = _raw(_igmp_ip_packet(
            IGMP(type=0x11, mrcode=0, gaddr="0.0.0.0")
        ))
        assert decoder.can_decode_packet(raw) is True
        assert decoder.can_decode(raw) is False
        assert list(decoder.decode(raw)) == []
        v1 = decoder.decode_packet(raw)[0]
        assert v1.frame_type == "igmp"
        assert v1.data == {
            "type": 17,
            "type_name": "membership_query",
            "version": 1,
            "group": "0.0.0.0",
            "max_response_code": 0,
        }

        v2 = decoder.decode_packet(_raw(_igmp_ip_packet(
            IGMP(type=0x11, mrcode=100, gaddr="239.1.2.3")
        )))[0].data
        assert v2 == {
            "type": 17,
            "type_name": "membership_query",
            "version": 2,
            "group": "239.1.2.3",
            "max_response_code": 100,
        }

    def test_v1_report_v2_report_and_leave(self):
        IGMP = _igmp_layer().IGMP

        decoder = IGMPDecoder()
        v1_report = decoder.decode_packet(_raw(_igmp_ip_packet(
            IGMP(type=0x12, gaddr="239.1.2.4"), dst="239.1.2.4"
        )))[0].data
        assert v1_report["version"] == 1
        assert v1_report["type_name"] == "membership_report_v1"
        assert v1_report["group"] == "239.1.2.4"

        v2_report = decoder.decode_packet(_raw(_igmp_ip_packet(
            IGMP(type=0x16, gaddr="239.1.2.4"), dst="239.1.2.4"
        )))[0].data
        assert v2_report["version"] == 2
        assert v2_report["type_name"] == "membership_report_v2"
        assert v2_report["group"] == "239.1.2.4"

        leave = decoder.decode_packet(_raw(_igmp_ip_packet(
            IGMP(type=0x17, gaddr="239.1.2.4"), dst="224.0.0.2"
        )))[0].data
        assert leave == {
            "type": 23,
            "type_name": "leave_group",
            "version": 2,
            "group": "239.1.2.4",
        }

    def test_v3_query_extracts_querier_params_and_sources(self):
        raw = _raw(_igmp_raw_packet(_igmp_query_v3()))
        frames = IGMPDecoder().decode_packet(raw)
        assert len(frames) == 1
        data = frames[0].data
        assert data == {
            "type": 17,
            "type_name": "membership_query",
            "version": 3,
            "group": "239.1.2.5",
            "max_response_code": 10,
            "suppress": False,
            "querier_robustness": 2,
            "querier_query_interval": 10,
            "source_count": 1,
            "sources": ["10.0.0.5"],
        }

    def test_v3_report_extracts_group_records(self):
        payload = _igmp_report_v3([
            _igmp_v3_record(1, "239.1.2.4", ["10.0.0.5"]),
            _igmp_v3_record(4, "239.9.9.9"),
        ])
        raw = _raw(_igmp_raw_packet(payload, dst="224.0.0.22"))
        data = IGMPDecoder().decode_packet(raw)[0].data
        assert data == {
            "type": 34,
            "type_name": "membership_report_v3",
            "version": 3,
            "records": [
                {
                    "record_type": 1,
                    "record_type_name": "mode_is_include",
                    "group": "239.1.2.4",
                    "source_count": 1,
                    "sources": ["10.0.0.5"],
                },
                {
                    "record_type": 4,
                    "record_type_name": "change_to_exclude_mode",
                    "group": "239.9.9.9",
                    "source_count": 0,
                },
            ],
            "groups": ["239.1.2.4", "239.9.9.9"],
        }

    def test_v3_sources_are_capped_with_count_preserved(self):
        sources = [f"10.0.0.{i}" for i in range(1, 131)]
        payload = _igmp_report_v3([
            _igmp_v3_record(1, "239.1.2.4", sources),
        ])
        data = IGMPDecoder().decode_packet(
            _raw(_igmp_raw_packet(payload, dst="224.0.0.22"))
        )[0].data
        record = data["records"][0]
        assert record["source_count"] == 130
        assert len(record["sources"]) == 64
        assert record["sources_truncated"] is True

    def test_unknown_type_and_non_igmp_rejection(self):
        from scapy.all import Ether, ICMP, IP, IPv6, TCP, UDP
        IGMP = _igmp_layer().IGMP

        decoder = IGMPDecoder()
        unknown = decoder.decode_packet(_raw(_igmp_ip_packet(
            IGMP(type=0x99, mrcode=5, gaddr="239.1.1.1")
        )))[0].data
        assert unknown == {"type": 153, "type_name": "type_153", "version": None}

        tcp = _raw(Ether() / IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=50000, dport=80))
        udp = _raw(Ether() / IP(src="10.0.0.1", dst="10.0.0.2") / UDP(sport=50000, dport=53))
        icmp = _raw(Ether() / IP(src="10.0.0.1", dst="10.0.0.2") / ICMP())
        ipv6 = _raw(Ether() / IPv6(src="2001:db8::1", dst="ff02::1"))
        for pkt in (tcp, udp, icmp, ipv6):
            assert decoder.can_decode_packet(pkt) is False
            assert decoder.decode_packet(pkt) == []

        malformed = _raw(
            Ether() / IP(src="10.0.0.5", dst="224.0.0.1", proto=2) / b"\x11\x00"
        )
        assert decoder.can_decode_packet(malformed) is False
        assert decoder.decode_packet(malformed) == []

    def test_engine_emits_igmp_frame_and_summary(self):
        IGMP = _igmp_layer().IGMP

        engine = NetworkEngine(interface="eth0")
        asyncio.run(engine._handle_packet(_raw(_igmp_ip_packet(
            IGMP(type=0x16, gaddr="239.1.2.4"), dst="239.1.2.4"
        ))))
        summary = engine.recent_packets[-1]
        assert summary["proto"] == "igmp"
        assert summary["igmp_type"] == 0x16
        assert summary["src"] == "10.0.0.5"
        assert summary["dst"] == "239.1.2.4"
        frames = [f for f in engine.recent_frames if f["frame_type"] == "igmp"]
        assert len(frames) == 1
        assert frames[0]["data"]["type_name"] == "membership_report_v2"

        asyncio.run(engine._handle_packet(_raw(_igmp_raw_packet(
            _igmp_report_v3([]), dst="224.0.0.22"
        ))))
        assert any(
            f["frame_type"] == "igmp" and f["data"]["type_name"] == "membership_report_v3"
            for f in engine.recent_frames
        )


def _dns_query_payload(name: str = "example.com") -> bytes:
    import struct

    header = struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
    qname = b"".join(
        bytes([len(label)]) + label.encode()
        for label in name.split(".")
    ) + b"\x00"
    return header + qname + struct.pack(">HH", 1, 1)


def _dns_udp_flow(sport: int, dport: int, payload: bytes, dst: str = "8.8.8.8") -> UDPFlow:
    flow = UDPFlow(five_tuple=FiveTuple("10.0.0.5", dst, sport, dport, 17))
    flow.packets.append(UDPPacket(
        payload=payload,
        timestamp=datetime(2026, 1, 2, 3, 4, 5),
        length=len(payload),
    ))
    return flow


class TestDNSServiceLabels:
    def test_ports_cover_lan_services(self):
        assert DNSDecoder().ports == {53, 5353, 5355}

    def test_udp_frames_include_service_label(self):
        payload = _dns_query_payload()
        cases = [
            (53000, 53, "dns"),
            (5353, 5353, "mdns"),
            (5353, 53000, "mdns"),
            (53000, 5355, "llmnr"),
            (5355, 53000, "llmnr"),
        ]
        for sport, dport, service in cases:
            flow = _dns_udp_flow(sport, dport, payload)
            decoder = DNSDecoder()
            assert decoder.can_decode(flow) is True
            frames = list(decoder.decode(flow))
            assert len(frames) == 1
            assert frames[0].frame_type == "dns"
            assert frames[0].data["service"] == service
            assert frames[0].data["questions"][0]["name"] == "example.com"

    def test_dns_over_tcp_is_port_53_only(self):
        inner = _dns_query_payload("ab")
        framed = len(inner).to_bytes(2, "big") + inner
        frame = TCPFrame(
            seq_start=1000,
            seq_end=1000 + len(framed),
            payload=framed,
            flags=0x18,
            timestamp=datetime(2026, 1, 2, 3, 4, 5),
            is_client=True,
        )
        for port in (5353, 5355):
            stream = TCPStream(
                five_tuple=FiveTuple("10.0.0.5", "10.0.0.9", 50000, port, 6),
                frames=[frame],
            )
            decoder = DNSDecoder()
            assert decoder.can_decode(stream) is False
            assert list(decoder.decode(stream)) == []

        tcp53 = TCPStream(
            five_tuple=FiveTuple("10.0.0.5", "10.0.0.9", 50000, 53, 6),
            frames=[frame],
        )
        frames = list(DNSDecoder().decode(tcp53))
        assert len(frames) == 1
        assert frames[0].data["service"] == "dns"

    def test_malformed_payloads_on_lan_ports_rejected(self):
        for port in (5353, 5355):
            flow = _dns_udp_flow(53000, port, b"\x00" * 40)
            decoder = DNSDecoder()
            assert decoder.can_decode(flow) is False
            assert list(decoder.decode(flow)) == []

    def test_engine_decodes_mdns_and_llmnr_frames(self):
        from scapy.all import Ether, IP, UDP

        engine = NetworkEngine(interface="eth0")
        payload = _dns_query_payload("printer.local")
        cases = [
            (5353, "224.0.0.251", "mdns"),
            (5355, "224.0.0.252", "llmnr"),
        ]
        for port, dst, _ in cases:
            pkt = (
                Ether()
                / IP(src="10.0.0.5", dst=dst)
                / UDP(sport=53000, dport=port)
                / payload
            )
            asyncio.run(engine._handle_packet(_raw(pkt)))

        frames = [f for f in engine.recent_frames if f["frame_type"] == "dns"]
        assert [f["data"]["service"] for f in frames] == ["mdns", "llmnr"]
        summaries = [
            p for p in engine.recent_packets
            if p.get("service") in ("mdns", "llmnr")
        ]
        assert [p["service"] for p in summaries] == ["mdns", "llmnr"]
        assert all(p["proto"] == "udp" for p in summaries)


def _dhcpv6_options_bytes(*options) -> bytes:
    return b"".join(
        code.to_bytes(2, "big") + len(value).to_bytes(2, "big") + value
        for code, value in options
    )


def _dhcpv6_message(msg_type: int, txid: int = 0x123456, options: bytes = b"") -> bytes:
    return bytes([msg_type]) + int(txid).to_bytes(3, "big") + options


def _dhcpv6_relay(inner: bytes, hop_count: int = 0) -> bytes:
    header = bytes([12, hop_count]) + b"\x00" * 32
    options = _dhcpv6_options_bytes((9, inner))
    return header + options


def _dhcpv6_flow(payload: bytes, sport: int = 546, dport: int = 547) -> UDPFlow:
    flow = UDPFlow(five_tuple=FiveTuple("fe80::1", "ff02::1:2", sport, dport, 17))
    flow.packets.append(UDPPacket(
        payload=payload,
        timestamp=datetime(2026, 1, 2, 3, 4, 5),
        length=len(payload),
    ))
    return flow


class TestDHCPv6Decoder:
    def test_solicit_extracts_header_duid_and_ignores_ia_payload(self):
        client_duid = bytes.fromhex("00030001aabbccddeeff")
        ia_na = bytes.fromhex("00030001000000010000009600000000")
        payload = _dhcpv6_message(
            1, 0x123456,
            _dhcpv6_options_bytes((1, client_duid), (3, ia_na)),
        )
        flow = _dhcpv6_flow(payload)
        decoder = DHCPv6Decoder()
        assert decoder.name == "dhcpv6"
        assert decoder.ports == {546, 547}
        assert decoder.can_decode(flow) is True
        frames = list(decoder.decode(flow))
        assert len(frames) == 1
        frame = frames[0]
        assert frame.frame_type == "dhcpv6"
        assert frame.data == {
            "msg_type": 1,
            "msg_type_name": "solicit",
            "transaction_id": "123456",
            "client_duid": "00030001aabbccddeeff",
            "server_duid": None,
        }
        assert "options" not in frame.data
        assert "ia_na" not in frame.data
        assert frame.raw_ref == payload

    def test_advertise_and_reply_return_both_duids(self):
        client_duid = bytes.fromhex("0001000112345678001122334455")
        server_duid = bytes.fromhex("0002000000090c0102030405")
        options = _dhcpv6_options_bytes((1, client_duid), (2, server_duid))
        for msg_type, name, txid in [
            (2, "advertise", 0xABCDEF),
            (7, "reply", 0x000001),
        ]:
            payload = _dhcpv6_message(msg_type, txid, options)
            frame = list(DHCPv6Decoder().decode(_dhcpv6_flow(payload, 547, 546)))[0]
            assert frame.data == {
                "msg_type": msg_type,
                "msg_type_name": name,
                "transaction_id": f"{txid:06x}",
                "client_duid": client_duid.hex(),
                "server_duid": server_duid.hex(),
            }

    def test_known_message_type_names(self):
        expected = {
            1: "solicit",
            2: "advertise",
            3: "request",
            4: "confirm",
            5: "renew",
            6: "rebind",
            7: "reply",
            8: "release",
            9: "decline",
            10: "reconfigure",
            11: "information_request",
        }
        for msg_type, name in expected.items():
            frame = list(DHCPv6Decoder().decode(_dhcpv6_flow(
                _dhcpv6_message(msg_type)
            )))[0]
            assert frame.data["msg_type"] == msg_type
            assert frame.data["msg_type_name"] == name

    def test_relay_forward_extracts_inner_client_metadata(self):
        client_duid = bytes.fromhex("00030001aabbccddeeff")
        inner = _dhcpv6_message(
            1, 0x654321, _dhcpv6_options_bytes((1, client_duid))
        )
        payload = _dhcpv6_relay(inner)
        frame = list(DHCPv6Decoder().decode(_dhcpv6_flow(payload)))[0]
        assert frame.data == {
            "msg_type": 12,
            "msg_type_name": "relay_forward",
            "transaction_id": "654321",
            "client_duid": client_duid.hex(),
            "server_duid": None,
        }

    def test_duid_is_capped_and_malformed_or_non_udp_rejected(self):
        oversized = b"\x00" * 131
        frame = list(DHCPv6Decoder().decode(_dhcpv6_flow(_dhcpv6_message(
            1, 0x000002, _dhcpv6_options_bytes((1, oversized))
        ))))[0]
        assert frame.data["client_duid"] is None

        decoder = DHCPv6Decoder()
        for payload in [
            b"",
            b"\x01\x00\x00",
            bytes([99]) + b"\x00\x00\x00",
            _dhcpv6_message(99),
            _dhcpv6_relay(_dhcpv6_message(1))[:20],
        ]:
            flow = _dhcpv6_flow(payload)
            assert decoder.can_decode(flow) is False
            assert list(decoder.decode(flow)) == []

        stream = TCPStream(five_tuple=FiveTuple("fe80::1", "ff02::1:2", 50000, 547, 6))
        assert decoder.can_decode(stream) is False
        assert list(decoder.decode(stream)) == []

    def test_truncated_option_does_not_crash(self):
        payload = _dhcpv6_message(
            1, 0x000003,
            (1).to_bytes(2, "big") + (100).to_bytes(2, "big") + b"\x00\x03",
        )
        frames = list(DHCPv6Decoder().decode(_dhcpv6_flow(payload)))
        assert len(frames) == 1
        assert frames[0].data["client_duid"] is None
        assert frames[0].data["transaction_id"] == "000003"

    def test_engine_decodes_dhcpv6_ipv6_packet(self):
        from scapy.all import Ether, IPv6, UDP

        client_duid = bytes.fromhex("00030001aabbccddeeff")
        payload = _dhcpv6_message(
            1, 0x123456, _dhcpv6_options_bytes((1, client_duid))
        )
        pkt = (
            Ether()
            / IPv6(src="fe80::1", dst="ff02::1:2")
            / UDP(sport=546, dport=547)
            / payload
        )
        engine = NetworkEngine(interface="eth0")
        asyncio.run(engine._handle_packet(_raw(pkt)))

        summary = engine.recent_packets[-1]
        assert summary["proto"] == "udp"
        assert summary["service"] == "dhcpv6"
        assert summary["sport"] == 546
        assert summary["dport"] == 547
        frames = [f for f in engine.recent_frames if f["frame_type"] == "dhcpv6"]
        assert len(frames) == 1
        assert frames[0]["data"] == {
            "msg_type": 1,
            "msg_type_name": "solicit",
            "transaction_id": "123456",
            "client_duid": "00030001aabbccddeeff",
            "server_duid": None,
        }
        assert "options" not in frames[0]["data"]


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
        assert body["smb_connections"] == 0


def _nbt(payload: bytes, msg_type: int = 0x00) -> bytes:
    return bytes([msg_type]) + len(payload).to_bytes(3, "big") + payload


def _tcp_frame(payload: bytes, is_client: bool = True, seq: int = 1000, ts=None) -> TCPFrame:
    return TCPFrame(
        seq_start=seq,
        seq_end=seq + len(payload),
        payload=payload,
        flags=0x18,
        timestamp=ts or datetime(2026, 1, 2, 3, 4, 5),
        is_client=is_client,
    )


def _smb_stream(frames: list[TCPFrame], src_port: int = 50000, dst_port: int = 445) -> TCPStream:
    ft = FiveTuple("10.0.0.1", "10.0.0.2", src_port, dst_port, 6)
    stream = TCPStream(five_tuple=ft, frames=frames)
    stream.start_time = frames[0].timestamp if frames else None
    stream.last_seen = frames[-1].timestamp if frames else None
    return stream


def _smb2_negotiate_request():
    from scapy.layers.smb2 import SMB2_Header, SMB2_Negotiate_Protocol_Request

    return SMB2_Header(Command=0, MID=1) / SMB2_Negotiate_Protocol_Request(
        Dialects=[0x0202, 0x0210, 0x0300, 0x0311]
    )


def _smb2_negotiate_response():
    from scapy.layers.smb2 import SMB2_Header, SMB2_Negotiate_Protocol_Response

    return SMB2_Header(Command=0, Flags=1, MID=1) / SMB2_Negotiate_Protocol_Response(
        DialectRevision=0x0311
    )


def _smb2_session_setup():
    from scapy.layers import ntlm
    from scapy.layers.smb2 import SMB2_Header, SMB2_Session_Setup_Request

    auth = ntlm.NTLM_AUTHENTICATE(
        DomainName="CORP", UserName="alice", Workstation="PC"
    )
    return SMB2_Header(Command=1, MID=2) / SMB2_Session_Setup_Request(
        SecurityBlob=auth
    )


def _smb2_tree_connect(path: str = "\\\\fileserver\\share1"):
    from scapy.layers.smb2 import SMB2_Header, SMB2_Tree_Connect_Request

    return SMB2_Header(Command=3, MID=3) / SMB2_Tree_Connect_Request(Path=path)


def _tcp_packet(src: str, dst: str, sport: int, dport: int, seq: int, payload: bytes, ts=None):
    from scapy.all import Ether, IP, TCP

    return RawPacket(
        timestamp=ts or datetime(2026, 1, 2, 3, 4, 5),
        raw_bytes=bytes(
            Ether()
            / IP(src=src, dst=dst)
            / TCP(sport=sport, dport=dport, flags="PA", seq=seq)
            / payload
        ),
        interface="eth0",
    )


class TestSMBDecoder:
    def test_smb2_reassembles_across_segments_and_skips_session_frames(self):
        body = _nbt(bytes(_smb2_negotiate_request()))
        session_request = _nbt(b"netbios session request", msg_type=0x81)
        stream = _smb_stream([
            _tcp_frame(session_request, True, 900),
            _tcp_frame(body[:9], True, 900 + len(session_request)),
            _tcp_frame(body[9:], True, 900 + len(session_request) + 9),
        ])
        decoder = SMBDecoder()
        assert decoder.can_decode(stream) is True
        frames = list(decoder.decode(stream))
        assert len(frames) == 1
        data = frames[0].data
        assert frames[0].frame_type == "smb"
        assert data["protocol"] == "smb2"
        assert data["command"] == "negotiate"
        assert data["status"] == "STATUS_SUCCESS"
        assert data["dialect"] == "SMB 3.1.1"
        assert data["version"] == "SMB3"

        aggregate = list(decoder.decode(stream, aggregate=True))
        assert len(aggregate) == 1
        assert aggregate[0].data["aggregated"] is True
        assert aggregate[0].data["conn_id"] == "10.0.0.1:50000-10.0.0.2:445"
        assert aggregate[0].data["message_count"] == 1
        assert aggregate[0].data["bytes"] == len(bytes(_smb2_negotiate_request()))
        assert aggregate[0].data["commands"] == {"negotiate": 1}
        assert aggregate[0].data["statuses"] == {"STATUS_SUCCESS": 1}

    def test_smb2_identity_share_and_aggregate_metadata(self):
        request = bytes(_smb2_negotiate_request())
        response = bytes(_smb2_negotiate_response())
        setup = bytes(_smb2_session_setup())
        tree = bytes(_smb2_tree_connect())
        frames_in = [
            _tcp_frame(_nbt(request), True, 1000),
            _tcp_frame(_nbt(response), False, 2000),
            _tcp_frame(_nbt(setup), True, 1000 + len(request) + 4),
            _tcp_frame(_nbt(tree), True, 1000 + len(request) + len(setup) + 8),
        ]
        stream = _smb_stream(frames_in)
        decoder = SMBDecoder()
        per_message = list(decoder.decode(stream))
        assert len(per_message) == 4
        assert per_message[2].data["username"] == "alice"
        assert per_message[2].data["domain"] == "CORP"
        assert per_message[3].data["share"] == "share1"

        summary = list(decoder.decode(stream, aggregate=True))[0].data
        assert summary["version"] == "SMB3"
        assert summary["dialect"] == "SMB 3.1.1"
        assert summary["message_count"] == 4
        assert summary["bytes"] == len(request) + len(response) + len(setup) + len(tree)
        assert summary["commands"] == {
            "negotiate": 2,
            "session_setup": 1,
            "tree_connect": 1,
        }
        assert summary["statuses"] == {"STATUS_SUCCESS": 4}
        assert summary["username"] == "alice"
        assert summary["domain"] == "CORP"
        assert summary["shares"] == ["share1"]
        assert "payload" not in summary

    def test_smb2_dialect_response_overrides_offered_dialect(self):
        from scapy.layers.smb2 import SMB2_Header, SMB2_Negotiate_Protocol_Response

        request = bytes(_smb2_negotiate_request())
        response = bytes(
            SMB2_Header(Command=0, Flags=1, MID=1)
            / SMB2_Negotiate_Protocol_Response(DialectRevision=0x0300)
        )
        stream = _smb_stream([
            _tcp_frame(_nbt(request), True, 1000),
            _tcp_frame(_nbt(response), False, 2000),
        ])
        summary = list(SMBDecoder().decode(stream, aggregate=True))[0].data
        assert summary["dialect"] == "SMB 3.0"
        assert summary["version"] == "SMB3"

    def test_smb1_metadata_and_port_139(self):
        from scapy.layers import smb

        negotiate = bytes(
            smb.SMB_Header(Command=0x72)
            / smb.SMBNegotiate_Request(
                Dialects=[smb.SMB_Dialect(BufferFormat=2, DialectString=b"NT LM 0.12")]
            )
        )
        session = bytes(
            smb.SMB_Header(Command=0x73)
            / smb.SMBSession_Setup_AndX_Request(AccountName=b"bob", PrimaryDomain=b"LAN")
        )
        tree = bytes(
            smb.SMB_Header(Command=0x75)
            / smb.SMBTree_Connect_AndX(Path=b"\\\\srv\\data")
        )
        stream = _smb_stream([
            _tcp_frame(_nbt(negotiate), True, 1000),
            _tcp_frame(_nbt(session), True, 2000),
            _tcp_frame(_nbt(tree), True, 3000),
        ])
        decoder = SMBDecoder()
        assert decoder.can_decode(stream) is True
        summary = list(decoder.decode(stream, aggregate=True))[0].data
        assert summary["version"] == "SMB1"
        assert summary["dialect"] == "SMB1"
        assert summary["username"] == "bob"
        assert summary["domain"] == "LAN"
        assert summary["shares"] == ["data"]
        assert summary["commands"] == {
            "negotiate": 1,
            "session_setup_andx": 1,
            "tree_connect_andx": 1,
        }

    def test_rejects_non_smb_ports_and_payloads(self):
        from core.network.protocols.base import UDPFlow
        from core.network.reassemble import UDPPacket

        decoder = SMBDecoder()
        udp = UDPFlow(five_tuple=FiveTuple("10.0.0.1", "10.0.0.2", 50000, 445, 17))
        assert decoder.can_decode(udp) is False

        non_smb = _smb_stream([_tcp_frame(_nbt(b"not smb"), True, 1000)])
        assert decoder.can_decode(non_smb) is False
        assert list(decoder.decode(non_smb)) == []
        assert list(decoder.decode(non_smb, aggregate=True)) == []

        wrong_port = _smb_stream(
            [_tcp_frame(_nbt(bytes(_smb2_negotiate_request())), True, 1000)],
            dst_port=80,
        )
        assert decoder.can_decode(wrong_port) is False

    def test_malformed_nbt_frame_does_not_crash_decoder(self):
        malformed = b"\x00\xff\xff\xff" + bytes(_smb2_negotiate_request())
        stream = _smb_stream([_tcp_frame(malformed, True, 1000)])
        decoder = SMBDecoder()
        assert list(decoder.decode(stream)) == []
        assert list(decoder.decode(stream, aggregate=True)) == []


class TestSMBEngineAndAPI:
    def _send_smb_session(self, engine):
        request = _nbt(bytes(_smb2_negotiate_request()))
        response = _nbt(bytes(_smb2_negotiate_response()))
        setup = _nbt(bytes(_smb2_session_setup()))
        tree = _nbt(bytes(_smb2_tree_connect()))
        base_ts = datetime(2026, 1, 2, 3, 4, 5)
        packets = [
            _tcp_packet("10.0.0.1", "10.0.0.2", 50000, 445, 1000, request, base_ts),
            _tcp_packet("10.0.0.2", "10.0.0.1", 445, 50000, 2000, response, base_ts + timedelta(seconds=1)),
            _tcp_packet("10.0.0.1", "10.0.0.2", 50000, 445, 1000 + len(request), setup, base_ts + timedelta(seconds=2)),
            _tcp_packet("10.0.0.1", "10.0.0.2", 50000, 445, 1000 + len(request) + len(setup), tree, base_ts + timedelta(seconds=3)),
        ]
        for pkt in packets:
            asyncio.run(engine._handle_packet(pkt))

    def test_engine_aggregates_smb_connection_and_exposes_api(self, monkeypatch):
        import api.routes.network as net
        import api.routes.sensors as sensors_routes
        from main import app
        from core.api_auth import API_KEY

        engine = NetworkEngine(interface="eth0")
        self._send_smb_session(engine)
        assert len(engine.smb_connections) == 1
        conn = next(iter(engine.smb_connections.values()))
        assert conn["dialect"] == "SMB 3.1.1"
        assert conn["message_count"] == 4
        assert conn["username"] == "alice"
        assert conn["domain"] == "CORP"
        assert conn["shares"] == ["share1"]
        smb_frames = [f for f in engine.recent_frames if f["frame_type"] == "smb"]
        assert len(smb_frames) == 1
        assert smb_frames[0]["data"]["message_count"] == 4

        monkeypatch.setattr(net, "_network_engine", engine)
        monkeypatch.setattr(net, "_last_engine", None)
        monkeypatch.setattr(net, "_import_engine", None)
        monkeypatch.setattr(net, "_import_meta", None)
        client = TestClient(app, raise_server_exceptions=False)
        headers = {"X-API-Key": API_KEY}

        resp = client.get("/api/network/smb", headers=headers)
        assert resp.status_code == 200
        rows = resp.json()
        assert len(rows) == 1
        assert rows[0]["dialect"] == "SMB 3.1.1"
        assert rows[0]["username"] == "alice"
        assert rows[0]["shares"] == ["share1"]
        assert "first_seen" in rows[0]
        assert "last_seen" in rows[0]
        assert rows[0]["five_tuple"]["dst_port"] == 445

        status = client.get("/api/network/status", headers=headers).json()
        assert status["smb_connections"] == 1

        frames = client.get("/api/network/frames", headers=headers).json()
        assert any(f["frame_type"] == "smb" for f in frames)

        monkeypatch.setattr(sensors_routes, "_engine_for", lambda sensor_id: engine)
        sensor_resp = client.get("/api/sensors/sensor-1/smb", headers=headers)
        assert sensor_resp.status_code == 200
        assert sensor_resp.json()[0]["username"] == "alice"

    def test_smb_tables_are_evicted_and_hard_capped(self):
        engine = NetworkEngine(interface="eth0")
        stale = (
            datetime.now() - timedelta(seconds=engine.stream_idle_timeout + 5)
        ).isoformat()
        fresh = datetime.now().isoformat()
        engine.smb_connections = {
            "old": {"conn_id": "old", "last_seen": stale, "first_seen": stale},
            "new": {"conn_id": "new", "last_seen": fresh, "first_seen": fresh},
        }
        engine._smb_frame_rows = {
            "old": {"frame_type": "smb"},
            "new": {"frame_type": "smb"},
        }
        engine._last_sweep = datetime.now() - timedelta(seconds=60)
        engine._maybe_evict_idle()
        assert set(engine.smb_connections) == {"new"}
        assert set(engine._smb_frame_rows) == {"new"}

        engine.max_smb_connections = 2
        now = datetime.now()
        for i in range(5):
            ts = (now + timedelta(seconds=i)).isoformat()
            engine.smb_connections[f"c{i}"] = {
                "conn_id": f"c{i}", "last_seen": ts, "first_seen": ts,
            }
            engine._smb_frame_rows[f"c{i}"] = {"frame_type": "smb"}
        engine._last_sweep = datetime.now() - timedelta(seconds=60)
        engine._maybe_evict_idle()
        assert set(engine.smb_connections) == {"c3", "c4"}
        assert set(engine._smb_frame_rows) == {"c3", "c4"}
