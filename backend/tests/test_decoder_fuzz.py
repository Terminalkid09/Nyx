"""Property-based fuzz tests for network decoders and PCAP readers."""
import json
import os
import struct
import tempfile
from datetime import datetime
from pathlib import Path

from hypothesis import given, settings, strategies as st

from core.network.capture import RawPacket
from core.network.pcap import PCAPFormatError, open_capture_reader
from core.network.protocols.base import FiveTuple, TCPStream, UDPFlow
from core.network.protocols.quic import (
    QUIC_V1,
    QUIC_V2,
    QUIC_V2_DRAFT,
    QUICDecoder,
    _parse_client_hello,
)
from core.network.protocols.scapy_adapters import (
    ARPDecoder,
    DHCPDecoder,
    DHCPv6Decoder,
    DNSDecoder,
    ICMPDecoder,
    ICMPv6Decoder,
    IGMPDecoder,
    STPDecoder,
)
from core.network.protocols.smb import SMBDecoder
from core.network.reassemble import TCPFrame, UDPPacket

NOW = datetime(2026, 1, 1, 12, 0, 0)
MAX_FUZZ_BYTES = 512
FUZZ_SETTINGS = settings(max_examples=60, deadline=None)
PAYLOADS = st.binary(min_size=0, max_size=MAX_FUZZ_BYTES)


def _udp_flow(dst_port: int, payloads: list[bytes]) -> UDPFlow:
    flow = UDPFlow(five_tuple=FiveTuple("10.0.0.1", "10.0.0.2", 50000, dst_port, 17))
    for payload in payloads:
        flow.packets.append(
            UDPPacket(payload=payload, timestamp=NOW, length=len(payload))
        )
    return flow


def _tcp_stream(dst_port: int, payloads: list[bytes]) -> TCPStream:
    frames = []
    seq = 1000
    for index, payload in enumerate(payloads):
        frames.append(
            TCPFrame(
                seq_start=seq,
                seq_end=seq + len(payload),
                payload=payload,
                flags=0x18,
                timestamp=NOW,
                is_client=index % 2 == 0,
            )
        )
        seq += len(payload)
    stream = TCPStream(
        five_tuple=FiveTuple("10.0.0.1", "10.0.0.2", 50000, dst_port, 6),
        frames=frames,
    )
    stream.start_time = NOW
    stream.last_seen = NOW
    return stream


def _assert_decoded_frames(frames) -> None:
    for frame in frames:
        assert isinstance(frame.data, dict)
        json.dumps(frame.data, default=str)


def _ipv4_frame(protocol: int, payload: bytes) -> bytes:
    eth = b"\x01\x00\x5e\x00\x00\x01\x00\x11\x22\x33\x44\x55\x08\x00"
    ip = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        20 + len(payload),
        0,
        0,
        64,
        protocol,
        0,
        b"\x0a\x00\x00\x01",
        b"\xe0\x00\x00\x01",
    )
    return eth + ip + payload


def _icmpv6_ra_frame(payload: bytes) -> bytes:
    from scapy.all import Ether, ICMPv6ND_RA, IPv6, Raw

    return bytes(Ether() / IPv6() / ICMPv6ND_RA() / Raw(payload))


def _stp_frame(bpdu_type: int, payload: bytes) -> bytes:
    from scapy.all import Dot3, LLC, Raw, STP

    return bytes(
        Dot3(src="00:11:22:33:44:55", dst="01:80:c2:00:00:00")
        / LLC(dsap=0x42, ssap=0x42, ctrl=3)
        / STP(bpdutype=bpdu_type)
        / Raw(payload)
    )


@FUZZ_SETTINGS
@given(payload=PAYLOADS)
def test_dns_decoder_accepts_arbitrary_payloads(payload):
    decoder = DNSDecoder()
    udp = _udp_flow(53, [payload])
    assert isinstance(decoder.can_decode(udp), bool)
    _assert_decoded_frames(decoder.decode(udp))
    tcp = _tcp_stream(53, [payload])
    assert isinstance(decoder.can_decode(tcp), bool)
    _assert_decoded_frames(decoder.decode(tcp))


@FUZZ_SETTINGS
@given(payload=PAYLOADS)
def test_dhcp_decoders_accept_arbitrary_payloads(payload):
    for decoder, port in ((DHCPDecoder(), 67), (DHCPv6Decoder(), 547)):
        flow = _udp_flow(port, [payload])
        assert isinstance(decoder.can_decode(flow), bool)
        _assert_decoded_frames(decoder.decode(flow))


@FUZZ_SETTINGS
@given(payload=PAYLOADS)
def test_quic_decoder_accepts_arbitrary_udp_payloads(payload):
    decoder = QUICDecoder()
    flow = _udp_flow(443, [payload])
    assert isinstance(decoder.can_decode(flow), bool)
    _assert_decoded_frames(decoder.decode(flow))
    _assert_decoded_frames(decoder.decode(flow, aggregate=True))
    assert _parse_client_hello(payload) is None or isinstance(
        _parse_client_hello(payload), dict
    )
    assert isinstance(decoder._parse_frames(payload), list)


@FUZZ_SETTINGS
@given(
    version=st.sampled_from([QUIC_V1, QUIC_V2, QUIC_V2_DRAFT]),
    packet_type=st.sampled_from([0x00, 0x10, 0x20, 0x30]),
    dcid=st.binary(min_size=0, max_size=20),
    scid=st.binary(min_size=0, max_size=20),
    tail=st.binary(min_size=0, max_size=300),
)
def test_quic_decoder_handles_structured_long_headers(
    version, packet_type, dcid, scid, tail
):
    data = (
        bytes([0xC0 | packet_type])
        + struct.pack(">I", version)
        + bytes([len(dcid)])
        + dcid
        + bytes([len(scid)])
        + scid
        + tail
    )
    decoder = QUICDecoder()
    flow = _udp_flow(443, [data])
    _assert_decoded_frames(decoder.decode(flow))
    _assert_decoded_frames(decoder.decode(flow, aggregate=True))


@FUZZ_SETTINGS
@given(payload=PAYLOADS)
def test_smb_decoder_accepts_malformed_messages(payload):
    for magic in (b"\xfeSMB", b"\xffSMB"):
        body = magic + payload
        nbt = b"\x00" + len(body).to_bytes(3, "big") + body
        stream = _tcp_stream(445, [nbt])
        decoder = SMBDecoder()
        assert isinstance(decoder.can_decode(stream), bool)
        _assert_decoded_frames(decoder.decode(stream))
        _assert_decoded_frames(decoder.decode(stream, aggregate=True))


@FUZZ_SETTINGS
@given(payload=PAYLOADS)
def test_smb_nbt_framing_never_raises(payload):
    stream = _tcp_stream(445, [payload])
    decoder = SMBDecoder()
    assert isinstance(decoder.can_decode(stream), bool)
    _assert_decoded_frames(decoder.decode(stream))
    _assert_decoded_frames(decoder.decode(stream, aggregate=True))


@FUZZ_SETTINGS
@given(payload=st.binary(min_size=0, max_size=300))
def test_icmpv6_ndp_option_parser_accepts_arbitrary_tail(payload):
    decoder = ICMPv6Decoder()
    packet = RawPacket(
        timestamp=NOW,
        raw_bytes=_icmpv6_ra_frame(payload),
        interface="",
    )
    assert decoder.can_decode_packet(packet)
    _assert_decoded_frames(decoder.decode_packet(packet))


@FUZZ_SETTINGS
@given(payload=st.binary(min_size=0, max_size=300))
def test_igmp_v3_record_parser_accepts_arbitrary_tail(payload):
    decoder = IGMPDecoder()
    igmp = b"\x22\x00\x00\x00\x00\x00\x00\x00" + payload
    packet = RawPacket(
        timestamp=NOW,
        raw_bytes=_ipv4_frame(2, igmp),
        interface="",
    )
    assert decoder.can_decode_packet(packet)
    _assert_decoded_frames(decoder.decode_packet(packet))


@FUZZ_SETTINGS
@given(
    bpdu_type=st.sampled_from([0x00, 0x80]),
    payload=st.binary(min_size=0, max_size=300),
)
def test_stp_bpdu_parser_accepts_arbitrary_tail(bpdu_type, payload):
    decoder = STPDecoder()
    packet = RawPacket(
        timestamp=NOW,
        raw_bytes=_stp_frame(bpdu_type, payload),
        interface="",
    )
    assert decoder.can_decode_packet(packet)
    _assert_decoded_frames(decoder.decode_packet(packet))


@FUZZ_SETTINGS
@given(raw=st.binary(min_size=0, max_size=MAX_FUZZ_BYTES))
def test_packet_decoders_accept_arbitrary_frames(raw):
    packet = RawPacket(timestamp=NOW, raw_bytes=raw, interface="")
    for factory in (
        ARPDecoder,
        ICMPDecoder,
        ICMPv6Decoder,
        STPDecoder,
        IGMPDecoder,
    ):
        decoder = factory()
        assert isinstance(decoder.can_decode_packet(packet), bool)
        frames = decoder.decode_packet(packet)
        assert isinstance(frames, list)
        _assert_decoded_frames(frames)


@FUZZ_SETTINGS
@given(raw=st.binary(min_size=0, max_size=2048))
def test_pcap_readers_reject_or_parse_arbitrary_bytes(raw):
    fd, name = tempfile.mkstemp(suffix=".capture")
    os.close(fd)
    try:
        Path(name).write_bytes(raw)
        try:
            with open_capture_reader(name) as reader:
                packets = list(reader.packets())
        except PCAPFormatError:
            return
        for packet in packets:
            assert isinstance(packet.raw_bytes, bytes)
            assert packet.metadata["linktype"] in (1, 101)
    finally:
        try:
            os.unlink(name)
        except OSError:
            pass
