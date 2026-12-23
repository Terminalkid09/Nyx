"""Scapy adapter decoders.

Nyx does NOT hand-write protocol parsers: DNS/DHCP/ARP/ICMP are decoded by
scapy itself (already a dependency — dns_spoof.py uses it the same way) and
re-wrapped as ProtocolFrames. HTTP/TLS is handled by mitmproxy, so the packet
view links to mitmproxy flows instead of parsing them (mitm_integration.py).
Each adapter is ~20-40 lines, not a 150-line parser.
"""
import logging
from ipaddress import IPv4Address
from typing import Iterator, Optional

from core.network.capture import RawPacket
from core.network.protocols.base import (
    FiveTuple,
    ProtocolDecoder,
    ProtocolFrame,
    TCPStream,
    UDPFlow,
)

logger = logging.getLogger(__name__)


def _qname(value) -> str:
    """Decode a scapy DNS name field to a plain dotted string."""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace").rstrip(".")
    return str(value or "").rstrip(".")


def _rdata(rr) -> str:
    rd = getattr(rr, "rdata", "")
    if isinstance(rd, bytes):
        try:
            return rd.decode("utf-8", errors="replace").rstrip(".")
        except Exception:
            return rd.hex()
    return str(rd or "")


def _as_list(value):
    """scapy >= 2.6 exposes DNS qd/an/ns/ar as PacketListField(s); older
    versions expose a single element. Normalise to a list either way."""
    if value is None:
        return []
    return list(value) if isinstance(value, (list, tuple)) else [value]


class DNSDecoder(ProtocolDecoder):
    """DNS via scapy — UDP 53/5353/5355 and DNS-over-TCP on port 53."""

    name = "dns"
    ports = {53, 5353, 5355}

    @staticmethod
    def _service(stream: TCPStream | UDPFlow) -> str:
        five = stream.five_tuple
        ports = (five.src_port, five.dst_port)
        if 5353 in ports:
            return "mdns"
        if 5355 in ports:
            return "llmnr"
        return "dns"

    def can_decode(self, stream: TCPStream | UDPFlow) -> bool:
        if isinstance(stream, TCPStream) and self._service(stream) != "dns":
            return False
        return self._first_dns(stream) is not None

    def _parse(self, payload: bytes) -> Optional["object"]:
        try:
            from scapy.all import DNS
            if len(payload) < 12:
                return None
            dns = DNS(payload)
            # scapy parses almost anything (footgun): require a plausible DNS
            # header. Real DNS has a valid QR bit, an opcode in 0-5, sane
            # counts and AT LEAST one question or answer. Random non-DNS UDP
            # payloads sniffed on arbitrary ports otherwise get decoded as
            # bogus DNS with zero questions/answers and garbage opcode/rcode
            # (e.g. a broadcast whose nscount/arcount happened to be nonzero
            # let it past the old ``qdcount+ancount+nscount+arcount`` sum).
            if dns.qr not in (0, 1):
                return None
            if dns.opcode > 5:  # valid opcodes: QUERY=0 .. DSO=5
                return None
            if dns.qdcount > 100 or dns.ancount > 1000:
                return None
            # An authoritative response may echo zero questions, but unless
            # it carries at least one question OR answer it is not DNS.
            if dns.qdcount + dns.ancount == 0:
                return None
            return dns
        except Exception:
            return None

    def _iter_payloads(self, stream: TCPStream | UDPFlow):
        if isinstance(stream, UDPFlow):
            for pkt in stream.packets:
                yield pkt.payload, pkt.timestamp
        else:
            # DNS-over-TCP: each message carries a 2-byte length prefix and a
            # single message may span MULTIPLE TCP segments. Reassembling per
            # frame (old behaviour) decoded only the first segment of a
            # fragmented message. Rebuild the byte stream from all frames and
            # yield only complete messages; a trailing partial message is
            # re-yielded once its tail arrives (the engine dedups re-parses).
            buf = b""
            for f in stream.frames:
                buf += f.payload
                while len(buf) >= 2:
                    msg_len = int.from_bytes(buf[:2], "big")
                    if len(buf) < 2 + msg_len:
                        break
                    yield buf[2:2 + msg_len], f.timestamp
                    buf = buf[2 + msg_len:]

    def _first_dns(self, stream: TCPStream | UDPFlow):
        for payload, _ in self._iter_payloads(stream):
            dns = self._parse(payload)
            if dns is not None:
                return dns
        return None

    def decode(self, stream: TCPStream | UDPFlow, start: int = 0) -> Iterator[ProtocolFrame]:
        """Decode DNS messages in the stream.

        ``start`` is the ABSOLUTE number of flow packets already decoded
        (stream.trimmed + local index). The engine checkpoints it so each new
        packet only decodes the new payloads instead of re-parsing the whole
        flow on every datagram (O(n²) without it). The TCP path re-builds the
        byte stream and ignores ``start`` — DNS-over-TCP streams are rare and
        short.
        """
        service = self._service(stream)
        if isinstance(stream, TCPStream) and service != "dns":
            return
        if isinstance(stream, UDPFlow):
            local = max(0, start - stream.trimmed)
            payloads = ((p.payload, p.timestamp) for p in stream.packets[local:])
        else:
            payloads = self._iter_payloads(stream)
        for payload, ts in payloads:
            dns = self._parse(payload)
            if dns is None:
                continue
            questions = []
            try:
                for q in _as_list(dns.qd):
                    questions.append({
                        "name": _qname(q.qname),
                        "type": q.qtype,
                        "class": q.qclass,
                    })
            except Exception:
                pass
            answers = []
            try:
                for rr in _as_list(dns.an):
                    answers.append({
                        "name": _qname(rr.rrname),
                        "type": rr.type,
                        "ttl": rr.ttl,
                        "rdata": _rdata(rr),
                    })
            except Exception:
                pass
            yield ProtocolFrame(
                frame_type="dns",
                timestamp=ts,
                data={
                    "id": dns.id,
                    "is_query": dns.qr == 0,
                    "opcode": dns.opcode,
                    "rcode": dns.rcode,
                    "questions": questions,
                    "answers": answers,
                    "qdcount": dns.qdcount,
                    "ancount": dns.ancount,
                    "service": service,
                },
                raw_ref=payload,
                five_tuple=stream.five_tuple,
            )


class DHCPDecoder(ProtocolDecoder):
    """DHCP via scapy (BOOTP + DHCP options) — UDP ports 67/68."""

    name = "dhcp"
    ports = {67, 68}

    def can_decode(self, stream: TCPStream | UDPFlow) -> bool:
        if not isinstance(stream, UDPFlow) or not stream.packets:
            return False
        return self._parse(stream.packets[0].payload) is not None

    def _parse(self, payload: bytes):
        try:
            from scapy.all import BOOTP
            if len(payload) < 236:  # BOOTP fixed header
                return None
            bootp = BOOTP(payload)
            if bootp.op not in (1, 2):
                return None
            return bootp
        except Exception:
            return None

    def decode(self, stream: TCPStream | UDPFlow, start: int = 0) -> Iterator[ProtocolFrame]:
        from scapy.all import DHCP
        if isinstance(stream, UDPFlow):
            local = max(0, start - stream.trimmed)
            packets = stream.packets[local:]
        else:
            packets = stream.packets
        for pkt in packets:
            bootp = self._parse(pkt.payload)
            if bootp is None:
                continue
            msg_type = None
            opts = {}
            try:
                # DHCP options start after the 236-byte BOOTP fixed header.
                dhcp = DHCP(pkt.payload[236:])
                for opt in dhcp.options:
                    # Entries are (name, value) tuples; 'end'/'pad' are bare.
                    if not isinstance(opt, tuple) or len(opt) < 2:
                        continue
                    name = opt[0]
                    if name == "message-type":
                        msg_type = opt[1]
                    elif name not in ("end", "pad"):
                        opts[name] = opt[1]
            except Exception:
                pass
            yield ProtocolFrame(
                frame_type="dhcp",
                timestamp=pkt.timestamp,
                data={
                    "op": bootp.op,
                    "is_request": bootp.op == 1,
                    "xid": bootp.xid,
                    "ciaddr": bootp.ciaddr,
                    "yiaddr": bootp.yiaddr,
                    "siaddr": bootp.siaddr,
                    "giaddr": bootp.giaddr,
                    "chaddr": bootp.chaddr.hex(),
                    "message_type": msg_type,
                    "options": opts,
                },
                raw_ref=pkt.payload,
                five_tuple=stream.five_tuple,
            )


_DHCPV6_MSG_TYPE_NAMES = {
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
    12: "relay_forward",
    13: "relay_reply",
}

_MAX_DUID_BYTES = 130
_MAX_DHCPV6_RELAY_DEPTH = 2


def _dhcpv6_options(payload: bytes, offset: int, wanted: set[int]) -> dict[int, bytes]:
    found: dict[int, bytes] = {}
    pos = offset
    while pos + 4 <= len(payload):
        code = int.from_bytes(payload[pos:pos + 2], "big")
        length = int.from_bytes(payload[pos + 2:pos + 4], "big")
        pos += 4
        if length > len(payload) - pos:
            break
        if code in wanted and code not in found:
            found[code] = payload[pos:pos + length]
        pos += length
    return found


def _dhcpv6_duid_hex(value: Optional[bytes]) -> Optional[str]:
    if not value or len(value) > _MAX_DUID_BYTES:
        return None
    return value.hex()


def _parse_dhcpv6_metadata(payload: bytes, depth: int = 0) -> Optional[dict]:
    if not payload or len(payload) < 4:
        return None
    msg_type = payload[0]
    msg_type_name = _DHCPV6_MSG_TYPE_NAMES.get(msg_type)
    if msg_type_name is None:
        return None
    transaction_id = None
    client_duid = None
    server_duid = None
    if msg_type in (12, 13):
        if len(payload) < 34:
            return None
        options = _dhcpv6_options(payload, 34, {1, 2, 9})
        client_duid = _dhcpv6_duid_hex(options.get(1))
        server_duid = _dhcpv6_duid_hex(options.get(2))
        relay_message = options.get(9)
        if relay_message is not None and depth < _MAX_DHCPV6_RELAY_DEPTH:
            inner = _parse_dhcpv6_metadata(relay_message, depth + 1)
            if inner is not None:
                transaction_id = inner["transaction_id"]
                client_duid = client_duid or inner["client_duid"]
                server_duid = server_duid or inner["server_duid"]
    else:
        transaction_id = payload[1:4].hex()
        options = _dhcpv6_options(payload, 4, {1, 2})
        client_duid = _dhcpv6_duid_hex(options.get(1))
        server_duid = _dhcpv6_duid_hex(options.get(2))
    return {
        "msg_type": msg_type,
        "msg_type_name": msg_type_name,
        "transaction_id": transaction_id,
        "client_duid": client_duid,
        "server_duid": server_duid,
    }


class DHCPv6Decoder(ProtocolDecoder):
    """DHCPv6 via a bounded metadata parser — UDP ports 546/547."""

    name = "dhcpv6"
    ports = {546, 547}

    def can_decode(self, stream: TCPStream | UDPFlow) -> bool:
        if not isinstance(stream, UDPFlow) or not stream.packets:
            return False
        return _parse_dhcpv6_metadata(stream.packets[0].payload) is not None

    def decode(self, stream: TCPStream | UDPFlow, start: int = 0) -> Iterator[ProtocolFrame]:
        if not isinstance(stream, UDPFlow):
            return
        local = max(0, start - stream.trimmed)
        for pkt in stream.packets[local:]:
            data = _parse_dhcpv6_metadata(pkt.payload)
            if data is None:
                continue
            yield ProtocolFrame(
                frame_type="dhcpv6",
                timestamp=pkt.timestamp,
                data=data,
                raw_ref=pkt.payload,
                five_tuple=stream.five_tuple,
            )


class ARPDecoder(ProtocolDecoder):
    """ARP via scapy — packet-level (never appears in a TCP/UDP stream)."""

    name = "arp"
    ports = set()

    def can_decode(self, stream) -> bool:
        return False

    def decode(self, stream):
        return iter(())

    def can_decode_packet(self, pkt: RawPacket) -> bool:
        try:
            from scapy.all import ARP, Ether
            return ARP in Ether(pkt.raw_bytes)
        except Exception:
            return False

    def decode_packet(self, pkt: RawPacket) -> list[ProtocolFrame]:
        try:
            from scapy.all import ARP, Ether
            arp = Ether(pkt.raw_bytes)[ARP]
            return [ProtocolFrame(
                frame_type="arp",
                timestamp=pkt.timestamp,
                data={
                    "op": int(arp.op),
                    "is_request": int(arp.op) == 1,
                    "is_reply": int(arp.op) == 2,
                    "psrc": arp.psrc,
                    "pdst": arp.pdst,
                    "hwsrc": arp.hwsrc,
                    "hwdst": arp.hwdst,
                },
                raw_ref=pkt.raw_bytes,
            )]
        except Exception:
            return []


class ICMPDecoder(ProtocolDecoder):
    """ICMP via scapy — packet-level (never appears in a TCP/UDP stream)."""

    name = "icmp"
    ports = set()

    def can_decode(self, stream) -> bool:
        return False

    def decode(self, stream):
        return iter(())

    def can_decode_packet(self, pkt: RawPacket) -> bool:
        try:
            from scapy.all import Ether, ICMP, IP
            return ICMP in Ether(pkt.raw_bytes)
        except Exception:
            return False

    def decode_packet(self, pkt: RawPacket) -> list[ProtocolFrame]:
        try:
            from scapy.all import Ether, ICMP, IP
            eth = Ether(pkt.raw_bytes)
            icmp = eth[ICMP]
            data = {"type": int(icmp.type), "code": int(icmp.code)}
            if icmp.type in (0, 8) and hasattr(icmp, "id"):
                data["id"] = icmp.id
                data["seq"] = icmp.seq
            return [ProtocolFrame(
                frame_type="icmp",
                timestamp=pkt.timestamp,
                data=data,
                raw_ref=pkt.raw_bytes,
            )]
        except Exception:
            return []


_ICMPV6_TYPE_NAMES = {
    1: "destination_unreachable",
    2: "packet_too_big",
    3: "time_exceeded",
    4: "parameter_problem",
    128: "echo_request",
    129: "echo_reply",
    130: "multicast_listener_query",
    131: "multicast_listener_report",
    132: "multicast_listener_done",
    133: "router_solicitation",
    134: "router_advertisement",
    135: "neighbor_solicitation",
    136: "neighbor_advertisement",
    137: "redirect",
}

_ICMPV6_OPTION_NAMES = {
    "ICMPv6NDOptSrcLLAddr": "source_link_layer",
    "ICMPv6NDOptDstLLAddr": "target_link_layer",
    "ICMPv6NDOptPrefixInfo": "prefix_information",
    "ICMPv6NDOptMTU": "mtu",
    "ICMPv6NDOptRouteInfo": "route_information",
    "ICMPv6NDOptRedirectedHdr": "redirected_header",
    "ICMPv6NDOptRDNSS": "recursive_dns_server",
    "ICMPv6NDOptDNSSL": "dns_search_list",
}


def get_icmpv6_layer(ip):
    """Return the ICMPv6 layer carried by an IPv6 packet, if any."""
    if ip is None:
        return None
    try:
        layer = getattr(ip, "payload", None)
        while layer is not None and layer.__class__.__name__ != "NoPayload":
            if layer.__class__.__name__.startswith("ICMPv6"):
                return layer
            layer = getattr(layer, "payload", None)
    except Exception:
        return None
    return None


def _icmpv6_options(icmpv6):
    options = []
    prefix = None
    prefix_length = None
    mtu = None
    layer = getattr(icmpv6, "payload", None)
    while layer is not None and layer.__class__.__name__ != "NoPayload":
        name = layer.__class__.__name__
        option_name = _ICMPV6_OPTION_NAMES.get(name)
        if option_name is None and name.startswith("ICMPv6NDOpt"):
            option_name = name[len("ICMPv6NDOpt"):].lower()
        if option_name is not None:
            options.append(option_name)
            if name == "ICMPv6NDOptPrefixInfo" and prefix is None:
                prefix = str(layer.prefix)
                prefix_length = int(layer.prefixlen)
            elif name == "ICMPv6NDOptMTU" and mtu is None:
                mtu = int(layer.mtu)
        layer = getattr(layer, "payload", None)
    return options, prefix, prefix_length, mtu


def _decode_icmpv6_data(icmpv6) -> dict:
    icmp_type = int(icmpv6.type)
    data = {
        "type": icmp_type,
        "code": int(getattr(icmpv6, "code", 0)),
        "type_name": _ICMPV6_TYPE_NAMES.get(icmp_type, f"type_{icmp_type}"),
    }
    layer_name = icmpv6.__class__.__name__
    if layer_name in ("ICMPv6EchoRequest", "ICMPv6EchoReply"):
        data["id"] = int(icmpv6.id)
        data["seq"] = int(icmpv6.seq)
    if layer_name in ("ICMPv6ND_NS", "ICMPv6ND_NA", "ICMPv6ND_Redirect"):
        target = getattr(icmpv6, "tgt", None)
        if target is not None:
            data["target"] = str(target)
    if layer_name == "ICMPv6ND_NA":
        data["flags"] = {
            "router": bool(icmpv6.R),
            "solicited": bool(icmpv6.S),
            "override": bool(icmpv6.O),
        }
    if layer_name == "ICMPv6ND_RA":
        data["flags"] = {
            "managed": bool(icmpv6.M),
            "other": bool(icmpv6.O),
            "home_agent": bool(icmpv6.H),
            "proxy": bool(icmpv6.P),
        }
        data["router_lifetime"] = int(icmpv6.routerlifetime)
    if layer_name == "ICMPv6PacketTooBig":
        data["mtu"] = int(icmpv6.mtu)
    options, prefix, prefix_length, option_mtu = _icmpv6_options(icmpv6)
    if options:
        data["option_types"] = options
    if prefix is not None:
        data["prefix"] = prefix
        data["prefix_length"] = prefix_length
    if option_mtu is not None:
        data["mtu"] = option_mtu
    return data


class ICMPv6Decoder(ProtocolDecoder):
    """ICMPv6, NDP and Router Advertisement via scapy — packet-level."""

    name = "icmpv6"
    ports = set()

    def can_decode(self, stream) -> bool:
        return False

    def decode(self, stream):
        return iter(())

    @staticmethod
    def _packet_layer(pkt: RawPacket):
        try:
            from scapy.layers.inet6 import IPv6
            from core.network.reassemble import _ip_layer
            ip = _ip_layer(pkt.raw_bytes)
            if not isinstance(ip, IPv6):
                return None
            return get_icmpv6_layer(ip)
        except Exception:
            return None

    def can_decode_packet(self, pkt: RawPacket) -> bool:
        return self._packet_layer(pkt) is not None

    def decode_packet(self, pkt: RawPacket) -> list[ProtocolFrame]:
        icmpv6 = self._packet_layer(pkt)
        if icmpv6 is None:
            return []
        try:
            return [ProtocolFrame(
                frame_type="icmpv6",
                timestamp=pkt.timestamp,
                data=_decode_icmpv6_data(icmpv6),
                raw_ref=pkt.raw_bytes,
            )]
        except Exception:
            return []


_IGMP_TYPE_NAMES = {
    0x11: "membership_query",
    0x12: "membership_report_v1",
    0x16: "membership_report_v2",
    0x17: "leave_group",
    0x22: "membership_report_v3",
    0x30: "multicast_router_advertisement",
    0x31: "multicast_router_solicitation",
    0x32: "multicast_router_termination",
}

_IGMP_RECORD_TYPES = {
    1: "mode_is_include",
    2: "mode_is_exclude",
    3: "change_to_include_mode",
    4: "change_to_exclude_mode",
    5: "allow_new_sources",
    6: "block_old_sources",
}

_MAX_IGMP_SOURCES = 64
_MAX_IGMP_RECORDS = 128


_STP_TCN_HEADER = b"\x00\x00\x00\x80"


def _stp_raw(pkt: RawPacket):
    try:
        raw = pkt.raw_bytes
        if len(raw) < 21:
            return None
        if raw[:6] != b"\x01\x80\xc2\x00\x00\x00" or raw[14:17] != b"\x42\x42\x03":
            return None
        return raw
    except Exception:
        return None


def get_stp_layer(pkt: RawPacket):
    """Return the STP configuration BPDU layer for an 802.3 LLC frame."""
    raw = _stp_raw(pkt)
    if raw is None:
        return None
    try:
        from scapy.all import Ether
        from scapy.layers.l2 import LLC, STP
        l2 = Ether(raw)
        if l2.getlayer(LLC) is None:
            return None
        return l2.getlayer(STP)
    except Exception:
        return None


def is_stp_packet(pkt: RawPacket) -> bool:
    """True for STP configuration, TCN, or other BPDUs on 802.3 LLC."""
    raw = _stp_raw(pkt)
    if raw is None:
        return False
    if len(raw) >= 21 and raw[17:21] == _STP_TCN_HEADER:
        return True
    return get_stp_layer(pkt) is not None


def _stp_seconds(value) -> float:
    return round(float(value), 3)


def _bridge_id(priority, mac) -> str:
    return f"{int(priority):04x}.{str(mac).replace(':', '').lower()}"


def _decode_stp_data(stp) -> dict:
    flags = int(stp.bpduflags)
    bpdu_type = int(stp.bpdutype)
    port_id = int(stp.portid)
    type_names = {
        0x00: "configuration",
        0x80: "topology_change_notification",
    }
    header = {
        "protocol_id": int(stp.proto),
        "version": int(stp.version),
        "bpdu_type": bpdu_type,
        "bpdu_type_name": type_names.get(bpdu_type, f"0x{bpdu_type:02x}"),
    }
    if bpdu_type == 0x80:
        return header
    return {
        **header,
        "flags": {
            "topology_change": bool(flags & 0x01),
            "topology_change_ack": bool(flags & 0x80),
        },
        "root_priority": int(stp.rootid),
        "root_mac": str(stp.rootmac),
        "root_bridge_id": _bridge_id(stp.rootid, stp.rootmac),
        "path_cost": int(stp.pathcost),
        "bridge_priority": int(stp.bridgeid),
        "bridge_mac": str(stp.bridgemac),
        "bridge_id": _bridge_id(stp.bridgeid, stp.bridgemac),
        "port_id": port_id,
        "port_priority": (port_id >> 8) & 0xFF,
        "port_number": port_id & 0xFF,
        "message_age": _stp_seconds(stp.age),
        "max_age": _stp_seconds(stp.maxage),
        "hello_time": _stp_seconds(stp.hellotime),
        "forward_delay": _stp_seconds(stp.fwddelay),
    }


class STPDecoder(ProtocolDecoder):
    """STP configuration and TCN BPDUs via scapy — packet-level."""

    name = "stp"
    ports = set()

    def can_decode(self, stream) -> bool:
        return False

    def decode(self, stream):
        return iter(())

    def can_decode_packet(self, pkt: RawPacket) -> bool:
        return is_stp_packet(pkt)

    def decode_packet(self, pkt: RawPacket) -> list[ProtocolFrame]:
        try:
            stp = get_stp_layer(pkt)
            if stp is not None:
                data = _decode_stp_data(stp)
            else:
                raw = _stp_raw(pkt)
                if raw is None or raw[17:21] != _STP_TCN_HEADER:
                    return []
                data = {
                    "protocol_id": 0,
                    "version": 0,
                    "bpdu_type": 0x80,
                    "bpdu_type_name": "topology_change_notification",
                }
            return [ProtocolFrame(
                frame_type="stp",
                timestamp=pkt.timestamp,
                data=data,
                raw_ref=pkt.raw_bytes,
            )]
        except Exception:
            return []


def _find_igmp_layer(packet):
    layer = getattr(packet, "payload", None)
    while layer is not None and layer.__class__.__name__ != "NoPayload":
        if layer.__class__.__name__.startswith("IGMP"):
            return layer
        layer = getattr(layer, "payload", None)
    return None


def get_igmp_layer(ip):
    """Return the IGMP layer carried by an IPv4 packet, if any."""
    if ip is None or ip.__class__.__name__ != "IP":
        return None
    try:
        if int(getattr(ip, "proto", -1)) != 2:
            return None
        from scapy.all import IP as ScapyIP
        try:
            from scapy.layers import igmp as _igmp  # Scapy >= 2.8
        except ImportError:
            from scapy.contrib import igmp as _igmp
            from scapy.contrib import igmpv3 as _igmpv3
        layer = _find_igmp_layer(ip)
        if layer is not None:
            return layer
        layer = _find_igmp_layer(ScapyIP(bytes(ip)))
        if layer is not None:
            return layer
        # Scapy 2.7 binds IP proto 2 on ttl=1; real IGMP always uses ttl=1,
        # but tolerate captures that show a different TTL.
        copy = ip.copy()
        copy.ttl = 1
        return _find_igmp_layer(ScapyIP(bytes(copy)))
    except Exception:
        return None


def _ipv4_bytes(raw: bytes, offset: int) -> str:
    return str(IPv4Address(raw[offset:offset + 4]))


def _igmp_version(top, igmp_type: int, raw: bytes):
    if top.__class__.__name__ == "IGMPv3" or igmp_type in (0x22, 0x30, 0x31, 0x32):
        return 3
    if igmp_type == 0x12:
        return 1
    if igmp_type in (0x16, 0x17):
        return 2
    if igmp_type == 0x11:
        if len(raw) >= 12:
            return 3
        return 1 if int(getattr(top, "mrcode", 0)) == 0 else 2
    return None


def _decode_igmp_v3_query(raw: bytes, data: dict) -> None:
    if len(raw) < 12:
        return
    flags = raw[8]
    numsrc = int.from_bytes(raw[10:12], "big")
    available = max(0, min(numsrc, (len(raw) - 12) // 4))
    limit = min(available, _MAX_IGMP_SOURCES)
    data["group"] = _ipv4_bytes(raw, 4)
    data["max_response_code"] = raw[1]
    data["suppress"] = bool(flags & 0x08)
    data["querier_robustness"] = flags & 0x07
    data["querier_query_interval"] = raw[9]
    data["source_count"] = numsrc
    if limit:
        data["sources"] = [
            _ipv4_bytes(raw, 12 + 4 * index) for index in range(limit)
        ]
    if numsrc > _MAX_IGMP_SOURCES or available < numsrc:
        data["sources_truncated"] = True


def _decode_igmp_v3_records(raw: bytes):
    records = []
    groups = []
    if len(raw) < 8:
        return records, groups, False
    numgrp = int.from_bytes(raw[6:8], "big")
    offset = 8
    truncated = numgrp > _MAX_IGMP_RECORDS
    for _ in range(min(numgrp, _MAX_IGMP_RECORDS)):
        if offset + 8 > len(raw):
            truncated = True
            break
        record_type = raw[offset]
        aux_words = raw[offset + 1]
        numsrc = int.from_bytes(raw[offset + 2:offset + 4], "big")
        group = _ipv4_bytes(raw, offset + 4)
        src_offset = offset + 8
        available = max(0, min(numsrc, (len(raw) - src_offset) // 4))
        limit = min(available, _MAX_IGMP_SOURCES)
        entry = {
            "record_type": record_type,
            "record_type_name": _IGMP_RECORD_TYPES.get(
                record_type, f"type_{record_type}"
            ),
            "group": group,
            "source_count": numsrc,
        }
        if limit:
            entry["sources"] = [
                _ipv4_bytes(raw, src_offset + 4 * index) for index in range(limit)
            ]
        if numsrc > _MAX_IGMP_SOURCES or available < numsrc:
            entry["sources_truncated"] = True
        records.append(entry)
        groups.append(group)
        offset = src_offset + numsrc * 4 + aux_words * 4
    return records, groups, truncated


def _decode_igmp_data(top) -> dict:
    igmp_type = int(top.type)
    raw = bytes(top)
    data = {
        "type": igmp_type,
        "type_name": _IGMP_TYPE_NAMES.get(igmp_type, f"type_{igmp_type}"),
        "version": _igmp_version(top, igmp_type, raw),
    }
    if igmp_type == 0x11:
        data["group"] = str(getattr(top, "gaddr", "0.0.0.0"))
        data["max_response_code"] = int(getattr(top, "mrcode", 0))
        if data["version"] == 3:
            _decode_igmp_v3_query(raw, data)
    elif igmp_type in (0x12, 0x16, 0x17):
        group = str(getattr(top, "gaddr", "0.0.0.0"))
        if group != "0.0.0.0":
            data["group"] = group
    elif igmp_type == 0x22:
        records, groups, truncated = _decode_igmp_v3_records(raw)
        data["records"] = records
        data["groups"] = groups
        if truncated:
            data["records_truncated"] = True
    return data


class IGMPDecoder(ProtocolDecoder):
    """IGMP v1/v2/v3 via scapy — packet-level."""

    name = "igmp"
    ports = set()

    def can_decode(self, stream) -> bool:
        return False

    def decode(self, stream):
        return iter(())

    @staticmethod
    def _packet_layer(pkt: RawPacket):
        try:
            from core.network.reassemble import _ip_layer
            ip = _ip_layer(pkt.raw_bytes)
            return get_igmp_layer(ip)
        except Exception:
            return None

    def can_decode_packet(self, pkt: RawPacket) -> bool:
        return self._packet_layer(pkt) is not None

    def decode_packet(self, pkt: RawPacket) -> list[ProtocolFrame]:
        igmp = self._packet_layer(pkt)
        if igmp is None:
            return []
        try:
            return [ProtocolFrame(
                frame_type="igmp",
                timestamp=pkt.timestamp,
                data=_decode_igmp_data(igmp),
                raw_ref=pkt.raw_bytes,
            )]
        except Exception:
            return []


__all__ = [
    "DNSDecoder",
    "DHCPDecoder",
    "DHCPv6Decoder",
    "ARPDecoder",
    "ICMPDecoder",
    "ICMPv6Decoder",
    "STPDecoder",
    "IGMPDecoder",
    "get_icmpv6_layer",
    "get_stp_layer",
    "is_stp_packet",
    "get_igmp_layer",
]
