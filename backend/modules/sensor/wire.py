"""Wire helpers for Nyx Sensor packets.

The sensor forwards raw link-layer frames (or bare IP datagrams) in the same
format the passive network layer already understands. This module extracts just
the endpoints needed to enforce the engagement scope before a frame reaches
the decoders.
"""
from __future__ import annotations

import ipaddress
import struct
from typing import Optional

DLT_EN10MB = 1
DLT_RAW = 101
SUPPORTED_LINKTYPES = (DLT_EN10MB, DLT_RAW)

_VLAN_ETHERTYPES = (0x8100, 0x88A8, 0x9100)


def _ipv4_endpoints(data: bytes, offset: int) -> Optional[tuple[str, str, int, int]]:
    if len(data) < offset + 20:
        return None
    version_ihl = data[offset]
    if (version_ihl >> 4) != 4:
        return None
    ihl = (version_ihl & 0x0F) * 4
    if ihl < 20 or len(data) < offset + ihl:
        return None
    total_len = int.from_bytes(data[offset + 2:offset + 4], "big")
    if total_len and len(data) < offset + total_len:
        # Truncated capture: still parse the header we have, like Wireshark.
        pass
    proto = data[offset + 9]
    src = str(ipaddress.IPv4Address(data[offset + 12:offset + 16]))
    dst = str(ipaddress.IPv4Address(data[offset + 16:offset + 20]))
    sport = dport = 0
    frag = int.from_bytes(data[offset + 6:offset + 8], "big")
    if proto in (6, 17) and (frag & 0x1FFF) == 0:
        transport = offset + ihl
        if len(data) >= transport + 4:
            sport, dport = struct.unpack("!HH", data[transport:transport + 4])
    return src, dst, sport, dport


def _ipv6_endpoints(data: bytes, offset: int) -> Optional[tuple[str, str, int, int]]:
    if len(data) < offset + 40:
        return None
    if (data[offset] >> 4) != 6:
        return None
    next_header = data[offset + 6]
    src = str(ipaddress.IPv6Address(data[offset + 8:offset + 24]))
    dst = str(ipaddress.IPv6Address(data[offset + 24:offset + 40]))
    cursor = offset + 40
    # Walk common extension headers (Hop-by-Hop, Routing, Destination Options,
    # Fragment) so TCP/UDP ports behind them are still visible.
    for _ in range(8):
        if next_header in (0, 43, 60):
            if len(data) < cursor + 8:
                return src, dst, 0, 0
            hdr_len = (data[cursor + 1] + 1) * 8
            next_header = data[cursor]
            cursor += hdr_len
        elif next_header == 44:
            if len(data) < cursor + 8:
                return src, dst, 0, 0
            frag = int.from_bytes(data[cursor + 2:cursor + 4], "big")
            next_header = data[cursor]
            cursor += 8
            if frag & 0xFFF8:
                return src, dst, 0, 0
        else:
            break
    sport = dport = 0
    if next_header in (6, 17) and len(data) >= cursor + 4:
        sport, dport = struct.unpack("!HH", data[cursor:cursor + 4])
    return src, dst, sport, dport


def extract_endpoints(
    raw: bytes, linktype: int = DLT_EN10MB
) -> Optional[tuple[str, str, int, int]]:
    """Return ``(src_ip, dst_ip, src_port, dst_port)`` or None.

    Supports Ethernet (with up to two VLAN tags) and raw IPv4/IPv6. Transport
    ports are 0 for non-TCP/UDP traffic; the IP addresses are still returned so
    scope filtering works for ICMP and other protocols.
    """
    if not raw:
        return None
    if linktype == DLT_RAW:
        version = raw[0] >> 4
        if version == 4:
            return _ipv4_endpoints(raw, 0)
        if version == 6:
            return _ipv6_endpoints(raw, 0)
        return None
    if linktype != DLT_EN10MB:
        return None
    if len(raw) < 14:
        return None
    ethertype = int.from_bytes(raw[12:14], "big")
    offset = 14
    for _ in range(2):
        if ethertype in _VLAN_ETHERTYPES:
            if len(raw) < offset + 4:
                return None
            ethertype = int.from_bytes(raw[offset + 2:offset + 4], "big")
            offset += 4
        else:
            break
    if ethertype == 0x0800:
        return _ipv4_endpoints(raw, offset)
    if ethertype == 0x86DD:
        return _ipv6_endpoints(raw, offset)
    return None


def endpoints_in_scope(
    endpoints: tuple[str, str, int, int],
    scope_cidrs: list[str],
    ports: list[int],
) -> bool:
    """True when either endpoint IP is in scope (and ports match if set)."""
    src, dst, sport, dport = endpoints
    try:
        src_addr = ipaddress.ip_address(src)
        dst_addr = ipaddress.ip_address(dst)
    except ValueError:
        return False
    in_network = False
    for cidr in scope_cidrs:
        try:
            network = ipaddress.ip_network(cidr, strict=False)
        except ValueError:
            continue
        if src_addr in network or dst_addr in network:
            in_network = True
            break
    if not in_network:
        return False
    if ports:
        allowed = {int(p) for p in ports}
        if sport not in allowed and dport not in allowed:
            return False
    return True
