"""Protocol decoders package - pluggable protocol decoders."""

from core.network.protocols.base import ProtocolDecoder, ProtocolFrame, FiveTuple
from core.network.protocols.scapy_adapters import (
    DNSDecoder,
    DHCPDecoder,
    DHCPv6Decoder,
    ARPDecoder,
    ICMPDecoder,
    ICMPv6Decoder,
    STPDecoder,
    IGMPDecoder,
)
from core.network.protocols.quic import QUICDecoder
from core.network.protocols.smb import SMBDecoder

_DECODERS: list[type[ProtocolDecoder]] = [
    DNSDecoder,
    DHCPDecoder,
    DHCPv6Decoder,
    ARPDecoder,
    ICMPDecoder,
    ICMPv6Decoder,
    STPDecoder,
    IGMPDecoder,
    QUICDecoder,
    SMBDecoder,
]


def load_all_decoders() -> list[ProtocolDecoder]:
    """Instantiate all registered protocol decoders."""
    return [d() for d in _DECODERS]


def register_decoder(decoder_cls: type[ProtocolDecoder]) -> None:
    """Register a custom protocol decoder."""
    if decoder_cls not in _DECODERS:
        _DECODERS.append(decoder_cls)


__all__ = [
    "ProtocolDecoder",
    "ProtocolFrame",
    "FiveTuple",
    "DNSDecoder",
    "DHCPDecoder",
    "DHCPv6Decoder",
    "ARPDecoder",
    "ICMPDecoder",
    "ICMPv6Decoder",
    "STPDecoder",
    "IGMPDecoder",
    "QUICDecoder",
    "SMBDecoder",
    "load_all_decoders",
    "register_decoder",
]
