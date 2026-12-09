"""PCAP/PCAPNG writer and reader - pure Python."""
import logging
import struct
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Iterator, Optional

from core.network.capture import RawPacket

logger = logging.getLogger(__name__)

DLT_EN10MB = 1
DLT_RAW = 101
PCAP_MAGIC = 0xa1b2c3d4
PCAP_MAGIC_NS = 0xa1b23c4d
PCAP_SWAPPED_MAGIC = 0xd4c3b2a1
PCAP_SWAPPED_MAGIC_NS = 0x4d3cb2a1
PCAPNG_MAGIC = 0x0A0D0D0A
PCAPNG_BYTE_ORDER_MAGIC = 0x1A2B3C4D
PCAPNG_SHB_BYTES = b"\x0a\x0d\x0d\x0a"

# Hard cap for a single captured packet (libpcap's MAXIMUM_SNAPLEN). A hostile
# capture can claim any ``incl_len``; allocating it verbatim is a one-request
# OOM, so both readers reject anything larger.
MAX_CAPTURED_LEN = 262144
# Largest pcapng block we are willing to read into memory. Real blocks are
# bounded by the packet cap; a hostile total-length must not request gigabytes.
MAX_BLOCK_LEN = 16 * 1024 * 1024
# Link types the offline import pipeline can dissect: Ethernet and bare IP.
# Anything else (Linux cooked, 802.11 radiotap, ...) is rejected up front.
SUPPORTED_LINKTYPES = frozenset({DLT_EN10MB, DLT_RAW})


class PCAPFormatError(ValueError):
    """Raised when a capture file is truncated, corrupt or unsupported."""


def _packet_timestamp(seconds: float) -> datetime:
    """Convert epoch seconds, turning hostile out-of-range values into a
    format error instead of a 500 from ``datetime.fromtimestamp``."""
    try:
        return datetime.fromtimestamp(seconds)
    except (OverflowError, OSError, ValueError) as e:
        raise PCAPFormatError("packet timestamp out of range") from e


@dataclass
class PCAPGlobalHeader:
    magic_number: int = PCAP_MAGIC
    version_major: int = 2
    version_minor: int = 4
    thiszone: int = 0
    sigfigs: int = 0
    snaplen: int = 65535
    network: int = DLT_EN10MB

    def pack(self) -> bytes:
        return struct.pack(
            "<IHHIIII",
            self.magic_number,
            self.version_major,
            self.version_minor,
            self.thiszone,
            self.sigfigs,
            self.snaplen,
            self.network
        )


class PCAPWriter:
    """PCAP file writer."""

    def __init__(self, path: str, linktype: int = DLT_EN10MB, snaplen: int = 65535):
        self.path = Path(path)
        self.linktype = linktype
        self.snaplen = snaplen
        self._fh = None
        self._packet_count = 0

    def open(self) -> None:
        self._fh = open(self.path, "wb")
        header = PCAPGlobalHeader(network=self.linktype, snaplen=self.snaplen)
        self._fh.write(header.pack())
        self._packet_count = 0

    def write_packet(self, pkt: RawPacket) -> None:
        if not self._fh:
            self.open()

        ts_sec = int(pkt.timestamp.timestamp())
        ts_usec = int((pkt.timestamp.timestamp() - ts_sec) * 1_000_000)
        pkt_len = min(len(pkt.raw_bytes), self.snaplen)

        pkt_header = struct.pack("<IIII", ts_sec, ts_usec, pkt_len, pkt_len)
        self._fh.write(pkt_header)
        self._fh.write(pkt.raw_bytes[:pkt_len])
        self._packet_count += 1

    def close(self) -> None:
        if self._fh:
            self._fh.close()
            self._fh = None
            logger.info("PCAP written: %s (%d packets)", self.path, self._packet_count)

    def __enter__(self):
        self.open()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self.close()

    def __del__(self):
        # Safety net: write_packet() auto-opens the file, so a caller that
        # forgets close() (or dies mid-flight) must not leak the descriptor.
        try:
            self.close()
        except Exception:
            pass


class PCAPReader:
    """Classic PCAP reader (microsecond or nanosecond, either byte order).

    Hardened for untrusted input: every captured length is bounded by
    ``MAX_CAPTURED_LEN``, truncated headers/data raise ``PCAPFormatError``
    instead of being silently ignored, and only supported link types are
    accepted.
    """

    def __init__(self, path: str,
                 allowed_linktypes: Optional[set[int]] = None):
        self.path = Path(path)
        self.allowed_linktypes = frozenset(
            allowed_linktypes if allowed_linktypes is not None
            else SUPPORTED_LINKTYPES
        )
        self._fh = None
        self._global_header = None
        self._endian = "<"
        self._nanosecond = False
        self.linktype = DLT_EN10MB
        self.snaplen = 65535

    def open(self) -> None:
        self._fh = open(self.path, "rb")
        header_data = self._fh.read(24)
        if len(header_data) < 24:
            raise PCAPFormatError("truncated PCAP header")

        magic = struct.unpack("<I", header_data[:4])[0]
        if magic == PCAP_MAGIC:
            self._endian, self._nanosecond = "<", False
        elif magic == PCAP_MAGIC_NS:
            self._endian, self._nanosecond = "<", True
        elif magic == PCAP_SWAPPED_MAGIC:
            self._endian, self._nanosecond = ">", False
        elif magic == PCAP_SWAPPED_MAGIC_NS:
            self._endian, self._nanosecond = ">", True
        else:
            raise PCAPFormatError(f"not a PCAP file (magic {magic:#x})")

        self._global_header = struct.unpack(self._endian + "IHHIIII", header_data)
        self.linktype = self._global_header[6]
        self.snaplen = self._global_header[5]
        if self.linktype not in self.allowed_linktypes:
            raise PCAPFormatError(
                f"unsupported PCAP linktype {self.linktype}"
            )

    def packets(self) -> Iterator[RawPacket]:
        if not self._fh:
            self.open()

        endian = self._endian
        divisor = 1_000_000_000 if self._nanosecond else 1_000_000
        while True:
            pkt_header = self._fh.read(16)
            if not pkt_header:
                break
            if len(pkt_header) < 16:
                raise PCAPFormatError("truncated PCAP packet header")

            ts_sec, ts_frac, incl_len, orig_len = struct.unpack(
                endian + "IIII", pkt_header
            )
            if incl_len > MAX_CAPTURED_LEN:
                raise PCAPFormatError(
                    f"packet capture length {incl_len} exceeds "
                    f"{MAX_CAPTURED_LEN} bytes"
                )
            pkt_data = self._fh.read(incl_len)
            if len(pkt_data) < incl_len:
                raise PCAPFormatError("truncated PCAP packet data")

            timestamp = _packet_timestamp(ts_sec + ts_frac / divisor)
            yield RawPacket(
                timestamp=timestamp,
                raw_bytes=pkt_data,
                interface="",
                metadata={"orig_len": orig_len, "linktype": self.linktype}
            )

    def close(self) -> None:
        if self._fh:
            self._fh.close()
            self._fh = None

    def __enter__(self):
        self.open()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self.close()

    def __del__(self):
        try:
            self.close()
        except Exception:
            pass


class PCAPNGReader:
    """Streaming PCAPNG reader.

    Supports what real captures use: Section Header, Interface Description,
    Enhanced Packet and Simple Packet blocks, in either byte order, with the
    interface timestamp resolution (``if_tsresol``). Unknown block types are
    skipped as the format requires. Hardened like :class:`PCAPReader`.
    """

    def __init__(self, path: str,
                 allowed_linktypes: Optional[set[int]] = None):
        self.path = Path(path)
        self.allowed_linktypes = frozenset(
            allowed_linktypes if allowed_linktypes is not None
            else SUPPORTED_LINKTYPES
        )
        self._fh = None
        self._endian = "<"
        self._section_len_bytes = b""
        self._interfaces: dict[int, dict] = {}

    def open(self) -> None:
        if self._fh is None:
            self._fh = open(self.path, "rb")

    def _read_exact(self, size: int, what: str) -> bytes:
        data = self._fh.read(size)
        if len(data) < size:
            raise PCAPFormatError(f"truncated pcapng {what}")
        return data

    def _read_section_header(self) -> None:
        """Read one Section Header Block (its first 8 bytes were consumed)."""
        bom = self._read_exact(4, "byte-order magic")
        if bom == struct.pack("<I", PCAPNG_BYTE_ORDER_MAGIC):
            endian = "<"
        elif bom == struct.pack(">I", PCAPNG_BYTE_ORDER_MAGIC):
            endian = ">"
        else:
            raise PCAPFormatError("invalid pcapng byte-order magic")

        # The total length bytes were read before the byte order was known;
        # parse them now with the section's endianness.
        total_len = struct.unpack(endian + "I", self._section_len_bytes)[0]
        if total_len < 28 or total_len % 4 or total_len > MAX_BLOCK_LEN:
            raise PCAPFormatError("invalid pcapng section length")
        remaining = self._read_exact(total_len - 12, "section header")
        if struct.unpack(endian + "I", remaining[-4:])[0] != total_len:
            raise PCAPFormatError("pcapng section length mismatch")

        self._endian = endian
        # A new section starts with a fresh interface table.
        self._interfaces = {}

    def _parse_idb(self, body: bytes) -> None:
        if len(body) < 12:
            raise PCAPFormatError("truncated pcapng interface block")
        linktype = struct.unpack(self._endian + "H", body[0:2])[0]
        snaplen = struct.unpack(self._endian + "I", body[4:8])[0] or MAX_CAPTURED_LEN
        if linktype not in self.allowed_linktypes:
            raise PCAPFormatError(f"unsupported pcapng linktype {linktype}")

        tsresol = 1_000_000  # spec default: microseconds
        pos, end = 8, len(body) - 4  # options end before the trailing length
        while pos + 4 <= end:
            code, length = struct.unpack(self._endian + "HH", body[pos:pos + 4])
            pos += 4
            if code == 0:  # opt_endofopt
                break
            padded = (length + 3) & ~3
            if pos + padded > end:
                raise PCAPFormatError("truncated pcapng interface options")
            value = body[pos:pos + length]
            pos += padded
            if code == 9 and length >= 1:  # if_tsresol
                raw = value[0]
                tsresol = float(2 ** (raw & 0x7F)) if raw & 0x80 else float(10 ** raw)

        self._interfaces[len(self._interfaces)] = {
            "linktype": linktype,
            "snaplen": snaplen,
            "tsresol": tsresol,
        }

    def _parse_epb(self, body: bytes) -> RawPacket:
        if len(body) < 24:
            raise PCAPFormatError("truncated pcapng enhanced packet block")
        iface_id, ts_high, ts_low, cap_len, orig_len = struct.unpack(
            self._endian + "IIIII", body[:20]
        )
        iface = self._interfaces.get(iface_id)
        if iface is None:
            raise PCAPFormatError(f"unknown pcapng interface {iface_id}")
        if cap_len > MAX_CAPTURED_LEN:
            raise PCAPFormatError(
                f"packet capture length {cap_len} exceeds "
                f"{MAX_CAPTURED_LEN} bytes"
            )
        # 20 fixed bytes + data + 4 trailing length.
        if cap_len > len(body) - 24:
            raise PCAPFormatError("truncated pcapng packet data")

        cap_len = min(cap_len, iface["snaplen"])
        units = (ts_high << 32) | ts_low
        timestamp = _packet_timestamp(units / iface["tsresol"])
        return RawPacket(
            timestamp=timestamp,
            raw_bytes=body[20:20 + cap_len],
            interface="",
            metadata={
                "orig_len": orig_len,
                "linktype": iface["linktype"],
                "interface_id": iface_id,
            },
        )

    def _parse_spb(self, body: bytes) -> RawPacket:
        if len(body) < 8:
            raise PCAPFormatError("truncated pcapng simple packet block")
        iface = self._interfaces.get(0)
        if iface is None:
            raise PCAPFormatError("pcapng packet without an interface")
        orig_len = struct.unpack(self._endian + "I", body[:4])[0]
        available = len(body) - 8  # packet data before the trailing length
        cap_len = min(orig_len, iface["snaplen"], available, MAX_CAPTURED_LEN)
        return RawPacket(
            # SPB carries no timestamp; import keeps the packet but marks it.
            timestamp=datetime.now(),
            raw_bytes=body[4:4 + cap_len],
            interface="",
            metadata={
                "orig_len": orig_len,
                "linktype": iface["linktype"],
                "interface_id": 0,
                "timestamp_missing": True,
            },
        )

    def packets(self) -> Iterator[RawPacket]:
        self.open()
        seen_section = False
        while True:
            header = self._fh.read(8)
            if not header:
                break
            if len(header) < 8:
                raise PCAPFormatError("truncated pcapng block header")

            if header[:4] == PCAPNG_SHB_BYTES:
                # Total length is endian-dependent; the byte-order magic that
                # follows decides it, so re-parse after reading the section.
                self._section_len_bytes = header[4:8]
                self._read_section_header()
                seen_section = True
                continue

            if not seen_section:
                raise PCAPFormatError(
                    "pcapng file does not start with a section header"
                )

            block_type = struct.unpack(self._endian + "I", header[:4])[0]
            total_len = struct.unpack(self._endian + "I", header[4:8])[0]
            if total_len < 12 or total_len % 4 or total_len > MAX_BLOCK_LEN:
                raise PCAPFormatError("invalid pcapng block length")
            body = self._read_exact(total_len - 8, "block")
            if struct.unpack(self._endian + "I", body[-4:])[0] != total_len:
                raise PCAPFormatError("pcapng block length mismatch")

            if block_type == 1:       # Interface Description Block
                self._parse_idb(body)
            elif block_type == 6:     # Enhanced Packet Block
                yield self._parse_epb(body)
            elif block_type == 3:     # Simple Packet Block
                yield self._parse_spb(body)
            # Other blocks (name resolution, statistics, custom) are skipped.

    def close(self) -> None:
        if self._fh:
            self._fh.close()
            self._fh = None

    def __enter__(self):
        self.open()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self.close()

    def __del__(self):
        try:
            self.close()
        except Exception:
            pass


def open_capture_reader(path: str,
                        allowed_linktypes: Optional[set[int]] = None):
    """Return the right reader for a classic PCAP or a PCAPNG file."""
    with open(path, "rb") as fh:
        head = fh.read(4)
    if head == PCAPNG_SHB_BYTES:
        return PCAPNGReader(path, allowed_linktypes)
    return PCAPReader(path, allowed_linktypes)


class PCAPNGWriter:
    """PCAPNG file writer (big-endian, standard byte order)."""

    def __init__(self, path: str, linktype: int = DLT_EN10MB, snaplen: int = 65535):
        self.path = Path(path)
        self.linktype = linktype
        self.snaplen = snaplen
        self._fh = None
        self._packet_count = 0

    def open(self) -> None:
        self._fh = open(self.path, "wb")
        # Section Header Block (28 bytes, big-endian):
        #   type | total_len | byte-order magic | major | minor | section_length | total_len
        shb = struct.pack(">IIIHHqI", PCAPNG_MAGIC, 28, PCAPNG_BYTE_ORDER_MAGIC, 1, 0, -1, 28)
        self._fh.write(shb)
        # Interface Description Block (20 bytes):
        #   type | total_len | linktype | reserved | snaplen | total_len
        idb = struct.pack(">IIHHII", 1, 20, self.linktype, 0, self.snaplen, 20)
        self._fh.write(idb)
        self._packet_count = 0

    def write_packet(self, pkt: RawPacket) -> None:
        if not self._fh:
            self.open()

        # PCAPNG timestamp: 64-bit count of the interface's timestamp
        # resolution units since the epoch. The IDB declares no if_tsresol
        # option, so the default resolution is 10^-6 s (microseconds) and
        # the full value is microseconds-since-epoch — NOT sec<<32 | 2^-32
        # fraction (which Wireshark would read as seconds + millions of
        # seconds of fraction). Integer math avoids float drift on the
        # seconds*1e6 product.
        ts_sec = int(pkt.timestamp.timestamp())
        ts_usec = int(round((pkt.timestamp.timestamp() - ts_sec) * 1_000_000))
        micros = ts_sec * 1_000_000 + ts_usec
        ts_high = (micros >> 32) & 0xFFFFFFFF
        ts_low = micros & 0xFFFFFFFF
        pkt_len = len(pkt.raw_bytes)

        padding = (4 - (pkt_len % 4)) % 4
        # Fixed fields (28) + data + padding + trailing length field (4).
        total_len = 32 + pkt_len + padding

        epb = struct.pack(
            ">IIIIIII",
            6,            # Enhanced Packet Block
            total_len,
            0,            # interface_id
            ts_high,
            ts_low,
            pkt_len,      # captured length
            pkt_len       # original length
        )
        self._fh.write(epb)
        self._fh.write(pkt.raw_bytes)
        self._fh.write(b"\x00" * padding)
        self._fh.write(struct.pack(">I", total_len))
        self._packet_count += 1

    def close(self) -> None:
        if self._fh:
            self._fh.close()
            self._fh = None
            logger.info("PCAPNG written: %s (%d packets)", self.path, self._packet_count)

    def __enter__(self):
        self.open()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self.close()

    def __del__(self):
        try:
            self.close()
        except Exception:
            pass
