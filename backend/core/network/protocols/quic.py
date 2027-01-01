"""QUIC protocol decoder with Initial visibility (F-09).

QUIC Initial packets are protected with keys derived from the Destination
Connection ID in the clear (RFC 9001 section 5.2). That lets a passive observer
remove header protection, decrypt the Initial payload and read the TLS
ClientHello without any session secret: SNI, ALPN (HTTP/3), offered TLS
versions and the QUIC version become visible, while all application data stays
encrypted.

Supported offline decryption:
  * QUIC v1 (RFC 9000/9001, version 0x00000001)
  * QUIC v2 (RFC 9369, version 0x6b3343cf, different salt and HKDF labels)
  * classic drafts remain header-only (version/DCID/packet type)

Initial CRYPTO frames are reassembled across packets per connection, so a
ClientHello split over several Initial packets still yields its metadata.
"""
import hashlib
import hmac
import logging
import struct
from collections import OrderedDict
from datetime import datetime
from typing import Iterable, Iterator, Optional

from core.network.protocols.base import ProtocolDecoder, ProtocolFrame, UDPFlow, TCPStream, FiveTuple

logger = logging.getLogger(__name__)

QUIC_V1 = 0x00000001
QUIC_V2 = 0x6B3343CF
QUIC_V2_DRAFT = 0x00000002

_INITIAL_SALTS = {
    QUIC_V1: bytes.fromhex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a"),
    QUIC_V2: bytes.fromhex("0dede3def700a6db819381be6e269dcbf9bd2ed9"),
}

_KNOWN_VERSIONS = (
    QUIC_V1,
    QUIC_V2,
    QUIC_V2_DRAFT,
    0xFF00001D,
    0xFF000020,
    0xFF000021,
    0xFF000022,
)

_VERSION_NAMES = {
    QUIC_V1: "v1",
    QUIC_V2: "v2",
    QUIC_V2_DRAFT: "v2-draft",
    0xFF00001D: "draft-29",
    0xFF000020: "draft-32",
    0xFF000021: "draft-33",
    0xFF000022: "draft-34",
}

_V1_PACKET_TYPES = {0x00: "initial", 0x10: "0rtt", 0x20: "handshake", 0x30: "retry"}
_V2_PACKET_TYPES = {0x10: "initial", 0x20: "0rtt", 0x30: "handshake", 0x00: "retry"}

_MAX_CRYPTO_OFFSET = 1 << 20


def _quic_version_name(version: Optional[int]) -> Optional[str]:
    if version is None:
        return None
    return _VERSION_NAMES.get(version, f"0x{version:08x}")


# ── RFC 9001 / RFC 9369 key schedule ─────────────────────────────────────────


def _hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def _hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
    out = b""
    block = b""
    counter = 1
    while len(out) < length:
        block = hmac.new(prk, block + info + bytes([counter]), hashlib.sha256).digest()
        out += block
        counter += 1
    return out[:length]


def _hkdf_expand_label(secret: bytes, label: bytes, length: int, context: bytes = b"") -> bytes:
    full_label = b"tls13 " + label
    info = (
        struct.pack("!H", length)
        + bytes([len(full_label)])
        + full_label
        + bytes([len(context)])
        + context
    )
    return _hkdf_expand(secret, info, length)


_KEY_CACHE: dict = {}


def _initial_secret(dcid: bytes, version: int) -> Optional[bytes]:
    salt = _INITIAL_SALTS.get(version)
    if salt is None:
        return None
    return _hkdf_extract(salt, dcid)


def _initial_keys(dcid: bytes, version: int, client: bool) -> Optional[tuple[bytes, bytes, bytes]]:
    """Return (key, iv, hp) for a QUIC Initial packet direction."""
    cache_key = (dcid, version, client)
    cached = _KEY_CACHE.get(cache_key)
    if cached is not None:
        return cached
    secret = _initial_secret(dcid, version)
    if secret is None:
        return None
    prefix = b"quicv2" if version == QUIC_V2 else b"quic"
    traffic_secret = _hkdf_expand_label(
        secret, b"client in" if client else b"server in", 32
    )
    key = _hkdf_expand_label(traffic_secret, prefix + b" key", 16)
    iv = _hkdf_expand_label(traffic_secret, prefix + b" iv", 12)
    hp = _hkdf_expand_label(traffic_secret, prefix + b" hp", 16)
    if len(_KEY_CACHE) > 512:
        _KEY_CACHE.clear()
    _KEY_CACHE[cache_key] = (key, iv, hp)
    return key, iv, hp


# ── QUIC variable-length integers / frames / TLS ClientHello ────────────────


def _read_varint(data: bytes, pos: int) -> tuple[int, int]:
    if pos >= len(data):
        raise ValueError("truncated varint")
    prefix = data[pos] >> 6
    length = 1 << prefix
    if pos + length > len(data):
        raise ValueError("truncated varint")
    value = data[pos] & 0x3F
    for byte in data[pos + 1:pos + length]:
        value = (value << 8) | byte
    return value, pos + length


def _assemble_crypto(chunks) -> bytes:
    """Reassemble CRYPTO chunks (list or dict of offset -> bytes) from 0."""
    items = sorted(chunks.items()) if isinstance(chunks, dict) else sorted(chunks)
    out = bytearray()
    pos = 0
    for offset, data in items:
        if not data or offset > pos:
            if offset > pos:
                break
            continue
        end = offset + len(data)
        if end > pos:
            out.extend(data[pos - offset:])
            pos = end
    return bytes(out)


def _parse_client_hello(data: bytes) -> Optional[dict]:
    """Extract SNI, ALPN and offered TLS versions from a TLS ClientHello."""
    if len(data) < 4 or data[0] != 0x01:
        return None
    body_len = int.from_bytes(data[1:4], "big")
    if body_len > 65535 or len(data) < 4 + body_len:
        return None
    body = data[4:4 + body_len]
    try:
        if len(body) < 2 + 32 + 1:
            return None
        pos = 2 + 32  # legacy_version + random
        sid_len = body[pos]
        pos += 1 + sid_len
        if pos + 2 > len(body):
            return None
        cs_len = int.from_bytes(body[pos:pos + 2], "big")
        pos += 2 + cs_len
        if pos >= len(body):
            return {"sni": None, "alpn": [], "tls_versions": [], "http3": False}
        comp_len = body[pos]
        pos += 1 + comp_len
        if pos == len(body):
            return {"sni": None, "alpn": [], "tls_versions": [], "http3": False}
        if pos + 2 > len(body):
            return None
        ext_total = int.from_bytes(body[pos:pos + 2], "big")
        pos += 2
        ext_end = min(len(body), pos + ext_total)
    except (IndexError, ValueError):
        return None

    sni: Optional[str] = None
    alpn: list[str] = []
    tls_versions: list[str] = []
    while pos + 4 <= ext_end:
        ext_type, ext_len = struct.unpack("!HH", body[pos:pos + 4])
        pos += 4
        if pos + ext_len > ext_end:
            break
        ext = body[pos:pos + ext_len]
        pos += ext_len
        try:
            if ext_type == 0x0000 and ext_len >= 2:
                # server_name_list: list_len (2), entries [type(1) len(2) name]
                list_len = int.from_bytes(ext[0:2], "big")
                cursor = 2
                end = min(len(ext), 2 + list_len)
                while cursor + 3 <= end:
                    name_type = ext[cursor]
                    name_len = int.from_bytes(ext[cursor + 1:cursor + 3], "big")
                    cursor += 3
                    if cursor + name_len > end:
                        break
                    if name_type == 0 and sni is None:
                        host = ext[cursor:cursor + name_len].decode("ascii", errors="replace")
                        host = host.strip().strip(".")
                        if host and all(33 <= ord(ch) < 127 for ch in host):
                            sni = host[:255]
                    cursor += name_len
            elif ext_type == 0x0010 and ext_len >= 2:
                list_len = int.from_bytes(ext[0:2], "big")
                cursor = 2
                end = min(len(ext), 2 + list_len)
                while cursor < end and len(alpn) < 16:
                    name_len = ext[cursor]
                    cursor += 1
                    if cursor + name_len > end:
                        break
                    proto = ext[cursor:cursor + name_len].decode("ascii", errors="replace")
                    if proto and all(33 <= ord(ch) < 127 for ch in proto):
                        alpn.append(proto[:32])
                    cursor += name_len
            elif ext_type == 0x002B and ext_len >= 1:
                versions_len = ext[0]
                cursor = 1
                end = min(len(ext), 1 + versions_len)
                while cursor + 2 <= end and len(tls_versions) < 16:
                    ver = int.from_bytes(ext[cursor:cursor + 2], "big")
                    cursor += 2
                    # Skip GREASE values (RFC 8701).
                    if (ver & 0x0F0F) == 0x0A0A:
                        continue
                    text = f"0x{ver:04x}"
                    if text not in tls_versions:
                        tls_versions.append(text)
        except (IndexError, ValueError):
            continue

    http3 = any(proto.lower().startswith("h3") for proto in alpn)
    return {
        "sni": sni,
        "alpn": alpn,
        "tls_versions": tls_versions,
        "http3": http3,
    }


def _apply_hello(target: dict, hello: Optional[dict]) -> None:
    if not hello:
        return
    if hello.get("sni"):
        target["sni"] = hello["sni"]
    if hello.get("alpn"):
        target["alpn"] = list(hello["alpn"])
    if hello.get("tls_versions"):
        target["tls_versions"] = list(hello["tls_versions"])
    if hello.get("http3"):
        target["http3"] = True


class QUICDecoder(ProtocolDecoder):
    """QUIC decoder with header parsing and Initial metadata decryption."""

    name = "quic"
    ports = {443, 8443}

    def can_decode(self, stream: UDPFlow | TCPStream) -> bool:
        if not isinstance(stream, UDPFlow):
            return False
        if not stream.packets:
            return False
        first = stream.packets[0]
        if not first.payload or len(first.payload) < 5:
            return False
        first_byte = first.payload[0]
        is_long_header = (first_byte & 0x80) != 0
        version = int.from_bytes(first.payload[1:5], "big")
        return is_long_header and version in _KNOWN_VERSIONS

    def decode(self, stream: UDPFlow, start: int = 0, aggregate: bool = False) -> Iterator[ProtocolFrame]:
        """Yield QUIC frames for a flow.

        Per-packet mode (default, decode(flow)): one ProtocolFrame per QUIC
        datagram — noisy for real traffic, where the bulk of a connection is
        indistinguishable encrypted 'short' packets.

        Aggregated mode (aggregate=True): one summary frame per CONNECTION
        (keyed by DCID when available, else the five-tuple) with a packet
        count, per-type breakdown and the Initial metadata (SNI/ALPN/TLS
        versions/HTTP/3) discovered without decrypting application data.
        """
        if aggregate:
            for frame in self._decode_aggregated(stream):
                yield frame
            return
        for pkt in stream.packets:
            if not pkt.payload:
                continue
            parsed = self._parse_quic(pkt.payload)
            if parsed:
                yield ProtocolFrame(
                    frame_type="quic",
                    timestamp=pkt.timestamp,
                    data=parsed,
                    raw_ref=pkt.payload,
                    five_tuple=stream.five_tuple,
                )

    def _decode_aggregated(self, stream: UDPFlow) -> Iterator[ProtocolFrame]:
        """One summary frame per connection (DCID) within the flow."""
        groups: "OrderedDict[str, dict]" = OrderedDict()
        last_conn: Optional[str] = None
        ft = stream.five_tuple
        fallback_key = (
            f"{ft.src_ip}-{ft.dst_ip}-{ft.src_port}-{ft.dst_port}"
            if ft else "unknown"
        )
        flow_initial_dcid: Optional[bytes] = None

        for pkt in stream.packets:
            if not pkt.payload:
                continue
            key_dcids = [flow_initial_dcid] if flow_initial_dcid else None
            parsed = self._parse_quic(
                pkt.payload, include_internal=True, key_dcids=key_dcids
            )
            if not parsed:
                continue
            if (
                parsed.get("packet_type") == "initial"
                and parsed.get("dcid")
                and flow_initial_dcid is None
            ):
                try:
                    flow_initial_dcid = bytes.fromhex(parsed["dcid"])
                except ValueError:
                    flow_initial_dcid = None
            if parsed.get("dcid"):
                # Long header: carries the connection ID — switch attribution.
                key = parsed["dcid"]
                last_conn = key
            else:
                # Short header: no CID on the wire — belongs to the connection
                # of the most recent long-header packet in this flow.
                key = last_conn or fallback_key
            entry = groups.get(key)
            if entry is None:
                entry = {
                    "conn_id": key,
                    "five_tuple_fallback": fallback_key,
                    "first_seen": pkt.timestamp,
                    "packet_count": 0,
                    "packet_types": {},
                    "version": None,
                    "version_name": None,
                    "dcid": parsed.get("dcid"),
                    "sni": None,
                    "alpn": [],
                    "tls_versions": [],
                    "http3": False,
                    "initial_decrypted": False,
                    "_crypto": {},
                }
                groups[key] = entry
            entry["packet_count"] += 1
            ptype = (
                parsed.get("packet_type", "short")
                if parsed.get("header_form") == "long"
                else "short"
            )
            entry["packet_types"][ptype] = entry["packet_types"].get(ptype, 0) + 1
            if entry["version"] is None and parsed.get("header_form") == "long":
                entry["version"] = parsed.get("version")
                entry["version_name"] = parsed.get("version_name")
            if parsed.get("decrypted"):
                entry["initial_decrypted"] = True
                for offset, chunk in parsed.get("_crypto_chunks", []):
                    if isinstance(offset, int) and offset < _MAX_CRYPTO_OFFSET:
                        entry["_crypto"][offset] = chunk
                if parsed.get("sni"):
                    entry["sni"] = parsed["sni"]
                if parsed.get("alpn"):
                    entry["alpn"] = list(parsed["alpn"])
                if parsed.get("tls_versions"):
                    entry["tls_versions"] = list(parsed["tls_versions"])
                if parsed.get("http3"):
                    entry["http3"] = True
                if entry["_crypto"] and (not entry["sni"] or not entry["alpn"]):
                    hello = _parse_client_hello(_assemble_crypto(entry["_crypto"]))
                    _apply_hello(entry, hello)
                if entry["alpn"] and not entry["http3"]:
                    entry["http3"] = any(
                        proto.lower().startswith("h3") for proto in entry["alpn"]
                    )

        for entry in groups.values():
            alpn = list(entry["alpn"] or [])
            http3 = bool(entry["http3"] or any(
                proto.lower().startswith("h3") for proto in alpn
            ))
            note = (
                f"{entry['packet_count']} QUIC datagrams on this "
                "connection; payloads are encrypted"
            )
            if entry["sni"]:
                note = (
                    f"{entry['packet_count']} QUIC datagrams · SNI "
                    f"{entry['sni']} · payloads are encrypted"
                )
            data = {
                "aggregated": True,
                "conn_id": entry["conn_id"],
                "dcid": entry["dcid"],
                "version": entry["version"],
                "version_name": entry["version_name"],
                "packet_count": entry["packet_count"],
                "packet_types": entry["packet_types"],
                "sni": entry["sni"],
                "alpn": alpn,
                "tls_versions": list(entry["tls_versions"]),
                "http3": http3,
                "initial_decrypted": bool(entry["initial_decrypted"]),
                "note": note,
            }
            yield ProtocolFrame(
                frame_type="quic",
                timestamp=entry["first_seen"],
                data=data,
                raw_ref=b"",
                five_tuple=stream.five_tuple,
            )

    def _parse_quic(
        self,
        data: bytes,
        include_internal: bool = False,
        key_dcids: Optional[Iterable[bytes]] = None,
    ) -> Optional[dict]:
        if len(data) < 1:
            return None

        first_byte = data[0]
        is_long_header = (first_byte & 0x80) != 0

        if is_long_header:
            result = self._parse_long_header(
                data, include_internal=include_internal, key_dcids=key_dcids
            )
        else:
            result = self._parse_short_header(data)
        if result is not None and not include_internal:
            for private in [k for k in result if k.startswith("_")]:
                result.pop(private, None)
        return result

    def _parse_long_header(
        self,
        data: bytes,
        include_internal: bool = False,
        key_dcids: Optional[Iterable[bytes]] = None,
    ) -> Optional[dict]:
        if len(data) < 7:
            return None

        first_byte = data[0]
        version = int.from_bytes(data[1:5], "big")
        # RFC 9000 long header: DCID Len, DCID, SCID Len, SCID, ...
        dcil = data[5]
        offset = 6
        if offset + dcil >= len(data):
            return None
        dcid_bytes = data[offset:offset + dcil]
        dcid = dcid_bytes.hex()
        offset += dcil
        scil = data[offset]
        offset += 1
        if offset + scil > len(data):
            return None
        scid = data[offset:offset + scil].hex()
        offset += scil

        type_bits = first_byte & 0x30
        type_map = _V2_PACKET_TYPES if version == QUIC_V2 else _V1_PACKET_TYPES
        packet_type = type_map.get(type_bits, f"unknown({type_bits:02x})")

        result = {
            "header_form": "long",
            "packet_type": packet_type,
            "version": version,
            "version_name": _quic_version_name(version),
            "dcid": dcid,
            "scid": scid,
            "remaining_length": len(data) - offset,
        }

        if packet_type == "initial":
            pos = offset
            try:
                token_len, pos = _read_varint(data, pos)
                if token_len > len(data) - pos:
                    raise ValueError("truncated token")
                pos += token_len
                length, pos = _read_varint(data, pos)
            except ValueError:
                length = None
            if length is not None:
                result["token_length"] = token_len
                result["length"] = length
                result["packet_number_offset"] = pos
                if (
                    length > 0
                    and pos + length <= len(data)
                    and version in _INITIAL_SALTS
                ):
                    candidates: list[bytes] = []
                    if dcid_bytes:
                        candidates.append(dcid_bytes)
                    for extra in key_dcids or []:
                        if extra and extra not in candidates:
                            candidates.append(extra)
                    plaintext = None
                    for candidate in candidates:
                        for client_dir in (True, False):
                            plaintext = self._decrypt_initial(
                                data, pos, length, candidate, version, client_dir
                            )
                            if plaintext is not None:
                                break
                        if plaintext is not None:
                            break
                    if plaintext is not None:
                        result["decrypted"] = True
                        chunks = self._parse_frames(plaintext)
                        if include_internal:
                            result["_crypto_chunks"] = chunks
                        hello = (
                            _parse_client_hello(_assemble_crypto(chunks))
                            if chunks else None
                        )
                        result["sni"] = None
                        result["alpn"] = []
                        result["tls_versions"] = []
                        result["http3"] = False
                        _apply_hello(result, hello)

        if not include_internal:
            for private in [k for k in result if k.startswith("_")]:
                result.pop(private, None)
        return result

    def _decrypt_initial(
        self,
        data: bytes,
        pn_offset: int,
        length: int,
        dcid: bytes,
        version: int,
        client: bool,
    ) -> Optional[bytes]:
        """Remove header protection and decrypt one Initial payload."""
        keys = _initial_keys(dcid, version, client)
        if keys is None:
            return None
        key, iv, hp = keys
        end = pn_offset + length
        sample_offset = pn_offset + 4
        sample_end = sample_offset + 16
        if end > len(data) or sample_end > len(data):
            return None
        try:
            from cryptography.exceptions import InvalidTag
            from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM

            encryptor = Cipher(algorithms.AES(hp), modes.ECB()).encryptor()
            mask = encryptor.update(data[sample_offset:sample_end]) + encryptor.finalize()
            first = data[0] ^ (mask[0] & 0x0F)
            pn_len = (first & 0x03) + 1
            if pn_len > 4 or pn_offset + pn_len > end:
                return None
            pn_bytes = bytes(
                data[pn_offset + i] ^ mask[1 + i] for i in range(pn_len)
            )
            aad = bytes([first]) + data[1:pn_offset] + pn_bytes
            ciphertext = data[pn_offset + pn_len:end]
            if len(ciphertext) < 16:
                return None
            padded = b"\x00" * (len(iv) - pn_len) + pn_bytes
            nonce = bytes(a ^ b for a, b in zip(iv, padded))
            return AESGCM(key).decrypt(nonce, ciphertext, aad)
        except Exception:
            return None

    def _parse_frames(self, payload: bytes) -> list[tuple[int, bytes]]:
        """Parse decrypted QUIC frames and return CRYPTO chunks by offset."""
        chunks: list[tuple[int, bytes]] = []
        pos = 0
        size = len(payload)
        while pos < size:
            try:
                frame_type, pos = _read_varint(payload, pos)
            except ValueError:
                break
            try:
                if frame_type in (0x00, 0x01):  # PADDING / PING
                    continue
                if frame_type in (0x02, 0x03):  # ACK / ACK_ECN
                    _, pos = _read_varint(payload, pos)
                    _, pos = _read_varint(payload, pos)
                    range_count, pos = _read_varint(payload, pos)
                    if range_count > 1024:
                        break
                    _, pos = _read_varint(payload, pos)
                    for _ in range(range_count):
                        _, pos = _read_varint(payload, pos)
                        _, pos = _read_varint(payload, pos)
                elif frame_type in (0x04, 0x05):  # RESET_STREAM / STOP_SENDING
                    _, pos = _read_varint(payload, pos)
                    _, pos = _read_varint(payload, pos)
                    if frame_type == 0x04:
                        _, pos = _read_varint(payload, pos)
                elif frame_type == 0x06:  # CRYPTO
                    offset, pos = _read_varint(payload, pos)
                    length, pos = _read_varint(payload, pos)
                    if length > size - pos:
                        break
                    chunks.append((offset, payload[pos:pos + length]))
                    pos += length
                elif frame_type == 0x07:  # NEW_TOKEN
                    length, pos = _read_varint(payload, pos)
                    if length > size - pos:
                        break
                    pos += length
                elif 0x08 <= frame_type <= 0x0F:  # STREAM
                    _, pos = _read_varint(payload, pos)
                    if frame_type & 0x04:
                        _, pos = _read_varint(payload, pos)
                    if frame_type & 0x02:
                        length, pos = _read_varint(payload, pos)
                        if length > size - pos:
                            break
                        pos += length
                    else:
                        break
                elif frame_type in (
                    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x19
                ):
                    _, pos = _read_varint(payload, pos)
                elif frame_type == 0x18:  # NEW_CONNECTION_ID
                    _, pos = _read_varint(payload, pos)
                    _, pos = _read_varint(payload, pos)
                    if pos >= size:
                        break
                    cid_len = payload[pos]
                    pos += 1
                    if pos + cid_len + 16 > size:
                        break
                    pos += cid_len + 16
                elif frame_type in (0x1A, 0x1B):  # PATH_CHALLENGE / RESPONSE
                    if pos + 8 > size:
                        break
                    pos += 8
                elif frame_type in (0x1C, 0x1D):  # CONNECTION_CLOSE
                    _, pos = _read_varint(payload, pos)
                    if frame_type == 0x1C:
                        _, pos = _read_varint(payload, pos)
                    reason_len, pos = _read_varint(payload, pos)
                    if reason_len > size - pos:
                        break
                    pos += reason_len
                elif frame_type == 0x1E:  # HANDSHAKE_DONE
                    continue
                else:
                    break
            except ValueError:
                break
        return chunks

    def _parse_short_header(self, data: bytes) -> Optional[dict]:
        if len(data) < 1:
            return None

        first_byte = data[0]
        spin_bit = (first_byte & 0x40) != 0
        key_phase = (first_byte & 0x04) != 0
        pn_length = (first_byte & 0x03) + 1

        return {
            "header_form": "short",
            "spin_bit": spin_bit,
            "key_phase": key_phase,
            "packet_number_length": pn_length,
        }
