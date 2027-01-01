"""SMB1/SMB2 metadata decoder with per-connection aggregation."""
from datetime import datetime
from typing import Iterator, Optional

from core.network.protocols.base import (
    FiveTuple,
    ProtocolDecoder,
    ProtocolFrame,
    TCPStream,
)

SMB_PORTS = {139, 445}
_SMB1_MAGIC = b"\xffSMB"
_SMB2_MAGIC = b"\xfeSMB"
_NBT_HEADER_LEN = 4
_MAX_SMB_MESSAGE = 16 * 1024 * 1024

_SMB2_DIALECTS = {
    0x0202: "SMB 2.0.2",
    0x0210: "SMB 2.1",
    0x02FF: "SMB 2.???",
    0x0300: "SMB 3.0",
    0x0302: "SMB 3.0.2",
    0x0311: "SMB 3.1.1",
}


def _decode_text(value) -> str:
    if value is None:
        return ""
    if isinstance(value, str):
        return value.replace("\x00", "").strip()
    if isinstance(value, (bytes, bytearray)):
        raw = bytes(value)
        if raw.endswith(b"\x00") and len(raw) % 2 == 1:
            raw = raw[:-1]
        try:
            if b"\x00" in raw and len(raw) % 2 == 0:
                text = raw.decode("utf-16le", errors="replace")
            else:
                text = raw.rstrip(b"\x00").decode("utf-8", errors="replace")
        except Exception:
            return ""
        return text.strip("\x00").strip()
    return str(value).strip()


def _normalize_share(path) -> Optional[str]:
    text = _decode_text(path).replace("/", "\\").strip()
    if not text:
        return None
    parts = [part for part in text.split("\\") if part]
    if not parts:
        return None
    if text.startswith("\\\\") and len(parts) >= 2:
        return parts[1]
    return parts[-1]


def _connection_id(ft: Optional[FiveTuple]) -> str:
    if ft is None:
        return "unknown"
    src = (ft.src_ip, ft.src_port)
    dst = (ft.dst_ip, ft.dst_port)
    if ft.src_port in SMB_PORTS and ft.dst_port not in SMB_PORTS:
        client, server = dst, src
    elif ft.dst_port in SMB_PORTS and ft.src_port not in SMB_PORTS:
        client, server = src, dst
    else:
        client, server = sorted([src, dst])
    return f"{client[0]}:{client[1]}-{server[0]}:{server[1]}"


def _smb2_dialect(value: int) -> tuple[str, str]:
    name = _SMB2_DIALECTS.get(value, f"SMB 0x{value:04x}")
    version = "SMB3" if value >= 0x0300 else "SMB2"
    return name, version


def _command_name(mapping, value: int) -> str:
    raw = mapping.get(value) if mapping else None
    if raw:
        lowered = str(raw).lower()
        for prefix in ("smb_com_", "smb2_"):
            if lowered.startswith(prefix):
                return lowered[len(prefix):]
        return lowered
    return f"0x{value:04x}"


def _status_name(status: int) -> str:
    try:
        from scapy.layers.smb2 import STATUS_ERREF
        name = STATUS_ERREF.get(status)
        if name:
            return str(name)
    except Exception:
        pass
    return f"0x{status:08x}"


def _payload_value(pkt, name: str):
    if pkt is None:
        return None
    try:
        value = getattr(pkt, name)
        if value not in (None, b"", ""):
            return value
    except Exception:
        pass
    try:
        for field_name, value in getattr(pkt, "Buffer", []) or []:
            if field_name == name and value not in (None, b"", ""):
                return value
    except Exception:
        pass
    return None


def _ntlm_layers(blob):
    if blob is None:
        return
    candidates = []
    if not isinstance(blob, (bytes, bytearray)):
        candidates.append(blob)
    try:
        raw = bytes(blob)
    except Exception:
        raw = b""
    if raw:
        offsets = [0]
        marker = raw.find(b"NTLMSSP\x00")
        if marker > 0:
            offsets.append(marker)
        for offset in offsets:
            try:
                from scapy.layers.ntlm import NTLM_Header
                candidates.append(NTLM_Header(raw[offset:]))
            except Exception:
                continue
    for packet in candidates:
        yield packet
        try:
            yield from packet.iterpayloads()
        except Exception:
            continue


def _extract_security_identity(blob) -> tuple[Optional[str], Optional[str]]:
    for layer in _ntlm_layers(blob):
        try:
            username = getattr(layer, "UserName", None)
            domain = getattr(layer, "DomainName", None)
        except Exception:
            continue
        if username not in (None, b"", ""):
            return _decode_text(username) or None, _decode_text(domain) or None
    return None, None


def _parse_smb2(payload: bytes) -> Optional[dict]:
    try:
        from scapy.layers.smb2 import SMB2_COM, SMB2_Header
        if len(payload) < 64 or payload[:4] != _SMB2_MAGIC:
            return None
        header = SMB2_Header(payload)
        if int(getattr(header, "StructureSize", 64)) != 64:
            return None
        command_id = int(header.Command)
        status = int(header.Status)
        result = {
            "protocol": "smb2",
            "command": _command_name(SMB2_COM, command_id),
            "status": _status_name(status),
            "dialect": None,
            "version": None,
            "username": None,
            "domain": None,
            "share": None,
        }
        layer = getattr(header, "payload", None)
        layer_name = layer.__class__.__name__ if layer is not None else ""
        if layer_name == "SMB2_Negotiate_Protocol_Request":
            dialects = [
                int(value) for value in (getattr(layer, "Dialects", []) or [])
                if isinstance(value, int)
            ]
            if dialects:
                result["dialect"], result["version"] = _smb2_dialect(max(dialects))
        elif layer_name == "SMB2_Negotiate_Protocol_Response":
            revision = int(getattr(layer, "DialectRevision", 0) or 0)
            if revision:
                result["dialect"], result["version"] = _smb2_dialect(revision)
        elif layer_name == "SMB2_Tree_Connect_Request":
            share = _normalize_share(_payload_value(layer, "Path"))
            if share:
                result["share"] = share
        if command_id == 1:
            blob = _payload_value(layer, "SecurityBlob")
            if blob is None:
                blob = _payload_value(layer, "Security")
            username, domain = _extract_security_identity(blob)
            if username is None:
                marker = payload.find(b"NTLMSSP\x00", 64)
                if marker >= 0:
                    username, domain = _extract_security_identity(payload[marker:])
            result["username"] = username
            result["domain"] = domain
        return result
    except Exception:
        return None


def _parse_smb1(payload: bytes) -> Optional[dict]:
    try:
        from scapy.layers.smb import SMB_COM, SMB_Header
        if len(payload) < 32 or payload[:4] != _SMB1_MAGIC:
            return None
        header = SMB_Header(payload)
        command_id = int(header.Command)
        status = int(header.Status)
        result = {
            "protocol": "smb1",
            "command": _command_name(SMB_COM, command_id),
            "status": _status_name(status),
            "dialect": "SMB1",
            "version": "SMB1",
            "username": None,
            "domain": None,
            "share": None,
        }
        layer = getattr(header, "payload", None)
        layer_name = layer.__class__.__name__ if layer is not None else ""
        if layer_name in (
            "SMBSession_Setup_AndX_Request",
            "SMBSession_Setup_AndX_Request_Extended_Security",
        ):
            username = _decode_text(getattr(layer, "AccountName", None)) or None
            domain = _decode_text(getattr(layer, "PrimaryDomain", None)) or None
            blob = _payload_value(layer, "SecurityBlob")
            blob_user, blob_domain = _extract_security_identity(blob)
            result["username"] = username or blob_user
            result["domain"] = domain or blob_domain
        elif layer_name == "SMBTree_Connect_AndX":
            share = _normalize_share(_payload_value(layer, "Path"))
            if share:
                result["share"] = share
        return result
    except Exception:
        return None


def _parse_smb_message(payload: bytes) -> Optional[dict]:
    if payload.startswith(_SMB2_MAGIC):
        return _parse_smb2(payload)
    if payload.startswith(_SMB1_MAGIC):
        return _parse_smb1(payload)
    return None


def _iter_smb_messages(stream: TCPStream) -> Iterator[tuple[bytes, datetime, bool]]:
    buffers = {True: bytearray(), False: bytearray()}
    for frame in stream.frames:
        is_client = bool(getattr(frame, "is_client", True))
        buf = buffers[is_client]
        buf.extend(getattr(frame, "payload", b"") or b"")
        while len(buf) >= _NBT_HEADER_LEN:
            msg_type = buf[0]
            msg_len = int.from_bytes(buf[1:4], "big")
            if msg_type not in (0x00, 0x81, 0x82, 0x83, 0x84, 0x85):
                buf.clear()
                break
            if msg_len > _MAX_SMB_MESSAGE:
                buf.clear()
                break
            total = _NBT_HEADER_LEN + msg_len
            if len(buf) < total:
                break
            body = bytes(buf[_NBT_HEADER_LEN:total])
            del buf[:total]
            if msg_type != 0x00:
                continue
            if body.startswith(_SMB1_MAGIC) or body.startswith(_SMB2_MAGIC):
                yield body, frame.timestamp, is_client


class SMBDecoder(ProtocolDecoder):
    """SMB over TCP 139/445 with metadata-only aggregation per connection."""

    name = "smb"
    ports = SMB_PORTS

    def can_decode(self, stream) -> bool:
        if not isinstance(stream, TCPStream) or not stream.frames:
            return False
        ft = stream.five_tuple
        if ft is None or not ({ft.src_port, ft.dst_port} & SMB_PORTS):
            return False
        for is_client in (True, False):
            head = bytearray()
            for frame in stream.frames:
                if bool(getattr(frame, "is_client", True)) != is_client:
                    continue
                head.extend(getattr(frame, "payload", b"") or b"")
                if len(head) >= 512:
                    break
            if _SMB1_MAGIC in head or _SMB2_MAGIC in head:
                return True
        return False

    def decode(self, stream, start: int = 0, aggregate: bool = False) -> Iterator[ProtocolFrame]:
        if not isinstance(stream, TCPStream):
            return
        if aggregate:
            yield from self._decode_aggregated(stream)
            return
        conn_id = _connection_id(stream.five_tuple)
        for body, timestamp, _ in _iter_smb_messages(stream):
            parsed = _parse_smb_message(body)
            if parsed is None:
                continue
            data = {
                "conn_id": conn_id,
                "protocol": parsed["protocol"],
                "command": parsed["command"],
                "status": parsed["status"],
            }
            for key in ("dialect", "version", "username", "domain", "share"):
                if parsed.get(key):
                    data[key] = parsed[key]
            yield ProtocolFrame(
                frame_type="smb",
                timestamp=timestamp,
                data=data,
                raw_ref=body,
                five_tuple=stream.five_tuple,
            )

    def _decode_aggregated(self, stream: TCPStream) -> Iterator[ProtocolFrame]:
        conn_id = _connection_id(stream.five_tuple)
        commands: dict[str, int] = {}
        statuses: dict[str, int] = {}
        shares: set[str] = set()
        usernames: list[str] = []
        domains: list[str] = []
        dialect = None
        version = None
        message_count = 0
        total_bytes = 0
        first_seen = None
        for body, timestamp, _ in _iter_smb_messages(stream):
            parsed = _parse_smb_message(body)
            if parsed is None:
                continue
            if first_seen is None:
                first_seen = timestamp
            message_count += 1
            total_bytes += len(body)
            command = parsed["command"]
            status = parsed["status"]
            commands[command] = commands.get(command, 0) + 1
            statuses[status] = statuses.get(status, 0) + 1
            if parsed.get("dialect"):
                dialect = parsed["dialect"]
            if parsed.get("version"):
                version = parsed["version"]
            if parsed.get("username") and parsed["username"] not in usernames:
                usernames.append(parsed["username"])
            if parsed.get("domain") and parsed["domain"] not in domains:
                domains.append(parsed["domain"])
            if parsed.get("share"):
                shares.add(parsed["share"])
        if message_count == 0:
            return
        username = usernames[-1] if usernames else None
        domain = domains[-1] if domains else None
        data = {
            "aggregated": True,
            "conn_id": conn_id,
            "version": version or "unknown",
            "dialect": dialect or "unknown",
            "message_count": message_count,
            "bytes": total_bytes,
            "commands": commands,
            "statuses": statuses,
            "username": username,
            "domain": domain,
            "shares": sorted(shares),
            "note": f"{message_count} SMB messages on this connection; payloads are not stored",
        }
        yield ProtocolFrame(
            frame_type="smb",
            timestamp=first_seen or stream.start_time or datetime.now(),
            data=data,
            raw_ref=b"",
            five_tuple=stream.five_tuple,
        )
