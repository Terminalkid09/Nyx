"""Embedded out-of-band collaborator.

The Go helper used to be a third OS process. It only did two things: answer
DNS A queries for ``<token>.localhost`` and accept HTTP callbacks, forwarding
both to the backend. Both fit in the FastAPI event loop, so Nyx now runs them
in-process:

* DNS: a UDP listener on ``COLLABORATOR_DNS_PORT`` (53 by default) that
  answers every A query with ``127.0.0.1`` and records the queried name.
* HTTP: a TCP listener on ``COLLABORATOR_HTTP_PORT`` (9999 by default) that
  records the request and returns ``ok``.

Port 53 needs a privileged bind on most platforms. A failure is reported as a
degraded state instead of crashing the app: in-band checks keep working and
the operator can see that OAST is unavailable.
"""
from __future__ import annotations

import asyncio
import logging
import struct
from dataclasses import dataclass

from modules.collaborator.service import record_interaction

logger = logging.getLogger(__name__)

_MAX_HTTP_HEAD = 16 * 1024
_MAX_HTTP_BODY = 64 * 1024


@dataclass(frozen=True)
class DnsQuestion:
    name: str
    qtype: int
    question_end: int


def parse_dns_query(data: bytes) -> DnsQuestion | None:
    """Parse a single-question DNS query without a third-party library.

    Only the question section is needed. Compression pointers are rejected:
    they do not appear in a question name and accepting them would add a
    parser surface for no benefit.
    """
    if len(data) < 12:
        return None
    qdcount = int.from_bytes(data[4:6], "big")
    if qdcount < 1:
        return None

    offset = 12
    labels: list[str] = []
    while offset < len(data):
        length = data[offset]
        offset += 1
        if length == 0:
            break
        if length & 0xC0:
            return None
        if length > 63 or offset + length > len(data):
            return None
        try:
            labels.append(data[offset:offset + length].decode("ascii"))
        except UnicodeDecodeError:
            return None
        offset += length
    else:
        return None

    if offset + 4 > len(data):
        return None
    qtype = int.from_bytes(data[offset:offset + 2], "big")
    return DnsQuestion(name=".".join(labels), qtype=qtype, question_end=offset + 4)


def build_dns_response(query: bytes, question: DnsQuestion, answer_ip: str = "127.0.0.1") -> bytes:
    """Build an authoritative-looking response for an A query.

    Non-A queries get an empty answer section; the callback is still recorded,
    which is enough to prove that the target resolved the token.
    """
    header = bytearray(query[:12])
    header[2:4] = b"\x81\x80"  # standard response, recursion available
    header[6:8] = (1 if question.qtype == 1 else 0).to_bytes(2, "big")
    header[8:10] = b"\x00\x00"
    header[10:12] = b"\x00\x00"

    response = bytes(header) + query[12:question.question_end]
    if question.qtype != 1:
        return response

    try:
        packed_ip = bytes(int(part) for part in answer_ip.split("."))
    except ValueError:
        packed_ip = b"\x7f\x00\x00\x01"
    answer = (
        b"\xc0\x0c"          # pointer to the question name
        b"\x00\x01"          # TYPE A
        b"\x00\x01"          # CLASS IN
        b"\x00\x00\x00\x00"  # TTL 0: do not cache a callback probe
        + len(packed_ip).to_bytes(2, "big")
        + packed_ip
    )
    return response + answer


def token_from_host(host: str) -> str:
    """Extract the collaborator token from a Host header or DNS name."""
    name = (host or "").split(":", 1)[0].strip().strip(".").lower()
    if not name or "." not in name:
        return ""
    first = name.split(".", 1)[0]
    return first if len(first) >= 8 else ""


def token_from_path(path: str) -> str:
    segment = (path or "/").split("?", 1)[0].strip("/").split("/", 1)[0]
    return segment if len(segment) >= 8 else ""


class _DnsProtocol(asyncio.DatagramProtocol):
    def __init__(self, server: "EmbeddedCollaborator"):
        self.server = server
        self.transport: asyncio.DatagramTransport | None = None

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data: bytes, addr):
        question = parse_dns_query(data)
        if question is None or self.transport is None:
            return
        token = token_from_host(question.name)
        if token:
            asyncio.create_task(
                record_interaction(
                    token=token,
                    interaction_type="dns",
                    source_ip=addr[0] if addr else "unknown",
                    raw_payload=f"{question.name} type={question.qtype}",
                    query_type=str(question.qtype),
                    query_name=question.name,
                )
            )
        self.transport.sendto(build_dns_response(data, question), addr)


class EmbeddedCollaborator:
    def __init__(
        self,
        host: str = "0.0.0.0",
        http_port: int = 9999,
        dns_port: int = 53,
    ):
        self.host = host
        self.http_port = http_port
        self.dns_port = dns_port
        self.http_bound = False
        self.dns_bound = False
        self.http_error = ""
        self.dns_error = ""
        self._http_server: asyncio.AbstractServer | None = None
        self._dns_transport: asyncio.DatagramTransport | None = None

    @property
    def running(self) -> bool:
        return self.http_bound or self.dns_bound

    def status(self) -> dict:
        return {
            "mode": "embedded",
            "running": self.running,
            "http_bound": self.http_bound,
            "http_port": self.http_port,
            "dns_bound": self.dns_bound,
            "dns_port": self.dns_port,
            "http_error": self.http_error,
            "dns_error": self.dns_error,
        }

    async def start(self) -> None:
        try:
            self._http_server = await asyncio.start_server(
                self._handle_http, self.host, self.http_port
            )
            self.http_port = self._http_server.sockets[0].getsockname()[1]
            self.http_bound = True
            logger.info("Embedded collaborator HTTP listener on %s:%s", self.host, self.http_port)
        except OSError as exc:
            self.http_error = str(exc)
            logger.warning("Embedded collaborator HTTP listener unavailable: %s", exc)

        try:
            loop = asyncio.get_running_loop()
            self._dns_transport, _ = await loop.create_datagram_endpoint(
                lambda: _DnsProtocol(self),
                local_addr=(self.host, self.dns_port),
            )
            self.dns_port = self._dns_transport.get_extra_info("sockname")[1]
            self.dns_bound = True
            logger.info("Embedded collaborator DNS listener on %s:%s", self.host, self.dns_port)
        except OSError as exc:
            self.dns_error = str(exc)
            logger.warning(
                "Embedded collaborator DNS listener unavailable on port %s: %s "
                "(OAST callbacks that need DNS will not resolve; in-band checks are unaffected)",
                self.dns_port,
                exc,
            )

    async def stop(self) -> None:
        if self._http_server is not None:
            self._http_server.close()
            try:
                await self._http_server.wait_closed()
            except Exception:
                pass
            self._http_server = None
        if self._dns_transport is not None:
            self._dns_transport.close()
            self._dns_transport = None
        self.http_bound = False
        self.dns_bound = False

    async def _handle_http(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=5)
            if len(head) > _MAX_HTTP_HEAD:
                return
            lines = head.split(b"\r\n")
            request = lines[0].decode("latin-1", "replace").split()
            method = request[0] if request else "GET"
            path = request[1] if len(request) > 1 else "/"
            headers: dict[str, str] = {}
            for raw in lines[1:]:
                if not raw or b":" not in raw:
                    continue
                key, value = raw.split(b":", 1)
                headers[key.decode("latin-1").strip().lower()] = value.decode("latin-1").strip()

            length = 0
            try:
                length = int(headers.get("content-length", "0"))
            except ValueError:
                length = 0
            body = b""
            if 0 < length <= _MAX_HTTP_BODY:
                body = await asyncio.wait_for(reader.readexactly(length), timeout=5)

            host = headers.get("host", "")
            token = token_from_path(path) or token_from_host(host)
            body_text = body.decode("utf-8", "replace")
            if token:
                await record_interaction(
                    token=token,
                    interaction_type="http",
                    source_ip=writer.get_extra_info("peername")[0] if writer.get_extra_info("peername") else "unknown",
                    raw_payload=body_text,
                    method=method,
                    url=f"http://{host}{path}",
                    request_headers=headers,
                    body=body_text,
                    user_agent=headers.get("user-agent", ""),
                )

            writer.write(
                b"HTTP/1.1 200 OK\r\n"
                b"Content-Type: text/plain; charset=utf-8\r\n"
                b"Content-Length: 2\r\n"
                b"Connection: close\r\n\r\nok"
            )
            await writer.drain()
        except (asyncio.TimeoutError, asyncio.IncompleteReadError, ConnectionError):
            pass
        except Exception as exc:  # noqa: BLE001 - one bad callback must not stop the listener
            logger.debug("Collaborator HTTP callback parse failed: %s", exc)
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass
