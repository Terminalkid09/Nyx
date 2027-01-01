"""Tests for the embedded DNS/HTTP collaborator listener."""
import asyncio

import pytest

from modules.collaborator.embedded import (
    EmbeddedCollaborator,
    build_dns_response,
    parse_dns_query,
    token_from_host,
    token_from_path,
)


def _query(name: str = "abcdef12.localhost", qtype: int = 1) -> bytes:
    qname = b"".join(bytes([len(part)]) + part.encode() for part in name.split(".")) + b"\x00"
    return (
        b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
        + qname
        + qtype.to_bytes(2, "big")
        + b"\x00\x01"
    )


class TestDnsParsing:
    def test_parses_the_question(self):
        question = parse_dns_query(_query())
        assert question is not None
        assert question.name == "abcdef12.localhost"
        assert question.qtype == 1
        assert question.question_end == len(_query())

    def test_rejects_short_packets(self):
        assert parse_dns_query(b"\x00" * 8) is None

    def test_rejects_zero_questions(self):
        packet = bytearray(_query())
        packet[4:6] = b"\x00\x00"
        assert parse_dns_query(bytes(packet)) is None

    def test_builds_an_a_record_for_loopback(self):
        query = _query()
        question = parse_dns_query(query)
        assert question is not None
        response = build_dns_response(query, question)
        assert response[2:4] == b"\x81\x80"
        assert response[6:8] == b"\x00\x01"
        assert response.endswith(b"\x7f\x00\x00\x01")

    def test_non_a_query_has_no_answer(self):
        query = _query(qtype=28)  # AAAA
        question = parse_dns_query(query)
        assert question is not None
        response = build_dns_response(query, question)
        assert response[6:8] == b"\x00\x00"


class TestTokenExtraction:
    def test_host_header(self):
        assert token_from_host("abcdef12.localhost") == "abcdef12"
        assert token_from_host("abcdef12.localhost:9999") == "abcdef12"

    def test_short_or_plain_hosts_are_ignored(self):
        assert token_from_host("localhost") == ""
        assert token_from_host("") == ""

    def test_path(self):
        assert token_from_path("/abcdef12/ssrf") == "abcdef12"
        assert token_from_path("/abcdef12?x=1") == "abcdef12"
        assert token_from_path("/") == ""


class TestHttpListener:
    @pytest.mark.asyncio
    async def test_answers_a_callback(self):
        collaborator = EmbeddedCollaborator(host="127.0.0.1", http_port=0, dns_port=0)
        await collaborator.start()
        try:
            assert collaborator.http_bound is True
            reader, writer = await asyncio.open_connection("127.0.0.1", collaborator.http_port)
            writer.write(
                b"GET /abcdef12/ssrf HTTP/1.1\r\n"
                b"Host: abcdef12.localhost\r\n"
                b"User-Agent: nyx-test\r\n\r\n"
            )
            await writer.drain()
            response = await asyncio.wait_for(reader.read(1024), timeout=5)
            assert b"200 OK" in response
            assert response.endswith(b"ok")
            writer.close()
            await writer.wait_closed()
        finally:
            await collaborator.stop()

    @pytest.mark.asyncio
    async def test_reports_degraded_dns_without_crashing(self, monkeypatch):
        # Simulate a privileged port failure: the HTTP listener must still
        # start and the status must explain the DNS failure.
        loop = asyncio.get_running_loop()

        async def fail_bind(*_args, **_kwargs):
            raise OSError("permission denied")

        monkeypatch.setattr(loop, "create_datagram_endpoint", fail_bind)
        collaborator = EmbeddedCollaborator(host="127.0.0.1", http_port=0, dns_port=53)
        await collaborator.start()
        try:
            status = collaborator.status()
            assert status["mode"] == "embedded"
            assert status["http_bound"] is True
            assert status["dns_bound"] is False
            assert status["dns_error"]
        finally:
            await collaborator.stop()
