"""Multi-location context and active matrix regression tests."""
import json
from urllib.parse import parse_qsl

import httpx
import pytest

from modules.scanner.active.matrix import MatrixScanner
from modules.scanner.context import RequestContext
from modules.scanner.finding_metadata import derive_finding_metadata
from modules.scanner.base_check import CheckResult


def _form_event() -> dict:
    return {
        "method": "POST",
        "url": "https://target.test/a/42?q=1&q=2",
        "request_headers": {
            "Content-Type": "application/x-www-form-urlencoded",
            "X-Api-Key": "abc",
            "Cookie": "sid=xyz",
        },
        "request_body": "user=alice&user=bob",
    }


def test_context_discovers_every_location():
    context = RequestContext.from_event(_form_event())
    locations = {ref.location for ref in context.parameters()}
    assert {"query", "form", "cookie", "header", "path"} <= locations
    assert len([ref for ref in context.parameters({"query"})]) == 2


def test_context_mutates_query_duplicate_form_cookie_header_and_path():
    context = RequestContext.from_event(_form_event())

    query = next(ref for ref in context.parameters({"query"}) if ref.index == 1)
    assert context.mutate(query, "X")["url"].endswith("?q=1&q=X")

    form = next(ref for ref in context.parameters({"form"}) if ref.index == 0)
    assert parse_qsl(context.mutate(form, "X")["content"]) == [("user", "X"), ("user", "bob")]

    cookie = next(ref for ref in context.parameters({"cookie"}))
    assert "sid=X" in context.mutate(cookie, "X")["headers"]["Cookie"]

    header = next(ref for ref in context.parameters({"header"}) if ref.name == "X-Api-Key")
    assert context.mutate(header, "X")["headers"]["X-Api-Key"] == "X"

    path = next(ref for ref in context.parameters({"path"}) if ref.pointer == "/1")
    assert "/a/../../etc/passwd" in context.mutate(path, "../../etc/passwd")["url"]


def test_context_mutates_json_pointer():
    event = {
        "method": "POST",
        "url": "https://target.test/api",
        "request_headers": {"Content-Type": "application/json"},
        "request_body": json.dumps({"user": {"name": "alice"}, "items": [1]}),
    }
    context = RequestContext.from_event(event)
    ref = next(ref for ref in context.parameters({"json"}) if ref.pointer == "/user/name")
    assert json.loads(context.mutate(ref, "bob")["content"])["user"]["name"] == "bob"


def test_derive_metadata_from_evidence():
    result = CheckResult(
        triggered=True,
        title="Header problem",
        description="The header 'X-Frame-Options' is missing.",
        evidence="Header 'X-Frame-Options' missing on the response",
    )
    derive_finding_metadata(
        result,
        {"url": "https://target.test/", "response_status": 200},
    )
    assert result.location == "header"
    assert result.param == "X-Frame-Options"
    assert result.confidence in {"firm", "tentative"}


@pytest.mark.asyncio
async def test_matrix_finds_form_xss_with_control():
    def handler(request: httpx.Request) -> httpx.Response:
        values = dict(parse_qsl(request.content.decode()))
        value = values.get("user", "")
        if value.startswith("<svg/onload="):
            return httpx.Response(
                200, headers={"content-type": "text/html"}, text=f"<html>{value}</html>"
            )
        return httpx.Response(200, headers={"content-type": "text/html"}, text="<html>ok</html>")

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))

    async def guard(_url: str) -> bool:
        return True

    scanner = MatrixScanner(guard=guard, client=client)
    results = await scanner.run(
        {
            "method": "POST",
            "url": "https://target.test/login",
            "headers": {"Content-Type": "application/x-www-form-urlencoded"},
            "body": "user=alice&pass=x",
        },
        checks_filter=["xss"],
        locations={"form"},
    )
    await client.aclose()
    assert len(results) == 1
    assert results[0].location == "form"
    assert results[0].param == "/user/name" or results[0].param in {"user", "pass"}
    assert results[0].confidence == "firm"


@pytest.mark.asyncio
async def test_matrix_confirms_json_ssti_and_cookie_sqli():
    def ssti_handler(request: httpx.Request) -> httpx.Response:
        document = json.loads(request.content.decode())
        value = document.get("name", "")
        text = "2481" if value == "{{827*3}}" else "none"
        return httpx.Response(200, headers={"content-type": "text/html"}, text=text)

    client = httpx.AsyncClient(transport=httpx.MockTransport(ssti_handler))

    async def guard(_url: str) -> bool:
        return True

    scanner = MatrixScanner(guard=guard, client=client)
    results = await scanner.run(
        {
            "method": "POST",
            "url": "https://target.test/api",
            "headers": {"Content-Type": "application/json"},
            "body": json.dumps({"name": "alice"}),
        },
        checks_filter=["ssti"],
        locations={"json"},
    )
    assert len(results) == 1
    assert results[0].location == "json"
    assert results[0].confidence == "confirmed"

    def sqli_handler(request: httpx.Request) -> httpx.Response:
        cookie = request.headers.get("cookie", "")
        text = "SQLSTATE[42000] syntax error" if "'" in cookie else "ok"
        return httpx.Response(200, headers={"content-type": "text/html"}, text=text)

    client = httpx.AsyncClient(transport=httpx.MockTransport(sqli_handler))
    scanner = MatrixScanner(guard=guard, client=client)
    results = await scanner.run(
        {
            "method": "GET",
            "url": "https://target.test/account",
            "headers": {"Cookie": "sid=abc"},
        },
        checks_filter=["sqli"],
        locations={"cookie"},
    )
    await client.aclose()
    assert len(results) == 1
    assert results[0].location == "cookie"


@pytest.mark.asyncio
async def test_matrix_scans_an_explicit_non_standard_header_and_cmdi():
    def handler(request: httpx.Request) -> httpx.Response:
        value = request.headers.get("X-Benchmark", "")
        if "where cmd" in value:
            return httpx.Response(200, headers={"content-type": "text/html"}, text="cmd.exe")
        return httpx.Response(200, headers={"content-type": "text/html"}, text="ok")

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))

    async def guard(_url: str) -> bool:
        return True

    scanner = MatrixScanner(guard=guard, client=client)
    results = await scanner.run(
        {
            "method": "GET",
            "url": "https://target.test/a/42",
            "headers": {"X-Benchmark": "benchmark"},
        },
        checks_filter=["cmdi"],
        locations={"header", "path"},
        target_params=["X-Benchmark"],
    )
    await client.aclose()
    assert len(results) == 1
    assert results[0].location == "header"
    assert results[0].cwe == "CWE-78"
    assert results[0].payload == "& where cmd"
