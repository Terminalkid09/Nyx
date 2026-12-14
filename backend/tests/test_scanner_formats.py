"""Format coverage for the shared parameter layer.

The scanner historically tested only query parameters. These tests keep the
contract explicit: a value or a name can be replaced in query, form, JSON, XML,
multipart, GraphQL variables, cookie, header and path inputs, and the active
matrix reads the same locations.
"""
import json
from urllib.parse import parse_qsl

import httpx
import pytest

from modules.scanner.active.inject import inject_param, inject_param_name
from modules.scanner.active.matrix import MatrixScanner
from modules.scanner.context import RequestContext


MULTIPART = (
    '--nyx-boundary\r\n'
    'Content-Disposition: form-data; name="value"\r\n'
    '\r\n'
    'old\r\n'
    '--nyx-boundary--\r\n'
)

GRAPHQL = {
    "query": "query Lookup($value: String!) { lookup(value: $value) }",
    "variables": {"value": "old", "other": "keep"},
}


def _event(location: str) -> tuple[dict, str]:
    if location == "query":
        return (
            {"method": "GET", "url": "https://target.test/search?value=old&other=keep", "headers": {}},
            "value",
        )
    if location == "form":
        return (
            {
                "method": "POST",
                "url": "https://target.test/search",
                "headers": {"Content-Type": "application/x-www-form-urlencoded"},
                "body": "value=old&other=keep",
            },
            "value",
        )
    if location == "json":
        return (
            {
                "method": "POST",
                "url": "https://target.test/api",
                "headers": {"Content-Type": "application/json"},
                "body": json.dumps({"value": "old", "other": "keep"}),
            },
            "value",
        )
    if location == "xml":
        return (
            {
                "method": "POST",
                "url": "https://target.test/api",
                "headers": {"Content-Type": "application/xml"},
                "body": '<root><value>old</value><other>keep</other></root>',
            },
            "value",
        )
    if location == "multipart":
        return (
            {
                "method": "POST",
                "url": "https://target.test/upload",
                "headers": {"Content-Type": 'multipart/form-data; boundary="nyx-boundary"'},
                "body": MULTIPART,
            },
            "value",
        )
    if location == "graphql":
        return (
            {
                "method": "POST",
                "url": "https://target.test/graphql",
                "headers": {"Content-Type": "application/json"},
                "body": json.dumps(GRAPHQL),
            },
            "value",
        )
    if location == "cookie":
        return (
            {
                "method": "GET",
                "url": "https://target.test/",
                "headers": {"Cookie": "value=old; other=keep"},
            },
            "value",
        )
    if location == "header":
        return (
            {
                "method": "GET",
                "url": "https://target.test/",
                "headers": {"X-Nyx-Input": "old", "X-Other": "keep"},
            },
            "X-Nyx-Input",
        )
    if location == "path":
        return (
            {"method": "GET", "url": "https://target.test/files/old/report", "headers": {}},
            "path[1]",
        )
    raise AssertionError(location)


@pytest.mark.parametrize("location", [
    "query", "form", "json", "xml", "multipart", "graphql", "cookie", "header", "path",
])
def test_value_injection_covers_every_location(location):
    event, param = _event(location)
    request, detected = inject_param(event, param, "nyx-payload")
    assert detected == location

    if location == "query":
        assert dict(parse_qsl(request["url"].split("?", 1)[1]))["value"] == "nyx-payload"
    elif location == "form":
        assert dict(parse_qsl(request["body"]))["value"] == "nyx-payload"
    elif location == "json":
        assert json.loads(request["body"])["value"] == "nyx-payload"
    elif location == "xml":
        assert "<value>nyx-payload</value>" in request["body"]
    elif location == "multipart":
        assert "nyx-payload" in request["body"]
    elif location == "graphql":
        assert json.loads(request["body"])["variables"]["value"] == "nyx-payload"
    elif location == "cookie":
        assert "value=nyx-payload" in request["headers"]["Cookie"]
    elif location == "header":
        assert request["headers"]["X-Nyx-Input"] == "nyx-payload"
    elif location == "path":
        assert "/files/nyx-payload/report" in request["url"]


@pytest.mark.parametrize("location", [
    "query", "form", "json", "xml", "multipart", "graphql", "cookie", "header", "path",
])
def test_name_injection_covers_every_location(location):
    event, param = _event(location)
    request, detected = inject_param_name(event, param, "renamed")
    assert detected == location

    if location == "query":
        assert "renamed=old" in request["url"]
    elif location == "form":
        assert dict(parse_qsl(request["body"]))["renamed"] == "old"
    elif location == "json":
        assert json.loads(request["body"])["renamed"] == "old"
    elif location == "xml":
        assert "<renamed>old</renamed>" in request["body"]
    elif location == "multipart":
        assert 'name="renamed"' in request["body"]
    elif location == "graphql":
        assert json.loads(request["body"])["variables"]["renamed"] == "old"
    elif location == "cookie":
        assert "renamed=old" in request["headers"]["Cookie"]
    elif location == "header":
        assert request["headers"]["renamed"] == "old"
    elif location == "path":
        assert "/files/renamed/report" in request["url"]


def test_graphql_variables_are_not_probed_as_plain_json():
    context = RequestContext.from_event(_event("graphql")[0])
    graphql = context.parameters({"graphql"})
    plain_json = context.parameters({"json"})
    assert [(ref.name, ref.pointer) for ref in graphql] == [
        ("value", "variables/value"),
        ("other", "variables/other"),
    ]
    assert all(ref.pointer != "/variables/value" for ref in plain_json)


def test_xml_attribute_value_and_name_mutation():
    event = {
        "method": "POST",
        "url": "https://target.test/api",
        "headers": {"Content-Type": "application/xml"},
        "body": '<root><item id="old">text</item></root>',
    }
    context = RequestContext.from_event(event)
    ref = next(ref for ref in context.parameters({"xml"}) if ref.pointer.endswith("@id"))
    assert 'id="nyx-payload"' in context.mutate(ref, "nyx-payload")["content"]
    assert 'renamed="old"' in context.rename(ref, "renamed")["content"]


@pytest.mark.asyncio
async def test_matrix_reads_graphql_variables():
    def handler(request: httpx.Request) -> httpx.Response:
        document = json.loads(request.content.decode())
        value = document["variables"]["value"]
        if "'" in value:
            return httpx.Response(
                200,
                headers={"content-type": "application/json"},
                text='{"errors":[{"message":"SQLITE_ERROR: near \\"\\": syntax error"}]}',
            )
        return httpx.Response(
            200,
            headers={"content-type": "application/json"},
            text='{"data":{"lookup":"ok"}}',
        )

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))

    async def guard(_url: str) -> bool:
        return True

    scanner = MatrixScanner(guard=guard, client=client)
    results = await scanner.run(
        _event("graphql")[0],
        checks_filter=["sqli"],
        locations={"graphql"},
        target_params=["value"],
    )
    await client.aclose()
    assert len(results) == 1
    assert results[0].cwe == "CWE-89"
    assert results[0].location == "graphql"


def test_injection_checks_advertise_all_locations():
    from modules.scanner.active.checks.active_cmdi import CommandInjectionCheck
    from modules.scanner.active.checks.active_path_traversal import PathTraversalCheck
    from modules.scanner.active.checks.active_sqli_blind import ActiveSqliBlindCheck
    from modules.scanner.active.checks.active_time_blind import ActiveTimeBlindCheck

    expected = {"query", "form", "json", "xml", "multipart", "graphql", "cookie", "header", "path"}
    for check in (
        CommandInjectionCheck(),
        PathTraversalCheck(),
        ActiveSqliBlindCheck(),
        ActiveTimeBlindCheck(),
    ):
        assert expected <= check.supported_locations, check.name
