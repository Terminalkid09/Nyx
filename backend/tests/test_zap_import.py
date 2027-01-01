"""ZAP JSON message exports become the same inventory the Burp importer builds.

Real ZAP exports write messages[].request and messages[].response as complete
HTTP messages (raw strings); older fixtures used objects. The raw shape used
to crash the parser with AttributeError (issue #8).
"""
import json

import pytest
from httpx import ASGITransport, AsyncClient

from main import app
from modules.importer import zap


def _raw_message(
    request: str,
    response: str = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{}",
    url: str | None = None,
) -> dict:
    message = {"request": request, "response": response}
    if url is not None:
        message["url"] = url
    return message


def test_raw_message_strings_are_parsed():
    text = json.dumps(
        {
            "messages": [
                _raw_message(
                    "POST http://example.test/login HTTP/1.1\r\n"
                    "Host: example.test\r\n"
                    "Content-Type: application/x-www-form-urlencoded\r\n"
                    "\r\nuser=a&pass=b",
                    "HTTP/1.1 302 Found\r\nLocation: /home\r\nSet-Cookie: session=abc\r\n\r\n",
                )
            ]
        }
    )
    document = zap.parse_document(text)

    assert len(document.endpoints) == 1
    endpoint = document.endpoints[0]
    assert endpoint.method == "POST"
    assert endpoint.url == "http://example.test/login"
    assert endpoint.path == "/login"
    assert endpoint.status == 302
    assert endpoint.mimetype is None


def test_raw_message_uses_the_url_field_for_relative_targets():
    text = json.dumps(
        {
            "messages": [
                _raw_message(
                    "GET /orders HTTP/1.1\r\nHost: api.test\r\n\r\n",
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n[]",
                    url="https://api.test/v1/orders",
                )
            ]
        }
    )
    document = zap.parse_document(text)

    assert document.endpoints[0].url == "https://api.test/v1/orders"
    assert document.endpoints[0].path == "/v1/orders"


def test_malformed_message_is_skipped_not_fatal():
    text = json.dumps(
        {
            "messages": [
                _raw_message("GET /no-host HTTP/1.1\r\n\r\n"),
                _raw_message("GET http://ok.test/ HTTP/1.1\r\n\r\n"),
                "not a message",
            ]
        }
    )
    document = zap.parse_document(text)

    assert len(document.endpoints) == 1
    assert document.endpoints[0].url == "http://ok.test/"
    assert document.skipped == 2

    result = zap.inventory(document)
    assert result["skipped"] == 2
    assert any(warning["code"] == "messages_skipped" for warning in result["warnings"])


def test_object_shape_still_works():
    text = json.dumps(
        {
            "messages": [
                {
                    "request": {
                        "method": "GET",
                        "url": "https://acme.test/api/users?page=2",
                        "headers": {"Accept": "application/json"},
                        "body": "",
                    },
                    "response": {
                        "statusCode": 200,
                        "headers": {"Content-Type": "application/json; charset=utf-8"},
                        "body": "{}",
                    },
                }
            ]
        }
    )
    document = zap.parse_document(text)
    endpoint = document.endpoints[0]
    assert endpoint.method == "GET"
    assert endpoint.path == "/api/users"
    assert endpoint.query_parameters == ["page"]
    assert endpoint.status == 200
    assert endpoint.mimetype == "application/json"


def test_duplicate_requests_collapse_to_one_endpoint():
    text = json.dumps(
        {
            "messages": [
                _raw_message("GET https://acme.test/api/users?id=1 HTTP/1.1\r\n\r\n"),
                _raw_message("GET https://acme.test/api/users?id=2 HTTP/1.1\r\n\r\n"),
                _raw_message("POST https://acme.test/api/users HTTP/1.1\r\n\r\n"),
            ]
        }
    )
    document = zap.parse_document(text)
    assert len(document.endpoints) == 2
    assert document.item_count == 3
    assert document.skipped == 0
    assert zap.inventory(document)["skipped"] == 0


def test_inventory_shape_matches_the_other_importers():
    text = json.dumps(
        {
            "messages": [
                _raw_message("GET https://acme.test/api/users HTTP/1.1\r\n\r\n")
            ]
        }
    )
    result = zap.inventory(zap.parse_document(text), "acme.zap.json")

    assert result["spec"]["version"] == "zap-json"
    assert result["spec"]["title"] == "acme.zap"
    assert result["endpoint_count"] == 1
    assert result["method_counts"] == {"get": 1}
    assert result["servers"] == ["acme.test"]
    assert result["endpoints"][0]["url"] == "https://acme.test/api/users"


def test_something_that_is_not_a_zap_export_is_rejected():
    with pytest.raises(zap.ZapImportError):
        zap.parse_document('{"not_messages": []}')
    with pytest.raises(zap.ZapImportError):
        zap.parse_document('{"messages": []}')
    with pytest.raises(zap.ZapImportError):
        zap.parse_document("{not json")
    with pytest.raises(zap.ZapImportError):
        zap.parse_document("[]")


@pytest.mark.asyncio
async def test_endpoint_imports_a_raw_zap_export():
    body = json.dumps(
        {
            "messages": [
                _raw_message("GET http://example.test/ HTTP/1.1\r\nHost: example.test\r\n\r\n")
            ]
        }
    )
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        response = await client.post(
            "/api/import/zap",
            json={"document": body, "filename": "session.json"},
        )
    assert response.status_code == 200, response.text
    payload = response.json()
    assert payload["endpoint_count"] == 1
    assert payload["endpoints"][0]["path"] == "/"
    assert payload["spec"]["version"] == "zap-json"


@pytest.mark.asyncio
async def test_endpoint_reports_skipped_malformed_messages():
    body = json.dumps(
        {
            "messages": [
                "not a message",
                _raw_message("GET https://ok.test/ HTTP/1.1\r\n\r\n"),
            ]
        }
    )
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        response = await client.post(
            "/api/import/zap",
            json={"document": body, "filename": "session.json"},
        )
    assert response.status_code == 200, response.text
    payload = response.json()
    assert payload["item_count"] == 2
    assert payload["skipped"] == 1
    assert any(warning["code"] == "messages_skipped" for warning in payload["warnings"])


@pytest.mark.asyncio
async def test_endpoint_rejects_a_malformed_zap_export():
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        response = await client.post("/api/import/zap", json={"document": "{}"})
    assert response.status_code == 400
