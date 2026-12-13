"""§11.5 — Burp XML, ZAP/HAR and OpenAPI import."""
import base64
import uuid

import pytest
import pytest_asyncio
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from core.storage.models import Base, ContentDiscoveryJob, Request, Session
from modules.importing import ImportParseError, parse_burp_xml, parse_openapi, parse_zap_json

BURP_REQUEST = b"GET /admin?x=1 HTTP/1.1\r\nHost: example.test\r\nCookie: a=b\r\n\r\n"
BURP_RESPONSE = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\nhello"


def _burp_xml(request: bytes = BURP_REQUEST, response: bytes = BURP_RESPONSE) -> str:
    req_b64 = base64.b64encode(request).decode()
    resp_b64 = base64.b64encode(response).decode()
    return f"""<items>
      <item>
        <url>https://example.test/admin?x=1</url>
        <host>example.test</host>
        <port>443</port>
        <protocol>https</protocol>
        <method>GET</method>
        <path>/admin?x=1</path>
        <request base64="true">{req_b64}</request>
        <status>200</status>
        <response base64="true">{resp_b64}</response>
      </item>
    </items>"""


def test_burp_xml_parses_base64_request_and_response():
    exchanges, skipped = parse_burp_xml(_burp_xml())

    assert skipped == 0
    assert len(exchanges) == 1
    ex = exchanges[0]
    assert ex.method == "GET"
    assert ex.url == "https://example.test/admin?x=1"
    assert ex.request_headers["Cookie"] == "a=b"
    assert ex.response_status == 200
    assert ex.response_headers["Content-Type"] == "text/html"
    assert ex.response_body == "hello"


def test_burp_xml_with_dtd_is_rejected():
    xml = '<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>' + _burp_xml()
    with pytest.raises(ImportParseError, match="DTD"):
        parse_burp_xml(xml)


def test_burp_xml_skips_unusable_items():
    xml = "<items><item><url>ftp://bad</url></item><item><url>https://ok.test/</url><request>GET / HTTP/1.1\r\nHost: ok.test\r\n\r\n</request></item></items>"
    exchanges, skipped = parse_burp_xml(xml)

    assert len(exchanges) == 1
    assert skipped == 1


def test_zap_json_messages_are_imported():
    text = """
    {"messages": [{
      "request": {"method": "POST", "url": "https://api.test/users",
                  "headers": "Content-Type: application/json\\r\\nCookie: a=b",
                  "body": "{\\"name\\":\\"x\\"}"},
      "response": {"statusCode": 201, "statusReason": "Created",
                   "headers": "Content-Type: application/json", "body": "{\\"id\\":1}"}
    }]}
    """
    exchanges, skipped = parse_zap_json(text)

    assert skipped == 0
    assert exchanges[0].method == "POST"
    assert exchanges[0].request_headers["Cookie"] == "a=b"
    assert exchanges[0].response_status == 201
    assert exchanges[0].response_body == '{"id":1}'


def test_zap_raw_message_strings_are_parsed():
    # Shape of a real ZAP JSON export: both sides are raw HTTP messages.
    text = """
    {"messages": [{
      "request": "POST http://example.test/login HTTP/1.1\\r\\nHost: example.test\\r\\nContent-Type: application/x-www-form-urlencoded\\r\\n\\r\\nuser=a&pass=b",
      "response": "HTTP/1.1 302 Found\\r\\nLocation: /home\\r\\nSet-Cookie: session=abc\\r\\n\\r\\n"
    }]}
    """
    exchanges, skipped = parse_zap_json(text)

    assert skipped == 0
    assert len(exchanges) == 1
    ex = exchanges[0]
    assert ex.method == "POST"
    assert ex.url == "http://example.test/login"
    assert ex.request_headers["Host"] == "example.test"
    assert ex.request_body == "user=a&pass=b"
    assert ex.response_status == 302
    assert ex.response_reason == "Found"
    assert ex.response_headers["Location"] == "/home"


def test_zap_raw_message_uses_the_url_field_for_relative_targets():
    text = """
    {"messages": [{
      "url": "https://api.test/v1/orders",
      "request": "GET /orders HTTP/1.1\\r\\nHost: api.test\\r\\n\\r\\n",
      "response": "HTTP/1.1 200 OK\\r\\n\\r\\n[]"
    }]}
    """
    exchanges, skipped = parse_zap_json(text)

    assert skipped == 0
    assert exchanges[0].url == "https://api.test/v1/orders"


def test_zap_malformed_message_is_skipped_not_fatal():
    text = """
    {"messages": [
      {"request": "GET /no-host HTTP/1.1\\r\\n\\r\\n"},
      {"request": "GET http://ok.test/ HTTP/1.1\\r\\n\\r\\n",
       "response": "HTTP/1.1 200 OK\\r\\n\\r\\nok"}
    ]}
    """
    exchanges, skipped = parse_zap_json(text)

    assert len(exchanges) == 1
    assert skipped == 1
    assert exchanges[0].url == "http://ok.test/"


def test_har_entries_are_imported():
    text = """
    {"log": {"entries": [{
      "request": {"method": "GET", "url": "https://api.test/",
                  "headers": [{"name": "X-Test", "value": "1"}]},
      "response": {"status": 200, "statusText": "OK",
                   "headers": [{"name": "Content-Type", "value": "text/plain"}],
                   "content": {"text": "aGk=", "encoding": "base64"}}
    }]}}
    """
    exchanges, skipped = parse_zap_json(text)

    assert skipped == 0
    assert exchanges[0].request_headers["X-Test"] == "1"
    assert exchanges[0].response_body == "hi"


def test_openapi_json_builds_endpoint_inventory():
    text = """
    {"openapi": "3.0.0", "info": {"title": "Demo", "version": "1"},
     "servers": [{"url": "https://api.test/v1"}],
     "paths": {
       "/users/{id}": {
         "get": {"operationId": "getUser", "parameters": [{"name": "id", "in": "path", "required": true}]},
         "delete": {"operationId": "deleteUser"}
       }
     }}
    """
    parsed = parse_openapi(text)

    assert parsed["title"] == "Demo"
    assert parsed["base_url"] == "https://api.test/v1"
    assert len(parsed["endpoints"]) == 2
    get = next(e for e in parsed["endpoints"] if e["method"] == "GET")
    assert get["url"] == "https://api.test/v1/users/{id}"
    assert get["parameters"][0]["name"] == "id"


def test_openapi_yaml_and_relative_server():
    text = """
openapi: 3.0.0
info:
  title: Relative
  version: "1"
servers:
  - url: /api
paths:
  /health:
    get:
      operationId: health
"""
    parsed = parse_openapi(text, "application/yaml", "https://target.test")

    assert parsed["base_url"] == "https://target.test/api"
    assert parsed["endpoints"][0]["url"] == "https://target.test/api/health"


def test_non_openapi_document_is_rejected():
    with pytest.raises(ImportParseError, match="OpenAPI"):
        parse_openapi('{"hello": "world"}')


@pytest_asyncio.fixture
async def import_client():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    session_maker = async_sessionmaker(
        engine, class_=AsyncSession, expire_on_commit=False
    )
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    session = Session(name="import-test")
    async with session_maker() as db:
        db.add(session)
        await db.commit()
        session_id = session.id

    from api.deps import get_db
    from api.routes.importer import router

    async def _get_db():
        async with session_maker() as db:
            yield db

    app = FastAPI()
    app.include_router(router)
    app.dependency_overrides[get_db] = _get_db

    client = AsyncClient(transport=ASGITransport(app=app), base_url="http://test")
    try:
        yield client, session_maker, session_id
    finally:
        await client.aclose()
        await engine.dispose()


@pytest.mark.asyncio
async def test_burp_route_persists_captures(import_client):
    client, session_maker, session_id = import_client
    resp = await client.post(
        f"/api/import/burp?session_id={session_id}",
        content=_burp_xml().encode(),
        headers={"Content-Type": "application/xml"},
    )

    assert resp.status_code == 200
    data = resp.json()
    assert data["imported"] == 1
    assert data["session_id"] == str(session_id)

    async with session_maker() as db:
        count = (await db.execute(select(func.count()).select_from(Request))).scalar()
        stored = (await db.execute(select(Request))).scalar_one()
    assert count == 1
    assert stored.host == "example.test"
    assert stored.request_headers["Cookie"] == "a=b"
    assert stored.response_status == 200
    assert stored.tags == ["import:burp"]


@pytest.mark.asyncio
async def test_zap_route_imports_raw_messages(import_client):
    client, session_maker, session_id = import_client
    body = """
    {"messages": [{
      "request": "GET http://example.test/ HTTP/1.1\\r\\nHost: example.test\\r\\n\\r\\n",
      "response": "HTTP/1.1 200 OK\\r\\nContent-Type: text/html\\r\\n\\r\\nok"
    }]}
    """
    resp = await client.post(
        f"/api/import/zap?session_id={session_id}",
        content=body.encode(),
        headers={"Content-Type": "application/json"},
    )

    assert resp.status_code == 200
    data = resp.json()
    assert data["imported"] == 1
    assert data["skipped"] == 0

    async with session_maker() as db:
        stored = (await db.execute(select(Request))).scalar_one()
    assert stored.method == "GET"
    assert stored.host == "example.test"
    assert stored.response_status == 200
    assert stored.response_body == "ok"


@pytest.mark.asyncio
async def test_openapi_route_creates_inventory_job(import_client):
    client, session_maker, session_id = import_client
    body = """
    {"openapi": "3.0.0", "info": {"title": "Inventory"},
     "paths": {"/a": {"get": {}}, "/b": {"post": {}}}}
    """
    resp = await client.post(
        f"/api/import/openapi?session_id={session_id}",
        content=body.encode(),
        headers={"Content-Type": "application/json"},
    )

    assert resp.status_code == 200
    data = resp.json()
    assert data["imported"] == 2
    assert data["job_id"]

    async with session_maker() as db:
        job = await db.get(ContentDiscoveryJob, uuid.UUID(data["job_id"]))
    assert job is not None
    assert job.discovered_items[0]["method"] == "GET"
    assert job.config["source"] == "openapi"


@pytest.mark.asyncio
async def test_import_rejects_dtd_and_unknown_session(import_client):
    client, _, session_id = import_client
    dtd = '<!DOCTYPE x [<!ENTITY e "x">]>' + _burp_xml()
    resp = await client.post(
        f"/api/import/burp?session_id={session_id}",
        content=dtd.encode(),
        headers={"Content-Type": "application/xml"},
    )
    assert resp.status_code == 422

    resp = await client.post(
        f"/api/import/burp?session_id={uuid.uuid4()}",
        content=_burp_xml().encode(),
    )
    assert resp.status_code == 404
