import uuid

import pytest
from httpx import ASGITransport, AsyncClient

from main import app
from core.http.executor import ExecutionResult, RequestSpec, ResponseData

DEFAULT_SESSION = "00000000-0000-0000-0000-000000000001"


class FakeExecutor:
    def __init__(self):
        self.calls = []

    async def execute(self, spec: RequestSpec) -> ExecutionResult:
        self.calls.append(spec)
        response = ResponseData(
            status=201,
            reason="Created",
            headers={"content-type": "application/json", "x-test": "yes"},
            body_bytes=b'{"ok": true}',
            body_text='{"ok": true}',
            content_type="application/json",
            size_bytes=11,
            http_version="HTTP/2",
            elapsed_ms=12,
            redirect_chain=[
                {"url": spec.url, "status": 201, "location": None},
            ],
            set_cookie=["sid=abc; Path=/"],
            cookies={"sid": "abc"},
        )
        return ExecutionResult(
            request=spec,
            response=response,
            raw_request="POST /api/items HTTP/2\r\n\r\n",
            raw_response="HTTP/2 201 Created\r\n\r\n{\"ok\": true}",
            timing={"total_ms": 12},
            backend="httpx",
        )


@pytest.fixture
def fake_executor(monkeypatch):
    from api.routes import workbench as workbench_route

    fake = FakeExecutor()
    monkeypatch.setattr(workbench_route, "executor", fake)
    return fake


@pytest.mark.asyncio
async def test_execute_persists_and_lists_record(fake_executor):
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.post(
            "/api/workbench/execute",
            json={
                "session_id": DEFAULT_SESSION,
                "method": "POST",
                "url": "https://example.com/api/items",
                "headers": {"Content-Type": "application/json"},
                "body": '{"name": "x"}',
                "source": "repeater",
                "http_version": "2",
            },
        )
        assert response.status_code == 200, response.text
        payload = response.json()
        assert payload["status"] == 201
        assert payload["http_version"] == "HTTP/2"
        assert payload["body"] == '{"ok": true}'
        assert payload["record_id"]

        record_id = payload["record_id"]
        detail = await client.get(f"/api/workbench/records/{record_id}")
        assert detail.status_code == 200
        assert detail.json()["source"] == "repeater"
        assert detail.json()["raw_request"].startswith("POST ")
        assert detail.json()["redirect_chain"][0]["status"] == 201

        history = await client.get(
            "/api/workbench/history",
            params={"session_id": DEFAULT_SESSION, "source": "repeater"},
        )
        assert history.status_code == 200
        items = history.json()["items"]
        assert any(item["id"] == record_id for item in items)
        assert fake_executor.calls[0].source == "repeater"

        matching = await client.get(
            "/api/workbench/history",
            params={"session_id": DEFAULT_SESSION, "status": 201},
        )
        assert any(item["id"] == record_id for item in matching.json()["items"])
        missing = await client.get(
            "/api/workbench/history",
            params={"session_id": DEFAULT_SESSION, "status": 404},
        )
        assert all(item["id"] != record_id for item in missing.json()["items"])


@pytest.mark.asyncio
async def test_replay_creates_linked_record(fake_executor):
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        created = await client.post(
            "/api/workbench/execute",
            json={
                "session_id": DEFAULT_SESSION,
                "method": "POST",
                "url": "https://example.com/api/items",
                "body": "a=1",
                "source": "repeater",
            },
        )
        parent_id = created.json()["record_id"]

        replay = await client.post(f"/api/workbench/records/{parent_id}/replay")
        assert replay.status_code == 200, replay.text
        body = replay.json()
        assert body["record_id"] and body["record_id"] != parent_id

        child = await client.get(f"/api/workbench/records/{body['record_id']}")
        assert child.status_code == 200
        assert child.json()["parent_id"] == parent_id
        assert child.json()["source"] == "workbench"


@pytest.mark.asyncio
async def test_capabilities_and_missing_record():
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        caps = await client.get("/api/workbench/capabilities")
        assert caps.status_code == 200
        assert caps.json()["httpx"] is True
        assert "curl_cffi" in caps.json()

        missing = await client.get(f"/api/workbench/records/{uuid.uuid4()}")
        assert missing.status_code == 404
