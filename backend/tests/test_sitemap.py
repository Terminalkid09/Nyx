"""Tests for GET /api/workbench/sitemap aggregation.

The endpoint is called directly with a real AsyncSession (the same hermetic
SQLite database the API tests use), so the SQL grouping and the Python
aggregation are both exercised without an HTTP layer.
"""
import uuid

import pytest

from api.routes.workbench import get_sitemap
from core.storage.database import AsyncSessionLocal
from core.storage.models import Request, Session


async def _seed(session_id: uuid.UUID, rows: list[dict]):
    async with AsyncSessionLocal() as db:
        db.add(Session(id=session_id, name=f"sitemap-{session_id}"))
        await db.commit()
        db.add_all([Request(session_id=session_id, **row) for row in rows])
        await db.commit()


@pytest.mark.asyncio
async def test_sitemap_groups_hosts_and_paths():
    session_id = uuid.uuid4()
    await _seed(session_id, [
        {"method": "GET", "url": "http://a.test/api/users", "host": "a.test",
         "path": "/api/users", "response_status": 200},
        {"method": "GET", "url": "http://a.test/api/users", "host": "a.test",
         "path": "/api/users", "response_status": 200},
        {"method": "POST", "url": "http://a.test/api/users", "host": "a.test",
         "path": "/api/users", "response_status": 201},
        {"method": "GET", "url": "http://b.test/", "host": "b.test",
         "path": "/", "response_status": 404},
    ])

    async with AsyncSessionLocal() as db:
        result = await get_sitemap(session_id=session_id, limit=100, db=db)

    assert result["total_hosts"] == 2
    assert result["total_paths"] == 2
    assert result["truncated"] is False

    by_host = {host["host"]: host for host in result["hosts"]}
    assert by_host["a.test"]["hits"] == 3
    assert by_host["a.test"]["paths"][0]["path"] == "/api/users"
    assert by_host["a.test"]["paths"][0]["hits"] == 3
    assert by_host["a.test"]["paths"][0]["methods"] == ["GET", "POST"]
    assert by_host["a.test"]["paths"][0]["statuses"] == [200, 201]
    assert by_host["a.test"]["origin"] == "http://a.test"
    assert by_host["b.test"]["paths"][0]["statuses"] == [404]


@pytest.mark.asyncio
async def test_sitemap_origin_keeps_the_port_for_directory_discovery():
    session_id = uuid.uuid4()
    await _seed(session_id, [
        {"method": "GET", "url": "http://127.0.0.1:8099/search?q=x",
         "host": "127.0.0.1", "path": "/search", "response_status": 200},
    ])

    async with AsyncSessionLocal() as db:
        result = await get_sitemap(session_id=session_id, limit=100, db=db)

    assert result["hosts"][0]["origin"] == "http://127.0.0.1:8099"


@pytest.mark.asyncio
async def test_sitemap_reports_truncation_instead_of_hiding_it():
    session_id = uuid.uuid4()
    await _seed(session_id, [
        {"method": "GET", "url": f"http://limit.test/{index}", "host": "limit.test",
         "path": f"/{index}", "response_status": 200}
        for index in range(4)
    ])

    async with AsyncSessionLocal() as db:
        result = await get_sitemap(session_id=session_id, limit=2, db=db)

    assert result["truncated"] is True
    assert sum(len(host["paths"]) for host in result["hosts"]) == 2


@pytest.mark.asyncio
async def test_sitemap_is_scoped_to_the_requested_session():
    first, second = uuid.uuid4(), uuid.uuid4()
    await _seed(first, [
        {"method": "GET", "url": "http://one.test/a", "host": "one.test",
         "path": "/a", "response_status": 200},
    ])
    await _seed(second, [
        {"method": "GET", "url": "http://two.test/b", "host": "two.test",
         "path": "/b", "response_status": 200},
    ])

    async with AsyncSessionLocal() as db:
        result = await get_sitemap(session_id=second, limit=100, db=db)

    assert result["total_hosts"] == 1
    assert result["hosts"][0]["host"] == "two.test"
