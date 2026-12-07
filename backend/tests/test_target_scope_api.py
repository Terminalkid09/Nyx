"""Regression tests for the target-scope response model.

``RuleResponse.created_at`` was declared as ``str`` while the ORM column is a
``datetime``. FastAPI's response validation therefore raised a 500 on POST and
GET for every scope rule. These tests exercise the real router and response
serialization against a temporary database.
"""

import pytest
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from api.deps import get_db
from api.routes.target_scope import router
from core.storage.models import Base


@pytest.fixture
async def scope_client(tmp_path):
    db_path = (tmp_path / "scope.db").as_posix()
    engine = create_async_engine(f"sqlite+aiosqlite:///{db_path}")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    session_maker = async_sessionmaker(
        engine, class_=AsyncSession, expire_on_commit=False
    )

    async def override_get_db():
        async with session_maker() as session:
            yield session

    app = FastAPI()
    app.include_router(router)
    app.dependency_overrides[get_db] = override_get_db

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        yield client

    await engine.dispose()


@pytest.mark.asyncio
async def test_create_scope_rule_returns_serialized_created_at(scope_client):
    response = await scope_client.post(
        "/api/scope/",
        json={
            "name": "Allow example",
            "rule_type": "domain",
            "pattern": "example.com",
            "protocols": ["http", "https"],
        },
    )

    assert response.status_code == 201, response.text
    body = response.json()
    assert body["name"] == "Allow example"
    assert body["rule_type"] == "domain"
    assert isinstance(body["created_at"], str)
    assert body["created_at"]


@pytest.mark.asyncio
async def test_list_scope_rules_returns_serialized_created_at(scope_client):
    created = await scope_client.post(
        "/api/scope/",
        json={
            "name": "Allow API",
            "rule_type": "domain",
            "pattern": "api.example.com",
        },
    )
    assert created.status_code == 201, created.text

    response = await scope_client.get("/api/scope/")

    assert response.status_code == 200, response.text
    rules = response.json()
    assert len(rules) == 1
    assert rules[0]["pattern"] == "api.example.com"
    assert isinstance(rules[0]["created_at"], str)
