"""§11.8 — triage state, retest dates, NIS2/ISO reports and branding."""
import uuid

import pytest
import pytest_asyncio
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from core.storage.models import Base, Finding, Request, Session, SeverityEnum
from modules.compliance.reporter import ComplianceReportGenerator
from reporter.service import ReporterService


@pytest_asyncio.fixture
async def triage_client():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    session_maker = async_sessionmaker(
        engine, class_=AsyncSession, expire_on_commit=False
    )
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    async with session_maker() as db:
        session = Session(name="triage")
        db.add(session)
        await db.flush()
        captured = Request(
            session_id=session.id,
            method="GET",
            url="https://example.test/search?q=1",
            host="example.test",
            path="/search",
            request_headers={},
        )
        db.add(captured)
        await db.flush()
        finding = Finding(
            session_id=session.id,
            request_id=captured.id,
            module="active_sqli",
            severity=SeverityEnum.HIGH,
            title="SQL injection",
            description="error-based",
            cwe="CWE-89",
            cvss_score=7.5,
        )
        db.add(finding)
        await db.commit()
        finding_id, session_id = finding.id, session.id

    from api.deps import get_db
    from api.routes.scanner import router

    async def _get_db():
        async with session_maker() as db:
            yield db

    app = FastAPI()
    app.include_router(router)
    app.dependency_overrides[get_db] = _get_db
    client = AsyncClient(transport=ASGITransport(app=app), base_url="http://test")
    try:
        yield client, session_maker, finding_id, session_id
    finally:
        await client.aclose()
        await engine.dispose()


@pytest.mark.asyncio
async def test_list_exposes_triage_fields(triage_client):
    client, _, finding_id, _ = triage_client
    resp = await client.get("/api/findings")
    assert resp.status_code == 200
    item = resp.json()["items"][0]
    assert item["id"] == str(finding_id)
    assert item["is_false_positive"] is False
    assert item["retest_status"] is None


@pytest.mark.asyncio
async def test_patch_edits_severity_cvss_and_false_positive(triage_client):
    client, session_maker, finding_id, _ = triage_client
    resp = await client.patch(
        f"/api/findings/{finding_id}",
        json={"severity": "low", "cvss_score": 3.1, "is_false_positive": True},
    )

    assert resp.status_code == 200
    data = resp.json()
    assert data["severity"] == "low"
    assert data["cvss_score"] == 3.1
    assert data["is_false_positive"] is True

    async with session_maker() as db:
        stored = await db.get(Finding, finding_id)
    assert stored.severity == SeverityEnum.LOW
    assert stored.is_false_positive is True


@pytest.mark.asyncio
async def test_retest_records_status_and_date(triage_client):
    client, _, finding_id, _ = triage_client
    resp = await client.post(
        f"/api/findings/{finding_id}/retest",
        json={"status": "fixed", "evidence": "2026-12-13: no longer reproducible"},
    )

    assert resp.status_code == 200
    data = resp.json()
    assert data["retest_status"] == "fixed"
    assert data["retested_at"]
    assert "no longer reproducible" in data["evidence"]


@pytest.mark.asyncio
async def test_compliance_excludes_false_positives_by_default(triage_client):
    _, session_maker, finding_id, session_id = triage_client
    async with session_maker() as db:
        finding = await db.get(Finding, finding_id)
        finding.is_false_positive = True
        await db.commit()

        hidden = await ComplianceReportGenerator(db).generate_owasp_report()
        shown = await ComplianceReportGenerator(
            db, include_false_positives=True
        ).generate_owasp_report()

    assert hidden["summary"]["total_findings"] == 0
    assert shown["summary"]["total_findings"] == 1
    assert hidden["framework"] == "OWASP Top 10 2021"


@pytest.mark.asyncio
async def test_nis2_and_iso27001_reports(triage_client):
    _, session_maker, _, _ = triage_client
    async with session_maker() as db:
        gen = ComplianceReportGenerator(db)
        nis2 = await gen.generate_nis2_report()
        iso = await gen.generate_iso27001_report()
        full = await gen.generate_full_report()

    assert nis2["framework"] == "NIS2 Article 21"
    assert nis2["summary"]["total_controls"] == 10
    assert nis2["measures"]
    assert iso["framework"] == "ISO/IEC 27001:2022 Annex A"
    assert iso["summary"]["total_controls"] == 7
    assert iso["controls"]
    assert {"nis2", "iso_27001"} <= set(full)


@pytest.mark.asyncio
async def test_branded_report_uses_name_color_and_logo():
    report = ReporterService()
    html = (
        await report.generate(
            session_id=uuid.uuid4(),
            findings=[],
            request_count=0,
            format="html",
            brand_name="Acme Security",
            brand_color="#123456",
            logo_url="https://example.test/logo.png",
        )
    ).decode()

    assert "Acme Security" in html
    assert "#123456" in html
    assert "https://example.test/logo.png" in html


@pytest.mark.asyncio
async def test_report_rejects_invalid_brand_color():
    with pytest.raises(ValueError, match="brand_color"):
        await ReporterService().generate(
            session_id=uuid.uuid4(),
            findings=[],
            request_count=0,
            brand_color="red",
        )
