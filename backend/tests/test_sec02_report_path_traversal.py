"""SEC-02: report filenames must stay inside the reporter's reports directory.

``GET /api/automations/reports/{filename}`` takes the filename straight from
the URL. Before this fix it was joined to ``reports_dir`` without validation,
so ``../``, ``..\\``, absolute paths, Windows drive paths and symlinks let a
local caller read any ``.json``/``.html``/``.md`` file on the machine.

These tests replay the payloads an attacker would send and assert that the
content outside the reports directory is never returned. They are read-only:
the canary file lives in pytest's temp directory and nothing is modified.
"""
import json
import uuid
from pathlib import Path
from urllib.parse import quote

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

CANARY = "SEC02_CANARY_VALUE"


@pytest.fixture
def reporter(tmp_path):
    from reporter.service import ReporterService

    svc = ReporterService()
    reports_dir = tmp_path / "reports"
    reports_dir.mkdir()
    svc.reports_dir = reports_dir
    return svc


@pytest.fixture
def canary(tmp_path):
    path = tmp_path / "outside_secret.json"
    path.write_text(json.dumps({"secret": CANARY}))
    return path


def traversal_payloads(canary: Path) -> list[str]:
    """Names an attacker would try, exactly as the service receives them."""
    return [
        "../outside_secret.json",
        "..\\outside_secret.json",
        "subdir/../outside_secret.json",
        "subdir\\..\\outside_secret.json",
        str(canary),                       # absolute Windows path
        f"C:{canary.name}",                # drive-relative path
        f"\\\\?\\{canary}",                # extended-length/UNC form
        f"\\\\localhost\\share\\{canary.name}",
        "outside_secret.json\x00.json",    # NUL truncation attempt
        "outside_secret.json:stream",      # NTFS alternate data stream
        "..",
        ".",
        "",
    ]


class TestReporterServiceContainment:
    def test_rejects_every_traversal_payload(self, reporter, canary):
        for payload in traversal_payloads(canary):
            assert reporter.get_report_content(payload) is None, repr(payload)

    def test_never_returns_the_canary(self, reporter, canary):
        result = reporter.get_report_content(str(canary))
        assert result is None, "absolute path escaped the reports directory"

    def test_rejects_symlink_escaping_reports_dir(self, reporter, canary):
        link = reporter.reports_dir / "alias.json"
        try:
            link.symlink_to(canary)
        except (OSError, NotImplementedError):
            pytest.skip("symlink creation is not permitted on this host")
        assert reporter.get_report_content("alias.json") is None

    def test_reads_json_inside_reports_dir(self, reporter):
        (reporter.reports_dir / "report_ok.json").write_text('{"ok": true}')
        assert reporter.get_report_content("report_ok.json") == {"ok": True}

    def test_reads_html_inside_reports_dir(self, reporter):
        (reporter.reports_dir / "report_ok.html").write_text("<html>ok</html>")
        assert reporter.get_report_content("report_ok.html") == {
            "content": "<html>ok</html>",
            "format": "html",
        }

    def test_still_rejects_unknown_extensions_inside_reports_dir(self, reporter):
        (reporter.reports_dir / "secret.txt").write_text(CANARY)
        assert reporter.get_report_content("secret.txt") is None

    def test_list_reports_still_lists_generated_names(self, reporter):
        (reporter.reports_dir / "report_ok.json").write_text("{}")
        assert [r["filename"] for r in reporter.list_reports()] == ["report_ok.json"]


class TestAutoReportServiceContainment:
    """The thin wrapper must not bypass the service-level check."""

    def test_rejects_traversal_to_real_config_file(self):
        from modules.automations.auto_report import AutoReportService

        service = AutoReportService()
        for payload in ("../data/scan_policies.json", "..\\data\\scan_policies.json"):
            assert service.get_report_content(payload) is None, payload

    def test_rejects_absolute_path(self, canary):
        from modules.automations.auto_report import AutoReportService

        assert AutoReportService().get_report_content(str(canary)) is None


class TestRouteValidation:
    """The route rejects path characters before the service is even reached."""

    @pytest.fixture
    def client(self):
        from api.routes.automations import router

        app = FastAPI()
        app.include_router(router)
        return TestClient(app)

    @pytest.mark.parametrize(
        "url",
        [
            "/api/automations/reports/..%5Cdata%5Cscan_policies.json",
            "/api/automations/reports/..%5C..%5Cnyx.secret",
            "/api/automations/reports/C%3A%5CWindows%5Cwin.ini",
            "/api/automations/reports/report.json%00.html",
            "/api/automations/reports/report.json%3Astream",
        ],
    )
    def test_separator_payloads_are_rejected(self, client, url):
        r = client.get(url)
        assert r.status_code == 422, (url, r.status_code, r.text)

    def test_valid_generated_name_is_served(self, client, reporter, monkeypatch):
        # The route builds its own ReporterService; point its directory at the
        # isolated fixture so the test never touches backend/reports.
        import reporter.service as reporter_module

        monkeypatch.setattr(
            reporter_module.ReporterService,
            "__init__",
            lambda self: setattr(self, "reports_dir", reporter.reports_dir),
        )
        (reporter.reports_dir / "report_ok.json").write_text('{"ok": true}')
        r = client.get("/api/automations/reports/report_ok.json")
        assert r.status_code == 200
        assert r.json() == {"ok": True}


class TestHTTPEndpoint:
    """End-to-end attempts against the real application route."""

    @pytest.fixture
    def client(self):
        from core.api_auth import API_KEY
        from main import app

        return TestClient(app), {"X-API-Key": API_KEY}

    @pytest.mark.parametrize(
        "url",
        [
            "..%5Cdata%5Cscan_policies.json",
            "..%5C..%5Cnyx.secret",
            "..%5C..%5Crequirements.txt",
            "..%2Fdata%2Fscan_policies.json",
            "..%2F..%2Fpackage.json",
            "%2e%2e%5cdata%5cscan_policies.json",
            "..%252F..%252Fpackage.json",
            "report.json%00.html",
        ],
    )
    def test_relative_traversal_is_not_served(self, client, url):
        c, headers = client
        r = c.get(f"/api/automations/reports/{url}", headers=headers)
        assert r.status_code in (404, 422), (url, r.status_code, r.text)
        assert CANARY not in r.text

    def test_absolute_path_cannot_exfiltrate_canary(self, client, canary):
        c, headers = client
        for encoded in (
            quote(str(canary), safe=""),
            quote("\\\\?\\" + str(canary), safe=""),
        ):
            r = c.get(f"/api/automations/reports/{encoded}", headers=headers)
            assert r.status_code in (404, 422), (encoded, r.status_code)
            assert CANARY not in r.text, "canary content leaked over HTTP"

    def test_valid_report_round_trip_over_http(self, client):
        c, headers = client
        from reporter.service import ReporterService

        reports_dir = ReporterService().reports_dir
        name = f"sec02_valid_{uuid.uuid4().hex}.json"
        path = reports_dir / name
        path.write_text(json.dumps({"ok": True}))
        try:
            r = c.get(f"/api/automations/reports/{name}", headers=headers)
            assert r.status_code == 200
            assert r.json() == {"ok": True}
        finally:
            path.unlink(missing_ok=True)
