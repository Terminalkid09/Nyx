"""A fresh database built only from Alembic must contain every model table.

``authorization_profiles`` used to exist only because ``create_all`` created it
after the migrations. A real deployment that runs ``alembic upgrade head`` and
nothing else would then fail every RoE lookup.
"""
import os
import sqlite3
import subprocess
import sys
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parents[1]


def test_alembic_head_creates_authorization_profiles(tmp_path):
    db_path = tmp_path / "migration.db"
    env = {
        **os.environ,
        "DATABASE_URL": f"sqlite+aiosqlite:///{db_path.as_posix()}",
    }
    result = subprocess.run(
        [sys.executable, "-m", "alembic", "upgrade", "head"],
        cwd=BACKEND_DIR,
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert result.returncode == 0, result.stdout + result.stderr

    con = sqlite3.connect(db_path)
    try:
        tables = {
            row[0]
            for row in con.execute(
                "select name from sqlite_master where type='table'"
            )
        }
        assert "authorization_profiles" in tables
        columns = {
            row[1]
            for row in con.execute("pragma table_info(authorization_profiles)")
        }
        assert {
            "id", "name", "targets", "exclusions", "window_start",
            "window_end", "max_rps", "signature", "active", "created_at",
        } <= columns

        request_columns = {
            row[1] for row in con.execute("pragma table_info(requests)")
        }
        assert {
            "source", "parent_id", "raw_request", "raw_response",
            "query", "scheme", "port", "timing", "redirect_chain",
            "set_cookie", "response_http_version", "tls_alpn", "tls_sni",
            "proxy_used",
        } <= request_columns

        job_columns = {
            row[1] for row in con.execute("pragma table_info(fuzz_jobs)")
        }
        assert "options" in job_columns

        expected_remote_tables = {
            "network_roe_profiles": {
                "id", "name", "targets", "exclusions", "ports", "protocols",
                "window_start", "window_end", "max_peers", "max_sessions",
                "signature", "active", "created_at",
            },
            "network_scope_rules": {
                "id", "session_id", "enabled", "name", "rule_type", "cidr",
                "ports", "protocols", "order", "created_at",
            },
            "remote_interception_sessions": {
                "id", "provider_id", "session_id", "roe_profile_id", "status",
                "authorization_snapshot", "provider_config", "error_code",
                "error_detail", "created_at", "started_at", "stopped_at",
                "updated_at",
            },
            "remote_rollback_journal": {
                "id", "remote_session_id", "step_order", "operation",
                "resource_type", "resource_ref", "before_state",
                "applied_state", "status", "error", "created_at", "updated_at",
            },
        }
        for table, expected_columns in expected_remote_tables.items():
            assert table in tables
            actual_columns = {
                row[1] for row in con.execute(f"pragma table_info({table})")
            }
            assert expected_columns <= actual_columns
    finally:
        con.close()
