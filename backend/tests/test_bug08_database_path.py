"""BUG-08 regression: the SQLite database path must not depend on the CWD.

The default ``sqlite+aiosqlite:///nyx.db`` used to resolve against whatever
directory the backend was launched from, while Alembic always ran with
``cwd=backend``. Launching from two folders silently produced two databases:
one empty (no scope rules, no audit trail), the other migrated. These tests pin
the canonical resolver, the legacy adoption, the audit path, and the Alembic
hand-off to the same absolute file.
"""
import os
import queue
import sqlite3
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
from pydantic import ValidationError

import core.config as config_module
from core.config import Settings

BACKEND_DIR = Path(config_module.__file__).resolve().parent.parent


def _settings(**overrides) -> Settings:
    values = {
        "NYX_HOME": "",
        "DATABASE_URL": "sqlite+aiosqlite:///nyx.db",
    }
    values.update(overrides)
    return Settings(_env_file=None, **values)


def _sqlite_url(path: Path) -> str:
    return f"sqlite+aiosqlite:///{path.as_posix()}"


def test_relative_sqlite_path_is_absolute_and_cwd_independent(tmp_path, monkeypatch):
    home = tmp_path / "home"
    first = tmp_path / "first"
    second = tmp_path / "second"
    first.mkdir()
    second.mkdir()

    monkeypatch.chdir(first)
    one = _settings(NYX_HOME=str(home))
    monkeypatch.chdir(second)
    two = _settings(NYX_HOME=str(home))

    expected = (home / "nyx.db").resolve()
    assert one.sqlite_path == expected
    assert two.sqlite_path == expected
    assert one.DATABASE_URL == two.DATABASE_URL
    assert one.sqlite_path.is_absolute()
    assert not (first / "nyx.db").exists()
    assert not (second / "nyx.db").exists()


def test_default_sqlite_path_lives_under_backend_data(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)

    settings = _settings(NYX_HOME="")

    assert settings.sqlite_path == (BACKEND_DIR / "data" / "nyx.db").resolve()
    assert not (tmp_path / "nyx.db").exists()


def test_absolute_sqlite_path_is_preserved(tmp_path):
    absolute = tmp_path / "custom" / "nyx.db"
    absolute.parent.mkdir()

    settings = _settings(
        NYX_HOME=str(tmp_path / "home"),
        DATABASE_URL=_sqlite_url(absolute),
    )

    assert settings.sqlite_path == absolute.resolve()


def test_non_sqlite_and_memory_urls_are_untouched():
    postgres = "postgresql+asyncpg://nyx:nyx@localhost:5432/nyx"
    settings = _settings(DATABASE_URL=postgres)
    assert settings.DATABASE_URL == postgres
    assert settings.sqlite_path is None

    memory = _settings(DATABASE_URL="sqlite+aiosqlite:///:memory:")
    assert memory.DATABASE_URL == "sqlite+aiosqlite:///:memory:"
    assert memory.sqlite_path is None


def test_relative_nyx_home_is_rejected(tmp_path):
    with pytest.raises(ValidationError):
        _settings(NYX_HOME="relative-data")


def test_relative_path_cannot_escape_the_data_dir(tmp_path):
    with pytest.raises(ValidationError):
        _settings(
            NYX_HOME=str(tmp_path / "home"),
            DATABASE_URL="sqlite+aiosqlite:///../escape.db",
        )


def test_legacy_backend_db_is_adopted_once(tmp_path, monkeypatch):
    from core.storage import database as database_module
    from core.storage.database import adopt_legacy_sqlite_database

    # Pin the SQLite adoption path even when the suite runs on PostgreSQL
    # (the module flag is read once at import time).
    monkeypatch.setattr(database_module, "_is_sqlite", True)

    legacy = tmp_path / "backend" / "nyx.db"
    legacy.parent.mkdir()
    with sqlite3.connect(legacy) as conn:
        conn.execute("CREATE TABLE marker (value TEXT)")
        conn.execute("INSERT INTO marker VALUES ('old')")

    target = tmp_path / "data" / "nyx.db"
    assert adopt_legacy_sqlite_database(legacy=legacy, target=target) is True

    with sqlite3.connect(target) as conn:
        assert conn.execute("SELECT value FROM marker").fetchone() == ("old",)
        conn.execute("INSERT INTO marker VALUES ('new')")

    # An existing canonical DB is never overwritten by the legacy file.
    assert adopt_legacy_sqlite_database(legacy=legacy, target=target) is False
    with sqlite3.connect(target) as conn:
        assert conn.execute("SELECT COUNT(*) FROM marker").fetchone()[0] == 2
    assert legacy.exists()


def test_encrypted_legacy_db_is_not_adopted(tmp_path, monkeypatch):
    from core.storage import database as database_module

    legacy = tmp_path / "backend" / "nyx.db"
    legacy.parent.mkdir()
    with sqlite3.connect(legacy):
        pass
    target = tmp_path / "data" / "nyx.db"

    monkeypatch.setattr(database_module, "is_sqlcipher_available", lambda: True)

    assert database_module.adopt_legacy_sqlite_database(
        legacy=legacy, target=target
    ) is False
    assert not target.exists()


def test_audit_emergency_flush_writes_to_canonical_path(tmp_path, monkeypatch):
    from core import audit

    db = tmp_path / "audit.db"
    with sqlite3.connect(db) as conn:
        conn.execute(
            "CREATE TABLE audit_trail "
            "(ts TEXT, actor TEXT, action TEXT, target TEXT, result TEXT, detail TEXT)"
        )

    pending = queue.Queue()
    pending.put({
        "ts": "2026-01-01T00:00:00+00:00",
        "actor": "nyx-operator",
        "action": "test.flush",
        "target": "https://example.test/",
        "result": "success",
        "detail": "from the emergency flush",
    })
    monkeypatch.setattr(audit, "_audit_task", None)
    monkeypatch.setattr(audit, "_audit_queue", pending)
    monkeypatch.setattr("core.config.settings", SimpleNamespace(sqlite_path=db))

    assert audit.flush_audit_sync() == 1

    with sqlite3.connect(db) as conn:
        assert conn.execute(
            "SELECT action, result FROM audit_trail"
        ).fetchone() == ("test.flush", "success")


def test_init_db_ignores_a_planted_cwd_database(tmp_path):
    home = tmp_path / "home"
    home.mkdir()
    cwd = tmp_path / "cwd"
    cwd.mkdir()

    # Pre-create the canonical file (empty) so legacy adoption is skipped.
    with sqlite3.connect(home / "nyx.db"):
        pass

    planted = cwd / "nyx.db"
    with sqlite3.connect(planted) as conn:
        conn.execute("CREATE TABLE planted_marker (value TEXT)")
        conn.execute("INSERT INTO planted_marker VALUES ('attacker')")
    planted_before = planted.read_bytes()

    env = {
        **os.environ,
        "PYTHONPATH": str(BACKEND_DIR),
        "NYX_HOME": str(home),
        "DATABASE_URL": "sqlite+aiosqlite:///nyx.db",
        "SECRET_KEY": "bug08-test-secret",
    }
    env.pop("NYX_SQLCIPHER_KEY", None)

    result = subprocess.run(
        [
            sys.executable,
            "-c",
            "import asyncio; from core.storage.database import init_db; "
            "asyncio.run(init_db())",
        ],
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
    )

    assert result.returncode == 0, result.stdout[-2000:] + result.stderr[-3000:]
    # The CWD file is neither opened nor modified.
    assert planted.read_bytes() == planted_before
    with sqlite3.connect(planted) as conn:
        assert conn.execute("SELECT COUNT(*) FROM planted_marker").fetchone()[0] == 1

    # The real database was migrated in the canonical location.
    with sqlite3.connect(home / "nyx.db") as conn:
        tables = {
            row[0]
            for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")
        }
        versions = conn.execute("SELECT version_num FROM alembic_version").fetchall()
    assert "findings" in tables
    assert versions


def test_alembic_ini_does_not_hardcode_a_relative_database():
    ini = (BACKEND_DIR / "alembic.ini").read_text(encoding="utf-8")
    assert "sqlite+aiosqlite:///nyx.db" not in ini


def test_percent_in_database_path_still_records_the_revision(tmp_path):
    """A ``%`` in the path must not stop Alembic before it runs.

    ``alembic/env.py`` used to hand the URL to ``config.set_main_option``, and
    ``configparser`` reads ``%`` as interpolation syntax. Everything after the
    ``%`` (a Windows profile, a temp folder, a password) raised
    ``ValueError`` inside env.py, so the migration never ran. ``init_db()``
    then fell back to ``create_all`` and left ``alembic_version`` unset, which
    hides the failure and blocks every later migration.
    """
    home = tmp_path / "100% home"
    home.mkdir()

    # Pre-create the canonical file so legacy adoption is skipped and Alembic
    # is the only thing that can populate the schema.
    with sqlite3.connect(home / "nyx.db"):
        pass

    env = {
        **os.environ,
        "PYTHONPATH": str(BACKEND_DIR),
        "NYX_HOME": str(home),
        "DATABASE_URL": "sqlite+aiosqlite:///nyx.db",
        "SECRET_KEY": "bug08-percent-secret",
    }
    env.pop("NYX_SQLCIPHER_KEY", None)

    result = subprocess.run(
        [
            sys.executable,
            "-c",
            "import asyncio; from core.storage.database import init_db; "
            "asyncio.run(init_db())",
        ],
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
    )

    assert result.returncode == 0, result.stdout[-2000:] + result.stderr[-3000:]
    with sqlite3.connect(home / "nyx.db") as conn:
        tables = {
            row[0]
            for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")
        }
        versions = {
            row[0] for row in conn.execute("SELECT version_num FROM alembic_version")
        }
    assert "findings" in tables

    from alembic.config import Config
    from alembic.script import ScriptDirectory

    cfg = Config(str(BACKEND_DIR / "alembic.ini"))
    # "script_location = alembic" is relative to the process CWD, and the CI
    # runs pytest from the repository root. Pin it to the backend copy.
    cfg.set_main_option("script_location", str(BACKEND_DIR / "alembic"))
    script = ScriptDirectory.from_config(cfg)
    assert versions == set(script.get_heads())
