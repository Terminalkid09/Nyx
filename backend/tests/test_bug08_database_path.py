"""Issue #11 (BUG-08): CWD-independent SQLite path and Alembic on Windows paths.

These tests use real subprocesses, real SQLite files and the real Alembic
upgrade. They cover:

* canonical path under backend/data (or absolute NYX_HOME), never process CWD;
* relative paths preserved for display but anchored to the canonical dir;
* relative NYX_HOME rejected instead of silently using CWD;
* legacy backend/nyx.db adopted once, including WAL/SHM sidecars;
* encrypted legacy DB not adopted when SQLCipher is active;
* audit emergency flush writes to the canonical DB;
* Alembic succeeds through a Windows path containing ``%``;
* a planted nyx.db in the process CWD is neither read nor modified;
* a failing Alembic migration is logged as ERROR and never reported as success.
"""
import os
import sqlite3
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
from pydantic import ValidationError
from sqlalchemy.engine import make_url

from core import config as config_module
from core.config import Settings

BACKEND_DIR = Path(__file__).resolve().parents[1]


def _settings(**values):
    return Settings(_env_file=None, **values)


def test_default_sqlite_path_lives_under_backend_data(monkeypatch):
    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.delenv("NYX_HOME", raising=False)
    resolved = _settings(NYX_HOME="").sqlite_path
    assert resolved is not None
    assert resolved.is_absolute()
    assert resolved.name == "nyx.db"
    assert resolved.parent == (BACKEND_DIR / "data").resolve()


def test_relative_sqlite_path_is_absolute_and_cwd_independent(tmp_path, monkeypatch):
    monkeypatch.delenv("NYX_HOME", raising=False)
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.chdir(tmp_path)

    # A relative URL is canonicalized to an absolute path under NYX_HOME,
    # never against the process CWD. Compare the parsed path: SQLAlchemy 2.1
    # renders the Windows drive colon as C%3A, older versions keep C:.
    one = _settings(DATABASE_URL="sqlite+aiosqlite:///nyx.db", NYX_HOME=str(home))
    expected = (home / "nyx.db").resolve()
    assert one.sqlite_path == expected
    assert Path(make_url(one.DATABASE_URL).database) == expected

    monkeypatch.chdir(BACKEND_DIR)
    two = _settings(DATABASE_URL="sqlite+aiosqlite:///nyx.db", NYX_HOME=str(home))
    assert one.sqlite_path == two.sqlite_path == expected
    assert one.DATABASE_URL == two.DATABASE_URL
    assert Path(make_url(two.DATABASE_URL).database) == expected


def test_absolute_sqlite_path_is_preserved(tmp_path):
    db_file = (tmp_path / "custom.sqlite").resolve()
    settings = _settings(DATABASE_URL=f"sqlite+aiosqlite:///{db_file.as_posix()}")

    assert settings.sqlite_path == db_file
    assert settings.DATABASE_URL == f"sqlite+aiosqlite:///{db_file.as_posix()}"


def test_relative_nyx_home_is_rejected(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    with pytest.raises(ValidationError):
        _settings(DATABASE_URL="sqlite+aiosqlite:///nyx.db", NYX_HOME="relative-data")


def test_non_sqlite_url_passes_through_unchanged(monkeypatch):
    monkeypatch.setenv("NYX_HOME", "/tmp/ignored-for-postgres")
    url = "postgresql+asyncpg://nyx:nyx@localhost:5432/nyx_test"

    settings = _settings(DATABASE_URL=url, NYX_HOME="")

    assert settings.DATABASE_URL == url
    assert settings.sqlite_path is None


def test_legacy_backend_db_is_adopted_once(tmp_path, monkeypatch):
    import core.storage.database as database_module

    canonical = tmp_path / "home" / "nyx.db"
    canonical.parent.mkdir()
    legacy = BACKEND_DIR / "nyx.db"
    legacy_backup = legacy.with_suffix(".db.bug08-test-backup")
    if legacy_backup.exists():
        legacy_backup.unlink()

    settings = _settings(
        DATABASE_URL=f"sqlite+aiosqlite:///{canonical.as_posix()}",
        NYX_HOME=str(tmp_path / "home"),
    )
    monkeypatch.setattr(database_module, "settings", settings)
    monkeypatch.setattr(database_module, "_is_sqlite", True)
    monkeypatch.setattr(database_module, "is_sqlcipher_available", lambda: False)
    monkeypatch.setattr(
        database_module,
        "_legacy_sqlite_path",
        lambda: legacy,
    )

    if legacy.exists():
        legacy.rename(legacy_backup)
    legacy.write_bytes(b"legacy-db")
    try:
        assert database_module.adopt_legacy_sqlite_database() is True
        assert canonical.read_bytes() == b"legacy-db"
        assert legacy.exists()  # retired, not deleted
        assert database_module.adopt_legacy_sqlite_database() is False
    finally:
        for suffix in ("", "-wal", "-shm"):
            p = legacy.with_name(legacy.name + suffix)
            if p.exists() and p != legacy_backup:
                p.unlink()
        if legacy_backup.exists():
            legacy_backup.rename(legacy)


def test_encrypted_legacy_db_is_not_adopted(tmp_path, monkeypatch):
    import core.storage.database as database_module

    canonical = tmp_path / "home" / "nyx.db"
    canonical.parent.mkdir()
    legacy = BACKEND_DIR / "nyx.db"
    legacy_backup = legacy.with_suffix(".db.bug08-enc-test-backup")
    if legacy_backup.exists():
        legacy_backup.unlink()

    settings = _settings(
        DATABASE_URL=f"sqlite+aiosqlite:///{canonical.as_posix()}",
        NYX_HOME=str(tmp_path / "home"),
    )
    monkeypatch.setattr(database_module, "settings", settings)
    monkeypatch.setattr(database_module, "_is_sqlite", True)
    monkeypatch.setattr(database_module, "is_sqlcipher_available", lambda: True)
    monkeypatch.setattr(database_module, "_legacy_sqlite_path", lambda: legacy)

    if legacy.exists():
        legacy.rename(legacy_backup)
    legacy.write_bytes(b"encrypted-legacy")
    try:
        assert database_module.adopt_legacy_sqlite_database() is False
        assert not canonical.exists()
    finally:
        if legacy.exists():
            legacy.unlink()
        if legacy_backup.exists():
            legacy_backup.rename(legacy)


def test_audit_emergency_flush_writes_to_canonical_path(tmp_path, monkeypatch):
    from core import audit

    db_file = tmp_path / "canonical-nyx.db"
    with sqlite3.connect(db_file) as conn:
        conn.execute(
            "CREATE TABLE audit_trail (id INTEGER PRIMARY KEY AUTOINCREMENT, "
            "ts TEXT, actor TEXT, action TEXT, target TEXT, result TEXT, detail TEXT)"
        )

    monkeypatch.setattr(
        "core.config.settings", SimpleNamespace(sqlite_path=db_file)
    )
    audit.log_audit("bug08.test", target="canonical")
    flushed = audit.flush_audit_sync()

    assert flushed >= 1
    with sqlite3.connect(db_file) as conn:
        rows = conn.execute(
            "SELECT action, target FROM audit_trail WHERE action = 'bug08.test'"
        ).fetchall()
    assert ("bug08.test", "canonical") in rows


def _subprocess_env(tmp_path: Path, *, nyx_home: Path) -> dict[str, str]:
    env = {
        "PATH": os.environ.get("PATH", ""),
        "PYTHONPATH": str(BACKEND_DIR),
        "NYX_HOME": str(nyx_home),
        "DATABASE_URL": "sqlite+aiosqlite:///nyx.db",
        "SECRET_KEY": "bug08-test-secret-key",
        "PYTHONIOENCODING": "utf-8",
        "NYX_SKIP_OS_CLEANUP": "1",
    }
    for name in ("SYSTEMROOT", "WINDIR", "PATHEXT", "COMSPEC", "HOME", "USERPROFILE"):
        if name in os.environ:
            env[name] = os.environ[name]
    env.pop("NYX_SQLCIPHER_KEY", None)
    return env


def test_alembic_ini_does_not_hardcode_a_relative_database():
    ini = (BACKEND_DIR / "alembic.ini").read_text(encoding="utf-8")
    active = [
        line.strip()
        for line in ini.splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]
    assert not any(line.startswith("sqlalchemy.url") for line in active)


def test_percent_in_database_path_still_records_the_revision(tmp_path):
    home = tmp_path / "100% home"
    home.mkdir()
    db_file = home / "nyx.db"
    with sqlite3.connect(db_file) as conn:
        conn.execute("CREATE TABLE marker (value TEXT)")
        conn.execute("INSERT INTO marker VALUES ('keep')")

    result = subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "import asyncio\n"
                "from core.storage.database import init_db\n"
                "asyncio.run(init_db())\n"
            ),
        ],
        cwd=str(tmp_path),
        env=_subprocess_env(tmp_path, nyx_home=home),
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert result.returncode == 0, result.stderr or result.stdout

    with sqlite3.connect(db_file) as conn:
        version = conn.execute("SELECT version_num FROM alembic_version").fetchone()
        marker = conn.execute("SELECT value FROM marker").fetchone()
    assert version and version[0]
    assert marker == ("keep",)


def test_init_db_ignores_a_planted_cwd_database(tmp_path):
    home = tmp_path / "home"
    home.mkdir()
    cwd = tmp_path / "untrusted-cwd"
    cwd.mkdir()
    planted = cwd / "nyx.db"
    with sqlite3.connect(planted) as conn:
        conn.execute("CREATE TABLE planted (value TEXT)")
        conn.execute("INSERT INTO planted VALUES ('do-not-touch')")
    before = planted.read_bytes()

    result = subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "import asyncio\n"
                "from core.storage.database import init_db\n"
                "asyncio.run(init_db())\n"
            ),
        ],
        cwd=str(cwd),
        env=_subprocess_env(tmp_path, nyx_home=home),
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert result.returncode == 0, result.stderr or result.stdout

    canonical = home / "nyx.db"
    assert canonical.exists()
    with sqlite3.connect(canonical) as conn:
        tables = {
            row[0]
            for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")
        }
        revision = conn.execute("SELECT version_num FROM alembic_version").fetchone()
    assert "findings" in tables
    assert revision and revision[0]

    # The planted database and its WAL sidecars are untouched.
    assert planted.read_bytes() == before
    assert not (cwd / "nyx.db-wal").exists()
    assert not (cwd / "nyx.db-shm").exists()


def test_failed_alembic_migration_is_logged_and_not_reported_as_success(tmp_path):
    home = tmp_path / "home"
    home.mkdir()
    db_file = home / "nyx.db"
    # A version table pointing at an unknown revision makes `alembic upgrade
    # head` exit non-zero while the fallback create_all still has to run.
    with sqlite3.connect(db_file) as conn:
        conn.execute(
            "CREATE TABLE alembic_version (version_num VARCHAR(32) NOT NULL)"
        )
        conn.execute("INSERT INTO alembic_version VALUES ('deadbeef0000')")

    result = subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "import asyncio\n"
                "from core.storage.database import init_db\n"
                "asyncio.run(init_db())\n"
            ),
        ],
        cwd=str(tmp_path),
        env=_subprocess_env(tmp_path, nyx_home=home),
        capture_output=True,
        text=True,
        timeout=120,
    )
    logs = result.stdout + result.stderr
    assert result.returncode == 0, logs

    assert "Alembic migration failed" in logs
    assert "WITHOUT an Alembic revision" in logs
    assert "Database migrations applied successfully" not in logs
    assert "Database schema verified (create_all)" not in logs

    with sqlite3.connect(db_file) as conn:
        tables = {
            row[0]
            for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")
        }
    assert "findings" in tables


def test_fresh_start_creates_no_database_in_the_process_cwd(tmp_path):
    home = tmp_path / "home"
    home.mkdir()
    cwd = tmp_path / "fresh-cwd"
    cwd.mkdir()

    result = subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "import asyncio\n"
                "from core.storage.database import init_db\n"
                "asyncio.run(init_db())\n"
            ),
        ],
        cwd=str(cwd),
        env=_subprocess_env(tmp_path, nyx_home=home),
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert result.returncode == 0, result.stderr or result.stdout
    assert not (cwd / "nyx.db").exists()
    assert (home / "nyx.db").exists()
