"""BUG-11 regression: a ``%`` in the SQLite path must not stop Alembic.

``alembic/env.py`` used to hand the URL to ``config.set_main_option``, and
``configparser`` reads ``%`` as interpolation syntax. Everything after the
``%`` (a Windows profile, a temp folder, a password) raised ``ValueError``
inside env.py, so the migration never ran. ``init_db()`` then fell back to
``create_all`` and left ``alembic_version`` unset, which hides the failure and
blocks every later migration.
"""
import os
import sqlite3
import subprocess
import sys
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parent.parent


def test_percent_in_database_path_still_records_the_revision(tmp_path):
    db_dir = tmp_path / "100% home"
    db_dir.mkdir()
    db_file = db_dir / "nyx.db"

    env = {
        **os.environ,
        "PYTHONPATH": str(BACKEND_DIR),
        "DATABASE_URL": f"sqlite+aiosqlite:///{db_file.as_posix()}",
        "SECRET_KEY": "bug11-percent-secret",
    }
    env.pop("NYX_SQLCIPHER_KEY", None)

    result = subprocess.run(
        [
            sys.executable,
            "-c",
            "import asyncio; from core.storage.database import init_db; "
            "asyncio.run(init_db())",
        ],
        cwd=str(BACKEND_DIR),
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
    )

    assert result.returncode == 0, result.stdout[-2000:] + result.stderr[-3000:]
    with sqlite3.connect(db_file) as conn:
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
    cfg.set_main_option("script_location", str(BACKEND_DIR / "alembic"))
    script = ScriptDirectory.from_config(cfg)
    assert versions == set(script.get_heads())
