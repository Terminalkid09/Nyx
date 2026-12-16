"""Issue #5: upgrading an existing database makes the fuzz-job pointer nullable.

The migration must run against a database created at the previous head that
already holds a fuzz job, keep its template/results, and allow retention to
clear base_request_id afterwards.
"""
import asyncio
import os
import sqlite3
import subprocess
import sys
import uuid
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parent.parent
PREVIOUS_HEAD = "b9e4f1c7d2a8"


def _database_url(db_file: Path) -> str:
    return f"sqlite+aiosqlite:///{db_file.as_posix()}"


def _alembic(db_file: Path, target: str) -> None:
    env = {
        **os.environ,
        "PYTHONPATH": str(BACKEND_DIR),
        "DATABASE_URL": _database_url(db_file),
        "SECRET_KEY": "fuzz-job-migration-secret",
    }
    env.pop("NYX_SQLCIPHER_KEY", None)
    result = subprocess.run(
        [sys.executable, "-m", "alembic", "upgrade", target],
        cwd=str(BACKEND_DIR),
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert result.returncode == 0, result.stdout[-2000:] + result.stderr[-3000:]


def _seed_existing_job(db_file: Path) -> tuple[str, str]:
    from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

    from core.storage.models import FuzzJob, Request, Session

    async def seed() -> tuple[str, str]:
        engine = create_async_engine(_database_url(db_file))
        maker = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
        sid = uuid.uuid4()
        rid = uuid.uuid4()
        job_id = uuid.uuid4()
        try:
            async with maker() as db:
                db.add(Session(id=sid, name="migration-session"))
                await db.flush()
                db.add(
                    Request(
                        id=rid,
                        session_id=sid,
                        method="GET",
                        url="http://example.test/base",
                        host="example.test",
                        path="/base",
                        request_headers={},
                    )
                )
                await db.flush()
                db.add(
                    FuzzJob(
                        id=job_id,
                        session_id=sid,
                        base_request_id=rid,
                        request_template="GET /base HTTP/1.1",
                        wordlist_name="params.txt",
                    )
                )
                await db.commit()
        finally:
            await engine.dispose()
        return str(job_id), str(rid)

    return asyncio.run(seed())


def test_upgrade_from_previous_head_keeps_job_and_allows_null_pointer(tmp_path):
    db_file = tmp_path / "existing.db"

    # 1. Database at the previous dev-web head: old NOT NULL schema.
    _alembic(db_file, PREVIOUS_HEAD)
    with sqlite3.connect(db_file) as conn:
        columns = {row[1]: row[3] for row in conn.execute("PRAGMA table_info(fuzz_jobs)")}
    assert columns["base_request_id"] == 1  # NOT NULL before the fix

    job_id, request_id = _seed_existing_job(db_file)

    # 2. Upgrade to head: our migration must alter the existing table.
    _alembic(db_file, "head")
    with sqlite3.connect(db_file) as conn:
        columns = {row[1]: row[3] for row in conn.execute("PRAGMA table_info(fuzz_jobs)")}
    assert columns["base_request_id"] == 0  # nullable after the fix

    # SQLAlchemy stores Uuid columns on SQLite as 32-char hex without dashes.
    job_hex = uuid.UUID(job_id).hex
    request_hex = uuid.UUID(request_id).hex

    # 3. The job is preserved and the pointer can now be cleared.
    with sqlite3.connect(db_file) as conn:
        conn.execute("UPDATE fuzz_jobs SET base_request_id = NULL WHERE id = ?", (job_hex,))
        row = conn.execute(
            "SELECT request_template, wordlist_name, base_request_id FROM fuzz_jobs WHERE id = ?",
            (job_hex,),
        ).fetchone()
    assert row == ("GET /base HTTP/1.1", "params.txt", None)

    # 4. Deleting the referenced request is accepted once the pointer is NULL.
    with sqlite3.connect(db_file) as conn:
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("DELETE FROM requests WHERE id = ?", (request_hex,))
        remaining = conn.execute("SELECT COUNT(*) FROM fuzz_jobs WHERE id = ?", (job_hex,)).fetchone()[0]
    assert remaining == 1
