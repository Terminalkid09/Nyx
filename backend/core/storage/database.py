import logging
import os
import sys
from pathlib import Path
from sqlalchemy import MetaData, event
from sqlalchemy.schema import CreateTable
from sqlalchemy.ext.asyncio import create_async_engine, AsyncSession, async_sessionmaker
from core.config import settings
from core.storage.models import Base

logger = logging.getLogger(__name__)

# Optional: configure SQLCipher encryption at-rest if NYX_SQLCIPHER_KEY is set.
from core.storage.encrypted import configure_sqlcipher_engine, is_sqlcipher_available

_db_url = settings.DATABASE_URL
if is_sqlcipher_available():
    # Replace the plain sqlite driver with sqlcipher-aware driver
    _db_url = _db_url.replace("sqlite+aiosqlite://", "sqlite+pysqlcipher://")
    logger.info("SQLCipher driver detected — database will be encrypted at rest")
else:
    # Say it once, plainly: the DB holds captured credentials in the clear and
    # nothing in the default install encrypts it.
    logger.warning(
        "Database encryption at rest is disabled — captured traffic, cookies "
        "and tokens are stored in plaintext. Enable NYX_SQLCIPHER_KEY (requires "
        "pysqlcipher3) or full-disk encryption."
    )

_is_sqlite = _db_url.startswith("sqlite")
_connect_args = {"check_same_thread": False} if _is_sqlite else {}
_engine_kwargs: dict = {"connect_args": _connect_args} if _is_sqlite else {}
if not _is_sqlite:
    if os.environ.get("NYX_DB_NULL_POOL") == "1":
        # Test harnesses run each request in its own event loop. An asyncpg
        # connection is bound to the loop that created it, so a pooled one
        # fails with "another operation is in progress" when reused; a fresh
        # connection per checkout avoids that. Production keeps the pool.
        from sqlalchemy.pool import NullPool

        _engine_kwargs["poolclass"] = NullPool
    else:
        _engine_kwargs.update(pool_size=20, max_overflow=10)
engine = create_async_engine(_db_url, echo=settings.DEBUG, **_engine_kwargs)
# Inject PRAGMA key if SQLCipher is active
configure_sqlcipher_engine(engine)


def _enable_sqlite_foreign_keys(dbapi_conn, _connection_record):
    """Turn on FK enforcement for every SQLite connection.

    SQLite applies ``PRAGMA foreign_keys`` per connection, not per database.
    _enable_wal() sets it on whichever pooled connection ran the pragma; new
    connections defaulted to OFF, so CASCADE / SET NULL only worked or failed
    depending on which connection the janitor checked out.
    """
    cursor = dbapi_conn.cursor()
    cursor.execute("PRAGMA foreign_keys=ON")
    cursor.close()


if _is_sqlite:
    event.listen(engine.sync_engine, "connect", _enable_sqlite_foreign_keys)

AsyncSessionLocal = async_sessionmaker(
    engine,
    class_=AsyncSession,
    expire_on_commit=False,
)


def _legacy_sqlite_path() -> Path:
    """Pre-BUG-08 default location: ``backend/nyx.db`` in the source tree."""
    return Path(__file__).resolve().parent.parent.parent / "nyx.db"


def adopt_legacy_sqlite_database(
    legacy: Path | None = None, target: Path | None = None
) -> bool:
    """Copy a legacy source-tree DB into the canonical data directory once.

    Only the known ``backend/nyx.db`` location is considered — never the
    process CWD, which may be attacker-controlled. The original file is left
    in place as a backup and an existing target is never overwritten.
    """
    if not _is_sqlite:
        return False

    target_path = target if target is not None else settings.sqlite_path
    if target_path is None or target_path.exists():
        return False

    legacy_path = legacy if legacy is not None else _legacy_sqlite_path()
    if not legacy_path.is_file() or legacy_path.resolve() == target_path.resolve():
        return False

    if is_sqlcipher_available():
        # The stdlib sqlite3 driver cannot read an encrypted database. Do not
        # create an empty canonical DB in its place without telling the user.
        logger.warning(
            "Legacy database %s is encrypted (NYX_SQLCIPHER_KEY is set); "
            "migrate it manually to %s",
            legacy_path, target_path,
        )
        return False

    import sqlite3

    target_path.parent.mkdir(parents=True, exist_ok=True)
    temp_path = target_path.with_name(target_path.name + ".adopting")
    try:
        temp_path.unlink(missing_ok=True)
        source = sqlite3.connect(
            legacy_path.resolve().as_uri() + "?mode=ro", uri=True, timeout=5
        )
        destination = sqlite3.connect(str(temp_path), timeout=5)
        try:
            # The backup API copies committed WAL pages too.
            source.backup(destination)
        finally:
            destination.close()
            source.close()
        os.replace(temp_path, target_path)
    except Exception as e:
        temp_path.unlink(missing_ok=True)
        logger.warning(
            "Could not adopt legacy database %s into %s: %s",
            legacy_path, target_path, e,
        )
        return False

    logger.warning(
        "Adopted legacy SQLite database %s -> %s (original kept as backup)",
        legacy_path, target_path,
    )
    return True


async def _enable_wal():
    if not _is_sqlite:
        return
    try:
        async with engine.begin() as conn:
            await conn.exec_driver_sql("PRAGMA journal_mode=WAL")
            await conn.exec_driver_sql("PRAGMA busy_timeout=5000")
            await conn.exec_driver_sql("PRAGMA foreign_keys=ON")
        logger.info("SQLite WAL mode enabled")
    except Exception as e:
        logger.warning("Failed to enable WAL mode: %s", e)


_ADD_COLUMN_MIGRATIONS: dict[str, list[tuple[str, str]]] = {
    "findings": [
        ("cvss_vector", "VARCHAR(64)"),
        ("cvss_score", "FLOAT"),
        ("is_false_positive", "BOOLEAN NOT NULL DEFAULT 0"),
        ("retest_status", "VARCHAR(16)"),
        ("retested_at", "DATETIME"),
    ],
}


async def _ensure_fuzz_jobs_base_request_nullable(conn) -> None:
    """Rebuild fuzz_jobs when a legacy SQLite database has the column NOT NULL.

    SQLite cannot change a column's nullability in place and frozen builds
    never run Alembic, so upgraded desktop databases would keep the old NOT
    NULL constraint. Retention could then not clear a fuzz job's pointer
    before deleting its base request. Copy the rows into a rebuilt table so
    no job data is lost.
    """
    columns = {
        row[1]: row[3]
        for row in await conn.exec_driver_sql("PRAGMA table_info(fuzz_jobs)")
    }
    if "base_request_id" not in columns or columns["base_request_id"] == 0:
        return

    metadata = MetaData()
    for table in Base.metadata.tables.values():
        table.to_metadata(metadata)
    rebuilt = metadata.tables["fuzz_jobs"].to_metadata(
        metadata, name="fuzz_jobs__new"
    )
    await conn.execute(CreateTable(rebuilt))
    shared = [c.name for c in rebuilt.columns if c.name in columns]
    column_list = ", ".join(shared)
    await conn.exec_driver_sql(
        f"INSERT INTO fuzz_jobs__new ({column_list}) "
        f"SELECT {column_list} FROM fuzz_jobs"
    )
    await conn.exec_driver_sql("DROP TABLE fuzz_jobs")
    await conn.exec_driver_sql("ALTER TABLE fuzz_jobs__new RENAME TO fuzz_jobs")
    logger.info("Rebuilt fuzz_jobs with a nullable base_request_id")


async def _apply_lightweight_migrations():
    """Add columns that were introduced after existing databases were created."""
    if not _is_sqlite:
        return
    try:
        async with engine.begin() as conn:
            for table, columns in _ADD_COLUMN_MIGRATIONS.items():
                existing = {
                    row[1]
                    for row in await conn.exec_driver_sql(f"PRAGMA table_info({table})")
                }
                for col_name, col_type in columns:
                    if col_name not in existing:
                        await conn.exec_driver_sql(
                            f"ALTER TABLE {table} ADD COLUMN {col_name} {col_type}"
                        )
                        logger.info("Added missing column %s.%s", table, col_name)
            await _ensure_fuzz_jobs_base_request_nullable(conn)
    except Exception as e:
        logger.warning("Lightweight migration failed: %s", e)


async def run_alembic_migration():
    # Adopt the pre-BUG-08 backend/nyx.db once, before the engine opens the
    # canonical file. Never read a database from the process CWD.
    adopt_legacy_sqlite_database()
    await _enable_wal()
    if getattr(sys, "frozen", False):
        logger.info("Frozen build detected — DATABASE_URL=%r engine=%r", settings.DATABASE_URL, type(engine).__module__)
        logger.info("Using create_all instead of alembic subprocess")
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
        await _apply_lightweight_migrations()
        logger.info("Database tables created successfully")
        return

    import asyncio.subprocess
    from pathlib import Path
    import os

    alembic_dir = str(Path(__file__).parent.parent.parent)
    env = {**os.environ, "DATABASE_URL": settings.DATABASE_URL}
    env.setdefault("PYTHONPATH", alembic_dir)
    migration_error: str | None = None
    try:
        proc = await asyncio.create_subprocess_exec(
            sys.executable, "-m", "alembic", "upgrade", "head",
            cwd=alembic_dir,
            env=env,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
        )
        stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=30)
        output = stdout.decode(errors="replace")
        if proc.returncode == 0:
            logger.info("Database migrations applied successfully")
        else:
            migration_error = output
            logger.error(
                "Alembic exited with code %d: %s", proc.returncode, output
            )
            raise RuntimeError(f"Alembic failed: {output}")
    except Exception as e:
        migration_error = migration_error or str(e)
        # ERROR, not WARNING: the fallback creates the tables but leaves the
        # migration version unset, so later migrations will not run.
        logger.error("Alembic migration failed (%s), falling back to create_all", e)
    finally:
        # Safety net, ALWAYS runs (create_all is idempotent: it only creates
        # missing tables). This matters because the alembic subprocess uses
        # backend/ as its cwd — if the app resolves its DB relative to a
        # different cwd, alembic "succeeds" against the wrong file and the
        # app's database would otherwise stay empty of tables (observed as
        # "no such table: findings" on fresh setups).
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
        await _apply_lightweight_migrations()
        if migration_error is not None:
            logger.error(
                "Database schema was created by create_all WITHOUT an Alembic "
                "revision. `alembic upgrade head` did not run; fix the error "
                "above, then re-run the migration."
            )
        else:
            logger.info("Database schema verified (create_all)")


init_db = run_alembic_migration


async def get_db():
    async with AsyncSessionLocal() as session:
        yield session
