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

_is_sqlite = _db_url.startswith("sqlite")
if _is_sqlite and settings.sqlite_path is not None:
    try:
        settings.sqlite_path.parent.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        logger.warning("Could not create SQLite data directory: %s", exc)
_connect_args = {"check_same_thread": False} if _is_sqlite else {}
if _is_sqlite:
    _engine_kwargs = {}
elif os.environ.get("NYX_DB_NULL_POOL") == "1":
    # Short-lived CLI/tests: don't keep asyncpg connections open at exit.
    from sqlalchemy.pool import NullPool
    _engine_kwargs = {"poolclass": NullPool}
else:
    _engine_kwargs = {"pool_size": 20, "max_overflow": 10}
engine = create_async_engine(
    _db_url,
    echo=settings.DEBUG,
    connect_args=_connect_args,
    **_engine_kwargs,
)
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


# Pre-BUG-08 layouts where an existing desktop database may live. Only a file
# named nyx.db next to the backend is adopted; a file in the process CWD is
# never read (that was the bug: launching from a random directory created or
# opened a second database there).
def _legacy_sqlite_path() -> Path | None:
    db_path = settings.sqlite_path
    if db_path is None:
        return None
    if db_path.name != "nyx.db":
        return None
    candidate = Path(__file__).resolve().parents[2] / "nyx.db"
    if candidate.resolve() == db_path.resolve():
        return None
    return candidate


def adopt_legacy_sqlite_database() -> bool:
    """Move a legacy backend/nyx.db to the canonical path on first boot."""
    if not _is_sqlite or is_sqlcipher_available():
        return False
    canonical = settings.sqlite_path
    legacy = _legacy_sqlite_path()
    if canonical is None or legacy is None:
        return False
    if canonical.exists() or not legacy.is_file():
        return False

    canonical.parent.mkdir(parents=True, exist_ok=True)
    import shutil
    shutil.copy2(legacy, canonical)
    # Copy any WAL/SHM sidecars with the same prefix, otherwise committed
    # transactions in the WAL would be lost when the old files are retired.
    for suffix in ("-wal", "-shm"):
        src = legacy.with_name(legacy.name + suffix)
        if src.exists():
            shutil.copy2(src, canonical.with_name(canonical.name + suffix))
    # Retire the legacy file rather than deleting it: no user data is destroyed.
    for suffix in ("", "-wal", "-shm"):
        src = legacy.with_name(legacy.name + suffix)
        if src.exists():
            os.chmod(src, 0o600)
    logger.info("Adopted legacy SQLite database %s -> %s", legacy, canonical)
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
    "intercepted_items": [
        ("modified_status", "INTEGER"),
    ],
    "findings": [
        ("cvss_vector", "VARCHAR(64)"),
        ("cvss_score", "FLOAT"),
        ("dedupe_key", "VARCHAR(512)"),
        ("location", "VARCHAR(24)"),
        ("param", "VARCHAR(255)"),
        ("payload", "TEXT"),
        ("confidence", "VARCHAR(16)"),
        ("evidence_request_id", "CHAR(32)"),
        ("details", "JSON"),
    ],
    # Workbench traffic fields. Frozen builds use create_all + this lightweight
    # path instead of the alembic subprocess, so both must stay in sync.
    "fuzz_jobs": [
        ("options", "JSON"),
    ],
    "requests": [
        ("query", "TEXT"),
        ("scheme", "VARCHAR(8)"),
        ("port", "INTEGER"),
        ("source", "VARCHAR(16) NOT NULL DEFAULT 'proxy'"),
        ("parent_id", "CHAR(32)"),
        ("raw_request", "TEXT"),
        ("raw_response", "TEXT"),
        ("response_http_version", "VARCHAR(8)"),
        ("tls_alpn", "VARCHAR(32)"),
        ("tls_sni", "VARCHAR(255)"),
        ("proxy_used", "VARCHAR(255)"),
        ("timing", "JSON"),
        ("redirect_chain", "JSON"),
        ("set_cookie", "JSON"),
    ],
}

_CREATE_INDEX_MIGRATIONS: dict[str, list[tuple[str, str]]] = {
    "requests": [
        ("ix_requests_parent_id", "parent_id"),
        ("ix_requests_source_timestamp", "source, timestamp"),
    ],
    "findings": [
        ("ix_findings_session_dedupe", "session_id, dedupe_key"),
        ("ix_findings_session_location", "session_id, location"),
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
            for table, indexes in _CREATE_INDEX_MIGRATIONS.items():
                for index_name, columns in indexes:
                    await conn.exec_driver_sql(
                        f"CREATE INDEX IF NOT EXISTS {index_name} "
                        f"ON {table} ({columns})"
                    )
            await _ensure_fuzz_jobs_base_request_nullable(conn)
    except Exception as e:
        logger.warning("Lightweight migration failed: %s", e)


async def _needs_alembic_baseline() -> bool:
    """True when the schema exists but was never tracked by alembic.

    Databases created by ``create_all`` (frozen builds, older app versions)
    hold every table but no ``alembic_version``. ``alembic upgrade head`` then
    replays the initial revision against the existing tables and dies with
    "table ... already exists", so the version is never stamped and every
    startup repeats the failure. Adopting the schema with ``alembic stamp
    head`` before the upgrade makes those databases migratable again.
    """
    from sqlalchemy import inspect

    try:
        async with engine.connect() as conn:
            tables = await conn.run_sync(lambda c: inspect(c).get_table_names())
            if not tables:
                return False
            if "alembic_version" not in tables:
                return True
            # A failed upgrade leaves an empty alembic_version behind (SQLite
            # runs DDL non-transactionally), so "table exists" is not enough:
            # no stamped revision means no migration was ever applied.
            rows = await conn.exec_driver_sql("SELECT COUNT(*) FROM alembic_version")
            return (rows.scalar() or 0) == 0
    except Exception as e:
        logger.debug("Alembic baseline detection skipped: %s", e)
        return False


async def run_alembic_migration():
    # Adopt the pre-BUG-08 backend/nyx.db once, before the engine opens the
    # canonical file. Never read a database from the process CWD.
    adopt_legacy_sqlite_database()
    await _enable_wal()
    if _is_sqlite and not is_sqlcipher_available():
        logger.warning(
            "SQLite database is NOT encrypted at rest (%s). Intercepted bodies "
            "and cookies are stored in clear text; enable NYX_SQLCIPHER_KEY or "
            "full-disk encryption.",
            _db_url,
        )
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

    async def _alembic(*args: str):
        proc = await asyncio.create_subprocess_exec(
            sys.executable, "-m", "alembic", *args,
            cwd=alembic_dir,
            env=env,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
        )
        out, _ = await asyncio.wait_for(proc.communicate(), timeout=30)
        return proc.returncode, out.decode(errors="replace")

    try:
        if await _needs_alembic_baseline():
            logger.info("Existing schema has no alembic version — adopting it (stamp head)")
            rc, out = await _alembic("stamp", "head")
            if rc != 0:
                migration_error = out
                logger.warning("Alembic stamp exited with code %d: %s", rc, out)
        rc, out = await _alembic("upgrade", "head")
        if rc == 0:
            logger.info("Database migrations applied successfully")
        else:
            migration_error = out
            logger.error("Alembic exited with code %d: %s", rc, out)
            raise RuntimeError(f"Alembic failed: {out}")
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
