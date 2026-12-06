import logging
import sys
from sqlalchemy import event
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
engine = create_async_engine(
    _db_url,
    echo=settings.DEBUG,
    connect_args=_connect_args,
    **( {} if _is_sqlite else {"pool_size": 20, "max_overflow": 10} ),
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
    ],
}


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
    except Exception as e:
        logger.warning("Lightweight migration failed: %s", e)


async def run_alembic_migration():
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
    try:
        proc = await asyncio.create_subprocess_exec(
            sys.executable, "-m", "alembic", "upgrade", "head",
            cwd=alembic_dir,
            env=env,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
        )
        stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=30)
        if proc.returncode == 0:
            logger.info("Database migrations applied successfully")
        else:
            logger.warning("Alembic exited with code %d: %s", proc.returncode, stdout.decode())
            raise RuntimeError(f"Alembic failed: {stdout.decode()}")
    except Exception as e:
        logger.warning("Alembic migration failed (%s), falling back to create_all", e)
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
        logger.info("Database schema verified (create_all)")


init_db = run_alembic_migration


async def get_db():
    async with AsyncSessionLocal() as session:
        yield session
