import asyncio
from logging.config import fileConfig
from pathlib import Path
from sqlalchemy.ext.asyncio import async_engine_from_config
from sqlalchemy import pool
from sqlalchemy.engine import make_url
from alembic import context
from core.storage.models import Base
from core.config import settings

config = context.config
config.set_main_option("sqlalchemy.url", settings.DATABASE_URL)

# core.config canonicalizes SQLite URLs to an absolute path. Fail loudly if a
# direct `alembic` invocation ever bypasses that: a relative URL here would
# migrate a different file than the app, depending on the process CWD.
_url = make_url(settings.DATABASE_URL)
if _url.get_backend_name() == "sqlite" and _url.database not in (None, ":memory:"):
    if not Path(_url.database).is_absolute():
        raise RuntimeError(
            "SQLite DATABASE_URL must be absolute; core.config should have "
            "canonicalized it before Alembic runs"
        )

if config.config_file_name is not None:
    fileConfig(config.config_file_name)

target_metadata = Base.metadata


def run_migrations_offline():
    url = config.get_main_option("sqlalchemy.url")
    context.configure(url=url, target_metadata=target_metadata, literal_binds=True)
    with context.begin_transaction():
        context.run_migrations()


def do_run_migrations(connection):
    context.configure(connection=connection, target_metadata=target_metadata)
    with context.begin_transaction():
        context.run_migrations()


async def run_async_migrations():
    connectable = async_engine_from_config(
        config.get_section(config.config_ini_section, {}),
        prefix="sqlalchemy.",
        poolclass=pool.NullPool,
    )
    async with connectable.connect() as connection:
        await connection.run_sync(do_run_migrations)
    await connectable.dispose()


def run_migrations_online():
    asyncio.run(run_async_migrations())


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
