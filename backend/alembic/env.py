import asyncio
from logging.config import fileConfig
from pathlib import Path

from sqlalchemy import pool
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import create_async_engine
from alembic import context

from core.storage.models import Base
from core.config import settings

config = context.config

# Never pass the URL to config.set_main_option(): configparser reads "%" as
# interpolation syntax, so one percent sign in a Windows profile path, a temp
# folder or a database password aborts env.py before the migration starts.
# config.attributes values are returned as-is, without interpolation.
DATABASE_URL = config.attributes.get("sqlalchemy_url") or settings.DATABASE_URL
config.attributes["sqlalchemy_url"] = DATABASE_URL

# core.config canonicalizes SQLite URLs to an absolute path. Fail loudly if a
# direct `alembic` invocation ever bypasses that: a relative URL here would
# migrate a different file than the app, depending on the process CWD.
_url = make_url(DATABASE_URL)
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
    context.configure(
        url=DATABASE_URL, target_metadata=target_metadata, literal_binds=True
    )
    with context.begin_transaction():
        context.run_migrations()


def do_run_migrations(connection):
    context.configure(connection=connection, target_metadata=target_metadata)
    with context.begin_transaction():
        context.run_migrations()


async def run_async_migrations():
    connectable = create_async_engine(DATABASE_URL, poolclass=pool.NullPool)
    async with connectable.connect() as connection:
        await connection.run_sync(do_run_migrations)
    await connectable.dispose()


def run_migrations_online():
    asyncio.run(run_async_migrations())


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
