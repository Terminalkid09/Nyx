"""remove plugins table

Revision ID: 7d3f1a9c2b64
Revises: c4f2e6989355
Create Date: 2026-12-06 00:00:00.000000

The plugin subsystem was removed (SEC-05): the API loaded arbitrary .py files
inside the backend process (which runs as Administrator during MITM) while no
hook was ever invoked. Dropping the table completes the removal on existing
installs. Fresh installs never create it because the ORM model is gone.
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "7d3f1a9c2b64"
down_revision: Union[str, None] = "c4f2e6989355"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # IF EXISTS covers installs whose schema came from the create_all fallback
    # in core.storage.database rather than from the initial Alembic revision.
    op.execute("DROP TABLE IF EXISTS plugins")


def downgrade() -> None:
    op.create_table(
        "plugins",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("name", sa.String(length=255), nullable=False),
        sa.Column("path", sa.Text(), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False),
        sa.Column("hook_type", sa.String(length=64), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("version", sa.String(length=32), nullable=False),
        sa.Column("config", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("name"),
    )
