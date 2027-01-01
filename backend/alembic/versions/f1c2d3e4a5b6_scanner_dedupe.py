"""scanner finding dedupe

Revision ID: f1c2d3e4a5b6
Revises: e7a9c1d3b5f7
Create Date: 2026-12-07 12:30:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "f1c2d3e4a5b6"
down_revision: Union[str, None] = "e7a9c1d3b5f7"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    with op.batch_alter_table("findings") as batch:
        batch.add_column(sa.Column("dedupe_key", sa.String(length=512), nullable=True))
        batch.create_index(
            "ix_findings_session_dedupe", ["session_id", "dedupe_key"], unique=False
        )


def downgrade() -> None:
    with op.batch_alter_table("findings") as batch:
        batch.drop_index("ix_findings_session_dedupe")
        batch.drop_column("dedupe_key")
