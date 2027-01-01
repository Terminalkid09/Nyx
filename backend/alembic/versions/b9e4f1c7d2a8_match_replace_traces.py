"""persist Match & Replace applications

The trace used to be a 100-entry deque: it disappeared on restart, so a rule
that rewrote live traffic could not be audited afterwards. It is now a bounded
table (limit and retention are configuration values), and deleting a rule does
not delete the record of what it changed.

Revision ID: b9e4f1c7d2a8
Revises: a7d2e9c4b610
Create Date: 2026-12-08 13:00:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "b9e4f1c7d2a8"
down_revision: Union[str, None] = "a7d2e9c4b610"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "match_replace_traces",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("session_id", sa.Uuid(), nullable=True),
        sa.Column("rule_id", sa.Uuid(), nullable=True),
        sa.Column("rule_name", sa.String(length=255), nullable=False),
        sa.Column("scope", sa.String(length=32), nullable=False),
        sa.Column("direction", sa.String(length=16), nullable=False),
        sa.Column("method", sa.String(length=16), nullable=False),
        sa.Column("url", sa.Text(), nullable=False),
        sa.Column("changes", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_match_replace_traces_created_at",
        "match_replace_traces",
        ["created_at"],
        unique=False,
    )
    op.create_index(
        "ix_match_replace_traces_rule_id",
        "match_replace_traces",
        ["rule_id"],
        unique=False,
    )


def downgrade() -> None:
    op.drop_index("ix_match_replace_traces_rule_id", table_name="match_replace_traces")
    op.drop_index("ix_match_replace_traces_created_at", table_name="match_replace_traces")
    op.drop_table("match_replace_traces")
