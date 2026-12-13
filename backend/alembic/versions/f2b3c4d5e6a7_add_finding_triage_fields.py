"""add finding triage fields

Revision ID: f2b3c4d5e6a7
Revises: e5b8d2c4f1a3
Create Date: 2026-12-13 00:00:00.000000

Findings need a triage state: false-positive flags, the retest outcome and
when the last retest ran. Existing rows default to "not a false positive".
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "f2b3c4d5e6a7"
down_revision: Union[str, None] = "e5b8d2c4f1a3"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    with op.batch_alter_table("findings", schema=None) as batch_op:
        batch_op.add_column(
            sa.Column(
                "is_false_positive",
                sa.Boolean(),
                nullable=False,
                server_default=sa.false(),
            )
        )
        batch_op.add_column(sa.Column("retest_status", sa.String(length=16), nullable=True))
        batch_op.add_column(sa.Column("retested_at", sa.DateTime(timezone=True), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table("findings", schema=None) as batch_op:
        batch_op.drop_column("retested_at")
        batch_op.drop_column("retest_status")
        batch_op.drop_column("is_false_positive")
