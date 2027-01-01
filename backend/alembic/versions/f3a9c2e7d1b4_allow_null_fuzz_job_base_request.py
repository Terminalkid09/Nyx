"""allow fuzz jobs to outlive their base request

Revision ID: f3a9c2e7d1b4
Revises: b9e4f1c7d2a8
Create Date: 2026-12-13 00:00:00.000000

Retention can purge a request that a fuzz job points at. The job keeps its
template and results; only the pointer becomes NULL, so the column must be
nullable. The FK itself stays NO ACTION and the janitor clears the reference
before deleting the request.
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "f3a9c2e7d1b4"
down_revision: Union[str, None] = "b9e4f1c7d2a8"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    with op.batch_alter_table("fuzz_jobs", schema=None) as batch_op:
        batch_op.alter_column(
            "base_request_id", existing_type=sa.Uuid(), nullable=True
        )


def downgrade() -> None:
    # Rows whose base request was purged cannot satisfy NOT NULL again; the old
    # schema has no way to represent them, so they are removed.
    op.execute("DELETE FROM fuzz_jobs WHERE base_request_id IS NULL")
    with op.batch_alter_table("fuzz_jobs", schema=None) as batch_op:
        batch_op.alter_column(
            "base_request_id", existing_type=sa.Uuid(), nullable=False
        )
