"""add fuzz_results table

Revision ID: e5b8d2c4f1a3
Revises: d4a7c1b9e2f0
Create Date: 2026-12-06 00:00:00.000000

Fuzzer results used to be a single JSON column on fuzz_jobs. That column grows
unbounded with full request/response bodies and is returned wholesale by the
API. Results now live in a paginated table with cascade delete, truncated
bodies and indexes for job/status filtering.
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "e5b8d2c4f1a3"
down_revision: Union[str, None] = "d4a7c1b9e2f0"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "fuzz_results",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("job_id", sa.Uuid(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("payload", sa.JSON(), nullable=False),
        sa.Column("status", sa.Integer(), nullable=True),
        sa.Column("size", sa.Integer(), nullable=False),
        sa.Column("time_ms", sa.Integer(), nullable=False),
        sa.Column("error", sa.Text(), nullable=True),
        sa.Column("waf_detected", sa.String(length=64), nullable=True),
        sa.Column("grep_results", sa.JSON(), nullable=False),
        sa.Column("extracted", sa.JSON(), nullable=False),
        sa.Column("request_preview", sa.Text(), nullable=True),
        sa.Column("response_preview", sa.Text(), nullable=True),
        sa.Column("body_truncated", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("body_sha256", sa.String(length=64), nullable=True),
        sa.ForeignKeyConstraint(["job_id"], ["fuzz_jobs.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_fuzz_results_job_id_id", "fuzz_results", ["job_id", "id"], unique=False
    )
    op.create_index(
        "ix_fuzz_results_job_status",
        "fuzz_results",
        ["job_id", "status"],
        unique=False,
    )


def downgrade() -> None:
    op.drop_index("ix_fuzz_results_job_status", table_name="fuzz_results")
    op.drop_index("ix_fuzz_results_job_id_id", table_name="fuzz_results")
    op.drop_table("fuzz_results")
