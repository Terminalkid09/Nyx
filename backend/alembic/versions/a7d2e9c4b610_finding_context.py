"""finding context (location, parameter, payload, confidence)

Revision ID: a7d2e9c4b610
Revises: f1c2d3e4a5b6
Create Date: 2026-12-08 11:00:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "a7d2e9c4b610"
down_revision: Union[str, None] = "f1c2d3e4a5b6"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    with op.batch_alter_table("intercepted_items") as batch:
        batch.add_column(sa.Column("modified_status", sa.Integer(), nullable=True))
    with op.batch_alter_table("findings") as batch:
        batch.add_column(sa.Column("location", sa.String(length=24), nullable=True))
        batch.add_column(sa.Column("param", sa.String(length=255), nullable=True))
        batch.add_column(sa.Column("payload", sa.Text(), nullable=True))
        batch.add_column(sa.Column("confidence", sa.String(length=16), nullable=True))
        batch.add_column(sa.Column("evidence_request_id", sa.Uuid(), nullable=True))
        batch.add_column(sa.Column("details", sa.JSON(), nullable=True))
        batch.create_index(
            "ix_findings_session_location", ["session_id", "location"], unique=False
        )


def downgrade() -> None:
    with op.batch_alter_table("intercepted_items") as batch:
        batch.drop_column("modified_status")
    with op.batch_alter_table("findings") as batch:
        batch.drop_index("ix_findings_session_location")
        batch.drop_column("details")
        batch.drop_column("evidence_request_id")
        batch.drop_column("confidence")
        batch.drop_column("payload")
        batch.drop_column("param")
        batch.drop_column("location")
