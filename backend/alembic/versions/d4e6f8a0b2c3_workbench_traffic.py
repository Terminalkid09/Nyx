"""workbench traffic records

Additive columns on ``requests`` so proxy capture, Repeater, Intruder and the
Scanner share one history. Existing rows are proxy traffic by definition and
receive ``source='proxy'``.

Revision ID: d4e6f8a0b2c3
Revises: a3f1c9d7b2e4
Create Date: 2026-12-07 00:00:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "d4e6f8a0b2c3"
down_revision: Union[str, None] = "a3f1c9d7b2e4"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    with op.batch_alter_table("requests") as batch:
        batch.add_column(sa.Column("query", sa.Text(), nullable=True))
        batch.add_column(sa.Column("scheme", sa.String(length=8), nullable=True))
        batch.add_column(sa.Column("port", sa.Integer(), nullable=True))
        batch.add_column(
            sa.Column(
                "source",
                sa.String(length=16),
                nullable=False,
                server_default="proxy",
            )
        )
        batch.add_column(sa.Column("parent_id", sa.Uuid(), nullable=True))
        batch.add_column(sa.Column("response_http_version", sa.String(length=8), nullable=True))
        batch.add_column(sa.Column("raw_request", sa.Text(), nullable=True))
        batch.add_column(sa.Column("raw_response", sa.Text(), nullable=True))
        batch.add_column(sa.Column("tls_alpn", sa.String(length=32), nullable=True))
        batch.add_column(sa.Column("tls_sni", sa.String(length=255), nullable=True))
        batch.add_column(sa.Column("proxy_used", sa.String(length=255), nullable=True))
        batch.add_column(sa.Column("timing", sa.JSON(), nullable=True))
        batch.add_column(sa.Column("redirect_chain", sa.JSON(), nullable=True))
        batch.add_column(sa.Column("set_cookie", sa.JSON(), nullable=True))
        batch.create_index("ix_requests_parent_id", ["parent_id"], unique=False)
        batch.create_index(
            "ix_requests_source_timestamp", ["source", "timestamp"], unique=False
        )


def downgrade() -> None:
    with op.batch_alter_table("requests") as batch:
        batch.drop_index("ix_requests_source_timestamp")
        batch.drop_index("ix_requests_parent_id")
        batch.drop_column("set_cookie")
        batch.drop_column("redirect_chain")
        batch.drop_column("timing")
        batch.drop_column("proxy_used")
        batch.drop_column("tls_sni")
        batch.drop_column("tls_alpn")
        batch.drop_column("raw_response")
        batch.drop_column("response_http_version")
        batch.drop_column("raw_request")
        batch.drop_column("parent_id")
        batch.drop_column("source")
        batch.drop_column("port")
        batch.drop_column("scheme")
        batch.drop_column("query")
