"""drop JSON header indexes

PostgreSQL cannot build a btree index on the ``json`` type, so both
``create_all`` and the initial migration failed with "data type json has no
default operator class for access method btree". The two indexes compared
whole JSON blobs and no query used them.

Revision ID: b8c9d0e1f2a3
Revises: f2b3c4d5e6a7
"""
from alembic import op
import sqlalchemy as sa

revision = "b8c9d0e1f2a3"
down_revision = "f2b3c4d5e6a7"
branch_labels = None
depends_on = None

_INDEXES = ("ix_requests_req_headers", "ix_requests_resp_headers")


def upgrade():
    bind = op.get_bind()
    existing = {index["name"] for index in sa.inspect(bind).get_indexes("requests")}
    for name in _INDEXES:
        if name in existing:
            op.drop_index(name, table_name="requests")


def downgrade():
    # Not restored: PostgreSQL rejects a btree index on json, and SQLite
    # gained nothing from indexing whole JSON blobs.
    pass
