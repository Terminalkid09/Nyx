"""remote interception contract tables

Revision ID: d2f4a6b8c0e1
Revises: f3a9c2e7d1b4
Create Date: 2026-12-24 00:00:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "d2f4a6b8c0e1"
down_revision: Union[str, None] = "f3a9c2e7d1b4"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def _tables() -> set[str]:
    return set(sa.inspect(op.get_bind()).get_table_names())


def upgrade() -> None:
    existing = _tables()
    if "network_roe_profiles" not in existing:
        op.create_table(
            "network_roe_profiles",
            sa.Column("id", sa.Uuid(), nullable=False),
            sa.Column("name", sa.String(length=255), nullable=False),
            sa.Column("targets", sa.JSON(), nullable=False),
            sa.Column("exclusions", sa.JSON(), nullable=False),
            sa.Column("ports", sa.JSON(), nullable=False),
            sa.Column("protocols", sa.JSON(), nullable=False),
            sa.Column("window_start", sa.DateTime(timezone=True), nullable=True),
            sa.Column("window_end", sa.DateTime(timezone=True), nullable=True),
            sa.Column("max_peers", sa.Integer(), nullable=False),
            sa.Column("max_sessions", sa.Integer(), nullable=False),
            sa.Column("signature", sa.String(length=128), nullable=False),
            sa.Column("active", sa.Boolean(), nullable=False),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.PrimaryKeyConstraint("id"),
        )
        op.create_index(
            op.f("ix_network_roe_profiles_active"),
            "network_roe_profiles",
            ["active"],
            unique=False,
        )
    if "network_scope_rules" not in existing:
        op.create_table(
            "network_scope_rules",
            sa.Column("id", sa.Uuid(), nullable=False),
            sa.Column("session_id", sa.Uuid(), nullable=True),
            sa.Column("enabled", sa.Boolean(), nullable=False),
            sa.Column("name", sa.String(length=255), nullable=False),
            sa.Column("rule_type", sa.String(length=16), nullable=False),
            sa.Column("cidr", sa.String(length=64), nullable=False),
            sa.Column("ports", sa.JSON(), nullable=False),
            sa.Column("protocols", sa.JSON(), nullable=False),
            sa.Column("order", sa.Integer(), nullable=False),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.ForeignKeyConstraint(["session_id"], ["sessions.id"], ondelete="CASCADE"),
            sa.PrimaryKeyConstraint("id"),
        )
        op.create_index(
            op.f("ix_network_scope_rules_session_enabled"),
            "network_scope_rules",
            ["session_id", "enabled"],
            unique=False,
        )
    if "remote_interception_sessions" not in existing:
        op.create_table(
            "remote_interception_sessions",
            sa.Column("id", sa.Uuid(), nullable=False),
            sa.Column("provider_id", sa.String(length=64), nullable=False),
            sa.Column("session_id", sa.Uuid(), nullable=False),
            sa.Column("roe_profile_id", sa.Uuid(), nullable=True),
            sa.Column("status", sa.String(length=24), nullable=False),
            sa.Column("authorization_snapshot", sa.JSON(), nullable=False),
            sa.Column("provider_config", sa.JSON(), nullable=False),
            sa.Column("error_code", sa.String(length=64), nullable=True),
            sa.Column("error_detail", sa.String(length=512), nullable=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("stopped_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
            sa.ForeignKeyConstraint(["session_id"], ["sessions.id"], ondelete="CASCADE"),
            sa.ForeignKeyConstraint(
                ["roe_profile_id"], ["network_roe_profiles.id"], ondelete="SET NULL"
            ),
            sa.PrimaryKeyConstraint("id"),
        )
        op.create_index(
            op.f("ix_remote_sessions_session_status"),
            "remote_interception_sessions",
            ["session_id", "status"],
            unique=False,
        )
        op.create_index(
            op.f("ix_remote_sessions_roe_status"),
            "remote_interception_sessions",
            ["roe_profile_id", "status"],
            unique=False,
        )
    if "remote_rollback_journal" not in existing:
        op.create_table(
            "remote_rollback_journal",
            sa.Column("id", sa.Uuid(), nullable=False),
            sa.Column("remote_session_id", sa.Uuid(), nullable=False),
            sa.Column("step_order", sa.Integer(), nullable=False),
            sa.Column("operation", sa.String(length=32), nullable=False),
            sa.Column("resource_type", sa.String(length=64), nullable=False),
            sa.Column("resource_ref", sa.String(length=255), nullable=True),
            sa.Column("before_state", sa.JSON(), nullable=True),
            sa.Column("applied_state", sa.JSON(), nullable=True),
            sa.Column("status", sa.String(length=24), nullable=False),
            sa.Column("error", sa.String(length=512), nullable=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
            sa.ForeignKeyConstraint(
                ["remote_session_id"],
                ["remote_interception_sessions.id"],
                ondelete="CASCADE",
            ),
            sa.PrimaryKeyConstraint("id"),
        )
        op.create_index(
            op.f("ix_remote_rollback_session_step"),
            "remote_rollback_journal",
            ["remote_session_id", "step_order"],
            unique=False,
        )


def downgrade() -> None:
    existing = _tables()
    if "remote_rollback_journal" in existing:
        op.drop_table("remote_rollback_journal")
    if "remote_interception_sessions" in existing:
        op.drop_table("remote_interception_sessions")
    if "network_scope_rules" in existing:
        op.drop_table("network_scope_rules")
    if "network_roe_profiles" in existing:
        op.drop_table("network_roe_profiles")
