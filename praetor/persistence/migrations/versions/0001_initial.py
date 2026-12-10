"""initial: findings + audit_events

Revision ID: 0001
Revises:
Create Date: 2026-12-10
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0001"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "findings",
        sa.Column("id", sa.Integer, primary_key=True, autoincrement=True),
        sa.Column("engagement_id", sa.String(128), nullable=False),
        sa.Column("dedup_key", sa.String(64), nullable=False),
        sa.Column("title", sa.String(512), nullable=False),
        sa.Column("description", sa.Text, nullable=False, server_default=""),
        sa.Column("severity", sa.String(16), nullable=False),
        sa.Column("status", sa.String(32), nullable=False),
        sa.Column("asset_type", sa.String(32), nullable=False),
        sa.Column("asset_identifier", sa.String(2048), nullable=False),
        sa.Column("tool", sa.String(128), nullable=False),
        sa.Column("rule_id", sa.String(256), nullable=False),
        sa.Column("cve", sa.String(32)),
        sa.Column("cwe", sa.String(32)),
        sa.Column("epss", sa.Float),
        sa.Column("kev", sa.Boolean, nullable=False, server_default=sa.false()),
        sa.Column("evidence_ref", sa.String(1024)),
        sa.Column("tags", postgresql.JSONB, nullable=False, server_default="[]"),
        sa.Column("triage", postgresql.JSONB),
        sa.Column("first_seen", sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.Column("last_seen", sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.UniqueConstraint("engagement_id", "dedup_key", name="uq_findings_engagement_dedup"),
    )
    op.create_index("ix_findings_engagement_severity", "findings", ["engagement_id", "severity"])
    op.create_table(
        "audit_events",
        sa.Column("event_id", sa.String(128), primary_key=True),
        sa.Column("engagement_id", sa.String(128), nullable=False, index=True),
        sa.Column("workflow_id", sa.String(256), nullable=False),
        sa.Column("type", sa.String(64), nullable=False),
        sa.Column("at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("actor", sa.String(256), nullable=False),
        sa.Column("action_id", sa.String(128)),
        sa.Column("detail", postgresql.JSONB, nullable=False, server_default="{}"),
    )


def downgrade() -> None:
    op.drop_table("audit_events")
    op.drop_index("ix_findings_engagement_severity", table_name="findings")
    op.drop_table("findings")
