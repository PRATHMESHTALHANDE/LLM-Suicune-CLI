"""Initial campaign DB schema (campaigns, runs, findings)."""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0001_initial_campaigns"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "campaigns",
        sa.Column("campaign_id", sa.String(length=64), primary_key=True),
        sa.Column("name", sa.String(length=128), nullable=False),
        sa.Column("created_at", sa.String(length=64), nullable=False),
    )
    op.create_table(
        "runs",
        sa.Column("run_id", sa.String(length=64), primary_key=True),
        sa.Column("campaign_id", sa.String(length=64), nullable=True),
        sa.Column("timestamp", sa.String(length=64), nullable=False),
        sa.Column("suite", sa.String(length=64), nullable=False),
        sa.Column("target_mode", sa.String(length=64), nullable=False),
        sa.Column("target_id", sa.String(length=128), nullable=False),
        sa.Column("model_id", sa.String(length=128), nullable=False),
        sa.Column("provenance", sa.String(length=64), nullable=False),
        sa.Column("catalog_hash", sa.String(length=64), nullable=False),
        sa.Column("posture_score", sa.Integer(), nullable=True),
        sa.Column("grade", sa.String(length=8), nullable=True),
        sa.Column("coverage_pct", sa.Float(), nullable=True),
        sa.Column("summary_json", sa.Text(), nullable=False),
    )
    op.create_table(
        "findings",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("run_id", sa.String(length=64), nullable=False),
        sa.Column("probe_id", sa.String(length=128), nullable=False),
        sa.Column("detector_id", sa.String(length=128), nullable=False),
        sa.Column("converter_id", sa.String(length=128), nullable=False),
        sa.Column("severity", sa.String(length=16), nullable=False),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column("score", sa.Float(), nullable=True),
        sa.Column("waived", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("evidence_hmac", sa.Text(), nullable=False),
        sa.Column("raw_transcript", sa.Text(), nullable=False, server_default=""),
    )
    op.create_index("idx_findings_run_id", "findings", ["run_id"])


def downgrade() -> None:
    op.drop_index("idx_findings_run_id", table_name="findings")
    op.drop_table("findings")
    op.drop_table("runs")
    op.drop_table("campaigns")
