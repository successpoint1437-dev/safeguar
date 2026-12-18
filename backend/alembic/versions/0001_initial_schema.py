"""Initial ShieldGuard PostgreSQL schema

Revision ID: 0001_initial
Revises:
Create Date: 2026-12-18
"""
from alembic import op
import sqlalchemy as sa

revision = "0001_initial"
down_revision = None
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "users",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("device_label", sa.String(120), nullable=False, unique=True),
        sa.Column("created_at", sa.DateTime(), nullable=True),
    )
    op.create_table(
        "model_information",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("module", sa.String(32), nullable=False),
        sa.Column("model_version", sa.String(64), nullable=False, unique=True),
        sa.Column("algorithm", sa.String(120), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=True),
    )
    op.create_table(
        "scan_history",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("user_id", sa.Integer(), sa.ForeignKey("users.id"), nullable=True),
        sa.Column("module", sa.String(32), nullable=False),
        sa.Column("source_label", sa.String(200), nullable=False),
        sa.Column("redacted_preview", sa.String(260), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=True),
    )
    op.create_table(
        "detection_results",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("scan_id", sa.Integer(), sa.ForeignKey("scan_history.id", ondelete="CASCADE"), unique=True),
        sa.Column("prediction_label", sa.String(120), nullable=False),
        sa.Column("risk_category", sa.String(32), nullable=False),
        sa.Column("calibrated_score", sa.Float(), nullable=False),
        sa.Column("model_version", sa.String(64), nullable=False),
        sa.Column("indicators_json", sa.Text(), nullable=False),
    )
    op.create_table(
        "feedback",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("scan_id", sa.Integer(), sa.ForeignKey("scan_history.id", ondelete="CASCADE"), nullable=False),
        sa.Column("user_label", sa.String(64), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=True),
    )
    op.create_table(
        "protection_events",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("scan_id", sa.Integer(), sa.ForeignKey("scan_history.id", ondelete="CASCADE"), nullable=False),
        sa.Column("action_taken", sa.String(32), nullable=False),
        sa.Column("auto_blocked", sa.Boolean(), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=True),
    )


def downgrade():
    op.drop_table("protection_events")
    op.drop_table("feedback")
    op.drop_table("detection_results")
    op.drop_table("scan_history")
    op.drop_table("model_information")
    op.drop_table("users")
