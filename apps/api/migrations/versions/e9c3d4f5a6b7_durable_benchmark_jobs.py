"""durable_benchmark_jobs

Revision ID: e9c3d4f5a6b7
Revises: d8b2c3e4f5a6
Create Date: 2026-12-28 09:00:00.000000
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "e9c3d4f5a6b7"
down_revision: Union[str, None] = "d8b2c3e4f5a6"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column(
        "benchmark_runs",
        sa.Column("attempts", sa.Integer(), nullable=False, server_default="0"),
    )
    op.add_column(
        "benchmark_runs",
        sa.Column("max_attempts", sa.Integer(), nullable=False, server_default="3"),
    )
    op.add_column(
        "benchmark_runs",
        sa.Column("worker_id", sa.String(length=64), nullable=True),
    )
    op.add_column(
        "benchmark_runs",
        sa.Column("locked_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.add_column(
        "benchmark_runs",
        sa.Column(
            "available_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("CURRENT_TIMESTAMP"),
        ),
    )
    op.create_index(
        "ix_benchmark_runs_queue",
        "benchmark_runs",
        ["status", "available_at"],
    )


def downgrade() -> None:
    op.drop_index("ix_benchmark_runs_queue", table_name="benchmark_runs")
    op.drop_column("benchmark_runs", "available_at")
    op.drop_column("benchmark_runs", "locked_at")
    op.drop_column("benchmark_runs", "worker_id")
    op.drop_column("benchmark_runs", "max_attempts")
    op.drop_column("benchmark_runs", "attempts")
