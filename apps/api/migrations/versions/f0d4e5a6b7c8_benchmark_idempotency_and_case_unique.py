"""Add workspace-scoped unique idempotency index on benchmark_runs and unique (dataset_id, case_code) on benchmark_cases.

Revision ID: f0d4e5a6b7c8
Revises: e9c3d4f5a6b7
Create Date: 2026-12-28 15:35:00.000000
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "f0d4e5a6b7c8"
down_revision: Union[str, Sequence[str], None] = "e9c3d4f5a6b7"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_index(
        "uq_benchmark_runs_ws_idempotency_key",
        "benchmark_runs",
        ["workspace_id", "idempotency_key"],
        unique=True,
        postgresql_where=sa.text("idempotency_key IS NOT NULL"),
    )
    op.create_unique_constraint(
        "uq_benchmark_case_dataset_code",
        "benchmark_cases",
        ["dataset_id", "case_code"],
    )


def downgrade() -> None:
    op.drop_constraint(
        "uq_benchmark_case_dataset_code",
        "benchmark_cases",
        type_="unique",
    )
    op.drop_index(
        "uq_benchmark_runs_ws_idempotency_key",
        table_name="benchmark_runs",
    )
