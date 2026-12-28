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
    # Deterministically reconcile historical duplicate non-null idempotency keys while preserving
    # every BenchmarkRun row (only secondary duplicates have idempotency_key cleared to NULL).
    op.execute(
        sa.text(
            """
            WITH ranked AS (
                SELECT id,
                       ROW_NUMBER() OVER (
                           PARTITION BY workspace_id, idempotency_key
                           ORDER BY created_at ASC, id ASC
                       ) AS rn
                FROM benchmark_runs
                WHERE idempotency_key IS NOT NULL
            )
            UPDATE benchmark_runs
            SET idempotency_key = NULL
            WHERE id IN (SELECT id FROM ranked WHERE rn > 1)
            """
        )
    )
    # Reconcile any historical duplicate (dataset_id, case_code) rows, repointing results first
    # so zero benchmark history is lost and FK constraints remain intact.
    op.execute(
        sa.text(
            """
            WITH keepers AS (
                SELECT id,
                       dataset_id,
                       case_code,
                       FIRST_VALUE(id) OVER (
                           PARTITION BY dataset_id, case_code
                           ORDER BY id ASC
                       ) AS keep_id
                FROM benchmark_cases
            )
            UPDATE benchmark_results br
            SET case_id = k.keep_id
            FROM keepers k
            WHERE br.case_id = k.id
              AND k.id <> k.keep_id
            """
        )
    )
    op.execute(
        sa.text(
            """
            WITH ranked AS (
                SELECT id,
                       ROW_NUMBER() OVER (
                           PARTITION BY dataset_id, case_code
                           ORDER BY id ASC
                       ) AS rn
                FROM benchmark_cases
            )
            DELETE FROM benchmark_cases
            WHERE id IN (SELECT id FROM ranked WHERE rn > 1)
            """
        )
    )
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
