"""otp_verification_attempts

Revision ID: d8b2c3e4f5a6
Revises: c7a1d2e3f4b5
Create Date: 2026-12-07 12:45:00.000000
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "d8b2c3e4f5a6"
down_revision: Union[str, None] = "c7a1d2e3f4b5"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column(
        "verification_tokens",
        sa.Column("attempts", sa.Integer(), nullable=False, server_default="0"),
    )
    op.add_column(
        "verification_tokens",
        sa.Column("max_attempts", sa.Integer(), nullable=False, server_default="5"),
    )


def downgrade() -> None:
    op.drop_column("verification_tokens", "max_attempts")
    op.drop_column("verification_tokens", "attempts")
