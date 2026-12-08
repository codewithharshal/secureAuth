"""remove unused verification attempt counter

Revision ID: 8f2c6d1a4b7e
Revises: 5b9956925e4b
Create Date: 2026-12-08

"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op


revision: str = "8f2c6d1a4b7e"
down_revision: Union[str, Sequence[str], None] = "5b9956925e4b"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.drop_column("email_verification_tokens", "attempt_count")


def downgrade() -> None:
    op.add_column(
        "email_verification_tokens",
        sa.Column("attempt_count", sa.Integer(), server_default="0", nullable=False),
    )
