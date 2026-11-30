"""Bound the number of proofs accepted for one anonymous login challenge.

Revision ID: c4b89d21e6a0
Revises: a6c134f82971
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "c4b89d21e6a0"
down_revision: Union[str, None] = "a6c134f82971"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column(
        "anonymous_login_challenges",
        sa.Column("attempt_count", sa.Integer(), server_default="0", nullable=False),
    )
    op.create_check_constraint(
        "ck_anonymous_login_challenges_attempt_count_valid",
        "anonymous_login_challenges",
        "attempt_count >= 0 AND attempt_count <= 5",
    )


def downgrade() -> None:
    op.drop_constraint(
        "ck_anonymous_login_challenges_attempt_count_valid", "anonymous_login_challenges", type_="check"
    )
    op.drop_column("anonymous_login_challenges", "attempt_count")
