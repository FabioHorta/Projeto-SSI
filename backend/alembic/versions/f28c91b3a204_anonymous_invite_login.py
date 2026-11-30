"""single use anonymous invitations and signed login challenges

Revision ID: f28c91b3a204
Revises: d5a7e21c4b90
"""
from typing import Sequence, Union
import sqlalchemy as sa
from alembic import op

revision: str = "f28c91b3a204"
down_revision: Union[str, None] = "d5a7e21c4b90"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

def upgrade() -> None:
    op.create_table(
        "anonymous_invitations",
        sa.Column("token_hash", sa.String(64), primary_key=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("consumed_at", sa.DateTime(timezone=True)),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_by", sa.Uuid(), sa.ForeignKey("users.id")),
        sa.Column("claimed_by", sa.Uuid(), sa.ForeignKey("users.id")),
    )
    op.create_index("ix_anonymous_invitations_expires_at", "anonymous_invitations", ["expires_at"])
    op.create_table(
        "anonymous_login_challenges",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("invitation_hash", sa.String(64), sa.ForeignKey("anonymous_invitations.token_hash"), nullable=True),
        sa.Column("canonical_payload", sa.Text(), nullable=False),
        sa.Column("state_payload", sa.JSON(), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("consumed_at", sa.DateTime(timezone=True)),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_anonymous_login_challenges_expires_at", "anonymous_login_challenges", ["expires_at"])

def downgrade() -> None:
    op.drop_index("ix_anonymous_login_challenges_expires_at", table_name="anonymous_login_challenges")
    op.drop_table("anonymous_login_challenges")
    op.drop_index("ix_anonymous_invitations_expires_at", table_name="anonymous_invitations")
    op.drop_table("anonymous_invitations")
