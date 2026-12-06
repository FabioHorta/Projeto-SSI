"""Persist owner-signed deletion authorization for independent worker verification.

Existing requests deliberately keep NULL proof and fail closed in the worker.
"""
from alembic import op
import sqlalchemy as sa

revision = "d8a21c064001"
down_revision = "b7e3f1a2c9d4"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("file_deletions", sa.Column("canonical_authorization", sa.LargeBinary(), nullable=True))
    op.add_column("file_deletions", sa.Column("authorization_signature", sa.LargeBinary(), nullable=True))


def downgrade():
    op.drop_column("file_deletions", "authorization_signature")
    op.drop_column("file_deletions", "canonical_authorization")
