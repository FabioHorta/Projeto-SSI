"""Add the owner-only cryptographic deletion state machine (DEC4).

Revision ID: d5a7e21c4b90
Revises: c42a18d93f10
"""

from alembic import op
import sqlalchemy as sa

revision = "d5a7e21c4b90"
down_revision = "c42a18d93f10"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "file_deletions",
        sa.Column("file_id", sa.Uuid(), nullable=False),
        sa.Column("owner_id", sa.Uuid(), nullable=False),
        sa.Column("revision", sa.Integer(), nullable=False),
        sa.Column("key_version", sa.Integer(), nullable=False),
        sa.Column("state", sa.String(length=32), nullable=False),
        sa.Column("lease_token", sa.Uuid(), nullable=True),
        sa.Column("lease_expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("requested_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint("revision = 1", name=op.f("ck_file_deletions_revision_one")),
        sa.CheckConstraint("key_version >= 1", name=op.f("ck_file_deletions_key_version_positive")),
        sa.CheckConstraint(
            "state IN ('KE_DESTRUCTION_PENDING','CLEANUP_PENDING','DELETED')", name=op.f("ck_file_deletions_state_valid")
        ),
        sa.CheckConstraint(
            "(state = 'DELETED') = (completed_at IS NOT NULL)", name=op.f("ck_file_deletions_completion_consistent")
        ),
        sa.CheckConstraint(
            "(lease_token IS NULL) = (lease_expires_at IS NULL)", name=op.f("ck_file_deletions_lease_consistent")
        ),
        sa.ForeignKeyConstraint(
            ["owner_id", "file_id", "revision"],
            ["encrypted_files.owner_id", "encrypted_files.id", "encrypted_files.revision"],
            name=op.f("fk_file_deletions_owner_id_encrypted_files"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["owner_id"], ["users.id"], name=op.f("fk_file_deletions_owner_id_users"), ondelete="RESTRICT"
        ),
        sa.PrimaryKeyConstraint("file_id", name=op.f("pk_file_deletions")),
    )
    op.create_index(op.f("ix_file_deletions_state"), "file_deletions", ["state"], unique=False)


def downgrade():
    op.drop_index(op.f("ix_file_deletions_state"), table_name="file_deletions")
    op.drop_table("file_deletions")
