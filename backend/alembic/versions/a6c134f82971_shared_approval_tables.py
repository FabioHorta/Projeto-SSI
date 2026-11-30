"""Add shared-file records, opening approvals, and collective deletion approvals.

Revision ID: a6c134f82971
Revises: f28c91b3a204
"""
from typing import Sequence, Union
import sqlalchemy as sa
from alembic import op

revision: str = "a6c134f82971"
down_revision: Union[str, None] = "f28c91b3a204"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "shared_files",
        sa.Column("file_id", sa.Uuid(), nullable=False),
        sa.Column("owner_id", sa.Uuid(), nullable=False),
        sa.Column("revision", sa.Integer(), nullable=False),
        sa.Column("sharing_mode", sa.String(16), nullable=False),
        sa.Column("policy_id", sa.Uuid()),
        sa.Column("policy_digest", sa.String(64)),
        sa.Column("policy_payload", sa.JSON()),
        sa.Column("manifest_payload", sa.JSON(), nullable=False),
        sa.Column("canonical_manifest", sa.Text(), nullable=False),
        sa.Column("manifest_signature", sa.LargeBinary(), nullable=False),
        sa.Column("content_object_key", sa.String(128), nullable=False),
        sa.Column("canonical_metadata", sa.LargeBinary(), nullable=False),
        sa.Column("key_version", sa.Integer()),
        sa.Column("provisioning_token", sa.Uuid()),
        sa.Column("provisioning_expires_at", sa.DateTime(timezone=True)),
        sa.Column("activation_token", sa.Uuid()),
        sa.Column("activation_expires_at", sa.DateTime(timezone=True)),
        sa.Column("status", sa.String(24), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("tombstoned_at", sa.DateTime(timezone=True)),
        sa.CheckConstraint("sharing_mode IN ('direct','threshold')", name="shared_mode_valid"),
        sa.CheckConstraint("status IN ('PENDING_KEY','KEY_READY','ACTIVATING','ACTIVE','DELETE_PENDING','DELETED')", name="shared_status_valid"),
        sa.CheckConstraint("(provisioning_token IS NULL) = (provisioning_expires_at IS NULL)", name="shared_provision_lease_valid"),
        sa.CheckConstraint("(activation_token IS NULL) = (activation_expires_at IS NULL)", name="shared_activation_lease_valid"),
        sa.CheckConstraint("revision >= 1", name="shared_revision_positive"),
        sa.ForeignKeyConstraint(["owner_id"], ["users.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("file_id"),
        sa.UniqueConstraint("owner_id", "file_id", "revision", name="uq_shared_files_owner_revision"),
        sa.UniqueConstraint("content_object_key"),
    )
    op.create_index("ix_shared_files_owner_status", "shared_files", ["owner_id", "status"])

    op.create_table(
        "shared_recipients",
        sa.Column("file_id", sa.Uuid(), nullable=False),
        sa.Column("participant_id", sa.Uuid(), nullable=False),
        sa.Column("rsa_key_id", sa.Uuid(), nullable=False),
        sa.Column("share_index", sa.Integer(), nullable=False),
        sa.Column("envelope_sha256", sa.String(64), nullable=False),
        sa.Column("share_commitment", sa.String(64)),
        sa.Column("protected_envelope", sa.Text(), nullable=False),
        sa.CheckConstraint("share_index >= 1", name="shared_share_index_positive"),
        sa.ForeignKeyConstraint(["file_id"], ["shared_files.file_id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["participant_id"], ["users.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["rsa_key_id"], ["key_versions.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("file_id", "participant_id"),
        sa.UniqueConstraint("file_id", "participant_id", name="uq_shared_recipients_participant"),
        sa.UniqueConstraint("file_id", "share_index", name="uq_shared_recipients_share_index"),
    )

    op.create_table(
        "shared_open_requests",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("file_id", sa.Uuid(), nullable=False),
        sa.Column("initiator_id", sa.Uuid(), nullable=False),
        sa.Column("canonical_payload", sa.Text(), nullable=False),
        sa.Column("payload", sa.JSON(), nullable=False),
        sa.Column("signature", sa.LargeBinary(), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("state", sa.String(16), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("state IN ('PENDING','READY','EXPIRED','CANCELLED')", name="open_request_state_valid"),
        sa.ForeignKeyConstraint(["file_id"], ["shared_files.file_id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["initiator_id"], ["users.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_shared_open_requests_file", "shared_open_requests", ["file_id", "created_at"])
    op.create_index("ix_shared_open_requests_expiry", "shared_open_requests", ["expires_at", "state"])

    op.create_table(
        "shared_open_approvals",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("request_id", sa.Uuid(), nullable=False),
        sa.Column("participant_id", sa.Uuid(), nullable=False),
        sa.Column("canonical_payload", sa.Text(), nullable=False),
        sa.Column("payload", sa.JSON(), nullable=False),
        sa.Column("signature", sa.LargeBinary(), nullable=False),
        sa.Column("protected_forwarded_envelope", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["request_id"], ["shared_open_requests.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["participant_id"], ["users.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("request_id", "participant_id", name="uq_shared_open_approval_participant"),
    )

    op.create_table(
        "shared_deletion_requests",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("file_id", sa.Uuid(), nullable=False),
        sa.Column("owner_id", sa.Uuid(), nullable=False),
        sa.Column("canonical_payload", sa.Text(), nullable=False),
        sa.Column("payload", sa.JSON(), nullable=False),
        sa.Column("signature", sa.LargeBinary(), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("state", sa.String(16), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("state IN ('PENDING','AUTHORIZED','EXPIRED','CANCELLED')", name="shared_delete_state_valid"),
        sa.ForeignKeyConstraint(["file_id"], ["shared_files.file_id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["owner_id"], ["users.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_shared_deletion_file", "shared_deletion_requests", ["file_id", "created_at"])
    op.create_index("ix_shared_deletion_expiry", "shared_deletion_requests", ["expires_at", "state"])

    op.create_table(
        "shared_deletion_approvals",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("request_id", sa.Uuid(), nullable=False),
        sa.Column("participant_id", sa.Uuid(), nullable=False),
        sa.Column("canonical_payload", sa.Text(), nullable=False),
        sa.Column("payload", sa.JSON(), nullable=False),
        sa.Column("signature", sa.LargeBinary(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["request_id"], ["shared_deletion_requests.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["participant_id"], ["users.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("request_id", "participant_id", name="uq_shared_deletion_approval_participant"),
    )

    op.create_table(
        "shared_file_deletions",
        sa.Column("file_id", sa.Uuid(), nullable=False),
        sa.Column("owner_id", sa.Uuid(), nullable=False),
        sa.Column("request_id", sa.Uuid(), nullable=False),
        sa.Column("key_version", sa.Integer(), nullable=False),
        sa.Column("state", sa.String(32), nullable=False),
        sa.Column("lease_token", sa.Uuid()),
        sa.Column("lease_expires_at", sa.DateTime(timezone=True)),
        sa.Column("requested_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("completed_at", sa.DateTime(timezone=True)),
        sa.CheckConstraint("key_version >= 1", name="shared_delete_key_version_positive"),
        sa.CheckConstraint("state IN ('KE_DESTRUCTION_PENDING','CLEANUP_PENDING','DELETED')", name="shared_delete_state_valid"),
        sa.CheckConstraint("(lease_token IS NULL) = (lease_expires_at IS NULL)", name="shared_delete_lease_valid"),
        sa.CheckConstraint("(state = 'DELETED') = (completed_at IS NOT NULL)", name="shared_delete_completion_valid"),
        sa.ForeignKeyConstraint(["file_id"], ["shared_files.file_id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["owner_id"], ["users.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["request_id"], ["shared_deletion_requests.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("file_id"),
    )
    op.create_index("ix_shared_file_deletions_state", "shared_file_deletions", ["state"])


def downgrade() -> None:
    op.drop_index("ix_shared_file_deletions_state", table_name="shared_file_deletions")
    op.drop_table("shared_file_deletions")
    op.drop_table("shared_deletion_approvals")
    op.drop_index("ix_shared_deletion_expiry", table_name="shared_deletion_requests")
    op.drop_index("ix_shared_deletion_file", table_name="shared_deletion_requests")
    op.drop_table("shared_deletion_requests")
    op.drop_table("shared_open_approvals")
    op.drop_index("ix_shared_open_requests_expiry", table_name="shared_open_requests")
    op.drop_index("ix_shared_open_requests_file", table_name="shared_open_requests")
    op.drop_table("shared_open_requests")
    op.drop_table("shared_recipients")
    op.drop_index("ix_shared_files_owner_status", table_name="shared_files")
    op.drop_table("shared_files")
