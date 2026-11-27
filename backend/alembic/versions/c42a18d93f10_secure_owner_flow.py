"""Add institutional auth state, trusted key versions and encrypted owner-only persistence.

Revision ID: c42a18d93f10
Revises: b7f3c9a1d4e2
"""

from alembic import op
import sqlalchemy as sa

revision = "c42a18d93f10"
down_revision = "b7f3c9a1d4e2"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "oidc_states",
        sa.Column("state_hash", sa.String(length=64), nullable=False),
        sa.Column("browser_hash", sa.String(length=64), nullable=False),
        sa.Column("nonce", sa.String(length=128), nullable=False),
        sa.Column("verifier", sa.String(length=128), nullable=False),
        sa.Column("issuer", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("consumed_at", sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint("state_hash", name=op.f("pk_oidc_states")),
    )
    op.create_index(op.f("ix_oidc_states_expires_at"), "oidc_states", ["expires_at"], unique=False)
    op.create_table(
        "key_versions",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("owner_id", sa.UUID(), nullable=False),
        sa.Column("purpose", sa.String(length=20), nullable=False),
        sa.Column("public_jwk", sa.JSON(), nullable=False),
        sa.Column("fingerprint", sa.String(length=64), nullable=False),
        sa.Column("status", sa.String(length=10), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("purpose IN ('rsa-oaep','ecdsa-signing')", name=op.f("ck_key_versions_purpose_valid")),
        sa.CheckConstraint("status IN ('active','revoked')", name=op.f("ck_key_versions_status_valid")),
        sa.ForeignKeyConstraint(["owner_id"], ["users.id"], name=op.f("fk_key_versions_owner_id_users")),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_key_versions")),
    )
    op.create_index(op.f("ix_key_versions_owner_id"), "key_versions", ["owner_id"], unique=False)
    op.create_table(
        "registration_challenges",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("owner_id", sa.UUID(), nullable=False),
        sa.Column("session_id", sa.String(length=64), nullable=False),
        sa.Column("nonce_hash", sa.String(length=64), nullable=False),
        sa.Column("canonical_payload", sa.Text(), nullable=False),
        sa.Column("state_payload", sa.JSON(), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("consumed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["owner_id"], ["users.id"], name=op.f("fk_registration_challenges_owner_id_users")),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_registration_challenges")),
    )
    op.create_index(op.f("ix_registration_challenges_owner_id"), "registration_challenges", ["owner_id"], unique=False)
    op.create_table(
        "encrypted_files",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("owner_id", sa.Uuid(), nullable=False),
        sa.Column("revision", sa.Integer(), server_default=sa.text("1"), nullable=False),
        sa.Column("sharing_mode", sa.String(length=16), server_default=sa.text("'owner_only'"), nullable=False),
        sa.Column("status", sa.String(length=16), server_default=sa.text("'PENDING'"), nullable=False),
        sa.Column("canonical_manifest", sa.LargeBinary(), nullable=True),
        sa.Column("canonical_metadata", sa.LargeBinary(), nullable=True),
        sa.Column("signature", sa.LargeBinary(), nullable=True),
        sa.Column("protected_envelope", sa.Text(), nullable=True),
        sa.Column("object_key", sa.String(length=128), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("activated_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("tombstoned_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "(status = 'TOMBSTONED') = (tombstoned_at IS NOT NULL)",
            name=op.f("ck_encrypted_files_tombstone_consistent"),
        ),
        sa.CheckConstraint("sharing_mode = 'owner_only'", name=op.f("ck_encrypted_files_owner_only")),
        sa.CheckConstraint(
            "status <> 'ACTIVE' OR (canonical_manifest IS NOT NULL AND canonical_metadata IS NOT NULL AND signature IS NOT NULL AND protected_envelope IS NOT NULL AND activated_at IS NOT NULL)",
            name=op.f("ck_encrypted_files_active_artifacts"),
        ),
        sa.CheckConstraint(
            "status IN ('PENDING','ACTIVE','FAILED','TOMBSTONED')", name=op.f("ck_encrypted_files_status_valid")
        ),
        sa.CheckConstraint("revision = 1", name=op.f("ck_encrypted_files_revision_one")),
        sa.ForeignKeyConstraint(
            ["owner_id"], ["users.id"], name=op.f("fk_encrypted_files_owner_id_users"), ondelete="RESTRICT"
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_encrypted_files")),
        sa.UniqueConstraint("object_key", name=op.f("uq_encrypted_files_object_key")),
        sa.UniqueConstraint("owner_id", "id", "revision", name="uq_encrypted_files_owner_revision"),
    )
    op.create_index(op.f("ix_encrypted_files_owner_id"), "encrypted_files", ["owner_id"], unique=False)
    op.create_table(
        "encrypted_upload_operations",
        sa.Column("owner_id", sa.Uuid(), nullable=False),
        sa.Column("operation_id", sa.Uuid(), nullable=False),
        sa.Column("file_id", sa.Uuid(), nullable=False),
        sa.Column("revision", sa.Integer(), nullable=False),
        sa.Column("fingerprint", sa.String(length=64), nullable=False),
        sa.Column("status", sa.String(length=16), server_default=sa.text("'pending'"), nullable=False),
        sa.Column("lease_token", sa.Uuid(), nullable=True),
        sa.Column("lease_expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("protected_envelope", sa.Text(), nullable=True),
        sa.Column("error_code", sa.String(length=32), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "status IN ('pending','completed','failed')", name=op.f("ck_encrypted_upload_operations_status_valid")
        ),
        sa.CheckConstraint(
            "(lease_token IS NULL) = (lease_expires_at IS NULL)",
            name=op.f("ck_encrypted_upload_operations_lease_consistent"),
        ),
        sa.CheckConstraint("length(fingerprint) = 64", name=op.f("ck_encrypted_upload_operations_fingerprint_length")),
        sa.CheckConstraint("revision = 1", name=op.f("ck_encrypted_upload_operations_revision_one")),
        sa.ForeignKeyConstraint(
            ["owner_id", "file_id", "revision"],
            ["encrypted_files.owner_id", "encrypted_files.id", "encrypted_files.revision"],
            name=op.f("fk_encrypted_upload_operations_owner_id_encrypted_files"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["owner_id"], ["users.id"], name=op.f("fk_encrypted_upload_operations_owner_id_users"), ondelete="RESTRICT"
        ),
        sa.PrimaryKeyConstraint("owner_id", "operation_id", name=op.f("pk_encrypted_upload_operations")),
        sa.UniqueConstraint("file_id", name="uq_encrypted_upload_file"),
    )


def downgrade():
    op.drop_table("encrypted_upload_operations")
    op.drop_table("encrypted_files")
    op.drop_table("registration_challenges")
    op.drop_table("key_versions")
    op.drop_table("oidc_states")
