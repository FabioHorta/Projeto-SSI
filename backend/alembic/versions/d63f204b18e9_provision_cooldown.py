"""Persist provisioner retry cooldown without storing any key material."""

from alembic import op
import sqlalchemy as sa

revision = "d63f204b18e9"
down_revision = "c42a18d93f10"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("encrypted_upload_operations", sa.Column("provision_attempted_at", sa.DateTime(timezone=True)))
    op.execute("""CREATE VIEW cloud_provision_candidates WITH (security_barrier=true) AS
SELECT o.owner_id, o.operation_id, o.file_id, o.revision, o.fingerprint
FROM encrypted_upload_operations o
JOIN encrypted_files f ON f.id=o.file_id AND f.owner_id=o.owner_id
JOIN users u ON u.id=o.owner_id
WHERE o.status='pending' AND o.revision=1 AND o.protected_envelope IS NULL
AND f.status='PENDING' AND f.revision=1 AND f.sharing_mode='owner_only'
AND f.tombstoned_at IS NULL AND u.is_active=true""")


def downgrade():
    op.execute("DROP VIEW cloud_provision_candidates")
    op.drop_column("encrypted_upload_operations", "provision_attempted_at")
