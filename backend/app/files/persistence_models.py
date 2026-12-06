"""Encrypted owner-only resources; legacy plaintext files are deliberately separate."""

from datetime import datetime
from uuid import UUID

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Integer,
    LargeBinary,
    String,
    Text,
    UniqueConstraint,
    Uuid,
    func,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column
from app.models import Base


class EncryptedFile(Base):
    __tablename__ = "encrypted_files"
    __table_args__ = (
        UniqueConstraint("owner_id", "id", "revision", name="uq_encrypted_files_owner_revision"),
        CheckConstraint("revision = 1", name="revision_one"),
        CheckConstraint("sharing_mode = 'owner_only'", name="owner_only"),
        CheckConstraint("status IN ('PENDING','ACTIVE','FAILED','TOMBSTONED')", name="status_valid"),
        CheckConstraint(
            "status <> 'ACTIVE' OR (canonical_manifest IS NOT NULL AND canonical_metadata IS NOT NULL AND signature IS NOT NULL AND protected_envelope IS NOT NULL AND activated_at IS NOT NULL)",
            name="active_artifacts",
        ),
        CheckConstraint("(status = 'TOMBSTONED') = (tombstoned_at IS NOT NULL)", name="tombstone_consistent"),
    )
    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True)
    owner_id: Mapped[UUID] = mapped_column(
        Uuid, ForeignKey("users.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    revision: Mapped[int] = mapped_column(Integer, nullable=False, default=1, server_default=text("1"))
    sharing_mode: Mapped[str] = mapped_column(
        String(16), nullable=False, default="owner_only", server_default=text("'owner_only'")
    )
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="PENDING", server_default=text("'PENDING'"))
    canonical_manifest: Mapped[bytes | None] = mapped_column(LargeBinary)
    canonical_metadata: Mapped[bytes | None] = mapped_column(LargeBinary)
    signature: Mapped[bytes | None] = mapped_column(LargeBinary)
    protected_envelope: Mapped[str | None] = mapped_column(Text)
    object_key: Mapped[str] = mapped_column(String(128), unique=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())
    activated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    tombstoned_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class UploadOperation(Base):
    __tablename__ = "encrypted_upload_operations"
    __table_args__ = (
        ForeignKeyConstraint(
            ["owner_id", "file_id", "revision"],
            ["encrypted_files.owner_id", "encrypted_files.id", "encrypted_files.revision"],
            ondelete="RESTRICT",
        ),
        UniqueConstraint("file_id", name="uq_encrypted_upload_file"),
        CheckConstraint("revision = 1", name="revision_one"),
        CheckConstraint("length(fingerprint) = 64", name="fingerprint_length"),
        CheckConstraint("status IN ('pending','completed','failed')", name="status_valid"),
        CheckConstraint("(lease_token IS NULL) = (lease_expires_at IS NULL)", name="lease_consistent"),
    )
    owner_id: Mapped[UUID] = mapped_column(Uuid, ForeignKey("users.id", ondelete="RESTRICT"), primary_key=True)
    operation_id: Mapped[UUID] = mapped_column(Uuid, primary_key=True)
    file_id: Mapped[UUID] = mapped_column(Uuid, nullable=False)
    revision: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="pending", server_default=text("'pending'"))
    lease_token: Mapped[UUID | None] = mapped_column(Uuid)
    lease_expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    protected_envelope: Mapped[str | None] = mapped_column(Text)
    error_code: Mapped[str | None] = mapped_column(String(32))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class FileDeletion(Base):
    """Deletion state machine (DEC4); the file is already TOMBSTONED (inaccessible) when this row exists.
    KE_DESTRUCTION_PENDING -> CLEANUP_PENDING ("LIMPEZA_PENDENTE") -> DELETED ("ELIMINADO")."""

    __tablename__ = "file_deletions"
    __table_args__ = (
        ForeignKeyConstraint(
            ["owner_id", "file_id", "revision"],
            ["encrypted_files.owner_id", "encrypted_files.id", "encrypted_files.revision"],
            ondelete="RESTRICT",
        ),
        CheckConstraint("revision = 1", name="revision_one"),
        CheckConstraint("key_version >= 1", name="key_version_positive"),
        CheckConstraint(
            "state IN ('KE_DESTRUCTION_PENDING','CLEANUP_PENDING','DELETED')", name="state_valid"
        ),
        CheckConstraint("(state = 'DELETED') = (completed_at IS NOT NULL)", name="completion_consistent"),
        CheckConstraint("(lease_token IS NULL) = (lease_expires_at IS NULL)", name="lease_consistent"),
    )
    file_id: Mapped[UUID] = mapped_column(Uuid, primary_key=True)
    owner_id: Mapped[UUID] = mapped_column(Uuid, ForeignKey("users.id", ondelete="RESTRICT"), nullable=False)
    revision: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    key_version: Mapped[int] = mapped_column(Integer, nullable=False)
    state: Mapped[str] = mapped_column(String(32), nullable=False, default="KE_DESTRUCTION_PENDING", index=True)
    lease_token: Mapped[UUID | None] = mapped_column(Uuid)
    lease_expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    requested_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    canonical_authorization: Mapped[bytes | None] = mapped_column(LargeBinary)
    authorization_signature: Mapped[bytes | None] = mapped_column(LargeBinary)
