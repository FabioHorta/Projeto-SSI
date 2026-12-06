"""Persistence models for v2 shared files and signed collaboration operations."""
from datetime import datetime
from uuid import UUID

from sqlalchemy import DateTime, ForeignKey, Integer, JSON, LargeBinary, String, Text, UniqueConstraint, Uuid, Index
from sqlalchemy.orm import Mapped, mapped_column

from app.models import Base


class SharedFile(Base):
    __tablename__ = "shared_files"
    __table_args__ = (
        UniqueConstraint("owner_id", "file_id", "revision", name="uq_shared_files_owner_revision"),
        Index("ix_shared_files_owner_status", "owner_id", "status"),
    )
    file_id: Mapped[UUID] = mapped_column(Uuid, primary_key=True)
    owner_id: Mapped[UUID] = mapped_column(Uuid, ForeignKey("users.id", ondelete="RESTRICT"), nullable=False)
    revision: Mapped[int] = mapped_column(Integer, nullable=False)
    sharing_mode: Mapped[str] = mapped_column(String(16), nullable=False)
    policy_id: Mapped[UUID | None] = mapped_column(Uuid)
    policy_digest: Mapped[str | None] = mapped_column(String(64))
    policy_payload: Mapped[dict | None] = mapped_column(JSON)
    manifest_payload: Mapped[dict] = mapped_column(JSON, nullable=False)
    canonical_manifest: Mapped[str] = mapped_column(Text, nullable=False)
    manifest_signature: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    content_object_key: Mapped[str] = mapped_column(String(128), nullable=False, unique=True)
    canonical_metadata: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    key_version: Mapped[int | None] = mapped_column(Integer)
    provisioning_token: Mapped[UUID | None] = mapped_column(Uuid)
    provisioning_expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    activation_token: Mapped[UUID | None] = mapped_column(Uuid)
    activation_expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="PENDING_KEY")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    tombstoned_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class SharedRecipient(Base):
    __tablename__ = "shared_recipients"
    __table_args__ = (
        UniqueConstraint("file_id", "share_index", name="uq_shared_recipients_share_index"),
    )
    file_id: Mapped[UUID] = mapped_column(Uuid, ForeignKey("shared_files.file_id", ondelete="RESTRICT"), primary_key=True)
    participant_id: Mapped[UUID] = mapped_column(Uuid, ForeignKey("users.id", ondelete="RESTRICT"), primary_key=True)
    rsa_key_id: Mapped[UUID] = mapped_column(Uuid, ForeignKey("key_versions.id", ondelete="RESTRICT"), nullable=False)
    share_index: Mapped[int] = mapped_column(Integer, nullable=False)
    envelope_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    share_commitment: Mapped[str | None] = mapped_column(String(64))
    protected_envelope: Mapped[str] = mapped_column(Text, nullable=False)


class OpeningRequest(Base):
    __tablename__ = "shared_open_requests"
    __table_args__ = (Index("ix_shared_open_requests_file", "file_id", "created_at"),
                      Index("ix_shared_open_requests_expiry", "expires_at", "state"))
    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True)
    file_id: Mapped[UUID] = mapped_column(Uuid, ForeignKey("shared_files.file_id", ondelete="RESTRICT"), nullable=False)
    initiator_id: Mapped[UUID] = mapped_column(Uuid, ForeignKey("users.id", ondelete="RESTRICT"), nullable=False)
    canonical_payload: Mapped[str] = mapped_column(Text, nullable=False)
    payload: Mapped[dict] = mapped_column(JSON, nullable=False)
    signature: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    state: Mapped[str] = mapped_column(String(16), nullable=False, default="PENDING")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class OpeningApproval(Base):
    __tablename__ = "shared_open_approvals"
    __table_args__ = (UniqueConstraint("request_id", "participant_id", name="uq_shared_open_approval_participant"),)
    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True)
    request_id: Mapped[UUID] = mapped_column(Uuid, ForeignKey("shared_open_requests.id", ondelete="RESTRICT"), nullable=False)
    participant_id: Mapped[UUID] = mapped_column(Uuid, ForeignKey("users.id", ondelete="RESTRICT"), nullable=False)
    canonical_payload: Mapped[str] = mapped_column(Text, nullable=False)
    payload: Mapped[dict] = mapped_column(JSON, nullable=False)
    signature: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    protected_forwarded_envelope: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class CollectiveDeletionRequest(Base):
    __tablename__ = "shared_deletion_requests"
    __table_args__ = (Index("ix_shared_deletion_file", "file_id", "created_at"),
                      Index("ix_shared_deletion_expiry", "expires_at", "state"))
    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True)
    file_id: Mapped[UUID] = mapped_column(Uuid, ForeignKey("shared_files.file_id", ondelete="RESTRICT"), nullable=False)
    owner_id: Mapped[UUID] = mapped_column(Uuid, ForeignKey("users.id", ondelete="RESTRICT"), nullable=False)
    canonical_payload: Mapped[str] = mapped_column(Text, nullable=False)
    payload: Mapped[dict] = mapped_column(JSON, nullable=False)
    signature: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    state: Mapped[str] = mapped_column(String(16), nullable=False, default="PENDING")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class CollectiveDeletionApproval(Base):
    __tablename__ = "shared_deletion_approvals"
    __table_args__ = (
        UniqueConstraint("request_id", "participant_id", name="uq_shared_deletion_approval_participant"),
    )
    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True)
    request_id: Mapped[UUID] = mapped_column(Uuid, ForeignKey("shared_deletion_requests.id", ondelete="RESTRICT"), nullable=False)
    participant_id: Mapped[UUID] = mapped_column(Uuid, ForeignKey("users.id", ondelete="RESTRICT"), nullable=False)
    canonical_payload: Mapped[str] = mapped_column(Text, nullable=False)
    payload: Mapped[dict] = mapped_column(JSON, nullable=False)
    signature: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class SharedFileDeletion(Base):
    __tablename__ = "shared_file_deletions"
    __table_args__ = (Index("ix_shared_file_deletions_state", "state"),)
    file_id: Mapped[UUID] = mapped_column(Uuid, ForeignKey("shared_files.file_id", ondelete="RESTRICT"), primary_key=True)
    owner_id: Mapped[UUID] = mapped_column(Uuid, ForeignKey("users.id", ondelete="RESTRICT"), nullable=False)
    request_id: Mapped[UUID] = mapped_column(Uuid, ForeignKey("shared_deletion_requests.id", ondelete="RESTRICT"), nullable=False)
    key_version: Mapped[int] = mapped_column(Integer, nullable=False)
    state: Mapped[str] = mapped_column(String(32), nullable=False, default="KE_DESTRUCTION_PENDING")
    lease_token: Mapped[UUID | None] = mapped_column(Uuid)
    lease_expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    requested_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
