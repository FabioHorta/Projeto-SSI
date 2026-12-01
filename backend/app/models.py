import enum
import uuid
from datetime import datetime
from typing import Optional

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    DateTime,
    Enum as SQLAlchemyEnum,
    ForeignKey,
    Index,
    Integer,
    MetaData,
    String,
    Text,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import INET, JSONB, UUID
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


class Base(DeclarativeBase):
    metadata = MetaData(
        naming_convention={
            "ix": "ix_%(table_name)s_%(column_0_name)s",
            "uq": "uq_%(table_name)s_%(column_0_name)s",
            "ck": "ck_%(table_name)s_%(constraint_name)s",
            "fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s",
            "pk": "pk_%(table_name)s",
        }
    )


class AuthType(enum.Enum):
    SSO = "SSO"
    PSEUDONYM = "PSEUDONYM"


class Role(enum.Enum):
    USER = "USER"
    ADMIN = "ADMIN"
    AUDITOR = "AUDITOR"


class FileStatus(enum.Enum):
    ACTIVE = "ACTIVE"
    TRASHED = "TRASHED"
    CRYPTO_SHREDDED = "CRYPTO_SHREDDED"


class Permission(enum.Enum):
    READ = "READ"
    WRITE = "WRITE"


class AuditOutcome(enum.Enum):
    SUCCESS = "SUCCESS"
    DENIED = "DENIED"
    ERROR = "ERROR"


class User(Base):
    __tablename__ = "users"
    __table_args__ = (
        UniqueConstraint("sso_issuer", "sso_subject", name="uq_users_sso_identity"),
        CheckConstraint(
            "(auth_type = 'SSO' AND sso_issuer IS NOT NULL AND sso_subject IS NOT NULL "
            "AND pseudonym IS NULL) OR "
            "(auth_type = 'PSEUDONYM' AND pseudonym IS NOT NULL AND "
            "sso_issuer IS NULL AND sso_subject IS NULL)",
            name="auth_identity_consistent",
        ),
        Index("uq_users_pseudonym_lower", func.lower(text("pseudonym")), unique=True),
        Index("uq_users_email_lower", func.lower(text("email")), unique=True),
        Index("uq_users_username_lower", func.lower(text("username")), unique=True),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    auth_type: Mapped[AuthType] = mapped_column(
        SQLAlchemyEnum(AuthType, name="auth_type", values_callable=lambda cls: [e.value for e in cls]),
        nullable=False,
    )
    sso_issuer: Mapped[Optional[str]] = mapped_column(Text)
    sso_subject: Mapped[Optional[str]] = mapped_column(Text)
    email: Mapped[Optional[str]] = mapped_column(Text)
    pseudonym: Mapped[Optional[str]] = mapped_column(Text)
    # Institutional username from the IdP (OIDC preferred_username); never used for authentication.
    username: Mapped[Optional[str]] = mapped_column(Text)
    password_hash: Mapped[Optional[str]] = mapped_column(Text)
    public_key: Mapped[Optional[str]] = mapped_column(Text)
    role: Mapped[Role] = mapped_column(
        SQLAlchemyEnum(Role, name="user_role", values_callable=lambda cls: [e.value for e in cls]),
        nullable=False,
        default=Role.USER,
        server_default=text("'USER'"),
    )
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True, server_default=text("true"))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    files: Mapped[list["File"]] = relationship(back_populates="owner")
    received_accesses: Mapped[list["FileAccess"]] = relationship(
        back_populates="shared_with_user", foreign_keys="FileAccess.shared_with_user_id"
    )
    granted_accesses: Mapped[list["FileAccess"]] = relationship(
        back_populates="granted_by", foreign_keys="FileAccess.granted_by_id"
    )
    guarded_fragments: Mapped[list["ShamirFragment"]] = relationship(back_populates="guardian")


class File(Base):
    __tablename__ = "files"
    __table_args__ = (
        CheckConstraint("size_bytes >= 0", name="size_nonnegative"),
        CheckConstraint(
            "status <> 'CRYPTO_SHREDDED' OR wrapped_dek IS NULL", name="shredded_dek_null"
        ),
        CheckConstraint(
            "(shamir_threshold_k IS NULL AND shamir_total_n IS NULL) OR "
            "(shamir_threshold_k IS NOT NULL AND shamir_total_n IS NOT NULL "
            "AND shamir_threshold_k >= 2 AND shamir_threshold_k <= shamir_total_n)",
            name="shamir_threshold_valid",
        ),
        Index("ix_files_owner_status", "owner_id", "status"),
        CheckConstraint(
            "(status = 'ACTIVE' AND deleted_at IS NULL) OR "
            "(status IN ('TRASHED', 'CRYPTO_SHREDDED') AND deleted_at IS NOT NULL)",
            name="status_deleted_at_consistent",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    owner_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    minio_object_key: Mapped[str] = mapped_column(Text, nullable=False, unique=True)
    original_filename: Mapped[str] = mapped_column(Text, nullable=False)
    mime_type: Mapped[str] = mapped_column(Text, nullable=False)
    size_bytes: Mapped[int] = mapped_column(BigInteger, nullable=False)
    status: Mapped[FileStatus] = mapped_column(
        SQLAlchemyEnum(FileStatus, name="file_status", values_callable=lambda cls: [e.value for e in cls]),
        nullable=False,
        default=FileStatus.ACTIVE,
        server_default=text("'ACTIVE'"),
    )
    wrapped_dek: Mapped[Optional[str]] = mapped_column(Text)
    encryption_nonce: Mapped[str] = mapped_column(Text, nullable=False)
    encryption_algo: Mapped[str] = mapped_column(Text, nullable=False)
    shamir_threshold_k: Mapped[Optional[int]] = mapped_column(Integer)
    shamir_total_n: Mapped[Optional[int]] = mapped_column(Integer)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    deleted_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))

    owner: Mapped[User] = relationship(back_populates="files")
    accesses: Mapped[list["FileAccess"]] = relationship(back_populates="file")
    fragments: Mapped[list["ShamirFragment"]] = relationship(back_populates="file")


class FileAccess(Base):
    __tablename__ = "file_access"
    __table_args__ = (
        UniqueConstraint("file_id", "shared_with_user_id", name="uq_file_access_file_recipient"),
        CheckConstraint("shared_with_user_id <> granted_by_id", name="recipient_differs_from_grantor"),
        CheckConstraint("expires_at IS NULL OR expires_at > created_at", name="expiry_after_creation"),
        Index("ix_file_access_shared_with_user_id", "shared_with_user_id"),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    file_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("files.id", ondelete="RESTRICT"), nullable=False
    )
    shared_with_user_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    granted_by_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    permission: Mapped[Permission] = mapped_column(
        SQLAlchemyEnum(Permission, name="file_permission", values_callable=lambda cls: [e.value for e in cls]),
        nullable=False,
    )
    wrapped_dek_for_recipient: Mapped[str] = mapped_column(Text, nullable=False)
    expires_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    revoked_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    file: Mapped[File] = relationship(back_populates="accesses")
    shared_with_user: Mapped[User] = relationship(
        back_populates="received_accesses", foreign_keys=[shared_with_user_id]
    )
    granted_by: Mapped[User] = relationship(back_populates="granted_accesses", foreign_keys=[granted_by_id])


class ShamirFragment(Base):
    __tablename__ = "shamir_fragments"
    __table_args__ = (
        UniqueConstraint("file_id", "share_index", name="uq_shamir_fragments_file_index"),
        UniqueConstraint("file_id", "guardian_user_id", name="uq_shamir_fragments_file_guardian"),
        CheckConstraint("share_index >= 1", name="share_index_positive"),
        Index("ix_shamir_fragments_guardian_user_id", "guardian_user_id"),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    file_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("files.id", ondelete="RESTRICT"), nullable=False
    )
    guardian_user_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    share_index: Mapped[int] = mapped_column(Integer, nullable=False)
    encrypted_share_payload: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    file: Mapped[File] = relationship(back_populates="fragments")
    guardian: Mapped[User] = relationship(back_populates="guarded_fragments")


class AuditLog(Base):
    __tablename__ = "audit_log"
    __table_args__ = (
        UniqueConstraint("prev_hash", name="uq_audit_log_prev_hash"),
        CheckConstraint("prev_hash ~ '^[0-9a-f]{64}$'", name="prev_hash_sha256_hex"),
        CheckConstraint("record_hash ~ '^[0-9a-f]{64}$'", name="record_hash_sha256_hex"),
        Index("ix_audit_log_actor_id", "actor_id"),
        Index("ix_audit_log_resource", "resource_type", "resource_id"),
        Index("ix_audit_log_event_timestamp", "event_timestamp"),
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    event_timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    actor_id: Mapped[Optional[uuid.UUID]] = mapped_column(UUID(as_uuid=True))
    actor_label: Mapped[Optional[str]] = mapped_column(Text)
    action: Mapped[str] = mapped_column(Text, nullable=False)
    resource_type: Mapped[str] = mapped_column(Text, nullable=False)
    resource_id: Mapped[Optional[uuid.UUID]] = mapped_column(UUID(as_uuid=True))
    outcome: Mapped[AuditOutcome] = mapped_column(
        SQLAlchemyEnum(AuditOutcome, name="audit_outcome", values_callable=lambda cls: [e.value for e in cls]),
        nullable=False,
    )
    event_metadata: Mapped[Optional[dict]] = mapped_column("metadata", JSONB)
    prev_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    record_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    ip_address: Mapped[Optional[str]] = mapped_column(INET)
    request_id: Mapped[Optional[str]] = mapped_column(Text)

class AuthSession(Base):
    """Application session. `id` is the SHA-256 of the cookie token."""

    __tablename__ = "auth_sessions"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    csrf_token: Mapped[str] = mapped_column(String(64), nullable=False)
    auth_method: Mapped[str] = mapped_column(String(16), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    revoked_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))

    __table_args__ = (
        Index("ix_auth_sessions_user_id", "user_id"),
        Index("ix_auth_sessions_expires_at", "expires_at"),
    )
