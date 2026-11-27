"""Versioned public keys and single-use signed association challenges."""

import uuid
from datetime import datetime
from sqlalchemy import DateTime, ForeignKey, String, Text, JSON, CheckConstraint
from sqlalchemy.orm import Mapped, mapped_column
from app.models import Base


class RegisteredKey(Base):
    __tablename__ = "key_versions"
    __table_args__ = (
        CheckConstraint("purpose IN ('rsa-oaep','ecdsa-signing')", name="purpose_valid"),
        CheckConstraint("status IN ('active','revoked')", name="status_valid"),
    )
    id: Mapped[uuid.UUID] = mapped_column(primary_key=True)
    owner_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"), index=True)
    purpose: Mapped[str] = mapped_column(String(20))
    public_jwk: Mapped[dict] = mapped_column(JSON)
    fingerprint: Mapped[str] = mapped_column(String(64))
    status: Mapped[str] = mapped_column(String(10), default="active")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class KeyRegistrationChallenge(Base):
    __tablename__ = "registration_challenges"
    id: Mapped[uuid.UUID] = mapped_column(primary_key=True)
    owner_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"), index=True)
    session_id: Mapped[str] = mapped_column(String(64))
    nonce_hash: Mapped[str] = mapped_column(String(64))
    canonical_payload: Mapped[str] = mapped_column(Text)
    state_payload: Mapped[dict] = mapped_column(JSON)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    consumed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
