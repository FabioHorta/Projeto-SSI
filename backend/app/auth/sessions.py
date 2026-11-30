"""Opaque, server-side application sessions."""
from __future__ import annotations

import hashlib
import secrets
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from fastapi import Response
from sqlalchemy import delete, or_, update
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.config import settings
from app.models import AuthSession, User

ALLOWED_AUTH_METHODS = frozenset({"oidc", "pseudonym"})
TOKEN_BYTES = 32


@dataclass(frozen=True)
class LoadedSession:
    session: AuthSession
    user: User

    @property
    def csrf_token(self) -> str:
        return self.session.csrf_token


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _rollback_quietly(db: Session) -> None:
    try:
        db.rollback()
    except SQLAlchemyError:
        pass


def create_session(db: Session, user: User, *, auth_method: str,
                   previous_token: str | None = None,
                   now: datetime | None = None,
                   commit: bool = True) -> tuple[str, AuthSession]:
    """Create a new session, optionally revoking the prior token atomically."""
    if auth_method not in ALLOWED_AUTH_METHODS:
        raise ValueError("unsupported auth_method")
    now = now or _utcnow()
    raw_token = secrets.token_urlsafe(TOKEN_BYTES)
    row = AuthSession(
        id=hash_token(raw_token), user_id=user.id,
        csrf_token=secrets.token_urlsafe(TOKEN_BYTES), auth_method=auth_method,
        created_at=now, last_seen_at=now,
        expires_at=now + timedelta(seconds=settings.session_absolute_timeout_seconds),
    )
    try:
        if previous_token:
            db.execute(update(AuthSession).where(
                AuthSession.id == hash_token(previous_token),
                AuthSession.revoked_at.is_(None),
            ).values(revoked_at=now))
        db.add(row)
        if commit:
            db.commit()
            db.refresh(row)
        else:
            db.flush()
    except SQLAlchemyError:
        _rollback_quietly(db)
        raise
    return raw_token, row


def load_session(db: Session, raw_token: str,
                 now: datetime | None = None) -> LoadedSession | None:
    now = now or _utcnow()
    try:
        row = db.get(AuthSession, hash_token(raw_token))
        if row is None or row.revoked_at is not None or now >= row.expires_at:
            return None
        if now - row.last_seen_at > timedelta(seconds=settings.session_idle_timeout_seconds):
            return None
        user = db.get(User, row.user_id)
        if user is None or not user.is_active:
            return None
        if now - row.last_seen_at >= timedelta(seconds=settings.session_touch_interval_seconds):
            row.last_seen_at = now
            db.commit()
            db.refresh(row)
        return LoadedSession(session=row, user=user)
    except SQLAlchemyError:
        _rollback_quietly(db)
        raise


def revoke(db: Session, row: AuthSession, now: datetime | None = None) -> None:
    try:
        if row.revoked_at is None:
            row.revoked_at = now or _utcnow()
            db.commit()
    except SQLAlchemyError:
        _rollback_quietly(db)
        raise


def revoke_all_for_user(db: Session, user_id: uuid.UUID,
                        now: datetime | None = None) -> int:
    try:
        result = db.execute(update(AuthSession).where(
            AuthSession.user_id == user_id, AuthSession.revoked_at.is_(None)
        ).values(revoked_at=now or _utcnow()))
        db.commit()
        return result.rowcount or 0
    except SQLAlchemyError:
        _rollback_quietly(db)
        raise


def purge_stale_sessions(
    db: Session, *, grace_seconds: int = 86400, now: datetime | None = None
) -> int:
    """Delete unusable sessions after a grace period for troubleshooting."""
    if grace_seconds < 0:
        raise ValueError("grace_seconds must not be negative")
    now = now or _utcnow()
    grace = timedelta(seconds=grace_seconds)
    idle = timedelta(seconds=settings.session_idle_timeout_seconds)
    try:
        result = db.execute(
            delete(AuthSession).where(
                or_(
                    AuthSession.expires_at < now - grace,
                    AuthSession.revoked_at < now - grace,
                    AuthSession.last_seen_at < now - grace - idle,
                )
            )
        )
        db.commit()
        return result.rowcount or 0
    except SQLAlchemyError:
        _rollback_quietly(db)
        raise


def set_session_cookie(response: Response, raw_token: str) -> None:
    response.set_cookie(key=settings.session_cookie_name, value=raw_token,
                        max_age=settings.session_absolute_timeout_seconds,
                        path="/", secure=True, httponly=True, samesite="lax")


def clear_session_cookie(response: Response) -> None:
    response.delete_cookie(key=settings.session_cookie_name, path="/",
                           secure=True, httponly=True, samesite="lax")
