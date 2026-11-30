"""Dependencies for authenticated cookie sessions and CSRF protected routes."""
from fastapi import Depends, HTTPException, Request, status
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.auth import sessions
from app.auth.csrf import SAFE_METHODS, enforce_csrf
from app.config import settings
from app.db import get_db
from app.auth.audit import record_audit_event
from app.auth.key_models import RegisteredKey
from app.models import AuditOutcome
from sqlalchemy import select
from uuid import UUID, uuid4

MAX_COOKIE_LENGTH = 128


def _not_authenticated() -> HTTPException:
    return HTTPException(status_code=status.HTTP_401_UNAUTHORIZED,
                         detail="Not authenticated.")


def get_session_context(request: Request, db: Session = Depends(get_db)) -> sessions.LoadedSession:
    token = request.cookies.get(settings.session_cookie_name)
    if not token or len(token) > MAX_COOKIE_LENGTH:
        raise _not_authenticated()
    try:
        loaded = sessions.load_session(db, token)
    except SQLAlchemyError:
        raise HTTPException(status_code=503,
                            detail="Authentication service temporarily unavailable.") from None
    if loaded is None:
        raise _not_authenticated()
    return loaded


def get_csrf_protected_session(
    request: Request,
    loaded: sessions.LoadedSession = Depends(get_session_context),
) -> sessions.LoadedSession:
    if request.method not in SAFE_METHODS:
        enforce_csrf(request, loaded.csrf_token)
    return loaded


def get_file_session_context(
    request: Request,
    loaded: sessions.LoadedSession = Depends(get_session_context),
    db: Session = Depends(get_db),
) -> sessions.LoadedSession:
    """Require both registered file keys and audit each file route by pseudonym."""
    try:
        keys = set(db.scalars(select(RegisteredKey.purpose).where(
            RegisteredKey.owner_id == loaded.user.id, RegisteredKey.status == "active"
        )).all())
    except SQLAlchemyError:
        db.rollback()
        raise HTTPException(503, "Authentication service temporarily unavailable.") from None
    allowed = {"rsa-oaep", "ecdsa-signing"}.issubset(keys)
    path_parts = request.url.path.strip("/").split("/")
    resource_id = None
    if len(path_parts) > 1:
        try:
            resource_id = UUID(path_parts[1]) if path_parts[0] == "files" else None
        except ValueError:
            pass
    try:
        record_audit_event(
            db, actor_id=loaded.user.id, actor_label=getattr(loaded.user, "pseudonym", None),
            action=f"file.route.{request.method.lower()}", resource_type="file",
            resource_id=resource_id,
            outcome=AuditOutcome.SUCCESS if allowed else AuditOutcome.DENIED,
            event_metadata={"path": request.url.path, "reason": "authorized" if allowed else "registered_keys_required"},
            request_id=str(uuid4()),
        )
    except SQLAlchemyError:
        db.rollback()
        raise HTTPException(503, "Audit service temporarily unavailable.") from None
    if not allowed:
        raise HTTPException(status_code=403, detail="Registered file keys are required.")
    if request.method not in SAFE_METHODS:
        enforce_csrf(request, loaded.csrf_token)
    return loaded


def get_csrf_file_session_context(
    request: Request,
    loaded: sessions.LoadedSession = Depends(get_file_session_context),
) -> sessions.LoadedSession:
    if request.method not in SAFE_METHODS:
        enforce_csrf(request, loaded.csrf_token)
    return loaded
