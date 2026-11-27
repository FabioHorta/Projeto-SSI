"""Dependencies for authenticated cookie sessions and CSRF protected routes."""
from fastapi import Depends, HTTPException, Request, status
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.auth import sessions
from app.auth.csrf import SAFE_METHODS, enforce_csrf
from app.config import settings
from app.db import get_db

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
