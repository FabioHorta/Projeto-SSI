"""Read the active session and revoke it on logout."""
from fastapi import APIRouter, Depends, HTTPException, Response, status
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.auth import sessions
from app.auth.session_dependencies import get_csrf_protected_session, get_session_context
from app.db import get_db
from app.auth.audit import record_audit_event
from app.models import AuditOutcome

router = APIRouter(prefix="/auth", tags=["auth-session"])


@router.get("/session")
def read_session(response: Response,
                 loaded: sessions.LoadedSession = Depends(get_session_context)):
    response.headers["Cache-Control"] = "no-store"
    user = loaded.user
    return {"id": str(user.id), "pseudonym": user.pseudonym,
            "name": getattr(user, "username", None) or user.pseudonym,
            "role": getattr(user.role, "value", user.role),
            "csrf_token": loaded.csrf_token}


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
def logout(loaded: sessions.LoadedSession = Depends(get_csrf_protected_session),
           db: Session = Depends(get_db)):
    try:
        record_audit_event(
            db, actor_id=loaded.user.id, actor_label=getattr(loaded.user, "pseudonym", None),
            action="auth.logout", resource_type="authentication", resource_id=loaded.user.id,
            outcome=AuditOutcome.SUCCESS, event_metadata={"method": loaded.session.auth_method},
        )
        sessions.revoke(db, loaded.session)
    except SQLAlchemyError:
        raise HTTPException(status_code=503,
                            detail="Authentication service temporarily unavailable.") from None
    response = Response(status_code=204)          # <- linha nova
    sessions.clear_session_cookie(response)
    response.headers["Cache-Control"] = "no-store"
    return response
