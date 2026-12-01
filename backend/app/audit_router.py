"""Read-only, role-restricted projection of audit events for the demo UI."""
from fastapi import APIRouter, Depends, HTTPException, Query, Response
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.auth.session_dependencies import get_session_context
from app.auth.sessions import LoadedSession
from app.db import get_db
from app.models import AuditLog, Role, User

router = APIRouter(prefix="/audit", tags=["audit"])


def _actor_label(username: str | None, pseudonym: str | None) -> str:
    # Identity-provider usernames can themselves be email addresses.
    if pseudonym:
        return pseudonym
    if username:
        return "Institutional account" if "@" in username else username
    return "System or unavailable account"


@router.get("/events")
def list_audit_events(response: Response, limit: int = Query(default=50, ge=1, le=100),
                      before_id: int | None = Query(default=None, ge=1, le=9_223_372_036_854_775_807),
                      loaded: LoadedSession = Depends(get_session_context),
                      db: Session = Depends(get_db)):
    response.headers["Cache-Control"] = "no-store"
    try:
        # Re-read the current role: a previously loaded session cannot preserve revoked privileges.
        role = db.scalar(select(User.role).where(User.id == loaded.user.id, User.is_active.is_(True)))
        if role not in {Role.ADMIN, Role.AUDITOR}:
            raise HTTPException(403, "Audit access requires ADMIN or AUDITOR role.",
                                headers={"Cache-Control": "no-store"})
        query = select(AuditLog.id, AuditLog.event_timestamp, AuditLog.action,
                       AuditLog.resource_type, AuditLog.resource_id, AuditLog.outcome,
                       User.username, User.pseudonym).outerjoin(User, User.id == AuditLog.actor_id)
        if before_id is not None:
            query = query.where(AuditLog.id < before_id)
        rows = db.execute(query.order_by(AuditLog.id.desc()).limit(limit + 1)).all()
        events = [{"id": row.id, "timestamp": row.event_timestamp,
                   "actor": _actor_label(row.username, row.pseudonym),
                   "action": row.action, "resource_type": row.resource_type,
                   "resource_id": str(row.resource_id) if row.resource_id else None,
                   "outcome": row.outcome.value} for row in rows[:limit]]
        return {"events": events, "next_before_id": events[-1]["id"] if len(rows) > limit else None}
    except SQLAlchemyError:
        db.rollback()
        raise HTTPException(503, "Audit service temporarily unavailable.",
                            headers={"Cache-Control": "no-store"}) from None
