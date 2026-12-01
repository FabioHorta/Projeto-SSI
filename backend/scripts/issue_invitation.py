"""Operator tool: issue one single-use anonymous invitation out of band (same rules as the admin route).

    INVITATION_DATABASE_URL=... python -m scripts.issue_invitation

The secret is printed once; only its SHA-256 is stored. It expires after 24 hours and is audited.
"""

import hashlib
import os
import secrets
import sys
from datetime import datetime, timedelta, timezone

from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.auth.audit import record_audit_event
from app.auth.key_models import AnonymousInvitation
from app.models import AuditOutcome

INVITE_TTL = timedelta(hours=24)  # same as app.auth.anonymous_router; importing it would load web settings


def main():
    url = os.environ.get("INVITATION_DATABASE_URL")
    if not url:
        raise SystemExit("Missing INVITATION_DATABASE_URL.")
    raw, now = secrets.token_urlsafe(32), datetime.now(timezone.utc)
    with Session(create_engine(url)) as db:
        row = AnonymousInvitation(token_hash=hashlib.sha256(raw.encode()).hexdigest(), created_at=now,
                                  expires_at=now + INVITE_TTL, created_by=None)
        db.add(row)
        record_audit_event(db, actor_id=None, actor_label="operator", action="auth.invitation.create",
                           resource_type="invitation", resource_id=None, outcome=AuditOutcome.SUCCESS,
                           event_metadata={"expires_at": row.expires_at.isoformat(), "channel": "out-of-band"},
                           commit=False)
        db.commit()
    print(raw)
    return 0


if __name__ == "__main__":
    sys.exit(main())
