"""Invitation based anonymous accounts and public key proof login."""
from datetime import datetime, timedelta, timezone
import hashlib
import secrets
from uuid import UUID, uuid4

import rfc8785
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, ConfigDict, Field
from pydantic import model_validator
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.auth.audit import record_audit_event
from app.auth.key_models import AnonymousInvitation, AnonymousLoginChallenge, RegisteredKey
from app.auth.key_registry import encode64, validate_public_jwk, verify_raw_signature
from app.auth.session_dependencies import get_csrf_protected_session
from app.auth.sessions import create_session, set_session_cookie
from app.db import get_db
from app.files.schemas import _decode_canonical_base64url
from app.models import AuditOutcome, AuthType, Role, User
from cryptography.exceptions import InvalidSignature
from app.auth.oidc_router import _source_ip
from app.auth.rate_limit import RegistrationRateLimiter
from app.limits import ANON_CHALLENGE_ATTEMPTS, ANON_CHALLENGE_WINDOW_SECONDS, MAX_CHALLENGE_ATTEMPTS

router = APIRouter(prefix="/auth/anonymous", tags=["anonymous-auth"])
INVITE_TTL = timedelta(hours=24)
CHALLENGE_TTL = timedelta(minutes=2)


class LoginChallengeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    invitation: str | None = Field(default=None, min_length=32, max_length=128)
    pseudonym: str | None = Field(default=None, min_length=3, max_length=64)
    rsa_jwk: dict | None = None
    signing_jwk: dict | None = None

    @model_validator(mode="after")
    def validate_login_mode(self):
        if self.invitation and not self.pseudonym and self.rsa_jwk and self.signing_jwk:
            return self
        if self.pseudonym and not self.invitation and self.rsa_jwk is None and self.signing_jwk is None:
            return self
        raise ValueError("invalid_login_mode")


class LoginProofRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    challenge_id: UUID
    proof: str = Field(min_length=86, max_length=86)


def _now():
    return datetime.now(timezone.utc)


def _token_hash(token):
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _invalid():
    return HTTPException(401, "Invalid or expired invitation or login proof.")


@router.post("/invitations", status_code=201)
def create_invitation(loaded=Depends(get_csrf_protected_session), db: Session = Depends(get_db)):
    """Issue an invitation to an administrator; the bearer value is returned once."""
    if loaded.user.role is not Role.ADMIN:
        raise HTTPException(403, "Administrator role required.")
    now, raw = _now(), secrets.token_urlsafe(32)
    try:
        row = AnonymousInvitation(token_hash=_token_hash(raw), created_at=now,
                                  expires_at=now + INVITE_TTL, created_by=loaded.user.id)
        db.add(row)
        record_audit_event(db, actor_id=loaded.user.id, actor_label=loaded.user.pseudonym,
                           action="auth.invitation.create", resource_type="invitation",
                           resource_id=None, outcome=AuditOutcome.SUCCESS,
                           event_metadata={"expires_at": row.expires_at.isoformat()})
        db.commit()
        return {"invitation": raw, "expires_at": row.expires_at}
    except SQLAlchemyError:
        db.rollback()
        raise HTTPException(503, "Authentication service temporarily unavailable.") from None


_challenge_limiter = RegistrationRateLimiter(max_attempts=ANON_CHALLENGE_ATTEMPTS,
                                             window_seconds=ANON_CHALLENGE_WINDOW_SECONDS)


def get_challenge_limiter() -> RegistrationRateLimiter:
    return _challenge_limiter


@router.post("/challenge")
def create_login_challenge(body: LoginChallengeRequest, request: Request, db: Session = Depends(get_db),
                           limiter: RegistrationRateLimiter = Depends(get_challenge_limiter)):
    # Unauthenticated endpoint: a per-IP limit bounds how fast the challenge table can grow.
    decision = limiter.reserve(_source_ip(request))
    if decision.retry_after:
        raise HTTPException(429, "Too many login attempts. Try again later.",
                            headers={"Retry-After": str(decision.retry_after)})
    try:
        now = _now()
        if body.invitation:
            validate_public_jwk(body.rsa_jwk, "rsa-oaep")
            validate_public_jwk(body.signing_jwk, "ecdsa-signing")
            invitation_hash = _token_hash(body.invitation)
            invitation = db.scalar(select(AnonymousInvitation).where(
                AnonymousInvitation.token_hash == invitation_hash).with_for_update())
            if invitation is None or invitation.consumed_at is not None or invitation.expires_at <= now:
                raise _invalid()
            identity = {"mode": "enrol", "rsa_jwk": body.rsa_jwk,
                        "signing_jwk": body.signing_jwk}
        else:
            user = db.scalar(select(User).where(User.pseudonym == body.pseudonym, User.is_active.is_(True)))
            if user is None:
                raise _invalid()
            signing_jwk = db.scalar(select(RegisteredKey.public_jwk).where(
                RegisteredKey.owner_id == user.id, RegisteredKey.purpose == "ecdsa-signing",
                RegisteredKey.status == "active").order_by(RegisteredKey.created_at.desc()))
            if signing_jwk is None:
                raise _invalid()
            validate_public_jwk(signing_jwk, "ecdsa-signing")
            invitation_hash = None
            identity = {"mode": "login", "user_id": str(user.id), "signing_jwk": signing_jwk}
        cid, expiry = uuid4(), now + CHALLENGE_TTL
        payload = {"domain": "ssi-anonymous-login-v1", "challenge_id": str(cid),
                   "nonce": secrets.token_urlsafe(32), "expires_at": expiry.isoformat(), **identity}
        canonical = rfc8785.dumps(payload)
        db.add(AnonymousLoginChallenge(id=cid, invitation_hash=invitation_hash,
                                       canonical_payload=canonical.decode(), state_payload=payload,
                                       expires_at=expiry, created_at=now))
        db.commit()
        return {"challenge_id": cid, "challenge": encode64(canonical), "expires_at": expiry}
    except HTTPException:
        db.rollback()
        raise
    except (ValueError, TypeError, KeyError):
        db.rollback()
        raise _invalid() from None
    except SQLAlchemyError:
        db.rollback()
        raise HTTPException(503, "Authentication service temporarily unavailable.") from None


@router.post("/login")
def complete_login(body: LoginProofRequest, response: Response,
                   db: Session = Depends(get_db)):
    try:
        now = _now()
        challenge = db.scalar(select(AnonymousLoginChallenge).where(
            AnonymousLoginChallenge.id == body.challenge_id).with_for_update())
        if (challenge is None or challenge.consumed_at is not None or challenge.expires_at <= now
                or challenge.attempt_count >= MAX_CHALLENGE_ATTEMPTS
                or not isinstance(challenge.state_payload, dict)
                or rfc8785.dumps(challenge.state_payload).decode() != challenge.canonical_payload):
            raise _invalid()
        payload = challenge.state_payload
        invitation = None
        if payload.get("mode") == "enrol":
            invitation = db.scalar(select(AnonymousInvitation).where(
                AnonymousInvitation.token_hash == challenge.invitation_hash).with_for_update())
            if invitation is None or invitation.consumed_at is not None or invitation.expires_at <= now:
                raise _invalid()
        elif payload.get("mode") != "login":
            raise _invalid()
        signing_key = validate_public_jwk(payload["signing_jwk"], "ecdsa-signing")
        try:
            verify_raw_signature(signing_key, _decode_canonical_base64url(body.proof, decoded_length=64),
                                 challenge.canonical_payload.encode())
        except (ValueError, InvalidSignature):
            challenge.attempt_count += 1
            if challenge.attempt_count >= MAX_CHALLENGE_ATTEMPTS:
                challenge.consumed_at = now
            db.commit()
            raise _invalid() from None
        challenge.consumed_at = now
        if payload["mode"] == "enrol":
            invitation.consumed_at = now
            pseudonym = "anon-" + secrets.token_urlsafe(12)
            user = User(auth_type=AuthType.PSEUDONYM, pseudonym=pseudonym,
                        password_hash=None, role=Role.USER)
            db.add(user)
            db.flush()
            invitation.claimed_by = user.id
            rsa_key_id, signing_key_id = uuid4(), uuid4()
            for key_id, purpose, jwk in ((rsa_key_id, "rsa-oaep", payload["rsa_jwk"]),
                                         (signing_key_id, "ecdsa-signing", payload["signing_jwk"])):
                db.add(RegisteredKey(id=key_id, owner_id=user.id, purpose=purpose, public_jwk=jwk,
                                     fingerprint=hashlib.sha256(rfc8785.dumps(jwk)).hexdigest(),
                                     status="active", created_at=now))
        else:
            user = db.scalar(select(User).where(User.id == UUID(payload["user_id"]), User.is_active.is_(True)))
            if user is None:
                raise _invalid()
            active_key = db.scalar(select(RegisteredKey).where(
                RegisteredKey.owner_id == user.id,
                RegisteredKey.purpose == "ecdsa-signing",
                RegisteredKey.status == "active",
            ).order_by(RegisteredKey.created_at.desc()))
            if active_key is None or rfc8785.dumps(active_key.public_jwk) != rfc8785.dumps(payload["signing_jwk"]):
                raise _invalid()
            pseudonym = user.pseudonym
            active_keys = db.scalars(select(RegisteredKey).where(
                RegisteredKey.owner_id == user.id, RegisteredKey.status == "active"
            ).order_by(RegisteredKey.created_at.desc())).all()
            key_ids = {}
            for key in active_keys:
                key_ids.setdefault(key.purpose, str(key.id))
            rsa_key_id = key_ids.get("rsa-oaep")
            signing_key_id = str(active_key.id)
        record_audit_event(db, actor_id=user.id, actor_label=user.pseudonym,
                           action="auth.anonymous.login", resource_type="authentication",
                           resource_id=user.id, outcome=AuditOutcome.SUCCESS,
                           event_metadata={"method": "signed_challenge"},
                           commit=False)
        db.commit()
        raw_session, session = create_session(db, user, auth_method="pseudonym")
        set_session_cookie(response, raw_session)
        response.headers["Cache-Control"] = "no-store"
        return {"id": str(user.id), "pseudonym": pseudonym, "csrf_token": session.csrf_token,
                "key_ids": {"rsa_key_id": str(rsa_key_id) if rsa_key_id else None,
                            "signing_key_id": str(signing_key_id) if signing_key_id else None}}
    except HTTPException:
        db.rollback()
        raise
    except (ValueError, TypeError, KeyError, InvalidSignature):
        db.rollback()
        raise _invalid() from None
    except SQLAlchemyError:
        db.rollback()
        raise HTTPException(503, "Authentication service temporarily unavailable.") from None
