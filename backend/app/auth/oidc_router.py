"""Backend-only authorization code flow and opaque application session issuance."""

import re
from datetime import datetime, timedelta, timezone
import secrets
from ipaddress import ip_address
from uuid import uuid4
from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import RedirectResponse
from sqlalchemy import select, update, delete, func, text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session
from app.auth.audit import record_audit_event
from app.auth.oidc_client import OidcError, OidcProvider
from app.auth.oidc_models import OidcState
from app.auth.rate_limit import RegistrationRateLimiter
from app.auth.sessions import create_session, hash_token, set_session_cookie
from app.config import settings
from app.db import get_db
from app.models import AuditOutcome, AuthType, User
from app.limits import (
    OIDC_STATE_CAPACITY as STATE_CAPACITY,
    OIDC_STATE_TTL_SECONDS as STATE_TTL_SECONDS,
    OIDC_START_ATTEMPTS,
    OIDC_START_WINDOW_SECONDS,
)

router = APIRouter(prefix="/auth", tags=["oidc"])
BINDING_COOKIE = "__Host-oidc-attempt"
_STATE_CAPACITY_LOCK = 0x4F49444353544154
_oidc_start_limiter = RegistrationRateLimiter(max_attempts=OIDC_START_ATTEMPTS, window_seconds=OIDC_START_WINDOW_SECONDS)


def get_oidc_limiter() -> RegistrationRateLimiter:
    return _oidc_start_limiter


def _database_now(db: Session) -> datetime:
    if db.get_bind().dialect.name == "postgresql":
        return db.scalar(select(func.clock_timestamp()))
    # SQLite is supported only for isolated serial tests, not production locking.
    return datetime.now(timezone.utc)


def _source_ip(request: Request) -> str:
    try:
        return str(ip_address(request.client.host)) if request.client else "unknown"
    except ValueError:
        return "unknown"


def get_oidc_provider() -> OidcProvider:
    if not (
        getattr(settings, "oidc_enabled", False)
        and getattr(settings, "oidc_issuer", None)
        and getattr(settings, "oidc_client_id", None)
    ):
        raise HTTPException(503, "Institutional authentication unavailable.")
    secret = getattr(settings, "oidc_client_secret", None)
    try:
        return OidcProvider(
            settings.oidc_issuer,
            settings.oidc_client_id,
            secret.get_secret_value() if secret else None,
            settings.public_origin + "/auth/callback",
            settings.oidc_allow_insecure_loopback,
            getattr(settings, "oidc_ca_file", None),
        )
    except OidcError:
        raise HTTPException(503, "Institutional authentication unavailable.") from None


def _unavailable(db):
    try:
        db.rollback()
    except SQLAlchemyError:
        pass  # The request still fails closed if an unavailable connection cannot roll back.
    return HTTPException(503, "Institutional authentication unavailable.")


@router.get("/oidc/login")
def login(
    request: Request,
    db: Session = Depends(get_db),
    provider: OidcProvider = Depends(get_oidc_provider),
    limiter: RegistrationRateLimiter = Depends(get_oidc_limiter),
):
    decision = limiter.reserve(_source_ip(request))
    if decision.retry_after:
        raise HTTPException(
            429, "Too many authentication attempts.", headers={"Retry-After": str(decision.retry_after)}
        )
    state, browser = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
    nonce, verifier = secrets.token_urlsafe(32), secrets.token_urlsafe(48)
    try:
        if db.get_bind().dialect.name == "postgresql":
            db.execute(text("SELECT pg_advisory_xact_lock(:lock_id)"), {"lock_id": _STATE_CAPACITY_LOCK})
        now = _database_now(db)
        db.execute(delete(OidcState).where(OidcState.expires_at <= now))
        if db.scalar(select(func.count()).select_from(OidcState)) >= STATE_CAPACITY:
            db.commit()  # Persist expiry cleanup, release capacity lock.
            raise HTTPException(503, "Institutional authentication unavailable.")
        db.add(
            OidcState(
                state_hash=hash_token(state),
                browser_hash=hash_token(browser),
                nonce=nonce,
                verifier=verifier,
                issuer=provider.issuer,
                created_at=now,
                expires_at=now + timedelta(seconds=STATE_TTL_SECONDS),
            )
        )
        db.commit()
        # The durable capacity reservation exists before any provider request.
        # Failed discovery retains its slot until expiry, preventing retry storms.
        url = provider.authorization_url(state=state, nonce=nonce, verifier=verifier)
    except (SQLAlchemyError, OidcError):
        raise _unavailable(db) from None
    response = RedirectResponse(url, status_code=302)
    response.headers["Cache-Control"] = "no-store"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.set_cookie(
        BINDING_COOKIE, browser, max_age=STATE_TTL_SECONDS, path="/", secure=True, httponly=True, samesite="lax"
    )
    return response


@router.get("/callback")
def callback(request: Request, db: Session = Depends(get_db), provider: OidcProvider = Depends(get_oidc_provider)):
    # Reject ambiguous query parameters and oversized inputs before touching storage.
    params = request.query_params
    state, code = params.get("state", ""), params.get("code", "")
    browser = request.cookies.get(BINDING_COOKIE, "")
    if (
        len(params.getlist("state")) != 1
        or len(params.getlist("code")) != 1
        or "error" in params
        or not 20 <= len(state) <= 128
        or not 1 <= len(code) <= 4096
        or not 20 <= len(browser) <= 128
    ):
        raise HTTPException(400, "Invalid authentication response.")
    try:
        now = _database_now(db)
        expiry_clock = func.clock_timestamp() if db.get_bind().dialect.name == "postgresql" else now
        # UPDATE ... RETURNING makes competing callbacks mutually exclusive. Commit
        # before any upstream call: provider/network errors cannot reopen an attempt.
        attempt = db.execute(
            update(OidcState)
            .where(
                OidcState.state_hash == hash_token(state),
                OidcState.browser_hash == hash_token(browser),
                OidcState.issuer == provider.issuer,
                OidcState.consumed_at.is_(None),
                OidcState.expires_at > expiry_clock,
            )
            .values(consumed_at=now)
            .returning(OidcState.nonce, OidcState.verifier)
        ).first()
        db.commit()
        if attempt is None:
            raise HTTPException(400, "Invalid authentication response.")
        claims = provider.identity(code=code, nonce=attempt.nonce, verifier=attempt.verifier)
        user = db.scalar(select(User).where(User.sso_issuer == provider.issuer, User.sso_subject == claims["sub"]))
        if user is None:
            # Identity is exclusively issuer/sub. Email is deliberately not copied:
            # a matching pseudonym email must never link an institutional account.
            user = User(auth_type=AuthType.SSO, sso_issuer=provider.issuer, sso_subject=claims["sub"])
            db.add(user)
            db.flush()
        if not user.is_active:
            raise HTTPException(403, "Account unavailable.")
        # Display/lookup name only (sharing by name); identity stays issuer/sub.
        name = claims.get("preferred_username")
        if isinstance(name, str) and re.fullmatch(r"[A-Za-z0-9._@-]{1,150}", name) and user.username != name:
            # A name held by a different issuer/sub stays with that account; it never blocks this login.
            taken = db.scalar(select(User.id).where(func.lower(User.username) == name.lower(), User.id != user.id))
            if taken is None:
                user.username = name
        raw, _ = create_session(
            db, user, auth_method="oidc", previous_token=request.cookies.get(settings.session_cookie_name), commit=False
        )
        record_audit_event(
            db,
            actor_id=user.id,
            actor_label="institutional_account",
            action="auth.oidc.login",
            resource_type="authentication",
            resource_id=user.id,
            outcome=AuditOutcome.SUCCESS,
            event_metadata={"reason": "authenticated"},
            request_id=str(uuid4()),
            commit=False,
        )
        db.commit()
    except OidcError:
        try:
            db.rollback()
        except SQLAlchemyError:
            raise _unavailable(db) from None
        raise HTTPException(400, "Invalid authentication response.") from None
    except SQLAlchemyError:
        raise _unavailable(db) from None
    response = RedirectResponse(settings.public_origin + "/", status_code=303)
    response.headers["Cache-Control"] = "no-store"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.delete_cookie(BINDING_COOKIE, path="/", secure=True, httponly=True, samesite="lax")
    set_session_cookie(response, raw)
    return response
