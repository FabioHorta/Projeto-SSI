"""Authentication routes."""

from ipaddress import ip_address
from functools import wraps
from uuid import uuid4

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.security import OAuth2PasswordRequestForm
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import Session

from app.auth.audit import record_audit_event
from app.auth.dependencies import get_current_user
from app.auth.rate_limit import login_rate_limiter, registration_rate_limiter
from app.auth.schemas import RegisterRequest, TokenResponse, UserResponse
from app.auth.security import (
    hash_password,
    password_needs_rehash,
    rehash_password,
    verify_password,
)
from app.auth.tokens import create_access_token
from app.config import settings
from app.db import get_db
from app.models import AuditOutcome, AuthType, User


router = APIRouter(prefix="/auth", tags=["auth"])


def _database_errors(handler):
    """Preserve route signatures while translating database outages into safe responses."""
    @wraps(handler)
    def guarded(*args, **kwargs):
        try:
            return handler(*args, **kwargs)
        except SQLAlchemyError:
            db = kwargs.get('db')
            if db is not None:
                try:
                    db.rollback()
                except SQLAlchemyError:
                    pass
            raise HTTPException(status_code=503,
                                detail="Serviço de autenticação temporariamente indisponível.") from None
    return guarded


def _pseudonym_unavailable() -> HTTPException:
    # Registration is open. 409 still reveals unavailability; the response does not
    # confirm whether the pseudonym belongs to an existing account.
    return HTTPException(
        status_code=status.HTTP_409_CONFLICT,
        detail="Não foi possível registar esse pseudónimo.",
    )


@router.post(
    "/register",
    response_model=UserResponse,
    status_code=status.HTTP_201_CREATED,
)
@_database_errors
def register(
    payload: RegisterRequest,
    request: Request,
    db: Session = Depends(get_db),
) -> User:
    """Create a pseudonym account; the sync handler keeps Argon2 off the event loop."""
    client_ip = _client_ip_for_request(request)
    decision = registration_rate_limiter.reserve(client_ip)
    if decision.retry_after:
        if decision.audit_first_block:
            _record_auth_event(
                db,
                request,
                action="auth.register",
                user=None,
                outcome=AuditOutcome.DENIED,
                reason="registration_rate_limited",
                anonymous_actor_label="rate_limited",
            )
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Demasiados registos. Tenta novamente mais tarde.",
            headers={"Retry-After": str(decision.retry_after)},
        )

    # Hash before checking name availability so that this check does not return
    # immediately for existing pseudonyms. The 409 remains an accepted disclosure.
    password_hash = hash_password(payload.password)
    existing_id = db.scalar(
        select(User.id).where(func.lower(User.pseudonym) == payload.pseudonym.lower())
    )
    if existing_id is not None:
        _record_auth_event(
            db,
            request,
            action="auth.register",
            user=None,
            outcome=AuditOutcome.DENIED,
            reason="pseudonym_unavailable",
            anonymous_actor_label="registration_conflict",
        )
        raise _pseudonym_unavailable()

    user = User(
        auth_type=AuthType.PSEUDONYM,
        pseudonym=payload.pseudonym,
        password_hash=password_hash,
    )
    db.add(user)
    try:
        db.flush()
        record_audit_event(
            db,
            actor_id=user.id,
            actor_label=user.pseudonym,
            action="auth.register",
            resource_type="authentication",
            resource_id=user.id,
            outcome=AuditOutcome.SUCCESS,
            event_metadata={"reason": "account_created"},
            ip_address=_audit_client_ip(request),
            request_id=_request_id(),
            commit=False,
        )
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        if _is_pseudonym_unique_violation(exc):
            _record_auth_event(
                db,
                request,
                action="auth.register",
                user=None,
                outcome=AuditOutcome.DENIED,
                reason="pseudonym_unavailable",
                anonymous_actor_label="registration_conflict",
            )
            # Covers a concurrent registration that passed the pre-check above.
            raise _pseudonym_unavailable() from None
        _record_auth_event(
            db,
            request,
            action="auth.register",
            user=None,
            outcome=AuditOutcome.ERROR,
            reason="registration_integrity_error",
            anonymous_actor_label="registration_error",
        )
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Serviço de autenticação temporariamente indisponível.",
        ) from None
    except SQLAlchemyError:
        db.rollback()
        _record_auth_event(
            db,
            request,
            action="auth.register",
            user=None,
            outcome=AuditOutcome.ERROR,
            reason="registration_storage_error",
            anonymous_actor_label="registration_error",
        )
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Serviço de autenticação temporariamente indisponível.",
        ) from None

    db.refresh(user)
    return user


def _client_ip_for_request(request: Request) -> str:
    # Uvicorn may replace request.client.host from X-Forwarded-For, but only for
    # peers included in its trusted forwarded-allow-ips setting. Never parse XFF here.
    if request.client is None:
        return "unknown"
    try:
        return str(ip_address(request.client.host))
    except ValueError:
        return "unknown"


def _audit_client_ip(request: Request) -> str | None:
    value = _client_ip_for_request(request)
    return value if value != "unknown" else None


def _request_id() -> str:
    # Do not persist a caller-controlled request ID in the immutable audit log.
    return str(uuid4())


def _is_pseudonym_unique_violation(exc: IntegrityError) -> bool:
    original = getattr(exc, "orig", None)
    diagnostic = getattr(original, "diag", None)
    return getattr(diagnostic, "constraint_name", None) == "uq_users_pseudonym_lower"


def _record_auth_event(
    db: Session,
    request: Request,
    *,
    action: str,
    user: User | None,
    outcome: AuditOutcome,
    reason: str,
    anonymous_actor_label: str,
) -> None:
    try:
        record_audit_event(
            db,
            actor_id=user.id if user is not None else None,
            actor_label=(user.pseudonym or "account") if user is not None else anonymous_actor_label,
            action=action,
            resource_type="authentication",
            resource_id=None,
            outcome=outcome,
            event_metadata={"reason": reason},
            ip_address=_audit_client_ip(request),
            request_id=_request_id(),
        )
    except SQLAlchemyError:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Serviço de autenticação temporariamente indisponível.",
        ) from None


def _invalid_credentials() -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Credenciais inválidas.",
        headers={"WWW-Authenticate": "Bearer"},
    )


@router.post("/login", response_model=TokenResponse)
@_database_errors
def login(
    request: Request,
    form_data: OAuth2PasswordRequestForm = Depends(),
    db: Session = Depends(get_db),
) -> TokenResponse:
    """Authenticate a local pseudonym account using OAuth2 form fields."""
    attempted_pseudonym = form_data.username
    client_ip = _client_ip_for_request(request)
    limiter_pseudonym = attempted_pseudonym[:128]

    decision, reservation = login_rate_limiter.reserve(client_ip, limiter_pseudonym)
    if decision.retry_after:
        if decision.audit_first_block:
            _record_auth_event(
                db,
                request,
                action="auth.login",
                user=None,
                outcome=AuditOutcome.DENIED,
                reason=f"rate_limited_{decision.scope}",
                anonymous_actor_label="rate_limited",
            )
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Demasiadas tentativas. Tenta novamente mais tarde.",
            headers={"Retry-After": str(decision.retry_after)},
        )

    succeeded = False
    try:
        result = _authenticate(request, form_data, db, attempted_pseudonym)
        succeeded = True
        return result
    finally:
        login_rate_limiter.finish(client_ip, limiter_pseudonym, reservation, succeeded=succeeded)


def _authenticate(request: Request, form_data: OAuth2PasswordRequestForm,
                  db: Session, attempted_pseudonym: str) -> TokenResponse:
    """Verify one reserved login and issue a token only after durable success audit."""
    if len(attempted_pseudonym) > 128:
        # Keep malformed and oversized usernames on the same authentication path.
        user = None
    else:
        user = db.scalar(
            select(User).where(func.lower(User.pseudonym) == attempted_pseudonym.lower())
        )

    if user is None:
        reason = "unknown_user"
        password_hash = None
    elif not user.is_active:
        reason = "inactive"
        password_hash = None
    elif user.auth_type is not AuthType.PSEUDONYM:
        reason = "not_local_account"
        password_hash = None
    else:
        reason = "wrong_password"
        password_hash = user.password_hash

    password_valid = verify_password(form_data.password, password_hash)

    if reason != "wrong_password" or not password_valid:
        _record_auth_event(
            db,
            request,
            action="auth.login",
            user=user,
            outcome=AuditOutcome.DENIED,
            reason=reason,
            anonymous_actor_label="unknown_user",
        )
        raise _invalid_credentials()

    assert user is not None  # The success path above requires a local active user.
    if user.password_hash and password_needs_rehash(user.password_hash):
        user.password_hash = rehash_password(form_data.password)
        try:
            db.commit()
        except SQLAlchemyError:
            db.rollback()
            _record_auth_event(
                db,
                request,
                action="auth.login",
                user=user,
                outcome=AuditOutcome.ERROR,
                reason="password_rehash_failed",
                anonymous_actor_label="account",
            )
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Serviço de autenticação temporariamente indisponível.",
            ) from None

    access_token = create_access_token(user.id, user.role.value)

    _record_auth_event(
        db,
        request,
        action="auth.login",
        user=user,
        outcome=AuditOutcome.SUCCESS,
        reason="authenticated",
        anonymous_actor_label="account",
    )
    return TokenResponse(
        access_token=access_token,
        expires_in=settings.access_token_expires_seconds,
    )


@router.get("/me", response_model=UserResponse)
def current_user(user: User = Depends(get_current_user)) -> User:
    """A small protected endpoint so Swagger's OAuth2 Authorize flow can be tried."""
    return user
