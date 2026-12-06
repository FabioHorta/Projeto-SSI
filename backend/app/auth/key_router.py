"""CSRF-protected public key registration endpoints."""

from uuid import UUID
from typing import Literal
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.exc import SQLAlchemyError
from app.db import get_db
from app.files.upload_ports import UploadDependencyUnavailable
from sqlalchemy import func, or_, select
from app.auth.key_models import RegisteredKey
from app.models import User
from app.auth.session_dependencies import get_csrf_protected_session, get_session_context
from app.auth.key_registry import KeyRegistry, KeyRegistrationLimit, KeyRegistrationRejected
from app.auth.sessions import create_session, set_session_cookie
from app.config import settings

router = APIRouter(prefix="/auth/keys", tags=["keys"])


class RSAJWK(BaseModel):
    model_config = ConfigDict(extra="forbid")
    kty: Literal["RSA"]
    n: str = Field(min_length=512, max_length=512)
    e: Literal["AQAB"]


class ECJWK(BaseModel):
    model_config = ConfigDict(extra="forbid")
    kty: Literal["EC"]
    crv: Literal["P-256"]
    x: str = Field(min_length=43, max_length=43)
    y: str = Field(min_length=43, max_length=43)


class ChallengeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    rsa_jwk: RSAJWK
    signing_jwk: ECJWK


class RegistrationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    challenge_id: UUID
    proof: str = Field(min_length=86, max_length=86)


def _invoke(call):
    try:
        return call()
    except KeyRegistrationLimit:
        raise HTTPException(429, "Key registration limit reached.") from None
    except (KeyRegistrationRejected, ValueError):
        raise HTTPException(400, "Invalid key registration.") from None
    except (SQLAlchemyError, UploadDependencyUnavailable):
        raise HTTPException(503, "Key registration unavailable.") from None


@router.post("/challenge")
def challenge(body: ChallengeRequest, loaded=Depends(get_csrf_protected_session), db=Depends(get_db)):
    return _invoke(
        lambda: KeyRegistry(db).challenge(
            loaded.user.id, loaded.session.id, body.rsa_jwk.model_dump(), body.signing_jwk.model_dump()
        )
    )


@router.post("")
def register(body: RegistrationRequest, request: Request, response: Response,
             loaded=Depends(get_csrf_protected_session), db=Depends(get_db)):
    def associate_and_rotate():
        try:
            result = KeyRegistry(db).register(loaded.user.id, loaded.session.id,
                                               body.challenge_id, body.proof, commit=False)
            raw, session = create_session(db, loaded.user, auth_method=loaded.session.auth_method,
                previous_token=request.cookies.get(settings.session_cookie_name), commit=False)
            fresh_csrf = session.csrf_token
            db.commit()
        except Exception:
            db.rollback()
            raise
        set_session_cookie(response, raw)
        return {**result, 'csrf_token': fresh_csrf}
    return _invoke(associate_and_rotate)


@router.get("/directory")
def key_directory_by_name(name: str, loaded=Depends(get_session_context), db=Depends(get_db)):
    """Find an account by its institutional username or its pseudonym (anon-...), case-insensitive."""
    if not 1 <= len(name) <= 150:
        raise HTTPException(404, "Unknown account.")
    try:
        user = db.scalar(select(User).where(or_(func.lower(User.username) == name.lower(),
                                                User.pseudonym == name)))
    except SQLAlchemyError:
        raise HTTPException(503, "Key directory unavailable.") from None
    if user is None:
        raise HTTPException(404, "Unknown account.")
    return key_directory(user.id, loaded, db)


@router.get("/directory/{user_id}")
def key_directory(user_id: UUID, loaded=Depends(get_session_context), db=Depends(get_db)):
    """Active public keys of one account so an owner can encrypt shares for it; no email or name is returned.
    Fingerprints let participants compare keys out of band, since the server is not blindly trusted."""
    try:
        user = db.get(User, user_id)
        if user is None or not user.is_active:
            raise HTTPException(404, "Unknown account.")
        keys = {}
        for key in db.scalars(select(RegisteredKey).where(
                RegisteredKey.owner_id == user_id, RegisteredKey.status == "active"
        ).order_by(RegisteredKey.created_at.desc())):
            keys.setdefault(key.purpose, {"id": str(key.id), "public_jwk": key.public_jwk,
                                          "fingerprint": key.fingerprint})
        if set(keys) != {"rsa-oaep", "ecdsa-signing"}:
            raise HTTPException(404, "Account has no registered keys.")
        return {"id": str(user.id), "pseudonym": user.pseudonym,
                "rsa": keys["rsa-oaep"], "signing": keys["ecdsa-signing"]}
    except SQLAlchemyError:
        raise HTTPException(503, "Key directory unavailable.") from None
