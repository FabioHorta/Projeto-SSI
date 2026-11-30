"""CSRF-protected public key registration endpoints."""

from uuid import UUID
from typing import Literal
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ConfigDict, Field
from fastapi.responses import JSONResponse
from sqlalchemy.exc import SQLAlchemyError
from app.db import get_db
from app.files.upload_ports import UploadDependencyUnavailable
from app.auth.session_dependencies import get_csrf_protected_session, get_session_context
from app.auth.key_registry import read_registered_key
from app.auth.key_registry import KeyRegistry, KeyRegistrationLimit, KeyRegistrationRejected

router = APIRouter(prefix="/auth/keys", tags=["keys"])


@router.get("/{key_id}")
def read_key(key_id: str, loaded=Depends(get_session_context), db=Depends(get_db)):
    """Reconcile a lost registration response without revealing another user's key existence."""
    headers = {"Cache-Control": "no-store"}
    try:
        identifier = UUID(key_id)
        if str(identifier) != key_id:
            raise ValueError
    except ValueError:
        return JSONResponse({"detail": "Key not found."}, status_code=404, headers=headers)
    try:
        value = read_registered_key(db, loaded.user.id, identifier)
    except UploadDependencyUnavailable:
        return JSONResponse({"detail": "Key lookup unavailable."}, status_code=503, headers=headers)
    return JSONResponse(
        value if value else {"detail": "Key not found."}, status_code=200 if value else 404, headers=headers
    )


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
def register(body: RegistrationRequest, loaded=Depends(get_csrf_protected_session), db=Depends(get_db)):
    return _invoke(lambda: KeyRegistry(db).register(loaded.user.id, loaded.session.id, body.challenge_id, body.proof))
