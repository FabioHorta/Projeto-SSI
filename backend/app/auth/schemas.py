"""Pydantic schemas for local account registration and authentication."""

from datetime import datetime
from typing import Annotated, Literal
from uuid import UUID

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    field_validator,
    model_validator,
)

from app.auth.security import (
    MAX_PASSWORD_LENGTH,
    MIN_PASSWORD_LENGTH,
    normalize_password,
    validate_password,
)
from app.models import Role

_RESERVED_PSEUDONYMS = {"admin", "root", "system", "auditor", "support"}


Pseudonym = Annotated[
    str,
    StringConstraints(
        strip_whitespace=True,
        min_length=3,
        max_length=32,
        pattern=r"^[A-Za-z0-9_-]+$",
    ),
]

NewPassword = Annotated[
    str,
    StringConstraints(min_length=MIN_PASSWORD_LENGTH, max_length=MAX_PASSWORD_LENGTH),
]


class RegisterRequest(BaseModel):
    """Registration input; login uses OAuth2PasswordRequestForm instead."""

    model_config = ConfigDict(extra="forbid")

    pseudonym: Pseudonym
    password: NewPassword

    @field_validator("pseudonym")
    @classmethod
    def reject_reserved_pseudonyms(cls, value: str) -> str:
        if value.casefold() in _RESERVED_PSEUDONYMS:
            raise ValueError("reserved_pseudonym")
        return value

    @field_validator("password", mode="before")
    @classmethod
    def normalize_password_before_length_validation(cls, value: object) -> object:
        if isinstance(value, str):
            return normalize_password(value)
        return value

    @field_validator("password")
    @classmethod
    def enforce_password_policy(cls, value: str) -> str:
        return validate_password(value)

    @model_validator(mode="after")
    def reject_password_equal_to_pseudonym(self) -> "RegisterRequest":
        if self.password.casefold() == self.pseudonym.casefold():
            raise ValueError("password_contextual")
        return self


class UserResponse(BaseModel):
    """Public user data; deliberately excludes password_hash and public_key."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    pseudonym: str | None
    role: Role
    created_at: datetime


class TokenResponse(BaseModel):
    access_token: str
    token_type: Literal["bearer"] = "bearer"
    expires_in: int = Field(gt=0)
