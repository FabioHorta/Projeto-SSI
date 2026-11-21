"""Creation of short-lived signed access tokens."""

from datetime import datetime, timedelta, timezone
from uuid import UUID

import jwt

from app.config import settings


JWT_ALGORITHM = "HS256"
JWT_ISSUER = "projeto-ssi"


def create_access_token(subject: UUID, role: str) -> str:
    secret = settings.jwt_secret_key.get_secret_value()
    now = datetime.now(timezone.utc)
    expires_at = now + timedelta(seconds=settings.access_token_expires_seconds)
    return jwt.encode(
        {
            "sub": str(subject),
            "role": role,
            "iss": JWT_ISSUER,
            "iat": now,
            "exp": expires_at,
        },
        secret,
        algorithm=JWT_ALGORITHM,
    )
