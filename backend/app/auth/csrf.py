"""CSRF checks for all cookie-authenticated state changes."""
import hmac

from fastapi import HTTPException, Request, status

from app.config import settings

CSRF_HEADER = "X-CSRF-Token"
SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})


def _forbidden() -> HTTPException:
    return HTTPException(status_code=status.HTTP_403_FORBIDDEN,
                         detail="CSRF validation failed.")


def enforce_csrf(request: Request, expected_token: str) -> None:
    origin = request.headers.get("origin")
    if origin is None or origin.lower() != settings.public_origin:
        raise _forbidden()
    submitted = request.headers.get(CSRF_HEADER)
    if not submitted or not hmac.compare_digest(
        submitted.encode("utf-8"), expected_token.encode("utf-8")
    ):
        raise _forbidden()
