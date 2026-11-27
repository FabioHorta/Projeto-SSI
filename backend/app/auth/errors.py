"""Authentication-related request error handling."""

from fastapi import Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse


async def sanitized_validation_error(
    request: Request, exc: RequestValidationError
) -> JSONResponse:
    """Return validation locations without echoing submitted input or context."""
    errors = [
        {"loc": list(error.get("loc", ())), "msg": "Dados inválidos."}
        for error in exc.errors()
    ]
    return JSONResponse(status_code=422, content={"detail": errors})
