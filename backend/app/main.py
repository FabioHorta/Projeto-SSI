from fastapi import FastAPI, Depends, Request
from fastapi.exceptions import RequestValidationError
from sqlalchemy import text
from sqlalchemy.orm import Session
from .auth.errors import sanitized_validation_error
from .auth.request_limits import AuthRequestSizeLimitMiddleware
from .auth.router import router as auth_router
from .db import get_db
from .auth.session_router import router as auth_session_router, read_session
from .auth.oidc_router import router as oidc_router
from .auth.key_router import router as key_router
from .auth.anonymous_router import router as anonymous_auth_router
from .auth.session_dependencies import (
    get_file_session_context, get_csrf_file_session_context,
)
from .audit_router import router as audit_router
from .config import settings
from .db import SessionLocal
from .files.interfaces import FileServiceError
from .files.router import create_file_router
from .files.http_support import problem
from .files.sharing_router import router as sharing_router
from .files.runtime import FileServiceProvider
from .files.schemas import ErrorCode
from starlette.exceptions import HTTPException


def get_file_service(request: Request):
    return request.app.state.file_service_provider.get()


def create_app():
    # No public /docs or /openapi.json: the route map is not handed to anonymous clients.
    application = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    application.add_exception_handler(RequestValidationError, sanitized_validation_error)
    application.add_exception_handler(FileServiceError, lambda request, error: problem(error.code))

    async def http_error(request, error):
        if request.url.path == "/files" or request.url.path.startswith(("/files/", "/uploads/")):
            codes = {401: ErrorCode.AUTH_REQUIRED, 403: ErrorCode.REQUEST_FORBIDDEN, 404: ErrorCode.NOT_FOUND}
            return problem(codes.get(error.status_code, ErrorCode.SERVICE_UNAVAILABLE))
        from fastapi.exception_handlers import http_exception_handler

        return await http_exception_handler(request, error)

    application.add_exception_handler(HTTPException, http_error)
    if settings.allow_password_prototype:
        application.include_router(auth_router)
    else:
        application.add_api_route("/auth/me", read_session, methods=["GET"], tags=["auth-session"])
    application.add_middleware(AuthRequestSizeLimitMiddleware, max_body_bytes=16 * 1024)
    application.include_router(auth_session_router)
    application.include_router(oidc_router)
    application.include_router(key_router)
    application.include_router(anonymous_auth_router)
    application.state.file_service_provider = FileServiceProvider(settings, SessionLocal)
    application.include_router(
        create_file_router(
            service_dependency=get_file_service,
            session_dependency=get_file_session_context,
            csrf_dependency=get_csrf_file_session_context,
        )
    )
    application.include_router(sharing_router)
    application.include_router(audit_router)

    @application.get("/")
    async def root():
        return {"message": "Hello World"}

    @application.get("/health/db")
    def health_db(db: Session = Depends(get_db)):
        db.execute(text("SELECT 1"))
        return {"database": "ok"}

    return application


app = create_app()
