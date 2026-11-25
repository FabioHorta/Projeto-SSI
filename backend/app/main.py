from fastapi import FastAPI, Depends
from fastapi.exceptions import RequestValidationError
from sqlalchemy import text
from sqlalchemy.orm import Session
from .auth.errors import sanitized_validation_error
from .auth.request_limits import AuthRequestSizeLimitMiddleware
from .auth.router import router as auth_router
from .db import get_db
from .auth.session_router import router as auth_session_router

app = FastAPI()
app.add_exception_handler(RequestValidationError, sanitized_validation_error)
app.include_router(auth_router)
app.add_middleware(AuthRequestSizeLimitMiddleware, max_body_bytes=16 * 1024)
app.include_router(auth_session_router)

@app.get("/")
async def root():
    return {"message": "Hello World"}

@app.get("/health/db")
def health_db(db: Session = Depends(get_db)):
    db.execute(text("SELECT 1"))
    return {"database": "ok"}
