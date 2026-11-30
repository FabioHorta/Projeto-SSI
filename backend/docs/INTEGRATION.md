# Backend integration guide

Owner: Matilde. Status: draft for team review. It describes what exists in the
`backend` branch today, not the final design.

## Who edits what

| Area | Editing owner | Others |
|---|---|---|
| `app/main.py`, `app/auth/*` | Matilde | Deliver a router; Matilde includes it |
| `app/models.py`, `alembic/versions/*` | Matilde | Request schema changes (fields, constraints) through a review; do not add models or migrations on your own branch |
| `app/config.py`, `app/db.py` | Matilde (existing code) | Propose service-specific settings in a focused change; no second settings class and no second engine |
| `app/audit/*` | Daniel | Auth currently has a provisional writer in `app/auth/audit.py`; there must be one audit chain |
| `app/files/*` (router, storage) | Fábio | Schemas and policies come from Benedita |

## Adding a router

1. Create your package, for example `app/files/router.py`, with
   `router = APIRouter(prefix="/files", tags=["files"])`.
2. Ask Matilde to include it in `app/main.py` (two lines: the import and
   `app.include_router(...)`), or send them in your change.
3. Do not create a second `FastAPI()` application, a second database engine, or
   authentication logic of your own.

## Authentication in your routes

Authentication is a cookie session (`__Host-session`), not a bearer token. Use the
dependencies in `app/auth/session_dependencies.py`:

| Dependency | Use for |
|---|---|
| `get_session_context` | Read-only routes (GET). Returns the loaded session with `.user` and `.csrf_token` |
| `get_csrf_protected_session` | Any route that changes state (POST/PUT/PATCH/DELETE). Same result, plus the CSRF and `Origin` checks |

```python
from fastapi import APIRouter, Depends
from app.auth.session_dependencies import get_csrf_protected_session

@router.post("")
def create(loaded = Depends(get_csrf_protected_session)):
    owner_id = loaded.user.id   # take the owner from the session, never from the body
```

Rules:

- Do **not** use `get_current_user` or `oauth2_scheme` in `app/auth/dependencies.py`.
  They belong to the temporary password/JWT prototype and will be removed (see
  `docs/password-jwt-retirement.md`).
- Take the caller's identity only from `loaded.user`. Never trust an owner or user ID
  sent by the client; compare it with the session if the contract requires it.
- Invalid or missing session: the dependency returns 401. Database failure while
  loading the session: 503. CSRF or `Origin` failure: 403. You do not need to handle
  these yourself.
- The frontend must send the cookie with every request and `X-CSRF-Token` (value from
  `GET /auth/session`) on every non-safe request. The `Origin` header must equal
  `PUBLIC_ORIGIN`.

## Database

- Use `get_db` from `app/db.py` as a dependency for the session.
- Catch `SQLAlchemyError` around database calls that can fail at runtime, call
  `db.rollback()` (guarded), and return 503 with a generic message. Never include the
  exception text in the response.
- Schema changes go through Matilde's migration history. Check that models and
  migrations agree with `alembic check`.

## Errors

Current auth responses use `{"detail": "..."}`. The owner-only contract proposes
`{"code", "message", "request_id"}`; the common error format is still to be decided
with Benedita. Until then, do not invent a third format. Never echo submitted values,
credentials or infrastructure details.

## Request size limits

`AuthRequestSizeLimitMiddleware` (`app/auth/request_limits.py`) caps bodies at 16 KiB,
but only for the exact paths in its `auth_paths` set (today `/auth/login` and
`/auth/register`). It does not apply to `/files` or any other route.

- A new `/auth` endpoint that accepts a body must be added to `auth_paths`.
- `POST /files` needs its own limit: 12 MiB total plus per-part limits, enforced while
  receiving the body (the contract does not allow trusting `Content-Length` alone). The
  existing class is a pattern to follow, not a solution to reuse as is.

## Getting a session for manual testing

There is no login endpoint for the final design yet (OIDC and ECDSA are pending). For
local development only:

```bash
cd backend
ALLOW_DEV_SESSION_TOOL=1 python -m scripts.dev_session > /tmp/dev_session.env
source /tmp/dev_session.env     # sets DEV_USER, SESSION, CSRF
curl -i localhost:8000/auth/session -H "Cookie: __Host-session=$SESSION"
rm /tmp/dev_session.env; unset SESSION CSRF DEV_USER
```

The tool refuses to run unless `ALLOW_DEV_SESSION_TOOL=1` is set and `PUBLIC_ORIGIN` is
a localhost address. Its output contains a live session; do not paste it into chats,
issues or logs.

## Testing your router

- Tests run against a separate `*_test` database (see "Running the tests" in
  `README.md`). They refuse to start on any other database.
- Follow the fixtures in `tests/test_sessions.py`: a session-scoped engine, a
  `clean_state` fixture that truncates the tables, a `client` fixture that overrides
  `get_db`, and users inserted directly through the models.
- Use an `https://` base URL in the `TestClient` (the session cookie is `Secure`), or
  send the cookie in a header.
- Test the denial cases, not only success: another user's resource, missing session,
  wrong CSRF token, wrong `Origin`, database failure (monkeypatch to raise
  `SQLAlchemyError`).
- Use synthetic data only.

## Configuration

Settings live in the repository-root `.env`; see `.env.example`. Session settings
(`PUBLIC_ORIGIN` and the timeouts) are documented in `README.md`. Never commit `.env`.