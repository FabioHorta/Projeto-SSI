# Backend

Owner: Matilde.

Python/FastAPI API, authentication, access control, and integration with the other components.

Status: OIDC callback, cookie sessions/CSRF, trusted public-key registration,
encrypted owner-only files, direct sharing and collective threshold sharing are implemented. Start with the
[current integration guide](docs/BACKEND-COMPLETION.md) and its deployment gates.
Deployment validation and independent human review are recorded separately from source tests.
Password/JWT endpoints below are a disabled-by-default historical prototype.

## Running the backend locally

PostgreSQL and MinIO come from the repository's Compose stack; see
`infra/LOCAL-DEVELOPMENT.md` (currently on `main`) for details and troubleshooting.

1. **Start the storage services** from the repository root:

   ```bash
   python infra/setup-local.py          # creates .env with random passwords if absent
   docker compose up -d --build --wait
   docker compose ps                    # postgres must be "healthy"
   ```

2. **Prepare a separate backend-only environment** from section 2 of the root [`.env.example`](../.env.example).
   Set `BACKEND_ENV_FILE` to that private file before starting Python, or supply
   explicit process variables. Use `cloud_app` runtime credentials; never select
   the root Docker/admin `.env` as backend configuration. For example:

   ```bash
   # Generate with: openssl rand -hex 32
   JWT_SECRET_KEY=<random secret of at least 32 bytes>
   # Optional; defaults to http://localhost:8000. See "Configuration" below.
   PUBLIC_ORIGIN=http://localhost:8000
   ```

3. **Create the virtual environment and install the dependencies** in `backend/`:

   ```bash
   cd backend
   python3 -m venv .venv
   source .venv/bin/activate
   pip install -r requirements-dev.txt     # includes requirements.txt
   ```

4. **Review and apply migrations** with a separate migration identity, then apply
   the reviewed runtime grants; do not give the web backend schema ownership:

   ```bash
   alembic upgrade head
   ```

5. **Run the application**:

   ```bash
   uvicorn app.main:app --port 8000
   ```

   Check `http://127.0.0.1:8000/health/db`, which should return `{"database":"ok"}`.
   The interactive API documentation is at `/docs`.

Behind an ngrok agent, see the proxy note in "Known limitations"; the exact launch
command is still to be confirmed. The tests need an extra `*_test` database; see
"Running the tests".

## Current authentication API (provisional)

This section preserves the local prototype API. It is available only with explicit
`ALLOW_PASSWORD_PROTOTYPE=true` in an isolated development/test process; the guarded
container forbids that mode. In default mode `/auth/me` uses the cookie session.
Confirm the demo configuration before exposing it to a network.

### POST /auth/register

Open registration of local pseudonym accounts. The request uses JSON.

| Result | HTTP | Response |
|---|---:|---|
| Account created | 201 | User fields: `id`, `pseudonym`, `role`, `created_at` |
| Invalid data, including a password outside 15–128 characters | 422 | Validation error without echoing submitted values |
| Pseudonym unavailable, including case-only differences | 409 | `Não foi possível registar esse pseudónimo.` |
| Registration rate limit exceeded | 429 | Try again later |
| Storage or audit failure | 503 | Service temporarily unavailable |

### POST /auth/login

Accepts an `application/x-www-form-urlencoded` form, compatible with the **Authorize** button in the API docs. The `username` field contains the pseudonym.

| Result | HTTP | Response |
|---|---:|---|
| Valid credentials | 200 | `access_token`, `token_type` (`bearer`), and `expires_in` (1800 seconds) |
| Unknown or inactive user, account without a local password, or incorrect password | 401 | `Credenciais inválidas.` |
| Required fields missing | 422 | Error without echoing submitted values |
| `grant_type` is present and different from `password` | 422 | Validation error |
| Login rate limit exceeded | 429 | Try again later |
| Storage or audit failure | 503 | Service temporarily unavailable |

### GET /auth/me

Requires a valid token in the `Authorization: Bearer` header. Returns the same public user fields as registration. An invalid or expired token, or one associated with a missing or inactive user, receives `401` with `Credenciais inválidas.`. Without a token, FastAPI responds with `401` and `Not authenticated`.
If the database fails while loading the user, the response is `503` with
`Serviço de autenticação temporariamente indisponível.` (no `WWW-Authenticate` header,
since this is not a credentials problem).

### Examples

The `access_token` is truncated in the responses. `demo_1795515041` is a test pseudonym. Error response bodies are shown in Portuguese as returned by the current API.

```bash
BASE=http://127.0.0.1:8000
```

**Registration (201)**

```bash
curl -i -X POST "$BASE/auth/register" -H "Content-Type: application/json" \
  -d '{"pseudonym":"demo_1795515041","password":"Exemplo-Sintetico-123!"}'
```

```json
{"id":"1fb53fff-946f-4a6d-9600-5b64a02aab73","pseudonym":"demo_1795515041","role":"USER","created_at":"2026-11-24T10:10:41.626217Z"}
```

**Duplicate registration with different capitalization (409)**

```json
{"detail":"Não foi possível registar esse pseudónimo."}
```

**Registration with a short password (422, value not echoed)**

```json
{"detail":[{"loc":["body","password"],"msg":"Dados inválidos."}]}
```

**Login (200), `application/x-www-form-urlencoded` form**

```bash
curl -i -X POST "$BASE/auth/login" \
  --data-urlencode "username=demo_1795515041" \
  --data-urlencode "password=Exemplo-Sintetico-123!"
```

```json
{"access_token":"eyJhbGciOi...","token_type":"bearer","expires_in":1800}
```

**Login with an incorrect password or unknown user (401, identical response)**

```text
HTTP/1.1 401 Unauthorized
www-authenticate: Bearer
```

```json
{"detail":"Credenciais inválidas."}
```

**GET /auth/me with a token (200)**

Set `TOKEN` to the complete `access_token` value returned by login, then run:

```bash
curl -i "$BASE/auth/me" -H "Authorization: Bearer $TOKEN"
```

```json
{"id":"1fb53fff-946f-4a6d-9600-5b64a02aab73","pseudonym":"demo_1795515041","role":"USER","created_at":"2026-11-24T10:10:41.626217Z"}
```

**GET /auth/me without a token (401)**

```json
{"detail":"Not authenticated"}
```

This message is generated by FastAPI and differs from the response for an invalid token.

**GET /auth/me with an invalid or expired token (401)**

```json
{"detail":"Credenciais inválidas."}
```

Results obtained on 2026-11-24 with the password/JWT prototype (backend revision 73836f9); the cookie-session endpoints below are covered by automated tests only.

### Current security behavior

- Passwords are normalized to NFC, validated at 15–128 characters, and stored with Argon2id. Unicode compatibility forms such as `ﬁ` and `fi` remain distinct.
- Login uses a dummy password hash for unknown users, generic errors, and attempt limits. Registration hashes the password before checking pseudonym availability; the `409` status still reveals that the name is unavailable.
- Authentication request bodies are limited to 16 KiB. Validation responses do not include submitted values.
- Registration and login events are written to `audit_log` without passwords. Audit failures prevent authentication or registration from proceeding.
- Tokens are valid for 1800 seconds. The active user is loaded from the database for every protected request; the JWT `role` is informational only.

### Known limitations

- Set `JWT_SECRET_KEY` in the private backend-only environment to an independent random secret of at least 32 bytes; never commit it to Git. Existing settings still require this field when password routes are disabled.
- There is no revocation or refresh mechanism for the temporary JWT. An issued token
  remains valid until it expires, unless the user is disabled. (Cookie sessions below
  can be revoked.)
- The limit is five failures per IP/pseudonym pair and 50 per IP in a 15-minute rolling window. Registration allows five attempts per IP per hour. The in-memory limiters are size-bounded, reset when the process restarts, and are not shared across workers; there is no global account lockout.
- Behind a local ngrok agent, Uvicorn should trust only the actual proxy, for example `--proxy-headers --forwarded-allow-ips=127.0.0.1,::1` when the agent connects over loopback. Never trust forwarded headers from `*`. Fábio still needs to confirm the demo network topology and launch command.
- Event serialization and audit hash chaining are provisional until the team agrees on the contract with Daniel.

## Running the tests

The tests are integration tests that run against a **separate `*_test` PostgreSQL
database**, never the development one. They refuse to start if the database name does
not end in `_test`.

### One-time setup

Use a dedicated disposable PostgreSQL instance/database and synthetic process
settings, following the service configuration in `.github/workflows/code-quality.yml`.
Set `TEST_DATABASE_URL` explicitly, with a database ending in `_test`, and matching
`POSTGRES_*` fields. Never source the root/admin `.env` into the test process.
The grant-verification test requires role creation on that isolated instance;
production runtime credentials must not have that privilege. Legacy auth tests
require `ALLOW_PASSWORD_PROTOTYPE=true`; deployment keeps it false.

Then, in `backend/` with the virtual environment active:

```bash
pip install -r requirements-dev.txt
```

### Run

```bash
# from backend/
python -m pytest -v                       # everything
python -m pytest tests/test_auth_routes.py -v
python -m pytest tests/test_sessions.py -v
```

Use `python -m pytest` (not a bare `pytest`) so the `app` package is importable.

### How it works

- By default the test database is `<POSTGRES_DB>_test` on the same host and port as the
  development database. To use another one, set `TEST_DATABASE_URL`
  (its database name must still end in `_test`).
- At the start of each test session the tables are dropped and recreated from the
  SQLAlchemy models (`create_all`), and every table is truncated before each test. Any
  data in the test database is lost; use only synthetic data.
- Because the schema comes from the models and not from the migrations, run
  `alembic upgrade head` followed by `alembic check` separately to confirm that the
  models and migrations agree. Alembic uses the explicitly selected backend/process
  settings. Run these checks only against an isolated disposable database.

### Test limitations

- A StarletteDeprecationWarning about `httpx` and `starlette.testclient` appears; it does
  not fail any test. Pin the versions used (`pip freeze | grep -iE "pytest|httpx|starlette|fastapi"`)
  in `requirements-dev.txt`.
- The tests clear the in-memory rate limiters through their private attributes
  (`_per_identity`, `_per_ip`, `_attempts`); refactoring those classes will break the
  tests without a real bug.
- Any database triggers or other objects that a migration adds beyond the models are not present in the test database.
- New isolated tests cover OIDC state/claims/replay and key registration challenges.
  Pseudonymous login, live IdP/browser flow and response-time measurements for user
  enumeration remain outside that evidence.

## Cookie session API (provisional)

Server-side sessions for the integrated application. The implemented OIDC callback
issues the opaque session after validating identity and committing the shared audit.
Password/JWT routes above are disabled by default. Pseudonymous signed-challenge
login remains separate future work; key registration is not that login mechanism.

### GET /auth/session

Requires the session cookie. Returns the current user and the CSRF token the frontend
must send back on state-changing requests.

| Result | HTTP | Response |
|---|---:|---|
| Valid session | 200 | `id`, `pseudonym`, `role`, `csrf_token`; header `Cache-Control: no-store` |
| Missing, unknown, revoked or expired cookie; inactive user | 401 | `{"detail":"Not authenticated."}` |
| Database failure | 503 | `{"detail":"Authentication service temporarily unavailable."}` |

In default mode `GET /auth/me` is an alias of this cookie endpoint. The opt-in
password prototype retains its historical JWT-based `/auth/me` for isolated tests.

### POST /auth/logout

Requires the session cookie, an `X-CSRF-Token` header equal to the session's token, and
an `Origin` header equal to `PUBLIC_ORIGIN`.

| Result | HTTP | Response |
|---|---:|---|
| Session revoked on the server | 204 | No body; the cookie is cleared (`Max-Age=0`); `Cache-Control: no-store` |
| No valid session | 401 | `{"detail":"Not authenticated."}` (checked before CSRF) |
| Missing or wrong `Origin`, or missing or wrong CSRF token | 403 | `{"detail":"CSRF validation failed."}` (same body for both checks) |
| Database failure | 503 | `{"detail":"Authentication service temporarily unavailable."}` |

```bash
curl -i -X POST "$BASE/auth/logout" \
  -H "Cookie: __Host-session=$SESSION" \
  -H "X-CSRF-Token: $CSRF" \
  -H "Origin: $PUBLIC_ORIGIN"
```

### Session behavior

- Cookie `__Host-session`: `Secure`, `HttpOnly`, `SameSite=Lax`, `Path=/`, no `Domain`.
  The value is an opaque 256-bit random token; the database stores only its SHA-256.
- A session expires after 15 minutes of inactivity or 8 hours after creation,
  whichever comes first. The last-activity time is refreshed at most once per minute.
- A new session ID is generated on every authentication; creating a session can revoke
  the previous one (rotation). Logout revokes the session on the server, so replaying
  the old cookie fails.
- A session is also invalid if its user no longer exists or is inactive.
- CSRF protection on every non-safe method (POST/PUT/PATCH/DELETE): the `Origin` header
  must match `PUBLIC_ORIGIN` and `X-CSRF-Token` must match the session's token
  (constant-time comparison). Safe methods (GET/HEAD/OPTIONS) must never change state.
- The CSRF token is returned by `GET /auth/session`. The frontend should keep it in
  memory only (not in `localStorage`) and send the cookie with every request.
- Session and CSRF tokens are never logged or placed in URLs.

### Configuration

Set in the private backend-only file selected by `BACKEND_ENV_FILE`, or process
variables (defaults shown):

| Variable | Default | Meaning |
|---|---|---|
| `PUBLIC_ORIGIN` | `http://localhost:8000` | Exact origin of the application (`https://host[:port]`, no path). Requests whose `Origin` differs are rejected. Set it to the real public address of the demo. |
| `SESSION_IDLE_TIMEOUT_SECONDS` | `900` | Inactivity limit (15 min). Must not exceed the absolute limit. |
| `SESSION_ABSOLUTE_TIMEOUT_SECONDS` | `28800` | Maximum session age (8 h). |
| `SESSION_TOUCH_INTERVAL_SECONDS` | `60` | Minimum interval between last-activity writes. |
| `SESSION_COOKIE_NAME` | `__Host-session` | Cookie name; the `__Host-` prefix requires `Secure` and `Path=/`. |

### Session limitations

- The `__Host-` cookie requires `Secure`. Some browsers do not store Secure cookies over
  plain `http://localhost`; use the HTTPS demo address if the cookie is not kept.
- OIDC login/session creation appends the shared audit atomically. Logout auditing,
  the final audit contract and external checkpoints still require Daniel's review.
- `SameSite=Lax` alone does not stop cross-site requests from being sent; the CSRF token
  and `Origin` checks are required. These flags do not prevent XSS from acting through a
  user's session.
- Tested against a separate `*_test` database; behavior behind a real proxy still
  depends on the trusted-proxy configuration in Known limitations.
