# Password/JWT retirement plan

Owner: Matilde. Status: proposal for team review. Phase 0 is done; nothing from
Phase 1 onwards has been changed yet.

## Why

The accepted authentication design is institutional OIDC (Authentik) followed by
invitation-controlled pseudonymous ECDSA challenge-response, both ending in a
server-side cookie session. The current local password + bearer JWT prototype is not
that design and must not remain an undocumented alternative login path in the
integrated demo. This plan removes it, or isolates it as an explicit non-default
mode, in an order that never leaves the test suite or the other owners without a way
to authenticate.

## Current inventory

| Piece | Location | Role today |
|---|---|---|
| `POST /auth/register` | `app/auth/router.py` | Open registration of password accounts (`AuthType.PSEUDONYM`) |
| `POST /auth/login` | `app/auth/router.py` | Password check, issues bearer JWT |
| `GET /auth/me` | `app/auth/router.py` | Reads the user from a bearer JWT |
| `oauth2_scheme` (`tokenUrl="/auth/login"`), `get_current_user` | `app/auth/dependencies.py` | JWT-based user dependency |
| `create_access_token`, JWT constants | `app/auth/tokens.py` | Token issuing |
| `hash_password`, `verify_password`, `rehash_password` | `app/auth/security.py` | Argon2id password handling |
| Login and registration limiters | `app/auth/rate_limit.py` | In-memory throttling |
| Login and registration paths | `app/auth/request_limits.py` | Hard-coded path lists for the size limiter |
| `users.password_hash` | `app/models.py` | Nullable column for local passwords |
| `JWT_SECRET_KEY`, `ACCESS_TOKEN_EXPIRES_SECONDS` | `app/config.py`, `.env.example`, `README.md` | Required setting and its documentation |
| `argon2-cffi`, `argon2-cffi-bindings`, `cffi`, `pycparser` | `requirements.txt` | Needed only by `security.py` |
| `PyJWT` | `requirements.txt` | Needed only by `tokens.py` and `dependencies.py` |
| `backend/demo_auth.sh` | `backend/` | Demo of register, login, bad login and `/auth/me` with a JWT |
| Tests | `tests/test_auth_security.py`, `tests/test_auth_routes.py` | Password helpers; `/auth` routes (register/login helpers in `test_auth_routes.py`) |

A search of `infra/` and the setup scripts found no reference to `JWT_SECRET_KEY`.

Not part of the retirement (already the target design): `sessions.py`, `csrf.py`,
`session_dependencies.py`, `session_router.py`, the `auth_sessions` table.

## What is preserved

| Safeguard | Where it goes |
|---|---|
| Generic errors, no user enumeration | Pattern reused by the OIDC callback and challenge endpoints |
| Sanitised 422 without echoing values (`errors.py`) | Stays; applies to every route |
| Request size limits (`request_limits.py`) | Stays; paths and limits reviewed for the new endpoints |
| Rate limiter classes (`rate_limit.py`) | Class code stays; login/registration instances go with the routes; reused for challenge and callback endpoints |
| Fail-closed audit (503 if the audit write fails) | Pattern kept; event types change with Daniel's contract |
| 503 on database failure | Already in the session dependencies |
| Concurrency and fail-closed test patterns | Ported to the new endpoints' tests |

## What is removed

`/auth/register`, `/auth/login`, `create_access_token`, `get_current_user`,
`oauth2_scheme`, the JWT settings, the login/registration limiter instances, the
related schemas, `demo_auth.sh` and `users.password_hash`. The Argon2id helpers
(`security.py`) go too, unless the team identifies a remaining need for server-side
password hashing (decision D3). Git history keeps the code.

## Order of work

### Phase 0 — prerequisites (no behaviour change) — DONE

1. **Direct user factory for tests.** `tests/test_sessions.py` inserts `User` rows
   directly instead of calling `/auth/register`, so the session tests survive the
   removal of the password routes. Done (27 session tests, 70 in total pass).
2. **Local development session tool.** `scripts/dev_session.py` creates a development
   user and a session and prints the cookie and CSRF token as shell exports. It is not
   an HTTP endpoint, needs database access, and refuses to run unless
   `ALLOW_DEV_SESSION_TOOL=1` is set and `PUBLIC_ORIGIN` is a localhost address.
   Verified manually: a session it creates is accepted by `GET /auth/session`.
3. **Team confirmation** of decisions D1 to D5 below. Pending.

### Phase 1 — switch the consumers

1. `GET /auth/me` authenticates with the cookie session and returns the user fields
   plus `csrf_token`. `GET /auth/session` is removed in the same change, or kept as an
   alias for one sprint if the frontend already uses it (D2).
2. Protected routes use `get_session_context` / `get_csrf_protected_session`.
   Nothing uses `get_current_user` any more.
3. Tests for `/auth/me` move to session semantics; the JWT-specific ones (bad
   signature, `alg: none`, role from token) are deleted with the code they test.
4. For users with `auth_type = SSO` the `pseudonym` is null; decide what
   `/auth/me` returns as display name (for example `email`) before the frontend
   depends on it.

### Phase 2 — remove or isolate the password routes

Until OIDC works, no real login path exists. Therefore:

1. Introduce `LEGACY_PASSWORD_AUTH` (default `false`). The password routes are mounted
   only when it is `true`, with a startup warning, and the README states that it is a
   development/test mode only. This is the documented isolated mode.
2. When the OIDC callback issues sessions, and before the integrated demo checkpoint,
   delete the legacy routes, helpers, settings and tests for good.
3. Replace `backend/demo_auth.sh` with a script that uses the development session
   tool (Phase 0.2); delete the old script together with the legacy routes.

### Phase 3 — schema and configuration

1. After the code stops reading it, drop `users.password_hash`. Generate this change
   inside the MAT-C revision, not as a separate one, so there is a single reviewed
   schema change.
2. Remove `JWT_SECRET_KEY` and `ACCESS_TOKEN_EXPIRES_SECONDS` from `config.py`,
   `.env.example` and the README. Each developer removes `JWT_SECRET_KEY` from their
   own local `.env`. Remove `PyJWT` if the chosen OIDC library does not need it. If
   `security.py` is removed (D3), also remove `argon2-cffi`, `argon2-cffi-bindings`,
   `cffi` and `pycparser` from `requirements.txt`, then repeat the clean-venv install
   and `pip check`.
3. Update the path lists in `request_limits.py`: drop login and registration, and
   review the limits for the OIDC endpoints and `POST /files` (12 MiB total; the
   16 KiB auth limit must not apply there).
4. Update the README: remove the password/JWT sections and the "both mechanisms
   coexist" note, and the sentence saying no endpoint issues sessions once the OIDC
   callback exists.

## Tests

| Existing tests | Fate |
|---|---|
| `test_auth_security.py` (password helpers, registration schema) | Deleted with `security.py`, unless D3 keeps it |
| `/auth/me` JWT tests | Replaced by session-based tests |
| Login tests (generic 401, rate limit, rehash, audit failure) | Deleted with the route; the patterns are re-created for the OIDC callback and challenge tests |
| Registration tests (409, 422 without echo, concurrency, audit failure) | Same; concurrency and fail-closed patterns reused for invitation registration |
| `test_sessions.py` | Kept (already independent of the password routes) |
| New: absence test | Asserts that `/auth/login` and `/auth/register` return 404 when the legacy flag is off, and later always |

## Decisions needed

| ID | Question | Who |
|---|---|---|
| D1 | Confirm that password login is retired and not kept as a final alternative | Benedita, Fábio |
| D2 | Final names: `GET /auth/me` carries the CSRF token and `/auth/session` is removed. Does the frontend already use `/auth/session`? | Chloe |
| D3 | Is any server-side password hashing needed in the final design? If not, `security.py` and the Argon2 dependencies go | Alessandra, Benedita |
| D4 | `.env.example`, the README and each developer's local `.env` drop `JWT_SECRET_KEY` (no setup script or environment check references it) | Fábio |
| D5 | Audit events `auth.login` / `auth.register` disappear; new session and OIDC events follow Daniel's contract. Old rows stay in `audit_log` | Daniel |

## Acceptance evidence

- No reference to `hash_password`, `create_access_token`, `get_current_user` or
  `oauth2_scheme` remains in `app/`.
- The API schema lists no `/auth/login` or `/auth/register`, and a test asserts the 404.
- The full test suite passes, `alembic check` is clean and a clean-venv install passes
  `pip check`.
- The README, `.env.example` and the requirements describe only the target
  authentication design.

## Risks

- Removing the routes before a replacement login exists leaves no way to log in. Phase 2
  prevents this with the flag and the development tool.
- Dropping `password_hash` is irreversible for existing data. The development database
  only has synthetic test users.
- Other owners may already depend on `/auth/session` or on `JWT_SECRET_KEY`; D2 and D4
  cover this.