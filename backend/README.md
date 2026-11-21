# Backend

Owner: Matilde.

Python/FastAPI API, authentication, access control, and integration with the other components.

Status: local registration and login prototype implemented; database, audit-contract,
and team security review remain pending.

## Authentication notes

- Pseudonym registration is open. Login uses the OAuth2 username/password form.
- Set `JWT_SECRET_KEY` in the repository-root `.env` to a random secret of at least 32 bytes. For local setup, generate one with `openssl rand -hex 32`; never commit the resulting value. Access tokens expire after 30 minutes by default.
- Tokens have no revocation or refresh mechanism; a disabled user is rejected on every protected request, while otherwise an issued token remains valid until expiry.
- The JWT `role` claim is informational. Permission checks must use the user loaded from the database by the bearer-token dependency.
- Login failures are limited to five attempts per source-IP/pseudonym pair and 50 per IP in a 15-minute rolling window. Open registration is limited to five attempts per IP per hour. The bounded in-memory limiters reset on restart and are not shared across worker processes; login does not lock accounts globally.
- Authentication request bodies are capped at 16 KiB. Password normalization uses NFC; compatibility-equivalent forms such as `ﬁ` and `fi` remain distinct.
- Behind a local ngrok agent, Uvicorn should trust proxy headers only from the actual trusted peer, for example `--proxy-headers --forwarded-allow-ips=127.0.0.1,::1` when the agent connects over loopback. Never trust forwarded headers from `*`. Fábio still needs to confirm the demo's network topology and launch command.
- Login events are written to `audit_log` without passwords. The current event serialization and hash append code is provisional until the team agrees on Dani's audit contract.
- Registration returns a generic `409` for unavailable pseudonyms. The response does not confirm account ownership, but the status still reveals availability; hashing now occurs before the lookup to reduce the timing difference.
