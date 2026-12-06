# Owner-only backend integration

Date: 2026-11-27. Implemented by Codex at Fabio's request, on top of Matilde's backend and Benedita's contract. Human review is still required; this is not attributed to Matilde as her own implementation.

## Implemented source

| Component | Behaviour and reference |
| --- | --- |
| Institutional authentication | `GET /auth/oidc/login` and `GET /auth/callback`: Authorization Code, PKCE S256, browser/state/nonce binding, strict issuer/audience/signature validation, single-use state and transactional session/audit. [OIDC](OIDC.md). |
| Session identity | `GET /auth/session` and, in final mode, `GET /auth/me` use the existing opaque cookie session. `POST /auth/logout` retains CSRF checks. |
| Trusted key versions | `POST /auth/keys/challenge` and `POST /auth/keys`: authenticated, CSRF-protected public-key association signed by the new ECDSA key; no private keys or plaintext DEKs accepted. [Key registration](KEY-REGISTRATION.md). |
| Encrypted persistence | Separate encrypted-file and upload-operation tables, owner quotas, permanent IDs, leases, retry fencing and atomic audit/activation. Legacy plaintext prototype rows are not served. [Persistence](FILE-PERSISTENCE.md). |
| Real file-service assembly | `GET/POST /files`, metadata/content reads and upload status use the persistent repository, trusted key resolver, RFC 8785/ECDSA verification, restricted MinIO storage and runtime-only Transit client. Missing dependencies fail closed. |

The server verifies the actual manifest signature, canonical bytes, hashes and registered key context. It cannot verify successful RSA decryption by the client or perform browser AES-GCM: private keys and the DEK remain client-side. Reads verify the complete stored bundle before returning protected bytes. This also means a metadata read fetches/verifies the bounded ciphertext; performance under concurrent load has not been measured.

The backend stores only encrypted metadata/ciphertext, canonical signed context, key references and the Transit-protected RSA wrapper. Read audit actions mean **authorised release**, not proof that a browser received or decrypted bytes. The shared audit writer is used; external signed checkpoints and Daniel's final independent verifier remain separate work.

## Configuration and deployment gates

1. Review the source and new migration `c42a18d93f10` with Matilde. Execute migrations with a separate migration identity, followed by reviewed runtime grants from `infra/restricted-access.py`. No project database migration or grant change was executed during this implementation. Back up/review existing data first; no plaintext conversion is included.
2. Use section 2 of [the root template](../../.env.example). Settings no longer load a root `.env` implicitly. On a host, set `BACKEND_ENV_FILE` to the private backend-only file **before** starting Python, or supply explicit process variables. Never use Docker initialization/admin credentials as backend configuration. `JWT_SECRET_KEY` remains required for compatibility with existing settings, even when prototype routes are disabled; it is not the opaque session secret.
3. Password/register/JWT prototype routes default off (`ALLOW_PASSWORD_PROTOTYPE=false`). Legacy tests explicitly turn them on; that is not the production default. The guarded Docker runtime refuses that flag when true. `OIDC_ENABLED` and `FILE_SERVICE_ENABLED` also default off; unconfigured services return safe unavailable responses.
4. Register the exact `PUBLIC_ORIGIN/auth/callback` with Authentik and configure the reviewed issuer/client. Provider endpoints must share the issuer origin. Cookies remain Secure, including local development: test browser behaviour with an approved HTTPS/local setup. Redact callback query strings and authentication headers/cookies in logs.
5. File service requires `cloud_app` PostgreSQL and `cloud_app_storage` MinIO identities, reviewed HTTPS endpoints, absolute public CA paths, and a `cloud-kms-runtime` AppRole profile. Never mount provisioner/admin credentials into the web backend. Explicit upload lease/pending/active limits are required; their allowed ranges are validation bounds, not classroom requirements or selected production values.
6. Each file's KE must exist before runtime wrapping. The runtime cannot create or recreate one. The separate reservation-aware provisioner handoff is an integration gate: without it, a correctly formed upload remains pending rather than reporting false success. No polling worker, deletion or automatic recovery worker is added here.

The container guard retains its reviewed localhost public origin and internal storage/KMS networks. Optional OIDC fields are accepted, but the shared public origin, IdP egress/reachability, proxy forwarding and ngrok wiring still need a separate deployment review. A successful image build does not mean these live connections are configured.

## Verification and remaining work

The [validation record](../../docs/reviews/BACKEND-COMPLETION-VALIDATION-2026-11-27.md) distinguishes real disposable PostgreSQL and Linux image checks from cryptographic tests using storage/KMS doubles. No existing service/data/credential was changed. Tests use synthetic credentials and generated keys only.

Chloe still needs the real session/CSRF/API UI and browser key management/encryption, working with Alessandra on interoperable bytes and test vectors. Matilde reviews migrations, OIDC deployment and session/key endpoints. Fabio integrates the restricted provisioning handoff and runtime configuration. Daniel reviews audit semantics, concurrency/failure tests and external checkpoint evidence. Benedita checks contracts, diagrams and report consistency. Sharing, pseudonymous enrolment/login and cryptographic deletion remain outside this owner-only increment.
