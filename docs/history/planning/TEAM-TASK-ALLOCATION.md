# Sprint task allocation based on the current branches

> Historical reasoning/evidence retained on 2026-11-27. This is not current operational guidance; use the [documentation index](../../README.md).

Prepared on 2026-11-21 at Fábio's request. This replaces the earlier hypothetical filename allocation as the working proposal. Each owner must review capacity and accept tasks; new security parameters and architecture changes still require explanation and approval. No application code is changed by this plan.

Meeting update, 2026-11-21: Fábio reported that the allocation was accepted ("Pronto tudo aceite"). He subsequently selected consolidated authentication (Option B), approved Authentik as the identity provider, and accepted institutional OIDC first followed by pseudonymous ECDSA. Exact parameters, dates and new implementation approvals remain separate decisions.

## Reviewed baseline

Upload-contract update: Fábio approved POST `/files` with multipart binary ciphertext plus encrypted metadata, signed manifest/signature and RSA-wrapped DEK; initial owner-only scope, UUID before encryption, revision 1, client plaintext limit 10 MiB and server total-body limit 12 MiB. Ownership comes from the authenticated session. Exact schemas/canonicalisation/retry semantics remain pending before implementation; see the meeting notes for success/error rules and limits.

External checkpoint destination update: Supabase Storage selected for a separately administered private bucket. Dani is the designated administrator, subject to confirming access/account ownership; Fábio integrates restricted uploads and Dani implements independent verification. Administrator/service-role credentials must not be deployed on the application server. Exact authentication, RLS, retention and cost settings remain pending review. This prototype provides access-control separation, not an established WORM retention guarantee.

Sharing policy approved subsequently: owner-configurable 2 <= k <= n <= 10 for collective files, owner included, no alternative complete-key bypass, and collective deletion authorised by owner + k-1 other participants. Individual/direct access remains independently recoverable by each authorised recipient. This policy approval does not select a Shamir library or approve deployment parameters.

KMS update: OpenBao Transit approved for the prototype, with one KE per file, protection of RSA-wrapped material only, non-exportable keys, plaintext-key backups disabled, and separately authorised permanent deletion. Fábio/Alessandra/Benedita/Dani retain the deployment, cryptographic, policy and validation responsibilities described below. Deployment parameters and the backup/restore policy remain pending review; no installation is authorised by this record.

| Branch / source | Version | Observed implementation |
| --- | --- | --- |
| `backend` | `73836f966ffc432e795935e35704e2dc7d1c2a43` | FastAPI, SQLAlchemy, Alembic, password-based pseudonym registration/login, bearer JWT, throttling, size/validation safeguards, provisional audit writer and auth tests. |
| `frontend` | `993afa544c44ccb99542c540bd4e4552e684484f` | Plain JavaScript UI with mock login and global in-memory filenames; no API/crypto integration. |
| `main` remote | `4b77be4a06af1d1eb7d55fbab9664d96a009a0b8` | Infrastructure, development checks and project documentation; do not assume unmerged backend/frontend code is already present. |
| Architecture | `docs/history/architecture/Decisoes_Consolidadas.docx` | Proposed browser cryptography, direct/threshold sharing, KMS deletion, institutional OIDC and signature-based pseudonymous authentication. |

The branch hashes were compared with GitHub. Backend Python files passed AST syntax parsing; application tests, migrations and live endpoints were NOT executed in this review. Existing test files are not proof that all endpoints have passed integration/security tests.

## Accepted authentication direction

The current backend uses open pseudonym registration plus password/Argon2 and bearer JWT. The consolidated design instead proposes invitation-controlled key registration, ECDSA challenge-response and OIDC with protected application sessions. They must not be reported as equivalent.

Option B is selected: institutional OIDC Authorization Code with PKCE through Authentik, followed by invitation-controlled pseudonymous ECDSA challenge-response. Fábio prepares the approved Authentik deployment proposal; Matilde integrates FastAPI; Chloe integrates the agreed UI; Alessandra prepares browser key/signature functions in parallel. The existing password/JWT login is not the chosen final flow: Matilde must document its retirement or test-only isolation before integration. Preserve useful validation/throttling safeguards where applicable. Deployment and session parameters still require review; no contributor should independently invent token storage/session rules.

## Matilde — authentication, application assembly and database schema

Existing base to retain: `backend/app/main.py`, `config.py`, `db.py`, `models.py`, `backend/app/auth/`, `backend/alembic/`, `backend/requirements.txt` and `backend/tests/test_auth_security.py`.

| Task | Exact action | Completion evidence |
| --- | --- | --- |
| MAT-A | Maintain the existing auth router, schemas, dependencies, token/password helpers, throttling and validation middleware. Document actual `/auth/register` JSON, `/auth/login` form encoding and `/auth/me` behaviour. | Examples with synthetic data and expected responses; no claim that this is OIDC or challenge-response yet. |
| MAT-B | After the auth decision, implement/adapt the agreed OIDC and/or invitation/challenge/session flow inside the existing `app/auth/` package. Keep the auth router as the integration entry point. | Invalid/replayed/expired credentials rejected; session/logout policy tested; no user-ID-only authentication. |
| MAT-C | Own `app/models.py` and Alembic revisions. Gather field requirements from Alessandra/Benedita/Dani and service requirements from Fábio, then make the agreed schema changes in one coordinated branch. | Empty-database migration and upgrade from the current schema tested on a disposable database, never by resetting shared data. |
| MAT-D | Update `app/main.py` to include the routers delivered by other owners; publish dependency/run instructions and current auth API examples. | App starts from documented steps; protected routes consume the shared `get_current_user` dependency. |
| MAT-E | Extend auth tests beyond password helpers: real router responses, invalid JWT/session, inactive users, repeated login/challenges, rate limits and service failures. | Actual results recorded; tests do not rely on the production database. |

Schema alignment to resolve before file/API integration:

- `original_filename` and `mime_type` currently suggest plaintext server metadata: represent encrypted metadata explicitly, rather than sending the real name/MIME to satisfy non-null fields.
- A single `public_key` field does not model distinct RSA and ECDSA keys with IDs, versions and authenticated history. `password_hash` belongs only to an approved local-password flow.
- The model has `ACTIVE/TRASHED/CRYPTO_SHREDDED` and defaults to ACTIVE; reconcile this with pending upload, deletion and reconciliation states in the consolidated design.
- Threshold settings currently do not prohibit a complete `wrapped_dek` alongside shares. Agree and enforce the no-threshold-bypass invariant.
- Add revision/distribution/manifest/KE references and collaboration/event fields as required by the accepted phase, with input from their owners.
- Audit schema changes must be supplied/reviewed by Dani; Matilde coordinates the migration instead of designing a second audit subsystem.

Matilde must not rebuild storage/KMS adapters, browser cryptography, audit/checkpoint services or frontend screens. Existing auth code is credited work, not a reason to assign her every remaining backend feature.

## Chloe — application interface and API integration

Retain the existing `frontend/index.html`, `app.js` and `style.css`. Suggested new files: `frontend/api/client.js`, `frontend/views/files.js` and `frontend/tests/ui.test.js`; exact module loading/test tooling is agreed before refactoring.

| Task | Exact action | Completion evidence |
| --- | --- | --- |
| CHL-A | Replace mock login only after the auth contract is agreed. Drive the screen from the authenticated API identity; display mock status explicitly until then. | Entering arbitrary text or generating a UUID alone cannot unlock the integrated application. |
| CHL-B | Implement one shared API client with agreed session/CSRF/error handling and loading/retry states. Do not invent browser token persistence. | Correct encodings/status handling for agreed endpoints; secrets absent from logs/storage outside the approved key vault. |
| CHL-C | Replace hardcoded/global file fixtures with the authorised API list. Use stable server-accepted IDs. Clear old data on logout/user change. | A's filenames/content are not displayed to B; reload retrieves the current user's persisted list. |
| CHL-D | Connect file selection/upload/download to Alessandra's callable crypto module and Fábio's file API. Display a locally restored file only after cryptographic verification succeeds. | Byte-identical owner round trip; tampering fails safely; plaintext file/DEK is not uploaded. |
| CHL-E | Keep safe `textContent` rendering; finish essential styling/accessibility, status messages and UI tests; update the frontend README. | Same-name files handled by ID; malicious-looking strings stay text; failures never show false success. |

The existing delete-by-name mock must be disabled/labelled until Benedita's deletion component/API is ready, then replaced with its integration. Chloe handles navigation and mounting of sharing/deletion/audit views delivered by Benedita/Dani, not duplicate implementations. She must not implement Shamir/AES/RSA herself, backend authentication, bucket access, KE destruction or the audit chain.

## Alessandra — crypto modules and protocol requirements

Suggested files: `frontend/crypto/files.js`, `key-vault.js`, `signatures.js`, `sharing.js`, `frontend/tests/crypto.test.js`, and `backend/app/crypto/verification.py` if backend format/signature helpers are needed.

1. Deliver documented encrypt/decrypt and metadata-encryption functions with exact inputs/outputs, AAD and byte encoding agreed with Benedita/Chloe. Define nonce allocation and size limits.
2. Deliver local key generation/protection/unlock and wrap/unwrap functions. Separate RSA encryption and ECDSA signing keys; align signup payloads with Matilde.
3. Deliver canonical signature/verification helpers and browser/backend vectors. Reuse library primitives and choose a reviewed Shamir library for phase 2.
4. Define direct versus threshold envelopes and validation of contributions. Specify invalid-share retry/replacement with Benedita; do not implement a second backend collaboration coordinator.
5. Define KE semantics with Fábio, including pending contribution/backups treatment, and provide the cryptographic requirements for model changes to Matilde.
6. Test round trips, invalid tags/AAD/passwords/signatures, 3-of-5 or other selected thresholds, duplicate/mixed shares and revoked/new revisions.

Not owned here: UI screens, FastAPI authentication/session management, service deployment or audit persistence. This module must be usable by Chloe through documented calls, not delivered only as an unrelated Python demonstration.

## Fábio — infrastructure and file/storage integration

Reuse Matilde's existing `backend/app/config.py` and `db.py`; do NOT create parallel `backend/settings.py` or `backend/db.py`. Matilde remains the integration owner of the existing shared files, with Fábio proposing service-specific changes through focused review.

Suggested new modules: `backend/app/storage.py`, `backend/app/files/router.py`, later `backend/app/kms.py`; tests under `backend/tests/test_storage_integration.py`.

1. Review host/container settings and backend startup with Matilde. The backend now requires `JWT_SECRET_KEY`, whereas the existing local setup helper creates only storage variables: propose an approved backend-local setup addition without displaying real secrets.
2. Provision reviewed restricted database/storage identities and a private ciphertext bucket. Keep administrator credentials separate from the backend's runtime identity. Validate allowed/denied operations.
3. Deliver S3 upload/read/list-metadata/delete-version operations through one adapter with safe error handling. Database listing remains based on authorised application records, not an unrestricted bucket listing.
4. Build file upload/list/download endpoints using Matilde's user dependency, Benedita's schemas/policy functions, Alessandra's verification helpers and Dani's audit interface. Persist ciphertext and protected metadata only. Matilde reviews ORM transactions; avoid duplicating authentication.
5. Specify pending/active and compensation/reconciliation behaviour with the other owners; implement storage-side recovery of partial failures and test it.
6. After product/parameter approval, implement KMS connectivity and jointly test KE destruction/backups with Alessandra. Confirm proxy trust/network configuration before ngrok exposure.

Not owned here: replacement auth, duplicate SQLAlchemy models/migrations, browser crypto or a second audit writer. Existing infrastructure work counts towards workload.

## Dani — audit service, verifier and adversarial validation

Starting point: Matilde already created provisional `backend/app/auth/audit.py` and the `AuditLog` model. Coordinate a handover; do not run two independent appenders with incompatible chains.

Suggested destination: `backend/app/audit/events.py`, `checkpoints.py`, later `monitor.py`, plus `security/audit_verifier.py`, `backend/tests/test_audit.py` and a minimal `frontend/views/audit.js` if accepted in scope.

1. Review the provisional function and freeze one event-client contract with Matilde/Fábio/Benedita. Preserve auth callers through an adapter until migration is complete, rather than editing their router without coordination.
2. Define canonical event bytes, event ID/idempotency, sequence allocation, genesis/chain ID and intent/result semantics. Supply schema requirements to Matilde; she owns the shared migration history.
3. Implement the durable audit appender and verify concurrency/failure behaviour. The current appender is provisional; do not call it immutable or externally anchored.
4. After checkpoint destination/signing trust is approved, implement checkpoints, independent verification and the scoped monitoring functions. Provide clear anchored/pending/inconclusive results.
5. Test authorisation, replay, manipulated ciphertext/shares, safe rendering, permissions and log absence of secrets with the component owners. Current auth tests do not replace these integration cases.

Not owned here: duplicate login routes, general file UI, file encryption or separate copies of shared ORM models.

## Benedita — contracts, policy and collaboration components

Suggested modules: `backend/app/files/schemas.py`, `backend/app/files/permissions.py`, `backend/app/sharing/router.py` (with service helper if needed), `frontend/views/sharing.js`, `frontend/views/deletion.js` and `backend/tests/test_file_policies.py`. Authentication request schemas already live in `app/auth/schemas.py` and remain Matilde's.

1. Resolve the temporary password/JWT versus consolidated OIDC/ECDSA decision with the team and record core/phase-2 scope. Do not label existing password authentication as the consolidated implementation.
2. Close the normative JSON/canonical/envelope contract with Alessandra, Matilde, Chloe and Fábio, including exact endpoints and synthetic request/response examples.
3. Implement reviewed file request/response schemas and reusable ownership/direct/threshold policy functions. Matilde reviews their use of authenticated users and the existing ORM; Fábio calls them from file routes.
4. Implement sharing/collaboration and deletion workflow endpoints in the agreed phase, invoking Alessandra's crypto checks, Fábio's KMS/storage and Dani's audit functions. Do not recreate those services inside the router.
5. Deliver sharing/deletion view components to Chloe with mount/event interfaces. Include stable IDs, consent, timeout/cancellation and honest pending/error states.
6. Maintain diagrams, decision status, requirement/test traceability and integrated documentation; organise contract review and the integration checkpoint.

Not owned here: rewriting Matilde's auth package, Chloe's whole application shell, or independent database connection/migration infrastructure.

## Editing and handover rules

| Shared boundary | Editing owner | Required input/review |
| --- | --- | --- |
| `app/main.py`, `app/auth/*` | Matilde | Owners deliver routers; Fábio reviews deployment settings; Dani reviews the audit handover. |
| `app/models.py`, `alembic/versions/*` | Matilde | Domain fields agreed with Alessandra/Benedita/Dani; database privileges and migration execution reviewed with Fábio. |
| `app/config.py`, `app/db.py` | Matilde for the existing code; Fábio supplies infrastructure changes | One shared implementation, focused PRs and no duplicate settings/engines. |
| File schemas/policies | Benedita, after explicit acceptance | Matilde validates auth/ORM integration; Alessandra validates envelope fields; Dani tests denial. |
| File router / storage adapter | Fábio | Uses the contracts and modules of the other owners; no duplicate schema/auth/audit implementations. |
| Crypto modules | Alessandra | Chloe supplies caller requirements; Matilde tests server/browser verification interoperability. |
| Audit writer | Dani after agreed handover | Matilde retains existing caller compatibility; one canonical chain format and migration plan. |
| Frontend entry/navigation/API client | Chloe | Other owners provide mountable views/functions; no simultaneous rewrite of `app.js`. |

## Delivery order and workload agreement

1. Agree authentication baseline, file/crypto/audit contracts and ownership handover before parallel coding.
2. Matilde retains auth/DB foundation; Chloe prepares API wiring; Alessandra supplies crypto functions; Benedita supplies schema/policy; Fábio supplies file/storage integration; Dani supplies the common audit interface.
3. Integrate one owner-only encrypted file flow, then test denial/tampering. Shared/threshold/deletion/advanced-audit work follows the accepted capacity and architecture dependencies.
4. Every contribution includes callable interface/examples, meaningful tests, actual results and a human reviewer. Use synthetic data. Record direct AI use only by Fábio/Benedita and the independent reviews of others.

Do not force six files per person now: Matilde already has multiple real auth modules and a migration, while Chloe has three prototype files. Estimate remaining effort plus completed work and documentation/review duties; pair or transfer work through the boundaries above. The previous equal-file count was hypothetical and must not trigger duplicate rewrites.
