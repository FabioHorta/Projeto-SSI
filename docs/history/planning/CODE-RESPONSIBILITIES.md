# Proposed coding responsibilities

> Historical reasoning/evidence retained on 2026-11-27. This is not current operational guidance; use the [documentation index](../../README.md).

Status: proposal for team discussion on 2026-11-21. No module implementation or assignment acceptance is implied. This develops the workload concern raised by Fábio; it does not change the professor's fixed AI-user/attacker/reviewer roles.

Superseded for current implementation planning by [the branch-informed task allocation](TEAM-TASK-ALLOCATION.md). Keep this hypothetical file map as discussion history only: it predates Matilde's `backend/app/` implementation and must not cause duplicate configuration/database/auth modules.

## Scope and fairness

This is a proposed file map for the demo across phases, not a demand to complete every file in Sprint 01. Each member has five implementation files and one primary test file. File counts alone do not establish equal effort: authentication, cryptography and KMS work can be much harder than a screen. Before accepting the allocation, estimate effort together, credit completed work (including Fábio's infrastructure and Chloe's existing prototype), and account for Benedita's coordination/documentation and Dani's independent security review. Rebalance tasks or add a named implementation partner where needed.

P1: minimal authenticated owner upload/download flow and its negative tests. P2: approved sharing, deletion, pseudonymous authentication and stronger audit features. Product and parameter decisions remain prerequisites. A P2-only module must not block an explicitly reduced P1 demonstration; any missing guarantee must be declared. The final assignment requirements remain tracked.

Paths are proposed; existing files must be adapted rather than overwritten. Internal helper/package files and later test splitting can be added after review. Do not split code artificially just to preserve a numeric quota.

## Frontend files — run in the browser

| Proposed file | Owner | Responsibility | Phase |
| --- | --- | --- | --- |
| `frontend/app.js` | Chloe | Existing application entry point; login UI, navigation and session-scoped UI state. Replace mocks through agreed API calls. | P1 |
| `frontend/index.html` | Chloe | Existing HTML shell, accessible application container and script entry point. | P1 |
| `frontend/style.css` | Chloe | Existing stylesheet; usable forms, file list and visible error/loading states. | P1 |
| `frontend/api/client.js` | Chloe | Shared API calls, agreed CSRF handling and safe error interpretation. Do not store session secrets in browser storage. | P1 |
| `frontend/views/files.js` | Chloe | File selection/listing/upload/download and local decrypt integration; use stable IDs, not names. | P1 |
| `frontend/views/sharing.js` | Benedita | Direct/collective sharing UI: recipients, threshold and approval screens; call Alessandra's module and agreed endpoints. | P2 |
| `frontend/views/deletion.js` | Benedita | Deletion confirmation/quorum/progress/error UI matching the approved state machine. | P2 |
| `frontend/crypto/files.js` | Alessandra | AES-GCM encryption/decryption, AAD, nonces and protected metadata; byte-level fixtures. | P1 |
| `frontend/crypto/key-vault.js` | Alessandra | RSA/ECDSA key lifecycle, PBKDF2/private-key encryption, IndexedDB and RSA wrapping helpers. | P1; extend P2 |
| `frontend/crypto/signatures.js` | Alessandra | Canonical signed-message encoding, ECDSA signing/verification and explicit transport format. Agree schemas with Benedita. | P1; extend P2 |
| `frontend/crypto/sharing.js` | Alessandra | Reviewed Shamir-library integration and direct/collective key rewrapping; no custom unreviewed cryptographic primitives. | P2 |
| `frontend/views/audit.js` | Dani | Minimal authorised audit view/verification status; distinguish anchored, pending and inconclusive results without exposing secrets. | P2 |

## Backend files — run on the server

| Proposed file | Owner | Responsibility | Phase |
| --- | --- | --- | --- |
| `backend/main.py` | Matilde | FastAPI entry point, route composition and middleware; other owners provide their own routers/modules. | P1 |
| `backend/auth/oidc.py` | Matilde | Approved OIDC provider flow, state/nonce/PKCE and token validation. Provider deployment is agreed with Fábio. | P1 if OIDC selected |
| `backend/auth/pseudonymous.py` | Matilde | Invitation/key registration and one-time signed challenges; no false claim of civil-identity verification. | P2 |
| `backend/auth/sessions.py` | Matilde | Application sessions, secure cookies, CSRF, expiry and logout. | P1 |
| `backend/routes/auth.py` | Matilde | Authentication/registration/session endpoints using the auth modules. | P1; extend P2 |
| `backend/contracts/schemas.py` | Benedita | Reviewed request/response schemas, field limits, versions and canonical-contract examples. No independent cryptographic format invented here. | P1; extend P2 |
| `backend/files/permissions.py` | Benedita | Ownership/direct/threshold policy checks shared by the routers; pair with Matilde and obtain Dani's negative-test review. | P1; extend P2 |
| `backend/routes/sharing.py` | Benedita | Sharing/collaboration/deletion endpoints and workflow state coordination, delegating cryptography, KMS and auditing. Pair with Matilde/Alessandra. | P2 |
| `backend/settings.py` | Fábio | Validated service settings/secrets loading, without logging credentials. | P1 |
| `backend/db.py` | Fábio | Database connection/session lifecycle and connection configuration. Matilde defines data/schema needs; migration work is explicitly shared after that agreement. | P1 |
| `backend/storage.py` | Fábio | Private S3 adapter: object operations, versions and storage error handling under agreed privileges. | P1; extend P2 |
| `backend/kms.py` | Fábio | Approved KMS adapter and KE operations, with Alessandra reviewing lifecycle/deletion semantics. No installation until approved. | P2, or P1 if required by accepted scope |
| `backend/routes/files.py` | Fábio | Upload/list/download endpoints using Matilde's sessions, Benedita's policy checks, storage and Dani's audit interface; coordinate partial failures. | P1 |
| `backend/crypto/verification.py` | Alessandra | Signature/hash/message checks and format interoperability for backend callers. Never decrypt file DEKs or shares on the server. | P1; extend P2 |
| `backend/audit/events.py` | Dani | Event schema/client/service logic, durable writes, sequence/hash chain and idempotency. | P1 basic events; extend P2 |
| `backend/audit/checkpoints.py` | Dani | Dedicated signing, external checkpoint integration and retry/freshness logic once the trusted design is approved. | P2 |
| `backend/audit/monitor.py` | Dani | Monitoring already described in the consolidated design: scheduled checks, orphan-intention/freshness detection and external alerts. Coordinate trust and deployment with Fábio. | P2 |
| `security/audit_verifier.py` | Dani | Independently runnable verifier for trusted checkpoints and exported logs; not controlled by the application's browser UI. | P2 |

The final row is server-side tooling, not browser code, and need not run on the application server. Matilde is not expected to implement Dani's audit service or Fábio's storage/KMS clients.

## Test ownership

Each primary test file may be split into browser/Python suites after the test runner is agreed. Filenames below are planning placeholders, not runnable test tooling already selected. Tests must use synthetic data and real failure assertions; counts of files or tests do not replace security review.

| Proposed test file | Owner | Required coverage |
| --- | --- | --- |
| `tests/test_auth.py` | Matilde | Invalid tokens/challenges, replay, session expiry/logout and CSRF according to selected flows. |
| `tests/test_contracts_and_policies.py` | Benedita | Invalid fields/versions, ownership denial, duplicate participants and sharing/deletion transitions. |
| `tests/test_storage_integration.py` | Fábio | Restricted service access, object/metadata consistency, connection failures and approved KE deletion/restore tests. |
| `frontend/tests/crypto.test.js` | Alessandra | Round trip, wrong key/password, invalid tags/signatures, Shamir thresholds and mixed/duplicate shares. |
| `frontend/tests/ui.test.js` | Chloe | Same-name files with different IDs, logout/user switching, loading/errors and malicious-looking text rendering. |
| `tests/test_audit.py` | Dani | Event durability/idempotency, mutation/truncation, pending checkpoints and fail-closed/reconciliation behaviour. |

## Count and integration review

| Member | Browser files | Server/tooling files | Primary test files | Total planned units |
| --- | --- | --- | --- | --- |
| Benedita | 2 | 3 | 1 | 6 |
| Fábio | 0 | 5 | 1 | 6 |
| Alessandra | 4 | 1 | 1 | 6 |
| Matilde | 0 | 5 | 1 | 6 |
| Chloe | 5 | 0 | 1 | 6 |
| Dani | 1 | 4 | 1 | 6 |

Dani's audit service, independent verifier, monitoring and security-review work need an effort estimate alongside the other members' tasks. If advanced monitoring is deferred, defer its module too; do not create empty code solely to preserve the count.

The team must also assign the database models/migrations to Matilde paired with Fábio once entities are agreed. Their number and ORM are not known yet, so a complete immutable filename list would be premature. Count this effort when balancing their work; do not silently add it to Matilde's five modules. Frontend/backend run/dependency configuration is likewise agreed by the relevant owners during integration.

Pair reviews: Chloe/Alessandra for browser crypto; Matilde/Benedita for contracts and permissions; Matilde/Fábio for database/storage; Matilde/Dani for audit calls. No file should be considered complete before it is exercised through its caller. Only Fábio/Benedita may directly interact with AI for project tasks.
