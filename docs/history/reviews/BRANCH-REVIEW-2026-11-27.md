# Branch review and next sprint proposal

> Historical reasoning/evidence retained on 2026-11-27. This is not current operational guidance; use the [documentation index](../../README.md).

Date: 2026-11-27. Remote heads queried and fetched without merge/checkout. This records published source, not unpublished teammate work. No application implementation was changed during this review.

## Reviewed branches

| Branch | Commit | Published increment | Boundary |
| --- | --- | --- | --- |
| main | 015264b | Fabio's storage/KMS/infra, controllers/recovery interfaces, TLS diagnostics/preparation, container preparation, tests/runbooks/AI records; imported Benedita contract modules | Matilde's main/config/db/models/auth source is not integrated here; no complete running backend |
| backend | e3a9076 | Matilde's FastAPI foundation, SQLAlchemy/Alembic, password/JWT prototype, server-side sessions/CSRF, stale-session purge, tests and integration/retirement guides | No final OIDC flow, trusted versioned key registry or owner-only persistent upload implementation |
| crypto | 40b8655 | Alessandra's params/errors/encoding helpers and module skeleton, on a branch also containing older shared backend/contract work | Encoding module has a syntax error; core crypto/verification/tests are empty files |
| frontend | 993afa5 | Chloe's vanilla-JS/HTML/CSS navigation, simulated login and in-memory file actions | No real authentication, API calls or browser crypto integration |
| Contract | 67562b6 | Benedita's owner-only schemas, permissions, normative contract/vector and 21 tests | Sharing/deletion workflows and review of actual persistent integration remain pending |

backend/frontend/Contract heads are unchanged from the previous review. main and crypto have new published increments. No separate remote Dani/audit branch was found. This does not prove Dani has no local work; request his actual commit/PR and handover at the sprint.

## What each person has and still needs

| Owner | Published/available | Next required contribution |
| --- | --- | --- |
| Fabio | Restricted PostgreSQL/S3 provisioning, storage/KMS adapters, separate workload identities/recovery, MinIO TLS, mandatory file router, simulated upload recovery, prepared container and operator tools | Implement persistent repository with Matilde's migrations, reservation-aware wrapping gateway, actual FileService/read/status wiring, image/runtime integration and joint end-to-end checks |
| Matilde | Existing app, database/migrations, password/JWT prototype, cookie-session/CSRF dependencies and maintenance tests | OIDC login/callback, retire/isolate prototype auth, trusted versioned public-key registration, encrypted file/operation models and migrations, shared Settings and router/factory integration |
| Alessandra | Constants, typed errors and encoding/canonicalisation helpers; file skeleton | Correct helper blockers, add real tests, implement AES-GCM files, RSA/ECDSA key vault/wrapping/signatures and Python trusted-key/signature/hash verification |
| Chloe | UI prototype using DOM text for displayed filenames | Real session/CSRF API client, authentication redirects, crypto/key-unlock integration, owner upload/list/download, pending/retry/error states and removal/disablement of misleading mocks |
| Benedita | Normative owner-only contract, synthetic vector, schemas/policy, architecture documents | Review actual crypto/ORM/API alignment, agree auth/file error boundary with Matilde, coordinate integration and update deliverables/diagrams to distinguish implemented from planned |
| Dani | Existing provisional auth audit writer is in Matilde's backend branch; no separately identifiable published Dani increment found | Confirm ownership handover, provide one durable event interface/verifier, coordinate atomic audit/activation, add independent denial/tampering/retry tests and report unexecuted cases |

Fabio's new increment is now in origin/main; it is no longer merely uncommitted local work. Certificate candidates remain inactive, SecretID rotation remains preparation only, and the backend image has not been built/started. No live-state inspection was performed today.

## Alessandra: concrete defects to report

All references below are to crypto commit 40b8655; no branch fix was applied.

| Priority | Source | Finding | Required correction |
| --- | --- | --- | --- |
| P0 | frontend/crypto/src/encoding.js:74 | Malformed regex produces SyntaxError: Invalid regular expression flags; the entire module cannot be imported | Correct regex delimiter/anchoring and digit class from 0-0 to 0-9 |
| P0 | frontend/crypto/src/encoding.js:50 | toBase64Url declares binary but appends to undeclared bin | Use the declared accumulator; add canonical binary round-trip tests |
| P0 | frontend/crypto/src/params.js:15 | NONCE_LENGTH_BYTES is 92 | Approved contract requires 12 bytes (96 bits); correct before file crypto integration |
| P0 | frontend/crypto/src/encoding.js:116 | reduce has no initial accumulator; 0 is passed to Uint8Array instead | Place 0 inside reduce; test zero, one and multiple arrays |
| P1 | encoding.js:161 / :174 | canonicalize accepts lone Unicode surrogates and mishandles sparse arrays | Add invalid-Unicode/sparse-array tests; do not claim full JCS conformance from ASCII examples |

The original encoding.js failed node --check. params.js/errors.js passed syntax checks, and the nonce value was confirmed. Further runtime probes used an ignored copy with ONLY the malformed regex repaired: Base64url raised ReferenceError, concatBytes raised RangeError for two arrays, lone surrogates were accepted and a one-hole array became []. An ASCII canonical object and invalid-UTF8 rejection worked in that diagnostic copy. These secondary results are not claims that the unmodified module ran successfully or that browser cryptography was tested.

Empty files at this commit: frontend/crypto/src/files.js, key-vault.js, signatures.js, sharing.js; frontend/crypto/tests/crypto.test.js; backend/app/crypto/verification.py. A filename/skeleton does not count as implemented cryptography or tests. encoding.js mentions a backend RFC8785 library, but verification.py is empty; that statement must not be treated as implementation evidence.

## Cross-branch blockers

1. No integrated source tree: main lacks the backend entry/config/model implementation, while backend lacks Fabio's latest infrastructure/file modules. Create a reviewed integration branch from main, rather than blindly merging every branch or overwriting teammates' modules.
2. Models do not match the accepted upload: File still requires plaintext original_filename/mime_type, defaults to ACTIVE, and has no pending/failed operation reservation/fingerprint/lease model. Do not insert plaintext metadata or activate early merely to satisfy these columns.
3. Institutional authentication is not implemented: existing /auth/me is JWT-based; session endpoints are a foundation, not OIDC. Authentik infrastructure/callback validation does not implement the provider/browser flow.
4. No trusted versioned key-registration/verification path. Submitted keys cannot prove owner identity; register and resolve the authenticated owner's key versions.
5. No persistent upload orchestration binding. The coordinator's fake repository/wrapping/audit are tests only; actual transactions/fences/tombstones and authorized gateway must exist before binding it to production routes.
6. Audit needs one owner/interface. Existing record_audit_event supports commit=False, a useful starting point for transaction integration, but is explicitly provisional. Coordinate with Dani; do not create a second chain or commit success outside activation.
7. Frontend and browser crypto still do not call the real flow. The mock anonymous UUID/SSO input is not authentication; delete-by-name is not an approved deletion workflow.
8. Deliverables are fragmented. Architecture/contract/AI material exists, but deliverable folders 1–4 contain only README entry points; at least 1/2 still say not started. Consolidate and update status instead of treating code/runbooks as the submitted five deliverables.

## Proposed next sprint objective

One real owner-only flow: institutional login -> browser encryption -> verified upload -> protected persistent storage and durable audit -> authorized download -> identical plaintext bytes after browser decryption. Another user must be denied. This is a proposed commitment, not accepted capacity or a completion claim.

Shamir/direct sharing/full cryptographic deletion and external Supabase checkpoints remain phase-2 tasks according to the accepted sequencing. Their assignment requirements still need design/threat/test coverage; do not silently drop them or claim implementation. Avoid spending this sprint on optional renewal/rotation activation while the core flow is blocked.

## Meeting agenda proposal: 75 minutes

| Time | Topic | Concrete output |
| --- | --- | --- |
| 10 min | Show each increment and actual test evidence | Commit/PR, reviewer, blockers; Dani confirms location/status of his work |
| 15 min | Freeze interfaces that block parallel work | Session/CSRF and error responses, key registration, crypto inputs/outputs, audit transaction interface |
| 15 min | Data/state transaction design | Agreed encrypted fields, unique owner-operation/file-revision constraints, lease/fence/tombstone and atomic audit/activation responsibilities |
| 15 min | Crypto and login blockers | Alessandra helper fixes/test vector; Matilde OIDC/provider/reachability plan; Chloe exact API calls |
| 15 min | Integration and acceptance | Named integration branch/review owners, first shared fixture and real owner-only demo/negative cases |
| 5 min | Capacity, dates and document owners | Mid-sprint checkpoint and next review agreed by the team; no invented dates |

## Proposed tasks by the next review

| Task | Owner(s) | Acceptance evidence |
| --- | --- | --- |
| Fix encoding/nonce and introduce executable crypto tests | Alessandra; review Chloe/Benedita | Syntax import succeeds, Base64url/byte helpers and shared canonical vector pass, invalid bytes/Unicode fail |
| Deliver actual content/key/signature/verification interfaces | Alessandra with Matilde for registered keys | Cross-language vector agrees; manipulated content/signature rejected; browser key material stays local |
| Institutional auth/session integration | Matilde; Fabio configures reviewed IdP settings, Chloe integrates UI | Real login/callback/logout, state/nonce/PKCE and CSRF/session negatives; no unreviewed alternative login |
| Persistent schema and repository handover | Matilde owns migrations; Fabio implements repository against agreed fields | Migration on disposable test DB, reservations/retries/concurrency/tombstones and restricted DB identity tests |
| One durable audit transaction | Dani with Matilde/Fabio | Unique owner/logical-upload event, atomic activation, audit failure leaves pending and no false success |
| Runtime file-service/wrapping/container wiring | Fabio with explicit teammate interfaces | No provisioner/root material in normal backend; trusted HTTPS; real upload/status/read paths; no fake defaults |
| Replace UI mocks with real owner flow | Chloe with specialists' modules | Correct session/CSRF/multipart, stable retry identifiers and ciphertext, 202 displayed as pending, safe filename rendering |
| Requirements/documents and review traceability | Benedita coordinates; all owners supply evidence | Deliverables 1–5 map requirement -> mechanism -> real result/limitation; AI records and human reviews distinguished |

## Required integration evidence

- Successful owner upload/download/decryption with exact-byte equality.
- Missing/expired session and wrong CSRF/Origin denied; another owner cannot read file or operation.
- Pending/failed files inaccessible; tampered ciphertext/signature/hash fails safely.
- Identical retry produces one file/success event; conflicting retry returns 409; lost responses stay recoverable.
- Audit/KMS/storage outages do not yield false activation or 201; responses/logs contain no secrets.
- Real restricted DB/S3/KMS identities, with no administrator fallback; TLS verifies the intended services.
- One teammate reproduces the agreed setup and documented commands. Backend resource/cookie/proxy behavior is checked, not inferred from configuration alone.

## Verification performed in this review

- Refreshed remote heads and read all five branch trees/relevant source. No merge, checkout, migration, public message or branch modification.
- Current main: 103 backend tests and 20 subtests passed; 66 infrastructure tests passed. Existing Starlette/httpx deprecation warning remains.
- Crypto syntax and limited ignored-copy Node diagnostics as described above; no browser/WebCrypto encryption test was possible from empty modules.
- Did not run Matilde's real DB-dependent branch tests, deploy anything, inspect credentials or infer live service state. Those remain independent validation work.

This file is a proposal and evidence snapshot. New parameters, deployments and task-capacity commitments still require the team's/Fabio's requested review.
