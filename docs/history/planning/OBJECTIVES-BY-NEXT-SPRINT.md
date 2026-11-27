# Team objectives by the next sprint review

> Historical reasoning/evidence retained on 2026-11-27. This is not current operational guidance; use the [documentation index](../../README.md).

Agreed design baseline recorded on 2026-11-21. Due: next sprint review; exact date and integration checkpoint are still to be set by the team. This is the team's implementation target, not a claim that the listed work is already complete. Raise capacity/dependency blockers early rather than silently dropping tests or security requirements.

References: [accepted technical details](../../architecture/DECISIONS.md), [ownership and handover boundaries](TEAM-TASK-ALLOCATION.md), [meeting decisions](../meetings/SPRINT-01-MEETING-NOTES.md).

## Shared result expected

Demonstrate one institutional user logging in through Authentik/OIDC, uploading a small file encrypted in the browser, then downloading and decrypting the same bytes. Another user must be denied access, ciphertext tampering must fail safely, retries must not duplicate resources, and basic audit records must be durable and free of secrets.

Use synthetic data. Follow approved 10 MiB plaintext / 12 MiB request limits and the individual field bounds. Never describe incomplete KMS, checkpoint, authentication or deletion functionality as implemented. An isolated local test may identify missing dependencies, but it does not meet the integrated secure-flow objective.

## Benedita

Objective: provide the shared contract and access policies so frontend/backend/crypto work can integrate consistently.

| ID | Deliverable by review | Acceptance evidence |
| --- | --- | --- |
| BEN-N1 | Publish the normative owner-only request/response and crypto schema, including JCS bytes, AAD, hashes, key IDs, multipart fields, size bounds and safe errors | Reviewed synthetic request/response and shared signed test vector; no conflicting formats left in the diagrams or appendices |
| BEN-N2 | Deliver `backend/app/files/schemas.py` and `backend/app/files/permissions.py`, with paths confirmed with Matilde | Valid/invalid field tests and owner/other-user denial tests; Fábio can call these modules without reimplementing them |
| BEN-N3 | Consolidate architecture, state transitions and accepted versus unimplemented guarantees | Updated diagram/decision register maps the real modules and selected services; Supabase and deletion limitations remain explicit |
| BEN-N4 | Coordinate the midpoint integration and collect increments for deliverables 1–5 | Named reviews, blockers and actual results; agreed review date and integration checkpoint recorded |

Sharing/deletion views and workflow endpoints remain phase 2. Prepare their contracts and resolve the identified design issues, but do not displace the first owner-only integration with unfinished advanced features.

Review partners: Matilde for schemas/policies, Alessandra for cryptographic bytes, Dani for negative cases.

## Fábio

Objective: make the application able to use restricted infrastructure through tested storage/file interfaces.

| ID | Deliverable by review | Acceptance evidence |
| --- | --- | --- |
| FAB-N1 | Present exact Authentik/OpenBao deployment configuration, versions, ports/networks, secret handling and ACLs for the agreed parameter review; deploy only after that review | Configuration explained/approved, then service startup/health and access evidence; do not claim an unapproved/uninstalled service is operational |
| FAB-N2 | Provision restricted application database/S3 identities and private ciphertext bucket; preserve Matilde's existing `app/config.py`/`db.py` | Allowed operations succeed and out-of-scope operations fail; credentials stay outside Git/browser; host/container settings agreed with Matilde |
| FAB-N3 | Deliver `backend/app/storage.py` and `backend/app/files/router.py` for upload/list/metadata/content and operation status | Uses shared auth/policy/audit/crypto interfaces; owner round trip works, pending resources inaccessible, duplicate/conflicting retries tested |
| FAB-N4 | Coordinate reviewed KMS wrapping integration and independent local setup verification | RSA-wrapped material receives the KE layer before production-like persistence; another member reproduces setup; unimplemented/deferred KMS is recorded as a blocker, not bypassed silently |

New infrastructure parameters still need the explanation/approval already requested by Fábio. KMS backup/destruction testing and Supabase provisioning are coordinated with their owners; no paid resource without confirmed budget. Record Fábio's implementation prompts/results and human review for deliverable 5.

Review partners: Matilde for API/DB, Alessandra for KE semantics, Dani for access/security evidence.

## Alessandra

Objective: supply callable browser cryptography and verification fixtures, rather than a separate demonstration Chloe cannot integrate.

| ID | Deliverable by review | Acceptance evidence |
| --- | --- | --- |
| ALE-N1 | Deliver `frontend/crypto/files.js` for content/metadata AES-GCM and agreed AAD/nonce rules | Exact-byte round trip, wrong key/AAD/tag failures and maximum-size processing results in a supported browser |
| ALE-N2 | Deliver `frontend/crypto/key-vault.js` for RSA/ECDSA generation, encrypted local storage, unlock and RSA key wrapping | Incorrect password fails; private keys remain encrypted at rest; public-key association inputs agreed with Matilde |
| ALE-N3 | Deliver `frontend/crypto/signatures.js` and backend verification helpers if required | Same canonical fixture verifies across browser/Python; altered signatures/manifest/digests rejected; functions and encodings documented |
| ALE-N4 | Define KMS envelope semantics and prepare pseudonymous/threshold interfaces for the next phase | Fábio/Chloe can consume the agreed functions; threshold library choice and outstanding invalid-share/backups issues recorded without claiming complete sharing |

Tests: `frontend/tests/crypto.test.js` or the test layout accepted with Chloe. Shamir/direct-sharing/full deletion remain phase 2 unless capacity is explicitly added.

Review partners: Chloe for usability/integration, Matilde for key registration, Dani for adversarial cases.

## Matilde

Objective: complete institutional authentication, preserve the current backend foundation and expose shared authenticated-user/session dependencies.

| ID | Deliverable by review | Acceptance evidence |
| --- | --- | --- |
| MAT-N1 | Implement Authentik OIDC login/callback, server-managed sessions, `/auth/me` and logout within the existing `app/auth/` structure | State/nonce/PKCE/token checks, expiry, logout, CSRF and safe errors tested; routes registered in `app/main.py` |
| MAT-N2 | Retire or explicitly isolate password/JWT prototype login from the integrated demonstration, preserving useful validation/throttling | No undocumented alternative login; Chloe receives the final cookie/session API contract |
| MAT-N3 | Align `app/models.py` and Alembic with agreed encrypted metadata, registered keys, manifest/revisions, pending operations and file policies | Migrations tested on disposable data; no plaintext name/MIME requirement; threshold mode has no complete-key bypass; domain owners review their fields |
| MAT-N4 | Integrate routers supplied by others and extend authentication/authorisation tests | Backend starts from documented commands; no duplicate storage/audit/crypto implementation; invalid/expired sessions and second-user access fail |

Pseudonymous invitation/ECDSA work follows institutional login; prepare its schema and one-time challenge contract in parallel with Alessandra. Matilde owns the shared migration history; other members submit field requirements rather than competing changes.

Review partners: Fábio for deployment/DB, Benedita for contracts, Dani for authentication tests.

## Chloe

Objective: turn the existing prototype into the UI of the integrated owner-only flow.

| ID | Deliverable by review | Acceptance evidence |
| --- | --- | --- |
| CHL-N1 | Preserve/refactor existing HTML/CSS/`app.js`; replace fake SSO/UUID access with the agreed login/session flow | Login UI follows real authenticated `/auth/me`; old-user state cleared on logout; temporary mocks labelled/disabled |
| CHL-N2 | Deliver one API client with approved session/CSRF/error/retry handling | Correct multipart/formats and safe errors; retries reuse the encrypted bytes and operation key; 202 is shown as pending, never success |
| CHL-N3 | Integrate Alessandra's functions and Fábio's list/upload/download API in `frontend/views/files.js` or agreed equivalent | Owner uploads/restores identical bytes; names/MIME decrypted locally; invalid crypto results are not offered as usable downloads |
| CHL-N4 | Finish essential loading/error/accessibility states and UI tests; update README | No cross-user stale list; stable IDs handle duplicate names; malicious-looking text remains text; no real plaintext/key/credential logging |

Keep the delete-by-name mock disabled/clearly marked until Benedita's authorised deletion UI/API is available. Mount specialist views from their owners rather than implementing them again. Do not implement Shamir, KMS or server authentication inside the UI.

Review partners: Alessandra for crypto calls, Matilde for sessions, Dani for safe rendering and negative cases.

## Dani

Objective: provide one durable audit interface and independent security evidence for the integrated flow.

| ID | Deliverable by review | Acceptance evidence |
| --- | --- | --- |
| DAN-N1 | Agree handover of Matilde's provisional `app/auth/audit.py`; deliver one event API/canonical format, maintaining caller compatibility | Auth/file callers share one chain; no incompatible duplicate appenders; event IDs/sequences/idempotency and failure semantics tested |
| DAN-N2 | Implement basic durable event capture and supply agreed schema changes to Matilde | Successful/denied operations produce appropriate records without secrets; unavailable/uncertain audit is handled according to the accepted policy |
| DAN-N3 | Confirm independent Supabase administration, present exact uploader/read policies and cost/account prerequisites for review | Then, after approved provisioning, synthetic checkpoint upload/read succeeds while uploader update/delete/upsert fails; admin trust limitation documented |
| DAN-N4 | Deliver the initial independent verifier and execute the shared security matrix as components become available | Owner denial, ciphertext tampering, replay/CSRF, unsafe text and restricted service permissions have recorded actual results; unexecuted cases labelled honestly |

External checkpoint/monitoring completion is phase 2 if it cannot fit without blocking the core. Prepare the contract and independent verification fixtures now. Keep audit checkpoint signatures separate from user signing keys. Do not claim full immutability from a local hash chain or Supabase RLS alone.

Review partners: Matilde for event transactions/schema, Fábio for external access, Alessandra for signatures.

## Integration checkpoints and shared evidence

| Checkpoint | Required result | Date |
| --- | --- | --- |
| Contract handoff | Shared request/response example, signing vector, module calls and agreed endpoint/error names | Team to set before dependent integration |
| Mid-sprint | Real institutional session plus one synthetic file crossing browser -> API -> storage/audit and back | Team to set before final review |
| Next sprint review | Core demonstration, negative cases, actual test evidence, human reviews and updated documents | Date not yet supplied |

Every owner brings a short summary: implemented items, commit/PR, how to run, test results, reviewer and blockers. Use the accepted PR declaration. Only Fábio and Benedita directly interact with AI for project tasks; other members may use and critically review their outputs without directly using AI. Documentation remains the assignment priority.

No automatic commitment is made for payment, an unavailable account, a specific release or a calendar date. Escalate those dependencies to Benedita/Fábio and record them in the meeting notes. This file does not authorise unreviewed deployment settings or modify anyone's existing branch.
