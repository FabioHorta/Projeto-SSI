# Fabio: upload coordination and recovery

Date: 2026-11-26.

## User prompt and approved scope

> okay podemos implementar isso

Fabio approved the previously explained recovery logic and failure tests against simulated interfaces, while the team supplies persistent models, real cryptography and shared audit. No service deployment or edits to teammates' shared implementations were part of this stage.

## AI output

Added UploadCoordinator and typed mandatory ports for owner-scoped reservation, fingerprint comparison, expiring fenced processing, KMS envelope checkpointing, bounded conditional storage and atomic audited activation. Unknown outcomes stay pending only after a confirmed reservation; unknown initial reservation acknowledgement yields 503. The coordinator never deletes/overwrites an existing object or recreates a key automatically. Production ports have no fake defaults.

Added test-only crypto/repository/storage/wrapping/audit doubles and failure-driven cases. Real JCS/signature/key checks remain mandatory dependencies. The coordinator implements only upload, not the complete FileService or ORM/audit functionality. [Runbook and teammate requirements](../../../../backend/UPLOAD-RECOVERY.md).

## Verification and corrections

- Initial tests failed because the coordinator did not yet exist, then passed after implementation.
- A new failing test demonstrated that an injected verifier could mutate a validated payload before storage. Added post-verification canonical binding/fingerprint checks; the test passed.
- Review identified a minor ambiguity in error precedence. A failing test confirmed changed content on a known operation returned 422. Moved known-key fingerprint comparison before digest/signature checks: changed structurally valid data now returns 409, while new invalid uploads return 422.
- All 97 backend tests and 12 subtests passed, including 23 recovery cases. Existing Starlette/httpx deprecation warning remains; no upgrade was performed.
- A focused read-only AI review found no important security/correctness defect. It did not independently execute tests or validate persistent adapters.

## Limits and human analysis

The test repository simulates locks, fencing and transactions; it does not prove real database concurrency/durability. Matilde/Fabio must implement persistent reservations/leases/tombstones/retention, and Matilde/Dani must make the shared audit/activation atomic. Event identity must be owner/logical-upload scoped. Alessandra supplies real canonicalisation/verification; Fabio supplies a separately authorized reservation-aware wrapping gateway; Chloe reuses original ciphertext on retries; Benedita reviews contract alignment.

This is client-assisted reconciliation, not autonomous restart recovery: original encrypted parts must be resubmitted. A lost KMS response may need an authorized repeat wrap of the original RSA wrapper under the same existing key; no key resurrection is permitted. Unresolved operations remain retained when the client cannot resume.

Course alignment is the application of explicit resource authorization, fail-closed handling and protected state transitions. The fingerprint encoding, leases and interface design are project engineering decisions, not claims that these exact algorithms/interfaces appear in the slides.

Fabio authorized implementation after explanation; independent human code review and real integration are still pending. No commit, push, migrations, service start, secret generation or deployment occurred.
