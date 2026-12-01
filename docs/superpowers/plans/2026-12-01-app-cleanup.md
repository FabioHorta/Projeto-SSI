# Application cleanup and direct sharing

User scope: finish direct sharing and clean the whole application, including redundant comments and tests. Preserve active demo data, security contracts, migration history, teaching examples and provenance. No additional reset is authorized or needed.

## Decisions and observed problems

- Share file preparation between direct and threshold modes; retain their distinct policy/envelope formats. Add a direct-sharing panel and independent recipient opening.
  - The backend already supports direct upload and reads; the UI exposes only threshold sharing.
  - The collective policy digest validator cannot validate a direct policy.
- Centralize bounded upload polling and session invalidation.
  - Shared uploads report success after exhausting 202 responses.
  - Owner and shared upload polling duplicate timeout behavior.
  - Logout/session expiry leave request private keys and unlocked vault references alive.
  - File downloads duplicate the existing download helper.
  - A staged-vault message advises discarding even when registered IDs forbid it.
- Separate common crypto validation from the teaching implementation.
  - Production Shamir imports teaching GF-table code just for argument validation.
  - Serialization/locking wrappers exist only to be tested; the nonzero-share test does not establish confidentiality.
  - Active READMEs describe implemented flows as absent.
- Make backend ownership and limits explicit.
  - Shared upload imports owner-router private HTTP helpers and inherits its multipart limits.
  - The file-session write dependency repeats CSRF checks.
  - Workers import web runtime assembly to load workload profiles.
  - Unused digest/encoding wrappers and serialized return values obscure the real path.
  - Auth body limits enumerate routes and omit newer anonymous routes.
  - A migration test pins the current head rather than the required migration ancestry.
- Make infrastructure evidence and shared scenario setup reliable.
  - Deletion evidence treats any object-store failure as absence and emits unconditional success.
  - Evidence imports a CLI and mutates argv to load a workload session.
  - A test-only handwritten URL-policy model duplicates the actual generated Nginx policy.
  - Browser scenarios duplicate login/wait/setup logic.
  - Teardown ignores container deletion failure before removing credentials.

## Implementation and verification

- [x] Finish direct cryptographic round-trip and UI integration, with tampering/outsider regressions.
- [x] Remove UI polling/session/download duplication and test real failure boundaries.
- [x] Complete frontend crypto/docs cleanup.
- [x] Complete backend cleanup and behavioral regressions.
- [x] Complete infrastructure/integration cleanup and offline evidence regressions.
- [x] Run frontend tests, lint, crypto contract gate, backend tests against disposable PostgreSQL, and focused infrastructure tests.
- [x] Perform independent final review and update this log with results and retained special cases.

Legitimate special cases retained: protocol-specific direct vs threshold policy fields, bounded asynchronous activation polling, safe staged-key recovery restrictions, separate deployment trust boundaries, and missing-object status handling distinct from transport/authorization failures.

## Results

- Backend: 422 tests and 25 subtests passed against the disposable test database, including actual browser-crypto output validated by Python schemas and production signature verification. Two upstream dependency deprecation warnings remain.
- Frontend: 93 tests passed; ESLint, Ruff, source syntax checks, crypto contract gate and its six regression fixtures passed.
- Infrastructure: 78 tests passed. Deletion evidence/teardown: four tests passed. Security helpers: 25 tests ran, with five unavailable local-environment checks skipped.
- Independent reviewers confirmed file-upload/CSRF/KMS/static-routing boundaries and direct/UI/session/poll behavior. A direct-download requested-file binding issue was found and corrected, with regression coverage.
- Demo backend, workers and ingress updated without resetting data. Public page, direct-sharing assets and unauthenticated-session denial verified through ngrok. A complete live multi-browser direct-sharing scenario was not run; cryptographic round-trips, UI behavior and JavaScript/Python interoperability were tested separately.
- Retained documented teaching examples, anonymous-model import compatibility, the contract-frozen locking API and independently stricter container credential validation. Removed comments and tests only where evidence showed redundancy or misleading guarantees.
