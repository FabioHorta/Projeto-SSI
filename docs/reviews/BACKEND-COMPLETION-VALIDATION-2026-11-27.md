# Backend completion: validation and limits

Date: 2026-11-27. Source baseline: local main `7f054086644c82dcd8387250c9106eef73484455`. Implementation prepared in isolated branch `integration/backend-completion-2026-11-27`, at Fabio's explicit request. No automatic commit, push or live deployment.

## Scope and observed results

| Check | Observed result | Boundary |
| --- | --- | --- |
| Full backend suite | **355 passed; 24 subtests passed** with synthetic process settings, explicit disposable PostgreSQL and prototype auth enabled only for legacy tests. | Includes existing auth/session DB tests and new OIDC/key/persistence/crypto/service/config tests; not a real browser/provider workflow. |
| Fresh Alembic upgrade | Full chain upgraded a new PostgreSQL 17 database to `c42a18d93f10`. Offline migration compilation/head tests also passed. | No migration or grant execution on the project database. Existing migrations unchanged; no legacy data conversion. |
| PostgreSQL concurrency | Eight competing reservations reconcile to one record; eight competing acquisitions yield one lease. Shared audit insertion rolls back with failed activation, then one activation/audit succeeds on retry. Owner/quota tests pass. | Thread concurrency over separate database sessions, not crash/power-loss or multi-host stress testing. |
| Runtime DB grants | Actual `has_table_privilege` checks match generated secure-table grants, including forbidden UPDATE/DELETE on registered keys and DELETE on permanent encrypted ledgers. | Dedicated temporary role created/granted inside a transaction that is rolled back. No project roles changed. |
| Cryptographic service round trip | Generated AES-GCM/RSA-3072/P-256 keys and trusted registry entries: signed encrypted upload, identical retry, verified download, client-side RSA/AES decryption in Python yield original bytes/metadata. Tampering and KMS/storage/audit/key failures deny access or preserve pending state. | In-memory storage/KMS doubles; not actual MinIO/OpenBao/browser interoperability. Real cryptographic operations are used, but a double does not prove a service's deployment behaviour. |
| Linux backend image | Final build exited successfully from the pinned base image; dependency consistency and source guard passed; image user is `10001:10001`. | No integrated application container or IdP/public callback started. |
| Infrastructure tests | **67 passed** using synthetic fixtures. | No live project infrastructure mutation. |
| Security/gate tests | **25 ran: 24 passed, one Windows symlink-privilege skip**. Cached actual Gitleaks binary was supplied for scanner exception cases. | Declaration checks do not establish human authorship; fixtures do not establish complete exploit resistance. |
| Source quality | Ruff, configured high-severity/high-confidence Bandit and source/test prerequisites passed. | Static checks are limited to configured rules; no proof of complete safety or dead-code absence. |
| JavaScript checks | ESLint, three frontend mock regressions and six quality-gate fixtures passed. Crypto contract reports NOT APPLICABLE because product crypto source is absent. | Existing mock UI only; not a browser crypto/application integration test. |
| Current-source secret scan | Gitleaks scanned a temporary Git-selected source/docs copy with new files included and reported no leaks. Existing path-and-value-scoped exceptions were unchanged. | Ignored local files are outside the scan. An ordinary prose false positive in the new AI record was rephrased without adding a scanner exception. |
| Dependencies | `pip check` passed; `pip-audit --strict` reported no known vulnerabilities at execution time. OIDC/JCS dependencies and production HTTP dependencies are pinned. | Advisory results change; this is not a complete transitive lock or guarantee of no vulnerabilities. |

Test counts overlap by suite/date and must not be summed with prior reports. Two dependency deprecation warnings remain: Starlette/httpx test-client integration and Authlib/httpx integration. They did not fail tests; no unreviewed transport-library upgrade was made solely to silence them.

## Defects found and corrected during this increment

- Added bounds on key bodies/JWKs/proofs, per-owner challenge/key counts and anonymous OIDC state retention before expensive provider work. The OIDC limits are operational prototype choices, not course-prescribed values.
- Invalid provider metadata types now fail safely. Provider response encoding/size checks occur before automatic decompression or appending an excessive chunk. A failed database rollback still gives safe unavailability.
- Persisted key-registration associations are revalidated against owner/session/expiry/nonce/key context. Public JWK fingerprints and active-owner status are checked; uploaded keys cannot replace trusted identity.
- Activation/failure revalidate the lease **after** the shared audit append too. A lease expiring while audit waits now rolls back instead of committing stale work. Both regressions failed before correction.
- Final `/auth/me` now uses the cookie session when password prototype mode is disabled. The former missing route regression failed before correction.
- Persisted `object_key` now uses the shared storage path function rather than a bare UUID. Source reads already derived paths independently; the correction removes inconsistent stored references.

Two focused read-only AI reviews found no remaining evidenced blocker in the reviewed auth/key and persistence/runtime/migration scopes. The parent applied the remaining response/rollback and object-path corrections and ran their regression tests. These are **AI reviews**, not independent human acceptance.

## Explicit remaining gates

1. Matilde and Fabio: actual Authentik client/issuer/redirect configuration, reviewed public origin/proxy/networking and live browser session/CSRF round trip. Guarded Docker endpoints remain localhost/internal; successful build is not public readiness.
2. Fabio: reservation-aware handoff to the separate KE provisioner and actual restricted TLS MinIO/OpenBao integration. Missing KE cannot be auto-created by runtime and keeps upload pending.
3. Chloe and Alessandra: browser crypto/key vault, exact byte interoperability and UI/API integration; the excluded crypto branch is not silently fixed or counted as delivered.
4. Daniel: final audit format/verifier/checkpoints, independent negative/end-to-end evidence and fault testing. Read authorisation audit does not attest successful client delivery/decryption.
5. Benedita and component owners: human review and corrections to this increment and the five deliverable drafts. Direct/threshold sharing, pseudonymous enrolment/login and cryptographic deletion remain separate requirements.

The 48 reviewed source/test/doc files were copied byte-for-byte to local main; the full 355-test/24-subtest backend suite then passed again against the disposable database using those exact main files. No Git index, commit or push was changed.

After final validation, the labelled disposable PostgreSQL container and its anonymous test-data volume, unique validation image tag, generated test credential state and temporary source-scan copy were removed. Container name/image/label and absence of project mounts were verified before removal. Existing project services, data, credentials and recovery custody remain untouched. No generated credentials are recorded here.
