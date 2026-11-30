# Deliverable 4 — Security Testing and Validation Plan

**Project:** Perdeu-se na Cloud  
**Coordinator:** Daniel; supporting owners: Alessandra and Matilde; infrastructure evidence: Fábio  
**Version:** Working draft, 2026-11-27. Human review and integrated execution pending.

**AI usage declaration:** Fábio used Codex to consolidate planned validation and recorded test evidence. Fábio also used Claude Code (Anthropic, Claude Opus 5.5) for later edits, analysis and code changes referenced by this document ([record](../05-ai-usage/fabio-interactions/2026-11-27-claude-code-session.md)). Test procedures and expected outcomes below are plans; they are not invented execution results. See [Deliverable 5](../05-ai-usage/REPORT.md).

## 1. Objective and interpretation of results

Validate the [requirements](../02-requirements-threat-model/REPORT.md) and challenge the security assumptions of the full design. The assignment requests the definition of necessary tests. The team also executes available component/demo tests and records their actual results, without making a full implementation a prerequisite for writing the plan.

Use these result states: **PASS**, **FAIL**, **BLOCKED**, **NOT EXECUTED**. A component test passing does not mark its broader end-to-end scenario as PASS. An unavailable dependency is BLOCKED when execution was attempted and prevented; a future unattempted scenario is NOT EXECUTED. Skips must be visible. Planned cryptographic tests must use independently understood vectors, not only two implementations with the same mistake.

## 2. Environment, safety and evidence

Use synthetic accounts, files, public test vectors and disposable resources. Never run destructive deletion/restore tests against the shared demonstration or real user files. Database tests must use an explicitly selected isolated database ending in `_test`; migrations/table resets need its dedicated test credentials. Keep real credentials, plaintext documents and private keys out of reports, screenshots and CI output.

Each test execution records: scenario ID, requirement IDs, date, author, reviewer, branch/commit, dependency/runtime versions, environment, fixtures, exact commands/steps, expected and observed outcomes, status, sanitised evidence path and limitations. A source-file reference alone is not a log of execution. Historical results retain their original date and tested scope.

Before testing, confirm endpoint origins and registered callbacks, accounts A/B and pseudonymous P, trusted key versions, clean test state and the audit verifier's independent trust state. Fault injection must target test doubles or a specifically approved isolated deployment.

## 3. Scenario catalogue

The T01–T18 identifiers follow the consolidated decisions. T19–T24 organise additional recovery, parser, key-registration, CI and transport checks already required by the accepted design. These are validation proposals, not new functionality commitments.

| Test / requirement | Preconditions and procedure | Expected outcome / evidence | Owners |
| --- | --- | --- | --- |
| T01 — FR-03/04, SR-01/02 | A has registered keys and a valid session. Encrypt synthetic bytes and metadata in the browser, upload and download; alter one ciphertext/tag/AAD byte in separate cases. Inspect API/storage fixtures. | Original bytes round-trip exactly; invalid authentication fails before usable download; original filename/MIME/DEK are absent from server payloads. Save hashes, sanitised capture and failure outputs. | Alessandra + Chloe |
| T02 — SR-02/16 | Generate independent encryptions; check distinct content/metadata nonces under one DEK. Substitute file ID, purpose/revision and an old valid revision. | Context mismatch fails; no nonce reuse in tested operations. Old valid data is rejected only when a trusted latest reference exists; document that dependency. | Alessandra + Daniel |
| T03 — SR-04 | Create a key vault with synthetic keys; restart browser; unlock with correct/incorrect password; inspect IndexedDB; alter salt/parameters/ciphertext. | Correct recovery, wrong-password/tamper failure, no persisted plaintext private keys. Measure initial PBKDF2 cost on stated devices; do not claim secure memory wiping. | Alessandra + Chloe |
| T04 — FR-04/09, SR-03 | A uploads; B and unauthenticated clients try A's list/metadata/content/status IDs. Repeat for pending, failed and deleted states. | Denied without revealing protected objects/wrappers; only A can inspect A's upload status; normal file routes expose only active authorised data. | Matilde + Daniel |
| T05 — FR-05, SR-03/04 | Direct-sharing implementation and trusted A/B/C keys available. A shares with B; C tries access; swap recipient key/wrapper/policy. | B recovers exact bytes; C and substituted key/policy fail. Record API and client verification evidence. | Alessandra + Matilde |
| T06 — FR-06, SR-15 | A reviewed 3-of-5 distribution exists. Reconstruct with three distinct valid shares, two shares, duplicates and mixed distributions. Inspect for an alternative full DEK wrapper. | Three reconstruct; two/duplicate/mixed cases fail or are rejected before use. No owner-only bypass. Share authentication is tested separately from polynomial reconstruction. | Alessandra + Daniel |
| T07 — FR-06, SR-05/15 | Collective request protocol available. Replay approval, alter destination/file/revision/purpose, expire request, race duplicate contributions. | Only fresh correctly bound distinct approvals count; one intended effect; rejection is audited. No unapproved destination obtains reusable shares. | Matilde + Daniel |
| T08 — FR-05/06, SR-16 | Shared file has two revisions. Revoke B, rotate/distribute new keys and publish new authenticated revision; B retains old data. | B cannot obtain new protected revision through the system; old copied plaintext/keys remain recoverable and are explicitly outside revocation claims. | Alessandra + Daniel |
| T09 — FR-07, SR-09/15 | Isolated disposable KMS/files only. Try owner-only and collective deletion with insufficient, sufficient, expired and replayed approvals; race a stale upload worker. | No unauthorised KE destruction; collective owner+k−1 is enforced; approved deletion destroys relevant KE, retains tombstone and prevents stale reactivation. | Alessandra + Daniel + Fábio |
| T10 — FR-07/10, SR-09 | Approved isolated backup/restore exercise. Retain only ciphertext/database backup, destroy test KE, restore data; separately demonstrate the effect of a recoverable KE snapshot. | Application backup alone cannot recover deleted access. A recoverable KE snapshot demonstrates the guarantee's limit rather than being reported as a deletion pass. | Fábio + Alessandra |
| T11 — FR-01, SR-05/06 | Reachable approved Authentik origin and exact `/auth/callback` URI. Exercise correct flow; wrong state/nonce/issuer/audience/expiry, reused code, wrong redirect and missing PKCE verifier; logout/replay. | Only valid flow issues a fresh session; invalid callback/replay rejected; logout invalidates server state. Prototype auth does not bypass final policy. | Matilde + Daniel |
| T12 — FR-02, SR-04/05 | Reviewed invitation/challenge state machine and pseudonymous credential. Test expired/used invitation, incorrect signature, expired/replayed challenge and concurrent valid responses. | Public-key binding is authenticated; at most one successful session per challenge; invalid attempts follow one documented consumption/rate-limit policy; audit identifies credential, not an invented civil identity. | Matilde + Daniel |
| T13 — FR-08, SR-10/12 | Durable audit interface integrated. Fail audit before a critical action and at upload activation; restart between intent/result. | No prohibited action or active success without required durable evidence; incomplete intent/result is recoverable and truthfully reported. | Daniel + Matilde |
| T14 — FR-09, SR-12 | Persistent operation repository and real transaction constraints. Send identical retries concurrently, changed data under same key and separate owners using the same operation UUID. | One owner-scoped logical operation and success event; changed data yields 409; scopes do not collide; terminal outcomes remain stable. | Fábio + Matilde + Daniel |
| T15 — FR-08, SR-10/16 | Independent verifier and trusted checkpoint key/state. Edit, reorder, fork and truncate events/checkpoints; replace keys and replay older references. | Invalid history/signature/sequence detected relative to trusted anchor; unanchored tail and missing freshness reported, not certified immutable. Test denied uploader update/delete/upsert. | Daniel |
| T16 — FR-08, SR-10/12 | Test monitoring clock and event/checkpoint queues. Delay a pending intent, external upload and monitor heartbeat. | Exercise baseline alerts: orphan intent after 5 min, pending anchoring stale beyond 3 min, and absent monitor; record configured thresholds and outage limitations. | Daniel + Fábio |
| T17 — FR-10, SR-08/14 | Disposable deployment with runtime/admin separation. Exercise allowed DB/S3/KMS operations and forbidden audit edits, schema/IAM/cross-bucket access and KMS key export/deletion; inspect exposure from another client. | Required scoped operations work, including approved synthetic S3 cleanup; administration and unauthorised deletion are denied; no root fallback or secret leakage. Distinguish current capabilities from privileges inferred from policy text. | Fábio + Matilde |
| T18 — SR-06/07 | Actual UI and persistence paths available. Use script/HTML-like filenames/labels/errors, SQL metacharacters and command-like fields; try missing/wrong CSRF/Origin. | Inputs remain data; no script/SQL/command execution, unintended query or unauthorised mutation. Record expected safe rejection versus literal rendering. | Daniel + Chloe + Matilde |
| T19 — FR-09, SR-11/12 | Real reservation/lease/fence/tombstone repository. Inject loss after reservation, KE wrapping, object write, audit and commit; restart/resume using original encrypted bytes. | No false 201, duplicate activation, overwrite or key resurrection; known incomplete outcomes stay pending, initial unknown reservation returns safe unavailability; stale workers cannot commit. | Fábio + Matilde |
| T20 — FR-03, SR-11 | Real bounded parser. Test exact and over-limit bodies/parts, chunked transfer without Content-Length, duplicate/missing/unknown parts, excessive framing and invalid encodings. | Enforced 12 MiB total, contract part bounds and safe 413/422; bounded resources; no partial accessible file. Report observed memory/concurrency behavior. | Matilde + Fábio + Daniel |
| T21 — FR-01/02, SR-02/04/16 | Trusted key-registration/version store. Submit attacker's key with victim ID, mismatch RSA/ECDSA association, revoked/unknown versions and unauthorised key replacement. | Ownership/proof/version checks fail closed; no uploaded key is accepted as an identity proof. Historical verification follows documented key history. | Matilde + Alessandra |
| T22 — SR-07/14 | CI committed to a test branch; controlled invalid syntax, unused/undefined names, synthetic scanner traps and dependency/advisory checks. Verify main rules separately. | Relevant job fails; logs redact findings; proposed code has no application secrets. Required checks block merge only after ruleset enforcement is verified. | Fábio + reviewers |
| T23 — FR-10, SR-13 | Disposable reachable TLS services and trusted CA material. Test valid chain/name, wrong CA/name, expired candidate and exposed listeners; untrusted forwarding headers. | Intended peer accepted, invalid peers rejected, restricted ports remain unavailable, proxy-derived identity/rate-limit data cannot be forged by arbitrary clients. | Fábio + Matilde |
| T25 — FR-08, SR-17 | Durable audit interface and contingency store (DEC6, not implemented). Make the audit service unavailable before and during a critical operation; resubmit an existing event ID with identical and with altered content; restore the service. | Events persist in the contingency, new auditable operations are suspended, recovery validates the contingency before resuming; identical replay returns the original receipt; altered replay is rejected and raised as an incident. | Daniel + Matilde |
| T26 — FR-07, SR-18 | Deletion state machine on isolated disposable KMS/storage (DEC4; owner-only part implemented — see §5; collective quorum expiry and stale approvals not implemented). Let a collective quorum expire; change the revision after approvals; simulate unconfirmed KE destruction; fail S3 cleanup mid-way. | Expired quorum closes without destroying or blocking; stale approvals are invalidated; unconfirmed destruction keeps the file blocked; partial cleanup is `LIMPEZA_PENDENTE` and `ELIMINADO` appears only after completion. | Fábio + Daniel |
| T27 — FR-01, SR-19 | Institutional OIDC session for a user without registered keys (DEC5, not implemented). Attempt list/upload/download before registering keys, then register and retry. | File operations are denied while the session is limited; after audited key association they are allowed. | Matilde + Chloe |
| T24 — FR-03/04, SR-02/11 | Shared synthetic vector and actual browser/Python crypto implementations. Test canonical bytes, raw/DER signature conversion, digests, padding, duplicate JSON fields, invalid Unicode/sparse arrays and OAEP parameters. | Implementations agree on exact bytes and reject negative cases; do not infer full JCS conformance from ASCII examples or gate fixtures. | Alessandra + Benedita + Chloe |

**Integrated execution status:** T01–T24 are **NOT EXECUTED as complete scenarios** in this consolidated report. Existing partial evidence is listed below. Owners must replace that statement with per-scenario dated results only after actual execution; some integration dependencies are known missing, but no unattempted execution is labelled BLOCKED merely to imply it was tried.

## 4. Requirements-to-tests coverage

| Requirement | Planned scenarios |
| --- | --- |
| FR-01 | T11, T21, T27 |
| FR-02 | T12, T21 |
| FR-03 | T01, T20, T24 |
| FR-04 | T01, T04, T24 |
| FR-05 | T05, T08 |
| FR-06 | T06, T07, T08 |
| FR-07 | T09, T10, T26 |
| FR-08 | T13, T15, T16, T25 |
| FR-09 | T04, T14, T19 |
| FR-10 | T10, T17, T23 |
| SR-01 / SR-02 | T01; T01, T02, T21, T24 respectively |
| SR-03 / SR-04 | T04, T05; T03, T05, T12, T21 respectively |
| SR-05 / SR-06 | T07, T11, T12; T11, T18 respectively |
| SR-07 / SR-08 | T18, T22; T17 respectively |
| SR-09 / SR-10 | T09, T10; T13, T15, T16 respectively |
| SR-11 / SR-12 | T19, T20, T24; T13, T14, T16, T19 respectively |
| SR-13 / SR-14 | T23; T17, T22 respectively |
| SR-15 / SR-16 | T06, T07, T09; T02, T08, T15, T21 respectively |
| SR-17 / SR-18 / SR-19 | T25; T26; T27 respectively (added 2026-11-27 from DEC4–DEC6) |

This table demonstrates planned coverage, not passed coverage. Daniel should review whether each procedure adequately challenges the corresponding requirement and attack scenarios in Deliverable 2.

## 5. Available partial evidence

| Evidence / recorded scope | Recorded result | What it does not establish |
| --- | --- | --- |
| [Crypto integration, 2026-11-27](../../reviews/CRYPTO-INTEGRATION-2026-11-27.md) | 36 frontend Node tests, seven pre-fix failures reproduced, then actual JS upload output accepted by Python schemas/JCS/hash/signature verification; 291 offline backend tests and 24 subtests passed. | Real browser/API orchestration, complete sharing/deletion, audited production Shamir or independently accepted password/KDF parameters. PostgreSQL modules were not rerun for this frontend-only source increment. |
| Lifecycle workers and read path, 2026-11-27 (`backend/tests/test_file_lifecycle_workers.py`, `test_owner_file_service.py`, `test_kms_workloads.py`, `test_audit_checkpoints.py`) | 382 backend tests and 25 subtests passed with disposable PostgreSQL 17; Alembic upgrade/downgrade/upgrade passed. Covers provisioner scope and retry spacing, full owner-only deletion with audit order, unconfirmed KE destruction and cleanup, stale leases, wrong owner, audit failure, tampered stored artifacts and paginated listing. | Real KMS/storage (doubles used), collective deletion, the signed deletion request/route, T25 or T27. |
| Real-service E2E, 2026-11-27 (`infra/e2e-owner-flow.py`) | 21/21 checks against real disposable PostgreSQL, MinIO (TLS) and OpenBao (TLS) with the real migrations, restricted grants and workload policies: partial T01 (API-level), T04 (cross-user), T06/T11-adjacent CSRF denial, T09/T26 owner-only deletion, T17 (web role cannot advance deletion). Found and fixed a privilege bug. | Browser crypto, OIDC login, tampering through the UI, restore/backup (T10), collective sharing/deletion. |
| Isolated file deployment, 2026-11-27 ([infra/FILE-DEMO.md](../../../infra/FILE-DEMO.md)) | Through the HTTPS ingress: upload 202 → provisioner → 201, byte-identical download, test files not served; deletion requested by the web role completed to `DELETED` by the deleter container. | Same browser/OIDC limits; a single-share demo OpenBao is not the project custody model. |
| Live file deployment scenarios, 2026-11-29 (`infra/file-demo.py scenario envelopes` / `worm`) | **Envelopes:** three participants' RSA-encrypted shares Transit-protected under one file KE. Each unwraps only its own; one envelope presented as another participant's is refused by OpenBao; after the deleter destroys the KE, 3/3 envelopes are unreadable. **WORM anchor:** a signed-checkpoint placeholder is written once; rewriting is refused. The MinIO administrator's delete, governance-bypass delete and retention shortening are all refused ("Object is WORM protected"); the original bytes are intact. Backend suite: 404 passed, including the deletion provisioning-grace and KE re-confirmation tests. | Real sharing routes, policies, approvals and quorum (not implemented); checkpoint creation and signing (Daniel). The automated E2E could not run on this PC because Norton Web Shield intercepted the random test ports. |
| [Backend completion, 2026-11-27](../../reviews/BACKEND-COMPLETION-VALIDATION-2026-11-27.md) | 355 backend tests and 24 subtests passed with disposable PostgreSQL, including auth/session tests, concurrency, atomic audit rollback and actual secure-table grants; fresh Alembic upgrade and Linux image build passed. | Live Authentik/browser flow, real MinIO/OpenBao orchestration, provisioner handoff, sharing/deletion or independent human acceptance. |
| [Storage adapter record, 2026-11-25](../05-ai-usage/fabio-interactions/2026-11-25-storage-adapter.md) | 14 isolated tests; recorded real restricted MinIO synthetic put/get/duplicate/delete checks. | Browser encryption, user auth, persistent upload orchestration or full T01. |
| Benedita's Contract branch record, 2026-11-25 | 21 schema/owner-policy tests recorded at Contract 67562b6; modules are also in main's later test aggregate. | Signature verification, streaming parser, OIDC, ORM or complete T04/T20. |
| [Upload recovery record, 2026-11-26](../05-ai-usage/fabio-interactions/2026-11-26-upload-recovery.md) | 23 coordinator recovery cases with simulated interfaces, within the historical 97-test aggregate. | Real database locking/transactions, KMS/S3 crash recovery or full T14/T19. |
| [Branch review, 2026-11-27](../../history/reviews/BRANCH-REVIEW-2026-11-27.md) | Main: 103 backend tests plus 20 subtests; 66 infrastructure tests. Original crypto encoding failed syntax, with additional limited copied-source diagnostics. | An integrated backend/browser workflow; teammate DB-dependent tests were not run in that review. |
| [CI evidence, 2026-11-27](../../../security/CI.md) | Fresh backend dependencies passed 103 tests plus 20 subtests; 23 security tests ran, 22 passed/one Windows symlink skip; six Node gate fixtures passed; lint/static checks and dependency consistency passed. Audits reported no known vulnerabilities at that time. | GitHub/Linux/PostgreSQL service execution, required-check enforcement, complete application JS/crypto tests or absence of all vulnerabilities. |
| Same CI evidence | Gitleaks history scan: 30 commits, no findings; temporary Git-selected current source scan: no findings. The real scoped-exception positive/negative tests ran. | Secrets outside scanned Git content or assurance that credentials leaked elsewhere never existed. |
| [OpenBao recovery record](../../history/planning/OPENBAO-RECOVERY-PLAN.md) and [custody record](../../operations/OPENBAO-CUSTODY-RECORD.md) | Historical recovery/retirement evidence is documented; independent custody is explicitly incomplete. | Fresh live state, human distribution of shares or full T10 restore/destruction coverage. |

Counts are overlapping historical snapshots and must not be added together as independent test totals. Dependency deprecation warnings and the Windows symlink skip remain visible limitations. The later crypto import activates the crypto gate; earlier NOT APPLICABLE results describe the preceding source snapshot, not passed application cryptography tests.

## 6. Execution record template

| Field | Recorded value |
| --- | --- |
| Test / requirement / attack IDs | To be supplied |
| Date, author and independent human reviewer | To be supplied after execution/review |
| Branch/commit and environment versions | To be supplied |
| Fixture IDs and preconditions | Synthetic only; no credentials |
| Exact steps/command | To be supplied |
| Expected outcome | Reference the scenario above |
| Observed outcome and evidence path | To be supplied from actual output |
| Status | NOT EXECUTED until run |
| Failure/limitation and next action | To be supplied |

## 7. First demo acceptance and remaining work

The initial demo should show one real OIDC session, browser encryption, verified persistent owner upload, durable basic audit, authorised download and identical decrypted bytes. A second user is denied; tampering is rejected; pending/failure states remain truthful. **Status, 2026-11-27 (later):** at API level (no browser), real-service tests achieved persistent owner upload, durable basic audit, authorised download with identical bytes, second-user denial and truthful pending states. Still to achieve for the demo: a real OIDC session into the file deployment, browser encryption/decryption, and tampering rejection observed through the UI.

Before submission, Daniel reviews the complete catalogue, specialists correct procedures and add meaningful fixtures, and the team attaches selected actual evidence while preserving unexecuted plans for sharing/deletion/pseudonymity. Define the tests even if those features are not implemented. Human review and implementation gaps must remain visible.

The isolated shared HTTPS authentication demonstration passes automated browser login/logout and human confirmation; it does not expose file operations (`infra/SHARED-HTTPS-DEMO.md`).
