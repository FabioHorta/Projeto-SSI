# Deliverable 4 — Security Testing and Validation Plan

**Project:** Perdeu-se na Cloud — Secure Cloud File Storage with Advanced Sharing  
**Course:** Computer Systems Security, University of Beira Interior, 2026/27  
**Coordinator:** Daniel  
**Contributors:** Alessandra, Matilde, Fábio  
**Version:** 2026-12-04

**AI usage declaration:** Fábio used Codex to consolidate planned validation and recorded test evidence. Fábio also used Claude Code (Anthropic, Claude Opus 5.5) for later edits, analysis and code changes referenced by this document ([record](../05-ai-usage/fabio-interactions/2026-11-27-claude-code-session.md)). Procedures and expectations are plans; observations have a separate evidence reference. Fábio also used OpenAI Codex to write up Daniel's audit and validation analysis ([record](../05-ai-usage/2026-12-01-daniel-documentation-review.md)). See [Deliverable 5](../05-ai-usage/REPORT.md).

## List of Abbreviations

| Term | Meaning |
| --- | --- |
| AAD | Additional authenticated data: context (file ID, revision, purpose) bound to a ciphertext without being encrypted |
| AES-GCM | AES in Galois/Counter Mode: authenticated encryption giving confidentiality and integrity |
| CSRF | Cross-site request forgery: a foreign page making requests with the user's session |
| DEK | Data encryption key: random AES-256 key generated in the browser for one file |
| ECDSA | Elliptic-curve digital signature algorithm (P-256), used for manifests, approvals, challenges and checkpoints |
| IDOR | Insecure direct object reference: accessing another user's resource by changing its identifier |
| IdP | Identity provider (Authentik), which authenticates institutional users |
| JCS | JSON canonicalisation scheme (RFC 8785): identical bytes for signing in JavaScript and Python |
| KE | Per-file key-encryption key held in OpenBao; destroying it makes the file unrecoverable (crypto-shredding) |
| KMS | Key-management service (OpenBao Transit in this project) |
| MFA | Multi-factor authentication |
| OIDC / PKCE | OpenID Connect login delegated to the identity provider / proof key that binds the login to the browser that started it |
| PBKDF2 | Password-based key derivation function protecting the browser key vault |
| RSA-OAEP | RSA encryption with optimal asymmetric padding, used to wrap a DEK or share for one user |
| S3 / MinIO | Object-storage interface / the self-hosted S3-compatible server that holds the ciphertext |
| SHA-256 | Cryptographic hash function used for integrity digests and the audit chain |
| Shamir (k-of-n) | Secret sharing in which any `k` of `n` shares rebuild the DEK and fewer reveal nothing |
| STRIDE | Threat categories: spoofing, tampering, repudiation, information disclosure, denial of service, elevation of privilege |
| TLS | Transport Layer Security, the protocol behind HTTPS |
| WORM / Object Lock | Write once, read many: storage that refuses changes or deletion during a retention period |
| XSS | Cross-site scripting: injecting script into a page through untrusted text |
| FR / SR / AT / T / M | Functional requirement, security requirement, attack scenario, test and mechanism identifiers used across Deliverables 2–4 |

## 1. Objective and interpretation of results

Validate the [requirements](../02-requirements-threat-model/REPORT.md) and challenge the security assumptions of the full design. The assignment requests the definition of necessary tests. The team also executes available component/demo tests and records their actual results, without making a full implementation a prerequisite for writing the plan.

A **defined** test has a procedure and criteria. **Executed** records the case, environment and evidence. **PASS** meets the criteria for its executed scope. **FAIL** records an unmet criterion. **PARTIAL** means a named subset was observed. **INSUFFICIENT** means available artifacts cannot establish the assertion. **BLOCKED** means an attempted execution was prevented by a prerequisite. **NOT EXECUTED** marks an unattempted case. Skips remain visible. Planned cryptographic tests must use independently understood vectors, not only two implementations with the same mistake.

## 2. Environment, safety and evidence

Use synthetic accounts, files, public test vectors and disposable resources. Never run destructive deletion/restore tests against the shared demonstration or real user files. Database tests must use an explicitly selected isolated database ending in `_test`; migrations/table resets need its dedicated test credentials. Keep real credentials, plaintext documents and private keys out of reports, screenshots and CI output.

Each test execution records: scenario ID, requirement IDs, date, author, reviewer, branch/commit, dependency/runtime versions, environment, fixtures, exact commands/steps, expected and observed outcomes, status, sanitised evidence path and limitations. A source-file reference alone is not a log of execution. Historical results retain their original date and tested scope.

Before testing, confirm endpoint origins and registered callbacks, accounts A/B and pseudonymous P, trusted key versions, clean test state and the audit verifier's independent trust state. Fault injection must target test doubles or a specifically approved isolated deployment.

## 3. Scenario catalogue

The T01–T18 identifiers follow the consolidated decisions. T19–T24 cover recovery, parser, key registration, CI and transport. T25–T27 cover DEC6 audit availability, DEC4 deletion and DEC5 limited institutional sessions.

| Test / requirement | Preconditions and procedure | Expected outcome / evidence | Owners |
| --- | --- | --- | --- |
| T01 — FR-03/04, SR-01/02 | A has registered keys and a valid session. Encrypt synthetic bytes and metadata in the browser, upload and download; compare separate inconsistent ciphertext, nonce, tag and AAD fixtures. Inspect API, DB and storage fixtures, including direct read with the approved disposable MinIO role. | Original bytes round-trip exactly; invalid authentication fails before usable download; original filename/MIME/DEK are absent from server payloads. Save hashes, sanitised capture and failure outputs. | Alessandra + Chloe |
| T02 — SR-02 | Generate independent encryptions; check distinct content/metadata nonces under one DEK. Substitute file ID, purpose/revision and an old valid revision. | Context mismatch fails; no nonce reuse in tested operations. Old valid data is rejected only when a trusted latest reference exists; document that dependency. | Alessandra + Daniel |
| T03 — SR-04 | Create a key vault with synthetic keys; restart browser; unlock with correct/incorrect password; inspect IndexedDB; alter salt/parameters/ciphertext. | Correct recovery, wrong-password/tamper failure, no persisted plaintext private keys. Measure initial PBKDF2 cost on stated devices; do not claim secure memory wiping. | Alessandra + Chloe |
| T04 — FR-04/09, SR-03 | A uploads; B and unauthenticated clients try A's list/metadata/content/status IDs. Repeat for pending, failed and deleted states. | Denied without revealing protected objects/wrappers; only A can inspect A's upload status; normal file routes expose only active authorised data. | Matilde + Daniel |
| T05 — FR-05, SR-03/04 | Direct-sharing implementation and trusted A/B/C keys available. A shares with B; C tries access; swap recipient key/wrapper/policy. | B recovers exact bytes; C and substituted key/policy fail. Record API and client verification evidence. | Alessandra + Matilde |
| T06 — FR-06, SR-15/20 | A reviewed synthetic 3-of-5 distribution exists. Compare two shares, two distinct three-share groups, all five, duplicates and mixed distributions. Inspect for an alternative full DEK wrapper. | Three reconstruct; two/duplicate/mixed cases fail or are rejected before use. No owner-only bypass. Share authentication is tested separately from polynomial reconstruction. | Alessandra + Daniel |
| T07 — FR-06, SR-05/15/20 | Collective request protocol available. Replay approval, alter destination/file/revision/purpose, expire request, race duplicate contributions. | Only fresh correctly bound distinct approvals count; one intended effect; rejection is audited. No unapproved destination obtains reusable shares. | Matilde + Daniel |
| T08 — FR-05/06 (revocation limit, Deliverable 2 section 6) | Shared file has two revisions. Revoke B, rotate/distribute new keys and publish new authenticated revision; B retains old data. | B cannot obtain new protected revision through the system; old copied plaintext/keys remain recoverable and are explicitly outside revocation claims. | Alessandra + Daniel |
| T09 — FR-07, SR-09/15 | Isolated disposable KMS/files only. Try owner-only and collective deletion with insufficient, sufficient, expired and replayed approvals; race a stale upload worker. | No unauthorised KE destruction; collective owner+k−1 is enforced; approved deletion destroys relevant KE, retains tombstone and prevents stale reactivation. | Alessandra + Daniel + Fábio |
| T10 — FR-07/10, SR-09 | Approved isolated backup/restore exercise. Retain only ciphertext/database backup, destroy test KE, restore data; separately demonstrate the effect of a recoverable KE snapshot. | Application backup alone cannot recover deleted access. A recoverable KE snapshot demonstrates the guarantee's limit rather than being reported as a deletion pass. | Fábio + Alessandra |
| T11 — FR-01, SR-06/22/26 | Reachable approved Authentik origin and exact `/auth/callback` URI. Exercise correct flow; wrong state/nonce/issuer/audience/expiry, reused code, wrong redirect and missing PKCE verifier; logout/replay. | Only valid flow issues a fresh session; invalid callback/replay rejected; logout invalidates server state. Prototype auth does not bypass final policy. | Matilde + Daniel |
| T12 — FR-02, SR-04/21/25 | Reviewed invitation/challenge state machine and pseudonymous credential. Test expired/used invitation, incorrect signature, expired/replayed challenge and concurrent valid responses. | Public-key binding is authenticated; at most one successful session per challenge; invalid attempts follow one documented consumption/rate-limit policy; audit identifies credential, not an invented civil identity. | Matilde + Daniel |
| T13 — FR-08, SR-10/12 | Durable audit interface integrated. Fail audit before a critical action and at upload activation; restart between intent/result. | No prohibited action or active success without required durable evidence; incomplete intent/result is recoverable and truthfully reported. | Daniel + Matilde |
| T14 — FR-09, SR-12 | Persistent operation repository and real transaction constraints. Send identical retries concurrently, changed data under same key and separate owners using the same operation UUID. | One owner-scoped logical operation and success event; changed data yields 409; scopes do not collide; terminal outcomes remain stable. | Fábio + Matilde + Daniel |
| T15 — FR-08, SR-10/23 | Independent verifier and trusted checkpoint key/state. Edit, reorder, fork and truncate events/checkpoints; replace keys and replay older references. | Invalid history/signature/sequence detected relative to trusted anchor; unanchored tail and missing freshness reported, not certified immutable. Test denied uploader update/delete/upsert. | Daniel |
| T16 — FR-08, SR-10/12 | Test monitoring clock and event/checkpoint queues. Delay a pending intent, external upload and monitor heartbeat. | Exercise baseline alerts: orphan intent after 5 min, pending anchoring stale beyond 3 min, and absent monitor; record configured thresholds and outage limitations. | Daniel + Fábio |
| T17 — FR-10, SR-08/14 | Disposable deployment with runtime/admin separation. Exercise allowed DB/S3/KMS operations and forbidden audit edits, schema/IAM/cross-bucket access and KMS key export/deletion; inspect exposure from another client. | Required scoped operations work, including approved synthetic S3 cleanup; administration and unauthorised deletion are denied; no root fallback or secret leakage. Distinguish current capabilities from privileges inferred from policy text. | Fábio + Matilde |
| T18 — SR-06/07 | Actual UI and persistence paths available. Use script/HTML-like filenames/labels/errors, SQL metacharacters and command-like fields; try missing/wrong CSRF/Origin. | Inputs remain data; no script/SQL/command execution, unintended query or unauthorised mutation. Record expected safe rejection versus literal rendering. | Daniel + Chloe + Matilde |
| T19 — FR-09, SR-11/12 | Real reservation/lease/fence/tombstone repository. Inject loss after reservation, KE wrapping, object write, audit and commit; restart/resume using original encrypted bytes. | No false 201, duplicate activation, overwrite or key resurrection; known incomplete outcomes stay pending, initial unknown reservation returns safe unavailability; stale workers cannot commit. | Fábio + Matilde |
| T20 — FR-03, SR-11 | Real bounded parser. Test exact and over-limit bodies/parts, chunked transfer without Content-Length, duplicate/missing/unknown parts, excessive framing and invalid encodings. | Enforced 12 MiB total, contract part bounds and safe 413/422; bounded resources; no partial accessible file. Report observed memory/concurrency behavior. | Matilde + Fábio + Daniel |
| T21 — FR-01/02, SR-02/04 | Trusted key-registration/version store. Submit attacker's key with victim ID, mismatch RSA/ECDSA association, revoked/unknown versions and unauthorised key replacement. | Ownership/proof/version checks fail closed; no uploaded key is accepted as an identity proof. Historical verification follows documented key history. | Matilde + Alessandra |
| T22 — SR-07/14 | CI committed to a test branch; controlled invalid syntax, unused/undefined names, synthetic scanner traps and dependency/advisory checks. Verify main rules separately. | Relevant job fails; logs redact findings; proposed code has no application secrets. Required checks block merge only after ruleset enforcement is verified. | Fábio + reviewers |
| T23 — FR-10, SR-13 | Disposable reachable TLS services and trusted CA material. Test valid chain/name, wrong CA/name, expired candidate and exposed listeners; untrusted forwarding headers. | Intended peer accepted, invalid peers rejected, restricted ports remain unavailable, proxy-derived identity/rate-limit data cannot be forged by arbitrary clients. | Fábio + Matilde |
| T24 — FR-03/04, SR-02/11 | Shared synthetic vector and actual browser/Python crypto implementations. Test canonical bytes, raw/DER signature conversion, digests, padding, duplicate JSON fields, invalid Unicode/sparse arrays and OAEP parameters. | Implementations agree on exact bytes and reject negative cases; do not infer full JCS conformance from ASCII examples or gate fixtures. | Alessandra + Benedita + Chloe |
| T25 — FR-08, SR-17 | Durable audit interface and contingency store in an isolated DEC6 fixture. Make the audit service unavailable before and during a critical operation; resubmit an existing event ID with identical and with altered content; restore the service. | Events persist in the contingency, new auditable operations are suspended, recovery validates the contingency before resuming; identical replay returns the original receipt; altered replay is rejected and raised as an incident. | Daniel + Matilde |
| T26 — FR-07, SR-18 | DEC4 deletion state machine on isolated disposable KMS/storage with owner-only and collective fixtures. Let a collective quorum expire; change the revision after approvals; simulate unconfirmed KE destruction; fail S3 cleanup mid-way. | Expired quorum closes without destroying or blocking; stale approvals are invalidated; unconfirmed destruction keeps the file blocked; partial cleanup is `CLEANUP_PENDING` and `DELETED` appears only after completion. | Fábio + Daniel |
| T27 — FR-01, SR-19 | Institutional OIDC session for a user without registered keys (DEC5). Attempt list/upload/download before registering keys, then register and retry. | File operations are denied while the session is limited; after audited key association they are allowed. | Matilde + Chloe |

**Execution status per test.** The status uses the definitions of section 1; the evidence is given per requirement in section 4.0 and Appendix A.

| Status | Tests |
| --- | --- |
| PASS (executed cases) — 8 | T06, T07, T09, T11, T12, T20, T26, T27 |
| PARTIAL — 16 | T01, T02, T03, T04, T05, T08, T13, T14, T15, T17, T18, T19, T21, T22, T23, T24 |
| NOT EXECUTED — 3 | T10 (backup/restore after deletion), T16 (monitoring alerts), T25 (audit outage contingency) |

### 3.1 Identity and access-control tests

These procedures refine T04, T05, T11, T18 and T27 for SR-03, SR-06, SR-19, SR-22 and SR-26. They are plans; observed results are recorded per requirement in the validation records by security requirement. Each case uses synthetic accounts (A authorised, B authenticated without permission, K keyless institutional) and a disposable deployment. Expiry cases use a controllable clock or test double, not real waiting time.

| Test | Procedure | Expected outcome / evidence |
| --- | --- | --- |
| T11-a OIDC and PKCE validation | Complete the valid flow as control. Then repeat with an invalid authorisation code, a reused code, wrong `state`, wrong `nonce`, an expired ID token, an invalid signature, an unexpected issuer, an unexpected audience, and a missing or wrong PKCE verifier. | The control creates a session. Every negative case is rejected, no session cookie is issued and no valid server-side session exists. Errors are generic and contain no codes or tokens. The failure is audited. Save sanitised responses and the session-store state. |
| T11-b Session lifecycle | Compare the session identifier before and after login and after key association. Expire a session by 15-minute inactivity and by the 8-hour absolute limit. Expire pre-authentication state after 5 minutes. Log out, then replay the old cookie. | The identifier changes at login and at privilege change. Expired and logged-out sessions return 401 and the server-side record is gone. The old pre-authentication identifier is never promoted to a session. |
| T11-c Cookies and CSRF | Inspect `Set-Cookie` for `Secure`, `HttpOnly` and `SameSite`. Send state-changing requests with a valid CSRF token and Origin, with a missing token, with an invalid token and with a foreign Origin. Check that read requests change no state. | Attributes are present. Only the valid request succeeds. The others return 403 with no state change and the session remains healthy. |
| T04/T05/T27-a Access-control matrix | For every protected operation (list, metadata, content, status, share, delete, key registration), call the API directly as unauthenticated, B, K and A. Substitute file, operation and recipient IDs belonging to A. Repeat for pending, failed and deleted states. | Unauthenticated gets 401. B and K are denied (K only key setup is allowed) and receive the same generic response for missing and inaccessible resources. Only A reaches A's resources. No data or wrapper is exposed and every denial is audited with opaque IDs. |

### 3.2 Client-side browser checks

The browser checks below complete scenarios T01, T03, and T18 to make sure the browser protects the user's sensitive data and never runs fake or dangerous content. Each test is run with fake accounts and fake files in a clean browser.

- **No plaintext data sent over the network (T01 check):** Open the browser's Network tab (DevTools) while uploading a file with a clear filename (for example secret-client.txt) and readable text inside, and check everything sent to the server. The filename, the plaintext content, and the file key (DEK) must not appear anywhere: only encrypted data leaves the browser.
- **Protection of the key vault and private keys in the browser (T03 check):** After creating a key vault with a password, inspect the browser's local storage (IndexedDB), then reload the page or log out. Private keys saved in IndexedDB must stay only in encrypted form (never readable in plaintext), and as soon as the user logs out or their session expires, the unlocked key in memory is cleared and the password must be entered again to open a file.
- **Safe display of dangerous filenames against XSS (T18 check):** Upload or receive a file whose name contains HTML or JavaScript code (for example <img src=x onerror=alert(1)>.pdf or ../../test.txt), then open the file list and the audit log, and download the file. The code in the filename must be shown only as normal text on screen (using textContent, never innerHTML), no popup or script may run, and / and \ characters must be removed from the downloaded filename.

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

Each security requirement is summarised in section 4.0 and detailed in Appendix A. The threat cross-reference in section 4.2 records the negative checks.

### 4.0 Coverage summary

Every security requirement of Deliverable 2 has at least one test. Of the 24 security requirements, **8 are PASS** for their executed cases, **15 are PARTIAL** and **1 (SR-17) is NOT EXECUTED**. **PASS** means the executed cases met their criteria; it does not extend to cases listed as open in section 4.2. The demonstration application is used only as evidence for these design requirements.

| SR | Status | Main evidence |
| --- | --- | --- |
| SR-01 Confidentiality | PARTIAL | [Storage ciphertext](evidence/2026-12-01-complete-demo/05-storage-ciphertext.txt) · [browser run](evidence/2026-12-01-final-demo/results.json) |
| SR-02 Authenticated context | PARTIAL | [Adversarial crypto](evidence/2026-12-01-complete-demo/87-adversarial-crypto.txt) · [tampering rejected](evidence/2026-12-01-final-demo/results.json) |
| SR-03 Identity-scoped access | PARTIAL | [Browser run](evidence/2026-12-01-final-demo/results.json) · [controls](evidence/2026-12-01-final-demo/controls-results.json) |
| SR-04 Local key protection | PARTIAL | [Browser run](evidence/2026-12-01-final-demo/results.json) · [adversarial crypto](evidence/2026-12-01-complete-demo/87-adversarial-crypto.txt) |
| SR-05 Single-use collective approvals | PASS (executed cases) | [Controls](evidence/2026-12-01-final-demo/controls-results.json) |
| SR-06 CSRF and safe rendering | PARTIAL | [Probes](evidence/2026-12-01-complete-demo/89-security-probes.txt) · [browser run](evidence/2026-12-01-final-demo/results.json) |
| SR-07 Injection | PASS (API cases) | [Probes](evidence/2026-12-01-complete-demo/89-security-probes.txt) |
| SR-08 Privilege separation | PARTIAL | [Supabase permissions](evidence/2026-12-01-supabase-checkpoints.md) · [WORM](evidence/2026-12-01-complete-demo/85-kms-envelopes-worm.txt) |
| SR-09 Crypto-shredding | PARTIAL | [Deletion proofs](evidence/2026-12-01-complete-demo/88-shared-deletion-completed.txt) |
| SR-10 Audit integrity | PARTIAL | [Reorder/fork](evidence/2026-12-01-complete-demo/91-audit-reorder-fork.txt) · [Supabase](evidence/2026-12-01-supabase-checkpoints.md) |
| SR-11 Upload bounds | PASS (executed cases) | [Probes](evidence/2026-12-01-complete-demo/89-security-probes.txt) |
| SR-12 Retries and recovery | PARTIAL | [Controls](evidence/2026-12-01-final-demo/controls-results.json) |
| SR-13 TLS and exposure | PARTIAL | [Final collection](evidence/2026-12-03/INDEX.md) |
| SR-14 Secret hygiene | PARTIAL | [Final collection](evidence/2026-12-03/INDEX.md) |
| SR-15 No threshold bypass | PARTIAL | [3-of-5](evidence/2026-12-01-complete-demo/90-shamir-3of5-exhaustive.txt) |
| SR-16 | Withdrawn in Deliverable 2 (see its design constraints) | — |
| SR-17 Audit continuity | NOT EXECUTED (declared limitation) | Appendix A |
| SR-18 Deletion states | PASS (executed matrix) | [Controls, fault injection](evidence/2026-12-01-final-demo/controls-results.json) |
| SR-19 Limited institutional session | PASS (executed cases) | [Probes](evidence/2026-12-01-complete-demo/89-security-probes.txt) |
| SR-20 Minimum coalition r ≥ k | PASS (executed cases) | [3-of-5](evidence/2026-12-01-complete-demo/90-shamir-3of5-exhaustive.txt) · [browser run](evidence/2026-12-01-final-demo/results.json) |
| SR-21 Persistent pseudonym | PARTIAL | [Browser run](evidence/2026-12-01-final-demo/results.json) |
| SR-22 OIDC validation and logout | PASS (executed cases) | [Probes](evidence/2026-12-01-complete-demo/89-security-probes.txt) · [browser run](evidence/2026-12-01-final-demo/results.json) |
| SR-23 Attributable audit | PARTIAL | [Probes](evidence/2026-12-01-complete-demo/89-security-probes.txt) · [controls](evidence/2026-12-01-final-demo/controls-results.json) |
| SR-24 Audit data minimisation | PARTIAL | [Controls](evidence/2026-12-01-final-demo/controls-results.json) |
| SR-25 Pseudonymous challenge | PASS (executed cases) | [Final collection](evidence/2026-12-03/INDEX.md) · [browser run](evidence/2026-12-01-final-demo/results.json) |


#### Examples of executed tests

**Example.** The 24 offline cases flip one bit at the start, middle and end of the content, the metadata, the signature and the recipient envelope, and substitute old keys and envelopes from another file. Every case is refused before any plaintext is released, while the matching original files still open.

![SR-02 adversarial run: one-bit flips and old or substituted keys and envelopes are all rejected without releasing plaintext; 24/24 checks pass, and the full frontend suite passes 124/124.](evidence/2026-12-01-complete-demo/73-bitflips-oldkeys-attacks.png)

**Example.** On a disposable database with five real events, an administrator first rewrites record 2 so that a download looks denied, and then deletes record 3 instead. The verifier reports the first change as "record content does not match its hash" and the second as "record is not linked to the previous one", naming the record each time.

![SR-10: an administrator edits and then deletes audit records; the verifier detects both and names the affected record.](evidence/2026-12-01-demo-ui/35-audit-tampering-detected.png)

### 4.1 Daniel's audit validation
<!-- author: Daniel (analysis), text written by Fábio with Codex; reviewer: pending -->

Use isolated fixtures throughout. The verifier's signer key and last accepted external commitment must be provisioned from a different trust boundary from the system under test.

| Procedure and scope | Pass and fail criteria | Evidence |
| --- | --- | --- |
| T15 / SR-10 / AT-08 — verify a known good chain, then compare fixtures with an inconsistent record, a missing middle event and reordered events. | Pass if the valid chain verifies and the invalid copies identify the failing row or link. Fail if an invalid copy verifies. | Modified record, middle gap and reordered records executed on the disposable database. All were detected. [Reorder/fork run](evidence/2026-12-01-complete-demo/91-audit-reorder-fork.txt) · [Disposable audit check](evidence/2026-12-01-complete-demo/84-audit-tamper-disposable.txt). |
| T15 / SR-10 / AT-08, AT-12 — retain checkpoint N in independent test custody, verify a valid extension, then compare fixtures with a truncated anchored tail, absent checkpoint, full rewrite, equal-sequence fork and stale reference. | Pass if the extension verifies, covered inconsistencies show failure, and stale/missing evidence or unanchored tail is reported as such. Fail if a rollback or divergent anchored history is accepted as current. | Local signature/chain observed. Source tests specify truncated and rewritten fixtures. Complete external case unexecuted. [Verification](evidence/2026-12-01-complete-demo/86-live-audit-chain.txt). |
| T15/T17 / SR-08, SR-10 / AT-08, AT-11 — use isolated writer, verifier and storage/admin fixtures. Verify scoped insertion, duplicate/upsert/delete denial and availability to the independent reader. Repeat with a missing reference and a conflicting reference from the administrative test fixture. | Pass if a legitimately signed commitment is independently visible and the uploader cannot update/delete/upsert it. Fail if the writer replaces/removes it or a conflicting observation is reported as current. | WORM retention demonstrated in MinIO. Hosted Supabase fixture tested with insert-only writer and independent reader. Bytes and signature preserved. External freshness and administrator-conflict cases remain open. [Supabase permissions](evidence/2026-12-01-supabase-checkpoints.md). [E4 WORM](evidence/2026-12-01-complete-demo/85-kms-envelopes-worm.txt). |
| T15 / SR-10 / AT-08, AT-11 — verify a correctly signed synthetic checkpoint, then compare an invalid signature, an unexpected key, a same-sequence conflict and a test key-rotation/custody loss fixture against the external prior observation. | Pass if the trusted signature verifies, unknown/invalid signatures fail, and conflicting or unavailable prior state is identified. Fail if prior anchored state is silently replaced or an unverifiable run reports success. | The local positive is recorded and source tests specify a forged signature. Independent continuity and key-compromise fixtures remain unexecuted. |
| T12/T15 / FR-02, SR-10, SR-14 / AT-14 — use the same synthetic pseudonymous credential in two fresh sessions, record allowed activities, compare the ledger's actor ID and scoped view, and use an unauthorised viewer as a negative control. | Pass if activities bind consistently to the credential, with no protected identity/content leak or unauthorised view. Fail on identity drift, disclosure or excess access. | Re-login continuity and audit-role controls recorded. Complete auditing/minimisation across all operations unverified. [Browser](evidence/2026-12-01-complete-demo/results.json) · [Controls](evidence/2026-12-01-complete-demo/controls-results.json). |
| T13/T25 / SR-12, SR-17 / AT-15 — use controlled audit availability fixtures before and after a critical intent. Record operation state, durable contingency, resumption and matching/conflicting event-ID receipts. | Pass if no success is unaudited, the contingency survives restart and is validated before resumption, and conflicting IDs produce an incident. Fail on loss, silent conflict or premature success. | Transactional tests support a subset. Complete E2E case unexecuted. |
| T16 / SR-10, SR-12 / AT-08, AT-15 — control verifier clock, phase completion, checkpoint visibility and monitor heartbeat. | Pass if the visible health state changes and alerts identify the stale checkpoint, unmatched intent and missing monitor within configured intervals. Fail if silence is reported as healthy. | Complete timed acceptance case unexecuted. |

[Evidence review](EVIDENCE-REVIEW.md) · [Threat scenarios](../02-requirements-threat-model/REPORT.md#52-audit-and-identity-scenarios-reviewed-for-validation)

### 4.2 Validation records by security requirement

The linked files are archived observations. Where a single requirement relies on several tests, broader acceptance requires all applicable conditions below. A recorded pass for one assertion does not extend to an unexecuted case.

#### SR-01 Confidentiality and direct storage inspection

**Controls and tests.** M-01/M-03 · T01/T17 · AT-11/AT-13. The title states the validation objective.

**Preconditions and procedure.** Use a registered synthetic owner, a known file and disposable object/DB fixtures. 1. Upload and download. 2. Compare recovered bytes. 3. Inspect the representative object directly with the authorised storage role, and inspect API, DB and audit fields.

**Criteria.** Pass if the browser alone recovers the original data and persisted objects and records contain no plaintext content, original name/MIME or plaintext DEK. Fail on exposure or byte mismatch.

**Observation.** PARTIAL. Storage ciphertext and owner flow observed. Full boundary capture and producer-field inspection outstanding. [05-storage-ciphertext.txt](evidence/2026-12-01-complete-demo/05-storage-ciphertext.txt) · [results.json](evidence/2026-12-01-complete-demo/results.json)

#### SR-02 Authenticated content and signed context

**Controls and tests.** M-01/M-02 · T01/T02/T21/T24 · AT-04/AT-12. The title states the validation objective.

**Preconditions and procedure.** Use a known authentic bundle, trusted key versions and independent expected bytes. 1. Verify and open the control. 2. Compare separate synthetic fixtures with changed ciphertext, nonce, tag, AAD or manifest/key context. 3. Observe whether usable plaintext is released.

**Criteria.** Pass if the valid control opens and every inconsistent fixture is rejected before use. Fail on accepted mismatch or plaintext release.

**Observation.** PARTIAL. Twenty-four synthetic adverse cases passed and a browser rejected modified stored content. A full live nonce/tag/AAD matrix and independent canonical vector remain open. [87-adversarial-crypto.txt](evidence/2026-12-01-complete-demo/87-adversarial-crypto.txt) · [results.json](evidence/2026-12-01-complete-demo/results.json)

#### SR-03 Identity-scoped file access

**Controls and tests.** M-06/M-07 · T04/T05 · AT-01. The title states the validation objective.

**Preconditions and procedure.** Prepare active/inactive files, owner, authorised recipient, uninvited user and unauthenticated/limited sessions. 1. Check permitted list/read/status/update operations. 2. Check equivalent scope for other actors. 3. Inspect responses and auditable denials.

**Criteria.** Pass if legitimate access works and out-of-scope requests reveal no protected objects or wrappers. Fail if a disallowed actor receives data or changes state.

**Observation.** PARTIAL. Cross-user API denial and positive owner/direct flows observed. Inactive and limited session combinations remain incomplete. [e2e.txt](evidence/2026-11-30/e2e.txt) · [results.json](evidence/2026-12-01-complete-demo/results.json)

#### SR-04 Local private-key protection and binding

**Controls and tests.** M-02/M-03/M-06 · T03/T05/T12/T21 · AT-04/AT-13. The title states the validation objective.

**Preconditions and procedure.** Use a synthetic key vault and registered/incorrect test credentials. 1. Reopen the vault with correct and incorrect passwords. 2. Compare an invalid vault and wrong key binding. 3. Inspect browser and server persistence.

**Criteria.** Pass if only correct recovery and authorised binding succeed and private keys never persist in plaintext. Fail if invalid material unlocks, registers or persists in clear.

**Observation.** PARTIAL. Wrong-password and wrong-key/version cases recorded. Full vault inspection and device migration need targeted evidence. [results.json](evidence/2026-12-01-complete-demo/results.json) · [87-adversarial-crypto.txt](evidence/2026-12-01-complete-demo/87-adversarial-crypto.txt)

#### SR-05 Fresh proof, replay and logout

**Controls and tests.** M-02/M-04/M-06 · T07/T11/T12 · AT-05/AT-10. The title states the validation objective.

**Preconditions and procedure.** Use a synthetic IdP, active/expired sessions and distinct approval fixtures. 1. Exercise valid proofs. 2. Compare invalid, expired, repeated and concurrent proofs. 3. Check stale session authority after logout and count successful effects.

**Criteria.** Pass if a fresh valid proof has one effect and stale/invalid authority is rejected. Fail on repeated effect or successful post-logout use.

**Observation.** PASS. In the final browser run all 26 checks passed, including old-cookie replay after logout (401) ([final-demo results](evidence/2026-12-01-final-demo/results.json)). An HTTP run with five synthetic OIDC identities also passed login, invalid-CSRF denial, logout and replay. The earlier browser FAIL came from the test harness. The persistent profile kept `__Host-session` cookies for two origins, and the check picked a still-valid session from the other origin. The check now reads only the tested origin's cookie. The HTTP run also found a login defect. When an identity's display name was already held by another issuer/sub, the callback failed with 503. It now leaves the name unset and has a regression test. [89-security-probes.txt](evidence/2026-12-01-complete-demo/89-security-probes.txt) · [results.json](evidence/2026-12-01-complete-demo/results.json) · [demo-login.txt](evidence/2026-11-30/demo-login.txt) · [controls-results.json](evidence/2026-12-01-complete-demo/controls-results.json)

#### SR-06 Browser and CSRF controls

**Controls and tests.** M-06/M-11 · T11/T18 · AT-02/AT-05/AT-13. The title states the validation objective.

**Preconditions and procedure.** Use an active synthetic session and controlled test origins. 1. Compare authenticated mutations with valid, missing and invalid CSRF/Origin. 2. Render inert markup-like input. 3. Check effects and policy responses.

**Criteria.** Pass when legitimate mutations succeed, invalid context is denied, and displayed input remains text. Fail on state change outside policy or executable output.

**Observation.** PARTIAL. CSRF guard observed. Negative rendering and CSP coverage for all sinks remain incomplete. [demo-login.txt](evidence/2026-11-30/demo-login.txt) · [e2e.txt](evidence/2026-11-30/e2e.txt)

#### SR-07 Bound data and paths

**Controls and tests.** M-11 · T18/T22 · AT-03. The title states the validation objective.

**Preconditions and procedure.** Use disposable data services and inert syntax-marker fixtures. 1. Inspect bound queries and schema/path builders. 2. Check valid and out-of-contract data handling. 3. Verify that only intended rows/paths are affected.

**Criteria.** Pass when data stays data and allowed calls work. Fail on input selecting extra commands, unintended queries or arbitrary paths.

**Observation.** PASS for the executed API cases. SQL metacharacters, UNION/comment text, encoded and raw path traversal, and script markup in resource IDs were rejected with 4xx responses and returned no data or 500. SQL and command-like text in the cursor and limit parameters was rejected with 400. Writes without a CSRF token or with a foreign Origin were rejected with 403, and the session and store stayed healthy afterwards. Inert rendering in the browser is covered under SR-06. [89-security-probes.txt](evidence/2026-12-01-complete-demo/89-security-probes.txt) · [quality-gate.txt](evidence/2026-11-30/quality-gate.txt) · [83-final-frontend-static-checks.txt](evidence/2026-12-01-complete-demo/83-final-frontend-static-checks.txt)

#### SR-08 Distinct privileges and checkpoint writer scope

**Controls and tests.** M-07/M-09 · T17/T15 · AT-08/AT-11. The title states the validation objective.

**Preconditions and procedure.** Provision isolated runtime, migration, KMS/cleanup and checkpoint roles. 1. Check intended operations. 2. Compare attempts outside their allowed scope, including audit and anchor replacement. 3. Re-read with the independent verifier.

**Criteria.** Pass if intended operations succeed, ordinary runtime cannot administer or rewrite, and writer replacement is refused. Fail on excess privilege or admin fallback.

**Observation.** PARTIAL. Restricted E2E and WORM checks observed. The hosted insert-only policy was verified over the real Storage API with scoped test identities. Application-host isolation remains unverified. [Supabase permissions](evidence/2026-12-01-supabase-checkpoints.md). [e2e.txt](evidence/2026-11-30/e2e.txt) · [85-kms-envelopes-worm.txt](evidence/2026-12-01-complete-demo/85-kms-envelopes-worm.txt)

#### SR-09 Crypto-shredding and backup boundary

**Controls and tests.** M-05 · T09/T10 · AT-07/AT-16. The title states the validation objective.

**Preconditions and procedure.** Use disposable KE versions and separate synthetic application-only and KMS backups. 1. Record valid pre-deletion access. 2. Verify authorised destruction and loss of access. 3. Restore the application-only copy. 4. Assess recoverable KE backups separately.

**Criteria.** Pass if controlled application backups remain unreadable and KE custody is recorded. Fail if an in-scope backup restores access. Existing external copies are a stated limit.

**Observation.** PARTIAL. Destruction, unreadable envelopes and cleanup observed. No full backup/restore or independent recovery-custody proof. [demo-envelopes.txt](evidence/2026-11-30/demo-envelopes.txt) · [88-shared-deletion-completed.txt](evidence/2026-12-01-complete-demo/88-shared-deletion-completed.txt)

#### SR-10 Audit integrity and freshness

**Controls and tests.** M-08/M-09/M-10 · T13/T15/T16 · AT-08/AT-12/AT-15. The title states the validation objective.

**Preconditions and procedure.** Use an ordered synthetic export, trusted signer and externally kept latest state. 1. Verify the valid control. 2. Compare the invalid and stale cases in section 4.1. 3. Check alerts and unresolved intent states.

**Criteria.** Pass if valid anchored history verifies and bad, absent, stale or divergent evidence is distinguishable. Fail on false valid status or missing required alert.

**Observation.** PARTIAL. Live local chain/checkpoint and disposable altered, missing and reordered events were checked. A fork that diverges after the anchor was rejected against the signed checkpoint in verifier tests ([91-audit-reorder-fork.txt](evidence/2026-12-01-complete-demo/91-audit-reorder-fork.txt)). An independently held latest state and freshness alerts remain unverified. [84-audit-tamper-disposable.txt](evidence/2026-12-01-complete-demo/84-audit-tamper-disposable.txt) · [86-live-audit-chain.txt](evidence/2026-12-01-complete-demo/86-live-audit-chain.txt)

#### SR-11 Streaming bounds and inactive object safety

**Controls and tests.** M-11 · T19/T20/T24 · AT-10. The title states the validation objective.

**Preconditions and procedure.** Use explicit limits and valid/incomplete synthetic files. 1. Compare boundary-sized and oversized input. 2. Check incomplete requests including absent Content-Length. 3. Read back only active state and observe parser bounds.

**Criteria.** Pass if accepted inputs stay within limits, rejected inputs stop within bounds and incomplete data is inaccessible. Fail on availability-limit bypass or partial active data.

**Observation.** PASS for the executed deployed cases. A body above 12 MiB and a 13 MiB chunked upload without Content-Length were stopped with 413. Duplicate, unknown and missing parts and invalid UTF-8 were rejected with 422. The user's file count was unchanged afterwards. Memory and concurrency behaviour were not measured. [89-security-probes.txt](evidence/2026-12-01-complete-demo/89-security-probes.txt) · [82-final-backend-with-audit.txt](evidence/2026-12-01-complete-demo/82-final-backend-with-audit.txt)

#### SR-12 Consistent retries and failure recovery

**Controls and tests.** M-05/M-08/M-10/M-11 · T13/T14/T16/T19 · AT-09/AT-15. The title states the validation objective.

**Preconditions and procedure.** Use disposable PostgreSQL and dependency fault fixtures. 1. Compare identical/conflicting retries and concurrent workers. 2. Interrupt activation or dependency confirmation. 3. Inspect logical operation, audit and terminal state after recovery.

**Criteria.** Pass with one scoped success, rejected conflict and no stale or unaudited activation. Fail on duplicates, lost required audit or reported success after failure.

**Observation.** PARTIAL. Direct upload retry and restricted activation were observed. Complete cross-store recovery and timed alerts are outstanding. [controls-results.json](evidence/2026-12-01-complete-demo/controls-results.json) · [e2e.txt](evidence/2026-11-30/e2e.txt)

#### SR-13 Peer authentication and exposure

**Controls and tests.** M-07 · T23 · AT-11/AT-13. The title states the validation objective.

**Preconditions and procedure.** Use approved test origins, expected certificate chain and public/internal interfaces. 1. Confirm intended positive routes. 2. Check disallowed exposure and untrusted TLS fixtures. 3. Compare results with deployment policy.

**Criteria.** Pass when intended peers validate and private ports/administration stay private. Fail on wrong-peer acceptance or unintended exposure.

**Observation.** PARTIAL. TLS service E2E and a public administration posture control passed in their setups. Full certificate/interface matrix needs final deployment evidence. [e2e.txt](evidence/2026-11-30/e2e.txt) · [controls-results.json](evidence/2026-12-01-complete-demo/controls-results.json)

#### SR-14 Secret hygiene and correlation limits

**Controls and tests.** M-07/M-11 · T17/T22/T15 · AT-02/AT-11/AT-14. The title states the validation objective.

**Preconditions and procedure.** Use synthetic secret markers and role-limited logs. 1. Inspect responses, logs, repo and screen captures. 2. Verify scanner results on inert fixtures. 3. Compare verifier/auditor and ordinary account projections.

**Criteria.** Pass for exercised surfaces when secrets and sensitive file values are absent and audit fields are scoped. Fail on sensitive disclosure or unexpected visibility.

**Observation.** PARTIAL. Security suite has five skips and audit projection controls passed. Producer fields/IP retention and artefact review remain separate. [security.txt](evidence/2026-11-30/security.txt) · [controls-results.json](evidence/2026-12-01-complete-demo/controls-results.json)

#### SR-15 Minimum coalition

**Controls and tests.** M-04 · T06/T07/T09 · AT-06/AT-16. The title states the validation objective.

**Preconditions and procedure.** Use distinct authorised test key holders and a versioned share distribution. 1. Compare k−1 and k valid shares. 2. Check duplicate/wrong-distribution fixtures and alternative wrapper paths. 3. Verify the deletion quorum separately.

**Criteria.** Pass if fewer than k cannot recover, k can recover matching bytes, and no owner or administrative shortcut works. Fail on sub-threshold access or unauthorised reconstruction.

**Observation.** PARTIAL. 2-of-3 and 3-of-3 browser positives/denials were recorded. An exhaustive 3-of-5 library run opened all 16 subsets of size 3 to 5. All 10 pairs were refused, and still failed the content tag when k was forced to 2. All 10 mixed-distribution triples failed ([90-shamir-3of5-exhaustive.txt](evidence/2026-12-01-complete-demo/90-shamir-3of5-exhaustive.txt)). Exhaustive wrapper routes and expiry remain planned. [results.json](evidence/2026-12-01-complete-demo/results.json) · [controls-results.json](evidence/2026-12-01-complete-demo/controls-results.json)

#### SR-16 Revocation and rollback resistance

**Controls and tests.** M-02/M-04/M-09 · T02/T08/T15/T21 · AT-12/AT-08. The title states the validation objective.

**Preconditions and procedure.** Use two valid revisions, older keys/recipient state and a trusted latest checkpoint. 1. Confirm matching historical and current controls. 2. Compare stale material in a newer context. 3. Check a former recipient's authority for the new revision.

**Criteria.** Pass if stale material and revoked recipients cannot satisfy the new context. Fail if rollback or revoked access succeeds. Prior plaintext copies remain outside scope.

**Observation.** PARTIAL. Mismatched old-key/context cases rejected offline; full live revocation/rekey and retained-checkpoint rollback remain unverified. [87-adversarial-crypto.txt](evidence/2026-12-01-complete-demo/87-adversarial-crypto.txt)

#### SR-17 Audit continuity during outage

**Controls and tests.** M-10 · T25 · AT-15. The title states the validation objective.

**Preconditions and procedure.** Use a disposable durable contingency, synthetic outage and known event ID. 1. Interrupt append during a critical operation. 2. Observe suspension and restart. 3. Recover and validate the contingency. 4. Compare matching and conflicting event receipts.

**Criteria.** Pass if required evidence survives, no unaudited action succeeds, resumption follows validation and a conflict is reported. Fail on evidence loss, premature success or a silent conflict.

**Observation.** NOT EXECUTED as a complete scenario. Backend aggregate supports narrower transactional behavior only. [82-final-backend-with-audit.txt](evidence/2026-12-01-complete-demo/82-final-backend-with-audit.txt)

#### SR-18 Deletion state and failure semantics

**Controls and tests.** M-05 · T26 · AT-09/AT-16. The title states the validation objective.

**Preconditions and procedure.** Use disposable owner and shared files with a controllable worker and isolated KMS/storage. 1. Check normal and expired quorum. 2. Compare stale approvals and unconfirmed KE destruction. 3. Observe incomplete cleanup and subsequent completion.

**Criteria.** Pass if expiry has no destructive effect, invalid approvals are refused, unconfirmed KE destruction blocks access and incomplete cleanup cannot look complete. Fail on a false state.

**Observation.** PASS for the executed matrix. A live 3-of-3 run checked the request lifecycle ([controls-results.json](evidence/2026-12-01-final-demo/controls-results.json)). A second concurrent request got 409. The owner approving their own request got 403, and so did an approval for an old revision. An approval with a malformed policy digest got 422. A duplicate approval got 409. After the quorum expired, a late approval got 404, the file stayed readable (200) and a new request was accepted (201). The run found a defect. An expired PENDING request blocked new requests indefinitely (409), contrary to DEC4. Such requests now close as `EXPIRED` with an audit event. Live fault injection on the isolated demo covered shared files. With OpenBao stopped, an authorised deletion stayed `KE_DESTRUCTION_PENDING`, the file stayed blocked (recipient read 404) and storage was untouched. After OpenBao recovered, the deletion reached `DELETED`. With MinIO stopped, the KE was destroyed but the deletion stayed `CLEANUP_PENDING` (still after a further 20 s). After MinIO recovered, it reached `DELETED`. In both cases an independent check confirmed the KE lookup returns 404 and the ciphertext is absent. The fault tests used direct-shared files, which take the same deletion worker path as threshold files. [controls-results.json](evidence/2026-12-01-complete-demo/controls-results.json) · [88-shared-deletion-completed.txt](evidence/2026-12-01-complete-demo/88-shared-deletion-completed.txt)

#### SR-19 Limited institutional session

**Controls and tests.** M-06 · T27 · AT-01. The title states the validation objective.

**Preconditions and procedure.** Use an institutional synthetic account without keys. 1. Check allowed key setup and denied file operations. 2. Perform authenticated association. 3. Repeat with registered keys and correlate the audit transition.

**Criteria.** Pass if file operations are denied before association and permitted afterward within scope. Fail on premature file access, blocked intended setup or unrecorded transition.

**Observation.** PASS for the dedicated before/after case. A keyless synthetic OIDC account was denied file listing (403) but allowed to request key setup. An association signed by a different key was rejected (400). The correctly signed association succeeded, and file listing was then allowed. The audit log shows `file.route.get DENIED`, then `keys.register SUCCESS`, then `file.route.get SUCCESS`. Repeated logins also hit the OIDC start rate limit (429). [89-security-probes.txt](evidence/2026-12-01-complete-demo/89-security-probes.txt) · [01-fabio-sso-keys.png](evidence/2026-12-01-complete-demo/01-fabio-sso-keys.png) · [results.json](evidence/2026-12-01-complete-demo/results.json)

#### SR-26 Session lifecycle

**Controls and tests.** M-06 · T11/T11-b · AT-18.

**Preconditions and procedure.** Use a synthetic IdP. 1. Compare the session identifier before and after login and after key association. 2. Expire sessions by idle and absolute limits. 3. Log out and replay the old cookie.

**Criteria.** Pass if the identifier changes at login and privilege change, expired and logged-out sessions are rejected and the server-side record is gone. Fail if an old identifier or cookie is accepted.

**Observation.** PARTIAL. Logout invalidation and old-cookie replay (401) passed in the final browser run (see SR-22 and SR-05 records). Identifier rotation and idle/absolute expiry are NOT EXECUTED.

### 4.3 Threat-to-control and negative-test cross-reference

For assumptions, objectives and residual risks, see Deliverable 2 section 5. For the mechanism names and rationale, see Deliverable 3 sections 1 and 8.

| Threat | Requirements | Mechanisms and tests | Negative assertion |
| --- | --- | --- | --- |
| AT-01 | SR-03/SR-19 | M-06/M-07 · T04/T05/T27 | Disallowed owner/recipient and limited-session access. |
| AT-02 | SR-06/SR-14 | M-06/M-11 · T18/T22 | Inert markup safely rendered; unsafe context denied. |
| AT-03 | SR-07 | M-11 · T18/T22 | Inert input remains bounded data at persistence boundary. |
| AT-04 | SR-02/SR-04 | M-01/M-02 · T01/T02/T21/T24 | Changed context, signature or recipient binding rejected. |
| AT-05 | SR-05/SR-06/SR-22/SR-25 | M-02/M-04/M-06 · T07/T11/T12 | Invalid/reused proofs and stale session authority rejected. |
| AT-06 | SR-15/SR-20 | M-04 · T06/T07 | Sub-threshold, duplicate or wrong-distribution shares rejected. |
| AT-07 | SR-09 | M-05 · T09/T10 | Restored application-only copy stays unreadable after key destruction. |
| AT-08 | SR-08/SR-10/SR-23 | M-07/M-08/M-09/M-10 · T13/T15/T16/T17 | Invalid history, missing checkpoint, different signer or fork reported. |
| AT-09 | SR-12/SR-18 | M-05/M-08/M-11 · T13/T14/T19/T26 | Stale work, changed retry and partial activation rejected. |
| AT-10 | SR-11/SR-25 | M-06/M-11 · T12/T20 | Oversize input and expired or repeated challenges rejected. |
| AT-11 | SR-01/SR-08/SR-10/SR-13/SR-14 | M-01/M-03/M-07/M-09 · T01/T15/T17/T22/T23 | Out-of-scope privileges denied; direct storage sample is ciphertext. |
| AT-12 | SR-02/SR-10 | M-02/M-04/M-09 · T02/T08/T15/T21 | Historical revision or reference refused as current. |
| AT-13 | SR-01/SR-04/SR-06/SR-13 | M-01/M-03/M-07/M-11 · T03/T18/T22/T23 | Untrusted delivery, UI sinks and dependency gates checked. |
| AT-14 | SR-14/SR-21/SR-24 | M-06/M-07/M-11 · T12/T15/T17 | Unauthorised audit access and sensitive-field exposure checked. |
| AT-15 | SR-10/SR-17/SR-23 | M-08/M-10 · T13/T16/T25 | Suspension and conflicting-event rejection during recovery. |
| AT-16 | SR-05/SR-09/SR-18 | M-04/M-05/M-08 · T09/T10/T26 | Expired quorum, stale approvals and incomplete cleanup checked. |
| AT-17 | SR-04/SR-22 | M-03/M-06 · T03/T11 | An IdP session without the vault password opens no file. |
| AT-18 | SR-04 | M-03 · T03 | Wrong or missing vault password recovers no key; the loss is reported, not bypassed. |
| AT-19 | SR-14/SR-24 | M-07/M-11 · T15/T17 | Auditor view exposes no filename, IP or civil identity; ordinary users denied. |
| AT-20 | SR-02/SR-04/SR-20 | M-02/M-03/M-04 · T05/T07/T21 | Registration variant: unregistered or substituted key refused. Ephemeral-key swap refused: participants verify the initiator signature before forwarding a share (unit tests, 2026-12-06; not yet in a live browser run). Directory substitution (no fingerprint check) remains. |
| AT-21 | SR-08/SR-09/SR-18 | M-05/M-08 · T09/T17/T26 | Web role cannot advance a deletion; stale approvals invalidated; owner signature verified at request time, not re-verified by the worker (residual risk, Deliverable 2). |
| AT-22 | SR-09 | M-05 · T09/T10 | Accepted limit: material released before deletion is outside the guarantee; no response bodies logged. |
| AT-23 | SR-04/SR-06 | M-03/M-11 · T03/T18 | Vault encrypted at rest, keys cleared on logout/expiry; PBKDF2 cost on real devices not yet measured. |

## 5. Available evidence

The final evidence is listed below; Appendix B keeps the earlier collections for traceability.

- [Clean collection on the merged code, 2026-12-03](evidence/2026-12-03/INDEX.md) and [2026-12-01](evidence/2026-12-01/INDEX.md): all 10 suites pass (backend, infrastructure, security, quality gate, frontend, crypto gate, owner-flow E2E, demo login, envelopes, WORM).
- [Final browser run](evidence/2026-12-01-final-demo/results.json): 26/26 checks with screenshots in the [same folder](evidence/2026-12-01-final-demo/).
- [Final controls run](evidence/2026-12-01-final-demo/controls-results.json): 17/17, including SR-18 and KMS/storage fault injection.
- [Security probes](evidence/2026-12-01-complete-demo/89-security-probes.txt), [3-of-5](evidence/2026-12-01-complete-demo/90-shamir-3of5-exhaustive.txt), [audit reorder/fork](evidence/2026-12-01-complete-demo/91-audit-reorder-fork.txt) and [Supabase permissions](evidence/2026-12-01-supabase-checkpoints.md).

## 6. Conclusion

The plan defines 27 test scenarios that cover every functional requirement, every security requirement and every attack scenario of Deliverable 2. The executed tests show that the main guarantees hold in the demonstration environment: content and filenames reach the server only encrypted; tampered content is rejected before decryption; a collective file opens with `k` distinct approvals and never with fewer; deletion destroys the per-file KE and stays blocked rather than reporting false success when OpenBao or MinIO fail; logins reject replayed callbacks and challenges; and the audit verifier detects modified, missing, reordered and forked history.

The remaining work, in order of priority:

1. **T10** — restore an application backup after deletion, and document the effect of a KMS snapshot (SR-09).
2. **T25 / T16** — implement and test the audit outage contingency and freshness alerts (SR-17, SR-10).
3. Automatic publication of checkpoints to Supabase and a test with an independently held latest commitment (SR-10).
4. Full CSP and rendering-sink review (SR-06), and producer-by-producer audit field review (SR-14, SR-24).
5. Live revocation with re-encryption of a new revision (T08).

Remaining audit procedures are listed in Appendix A.

## References

- P. R. M. Inácio, Computer Systems Security, Lecture 9 (requirements, attacker modelling and validation), UBI, 2026/27.
- Deliverable 2 of this project: functional and security requirements (FR, SR) and attack scenarios (AT).
- Deliverable 3 of this project: security mechanisms (M-01 to M-11).
- OWASP Foundation, *Web Security Testing Guide*, version 4.2, https://owasp.org/www-project-web-security-testing-guide/
- Evidence index of the final collection: [evidence/2026-12-03/INDEX.md](evidence/2026-12-03/INDEX.md)

## Appendix A. Validation records by security requirement

The linked files are archived observations. Where a single requirement relies on several tests, broader acceptance requires all applicable conditions below. A recorded pass for one assertion does not extend to an unexecuted case.

### SR-01 Confidentiality and direct storage inspection

**Controls and tests.** M-01/M-03 · T01/T17 · AT-11/AT-13.

**Preconditions and procedure.** Use a registered synthetic owner, a known file and disposable object/DB fixtures. 1. Upload and download. 2. Compare recovered bytes. 3. Inspect the representative object directly with the authorised storage role, and inspect API, DB and audit fields.

**Criteria.** Pass if the browser alone recovers the original data and persisted objects and records contain no plaintext content, original name/MIME or plaintext DEK. Fail on exposure or byte mismatch.

**Observation.** PARTIAL. Storage ciphertext and owner flow observed. Full boundary capture and producer-field inspection outstanding. [05-storage-ciphertext.txt](evidence/2026-12-01-complete-demo/05-storage-ciphertext.txt) · [results.json](evidence/2026-12-01-complete-demo/results.json)

### SR-02 Authenticated content and signed context

**Controls and tests.** M-01/M-02 · T01/T02/T21/T24 · AT-04/AT-12.

**Preconditions and procedure.** Use a known authentic bundle, trusted key versions and independent expected bytes. 1. Verify and open the control. 2. Compare separate synthetic fixtures with changed ciphertext, nonce, tag, AAD or manifest/key context. 3. Observe whether usable plaintext is released.

**Criteria.** Pass if the valid control opens and every inconsistent fixture is rejected before use. Fail on accepted mismatch or plaintext release.

**Observation.** PARTIAL. Twenty-four synthetic adverse cases passed and a browser rejected modified stored content. A full live nonce/tag/AAD matrix and independent canonical vector remain open. [87-adversarial-crypto.txt](evidence/2026-12-01-complete-demo/87-adversarial-crypto.txt) · [results.json](evidence/2026-12-01-complete-demo/results.json)

### SR-03 Identity-scoped file access

**Controls and tests.** M-06/M-07 · T04/T05 · AT-01.

**Preconditions and procedure.** Prepare active/inactive files, owner, authorised recipient, uninvited user and unauthenticated/limited sessions. 1. Check permitted list/read/status/update operations. 2. Check equivalent scope for other actors. 3. Inspect responses and auditable denials.

**Criteria.** Pass if legitimate access works and out-of-scope requests reveal no protected objects or wrappers. Fail if a disallowed actor receives data or changes state.

**Observation.** PARTIAL. Cross-user API denial and positive owner/direct flows observed. Inactive and limited session combinations remain incomplete. [e2e.txt](evidence/2026-11-30/e2e.txt) · [results.json](evidence/2026-12-01-complete-demo/results.json)

### SR-04 Local private-key protection and binding

**Controls and tests.** M-02/M-03/M-06 · T03/T05/T12/T21 · AT-04/AT-13.

**Preconditions and procedure.** Use a synthetic key vault and registered/incorrect test credentials. 1. Reopen the vault with correct and incorrect passwords. 2. Compare an invalid vault and wrong key binding. 3. Inspect browser and server persistence.

**Criteria.** Pass if only correct recovery and authorised binding succeed and private keys never persist in plaintext. Fail if invalid material unlocks, registers or persists in clear.

**Observation.** PARTIAL. Wrong-password and wrong-key/version cases recorded. Full vault inspection and device migration need targeted evidence. [results.json](evidence/2026-12-01-complete-demo/results.json) · [87-adversarial-crypto.txt](evidence/2026-12-01-complete-demo/87-adversarial-crypto.txt)

### SR-05 Fresh and single-use collective approvals

**Controls and tests.** M-02/M-04 · T07 · AT-05.

**Preconditions and procedure.** Use a threshold file with three independent key holders. 1. Create a valid opening request and approvals. 2. Submit an expired request, an incorrectly signed request and approval, a replayed request and a duplicate approval. 3. Count successful effects.

**Criteria.** Pass if only fresh, correctly signed, distinct approvals count and every replay or duplicate is rejected. Fail on a repeated effect or an accepted stale approval.

**Observation.** PASS for the executed cases. Expired and incorrectly signed opening requests were refused (403). A replayed signed request was refused (409). An approval with an invalid signature was refused (403) and a duplicate approval was refused (409). The SR-18 run adds the equivalent deletion cases. [controls-results.json](evidence/2026-12-01-final-demo/controls-results.json)

### SR-06 Browser and CSRF controls

**Controls and tests.** M-06/M-11 · T11/T18 · AT-02/AT-05/AT-13.

**Preconditions and procedure.** Use an active synthetic session and controlled test origins. 1. Compare authenticated mutations with valid, missing and invalid CSRF/Origin. 2. Render inert markup-like input. 3. Check effects and policy responses.

**Criteria.** Pass when legitimate mutations succeed, invalid context is denied, and displayed input remains text. Fail on state change outside policy or executable output.

**Observation.** PARTIAL. Requests trying to change data without a CSRF token or from another site were blocked with 403, and the session stayed safe. Filenames containing HTML or JavaScript code were shown as plain text in the browser run. A review of the frontend display files (main.js, shared-flow.js) confirmed that user text is rendered with textContent; innerHTML is used only to clear containers. The demo ingress sets a Content Security Policy (`default-src 'self'; frame-ancestors 'none'`, see `infra/file-demo.py`); a captured response header is still needed to close this check. [89-security-probes.txt](evidence/2026-12-01-complete-demo/89-security-probes.txt) · [results.json](evidence/2026-12-01-final-demo/results.json)

### SR-07 Bound data and paths

**Controls and tests.** M-11 · T18/T22 · AT-03.

**Preconditions and procedure.** Use disposable data services and inert syntax-marker fixtures. 1. Inspect bound queries and schema/path builders. 2. Check valid and out-of-contract data handling. 3. Verify that only intended rows/paths are affected.

**Criteria.** Pass when data stays data and allowed calls work. Fail on input selecting extra commands, unintended queries or arbitrary paths.

**Observation.** PASS for the executed API cases. SQL metacharacters, UNION/comment text, encoded and raw path traversal, and script markup in resource IDs were rejected with 4xx responses and returned no data or 500. SQL and command-like text in the cursor and limit parameters was rejected with 400. Writes without a CSRF token or with a foreign Origin were rejected with 403, and the session and store stayed healthy afterwards. Inert rendering in the browser is covered under SR-06. [89-security-probes.txt](evidence/2026-12-01-complete-demo/89-security-probes.txt) · [quality-gate.txt](evidence/2026-11-30/quality-gate.txt) · [83-final-frontend-static-checks.txt](evidence/2026-12-01-complete-demo/83-final-frontend-static-checks.txt)

### SR-08 Distinct privileges and checkpoint writer scope

**Controls and tests.** M-07/M-09 · T17/T15 · AT-08/AT-11.

**Preconditions and procedure.** Provision isolated runtime, migration, KMS/cleanup and checkpoint roles. 1. Check intended operations. 2. Compare attempts outside their allowed scope, including audit and anchor replacement. 3. Re-read with the independent verifier.

**Criteria.** Pass if intended operations succeed, ordinary runtime cannot administer or rewrite, and writer replacement is refused. Fail on excess privilege or admin fallback.

**Observation.** PARTIAL. Restricted E2E and WORM checks observed. The hosted insert-only policy was verified over the real Storage API with scoped test identities. Application-host isolation remains unverified. [Supabase permissions](evidence/2026-12-01-supabase-checkpoints.md). [e2e.txt](evidence/2026-11-30/e2e.txt) · [85-kms-envelopes-worm.txt](evidence/2026-12-01-complete-demo/85-kms-envelopes-worm.txt)

### SR-09 Crypto-shredding and backup boundary

**Controls and tests.** M-05 · T09/T10 · AT-07/AT-16.

**Preconditions and procedure.** Use disposable KE versions and separate synthetic application-only and KMS backups. 1. Record valid pre-deletion access. 2. Verify authorised destruction and loss of access. 3. Restore the application-only copy. 4. Assess recoverable KE backups separately.

**Criteria.** Pass if controlled application backups remain unreadable and KE custody is recorded. Fail if an in-scope backup restores access. Existing external copies are a stated limit.

**Observation.** PARTIAL. Destruction, unreadable envelopes and cleanup observed. No full backup/restore or independent recovery-custody proof. [demo-envelopes.txt](evidence/2026-11-30/demo-envelopes.txt) · [88-shared-deletion-completed.txt](evidence/2026-12-01-complete-demo/88-shared-deletion-completed.txt)

### SR-10 Audit integrity and freshness

**Controls and tests.** M-08/M-09/M-10 · T13/T15/T16 · AT-08/AT-12/AT-15.

**Preconditions and procedure.** Use an ordered synthetic export, trusted signer and externally kept latest state. 1. Verify the valid control. 2. Compare the invalid and stale cases in section 4.1. 3. Check alerts and unresolved intent states.

**Criteria.** Pass if valid anchored history verifies and bad, absent, stale or divergent evidence is distinguishable. Fail on false valid status or missing required alert.

**Observation.** PARTIAL. Live local chain/checkpoint and disposable altered, missing and reordered events were checked. A fork that diverges after the anchor was rejected against the signed checkpoint in verifier tests ([91-audit-reorder-fork.txt](evidence/2026-12-01-complete-demo/91-audit-reorder-fork.txt)). An independently held latest state and freshness alerts remain unverified. [84-audit-tamper-disposable.txt](evidence/2026-12-01-complete-demo/84-audit-tamper-disposable.txt) · [86-live-audit-chain.txt](evidence/2026-12-01-complete-demo/86-live-audit-chain.txt)

### SR-11 Streaming bounds and inactive object safety

**Controls and tests.** M-11 · T19/T20/T24 · AT-10.

**Preconditions and procedure.** Use explicit limits and valid/incomplete synthetic files. 1. Compare boundary-sized and oversized input. 2. Check incomplete requests including absent Content-Length. 3. Read back only active state and observe parser bounds.

**Criteria.** Pass if accepted inputs stay within limits, rejected inputs stop within bounds and incomplete data is inaccessible. Fail on availability-limit bypass or partial active data.

**Observation.** PASS for the executed deployed cases. A body above 12 MiB and a 13 MiB chunked upload without Content-Length were stopped with 413. Duplicate, unknown and missing parts and invalid UTF-8 were rejected with 422. The user's file count was unchanged afterwards. Memory and concurrency behaviour were not measured. [89-security-probes.txt](evidence/2026-12-01-complete-demo/89-security-probes.txt) · [82-final-backend-with-audit.txt](evidence/2026-12-01-complete-demo/82-final-backend-with-audit.txt)

### SR-12 Consistent retries and failure recovery

**Controls and tests.** M-05/M-08/M-10/M-11 · T13/T14/T16/T19 · AT-09/AT-15.

**Preconditions and procedure.** Use disposable PostgreSQL and dependency fault fixtures. 1. Compare identical/conflicting retries and concurrent workers. 2. Interrupt activation or dependency confirmation. 3. Inspect logical operation, audit and terminal state after recovery.

**Criteria.** Pass with one scoped success, rejected conflict and no stale or unaudited activation. Fail on duplicates, lost required audit or reported success after failure.

**Observation.** PARTIAL. Direct upload retry and restricted activation were observed. Complete cross-store recovery and timed alerts are outstanding. [controls-results.json](evidence/2026-12-01-complete-demo/controls-results.json) · [e2e.txt](evidence/2026-11-30/e2e.txt)

### SR-13 Peer authentication and exposure

**Controls and tests.** M-07 · T23 · AT-11/AT-13.

**Preconditions and procedure.** Use approved test origins, expected certificate chain and public/internal interfaces. 1. Confirm intended positive routes. 2. Check disallowed exposure and untrusted TLS fixtures. 3. Compare results with deployment policy.

**Criteria.** Pass when intended peers validate and private ports/administration stay private. Fail on wrong-peer acceptance or unintended exposure.

**Observation.** PARTIAL. TLS service E2E and a public administration posture control passed in their setups. Full certificate/interface matrix needs final deployment evidence. [e2e.txt](evidence/2026-11-30/e2e.txt) · [controls-results.json](evidence/2026-12-01-complete-demo/controls-results.json)

### SR-14 Secret hygiene and correlation limits

**Controls and tests.** M-07/M-11 · T17/T22/T15 · AT-02/AT-11/AT-14.

**Preconditions and procedure.** Use synthetic secret markers and role-limited logs. 1. Inspect responses, logs, repo and screen captures. 2. Verify scanner results on inert fixtures. 3. Compare verifier/auditor and ordinary account projections.

**Criteria.** Pass for exercised surfaces when secrets and sensitive file values are absent and audit fields are scoped. Fail on sensitive disclosure or unexpected visibility.

**Observation.** PARTIAL. Security suite has five skips and audit projection controls passed. Producer fields/IP retention and artefact review remain separate. [security.txt](evidence/2026-11-30/security.txt) · [controls-results.json](evidence/2026-12-01-complete-demo/controls-results.json)

### SR-15 No threshold bypass

**Controls and tests.** M-04 · T06/T07/T09 · AT-06/AT-16.

**Preconditions and procedure.** Use distinct authorised test key holders and a versioned share distribution. 1. Compare k−1 and k valid shares. 2. Check duplicate/wrong-distribution fixtures and alternative wrapper paths. 3. Verify the deletion quorum separately.

**Criteria.** Pass if fewer than k cannot recover, k can recover matching bytes, and no owner or administrative shortcut works. Fail on sub-threshold access or unauthorised reconstruction.

**Observation.** PARTIAL. 2-of-3 and 3-of-3 browser positives/denials were recorded. An exhaustive 3-of-5 library run opened all 16 subsets of size 3 to 5. All 10 pairs were refused, and still failed the content tag when k was forced to 2. All 10 mixed-distribution triples failed ([90-shamir-3of5-exhaustive.txt](evidence/2026-12-01-complete-demo/90-shamir-3of5-exhaustive.txt)). Exhaustive wrapper routes and expiry remain planned. [results.json](evidence/2026-12-01-complete-demo/results.json) · [controls-results.json](evidence/2026-12-01-complete-demo/controls-results.json)

### SR-17 Audit continuity during outage

**Controls and tests.** M-10 · T25 · AT-15.

**Preconditions and procedure.** Use a disposable durable contingency, synthetic outage and known event ID. 1. Interrupt append during a critical operation. 2. Observe suspension and restart. 3. Recover and validate the contingency. 4. Compare matching and conflicting event receipts.

**Criteria.** Pass if required evidence survives, no unaudited action succeeds, resumption follows validation and a conflict is reported. Fail on evidence loss, premature success or a silent conflict.

**Observation.** NOT EXECUTED as a complete scenario. Backend aggregate supports narrower transactional behavior only. [82-final-backend-with-audit.txt](evidence/2026-12-01-complete-demo/82-final-backend-with-audit.txt)

### SR-18 Deletion state and failure semantics

**Controls and tests.** M-05 · T26 · AT-09/AT-16.

**Preconditions and procedure.** Use disposable owner and shared files with a controllable worker and isolated KMS/storage. 1. Check normal and expired quorum. 2. Compare stale approvals and unconfirmed KE destruction. 3. Observe incomplete cleanup and subsequent completion.

**Criteria.** Pass if expiry has no destructive effect, invalid approvals are refused, unconfirmed KE destruction blocks access and incomplete cleanup cannot look complete. Fail on a false state.

**Observation.** PASS for the executed matrix. A live 3-of-3 run checked the request lifecycle ([controls-results.json](evidence/2026-12-01-final-demo/controls-results.json)). A second concurrent request got 409. The owner approving their own request got 403, and so did an approval for an old revision. An approval with a malformed policy digest got 422. A duplicate approval got 409. After the quorum expired, a late approval got 404, the file stayed readable (200) and a new request was accepted (201). The run found a defect. An expired PENDING request blocked new requests indefinitely (409), contrary to DEC4. Such requests now close as `EXPIRED` with an audit event. Live fault injection on the isolated demo covered shared files. With OpenBao stopped, an authorised deletion stayed `KE_DESTRUCTION_PENDING`, the file stayed blocked (recipient read 404) and storage was untouched. After OpenBao recovered, the deletion reached `DELETED`. With MinIO stopped, the KE was destroyed but the deletion stayed `CLEANUP_PENDING` (still after a further 20 s). After MinIO recovered, it reached `DELETED`. In both cases an independent check confirmed the KE lookup returns 404 and the ciphertext is absent. The fault tests used direct-shared files, which take the same deletion worker path as threshold files. [controls-results.json](evidence/2026-12-01-complete-demo/controls-results.json) · [88-shared-deletion-completed.txt](evidence/2026-12-01-complete-demo/88-shared-deletion-completed.txt)

### SR-19 Limited institutional session

**Controls and tests.** M-06 · T27 · AT-01.

**Preconditions and procedure.** Use an institutional synthetic account without keys. 1. Check allowed key setup and denied file operations. 2. Perform authenticated association. 3. Repeat with registered keys and correlate the audit transition.

**Criteria.** Pass if file operations are denied before association and permitted afterward within scope. Fail on premature file access, blocked intended setup or unrecorded transition.

**Observation.** PASS for the dedicated before/after case. A keyless synthetic OIDC account was denied file listing (403) but allowed to request key setup. An association signed by a different key was rejected (400). The correctly signed association succeeded, and file listing was then allowed. The audit log shows `file.route.get DENIED`, then `keys.register SUCCESS`, then `file.route.get SUCCESS`. Repeated logins also hit the OIDC start rate limit (429). [89-security-probes.txt](evidence/2026-12-01-complete-demo/89-security-probes.txt) · [01-fabio-sso-keys.png](evidence/2026-12-01-complete-demo/01-fabio-sso-keys.png) · [results.json](evidence/2026-12-01-complete-demo/results.json)

### SR-20 Minimum coalition (r ≥ k)

**Controls and tests.** M-04 · T06/T07 · AT-06.

**Preconditions and procedure.** Use threshold files with k = 2 and k = 3 in the browser and a synthetic 3-of-5 distribution. 1. Open with exactly k distinct participants. 2. Try k − 1 shares, duplicates and shares from another distribution.

**Criteria.** Pass if k distinct valid contributions recover identical bytes and anything less fails. Fail if a sub-threshold group opens the file.

**Observation.** PASS for the executed cases. In the browser, 2-of-3 and 3-of-3 files opened only after the required approvals; one share (2-of-3) and two shares (3-of-3) were refused. The 3-of-5 run opened all 16 subsets of size 3 to 5 and refused all 10 pairs and all 10 mixed-distribution triples. [results.json](evidence/2026-12-01-final-demo/results.json) · [90-shamir-3of5-exhaustive.txt](evidence/2026-12-01-complete-demo/90-shamir-3of5-exhaustive.txt)

### SR-21 Persistent pseudonymous credential

**Controls and tests.** M-06 · T12/T15 · AT-14.

**Preconditions and procedure.** Enrol a synthetic pseudonymous user by invitation. 1. Log out and sign in again by signature. 2. Compare the account and audit actor. 3. Check that no civil-identity field is stored for this account.

**Criteria.** Pass if repeated sessions bind to the same pseudonymous account and the audit names the pseudonym. Fail on identity drift or a civil identity in the application audit.

**Observation.** PARTIAL. A wrong local password was refused and a correct signed re-login preserved the same identity, both for an existing vault and for a new enrolment. A used invitation could not enrol a second account (401). The pseudonymous audit actor is the pseudonym by design; a full review of every audit event for this account was not executed. [results.json](evidence/2026-12-01-final-demo/results.json) · [controls-results.json](evidence/2026-12-01-final-demo/controls-results.json)

### SR-22 OIDC validation and logout

**Controls and tests.** M-06 · T11 · AT-05.

**Preconditions and procedure.** Use the approved Authentik origin and synthetic accounts. 1. Complete the valid flow. 2. Submit invalid callbacks. 3. Log out and replay the old cookie.

**Criteria.** Pass if only a validated flow issues a session and a logged-out cookie is rejected. Fail on any session from an invalid callback or successful post-logout use.

**Observation.** PASS for the executed cases. Backend tests cover state, expired state, code replay, PKCE S256 and audience checks. In the final browser run all 26 checks passed, including old-cookie replay after logout (401) ([final-demo results](evidence/2026-12-01-final-demo/results.json)). An HTTP run with five synthetic OIDC identities also passed login, invalid-CSRF denial, logout and replay. The earlier browser FAIL came from the test harness. The persistent profile kept `__Host-session` cookies for two origins, and the check picked a still-valid session from the other origin. The check now reads only the tested origin's cookie. The HTTP run also found a login defect. When an identity's display name was already held by another issuer/sub, the callback failed with 503. It now leaves the name unset and has a regression test. [89-security-probes.txt](evidence/2026-12-01-complete-demo/89-security-probes.txt) · [results.json](evidence/2026-12-01-complete-demo/results.json) · [demo-login.txt](evidence/2026-11-30/demo-login.txt) · [controls-results.json](evidence/2026-12-01-complete-demo/controls-results.json)

### SR-23 Attributable audit record

**Controls and tests.** M-08/M-10 · T13/T15 · AT-08/AT-15.

**Preconditions and procedure.** Perform security-relevant operations with an institutional and a pseudonymous account. 1. Read the audit as an auditor. 2. Check that each operation has an event naming its actor.

**Criteria.** Pass if each tested operation produces an event bound to its actor. Fail on a missing or unattributed event.

**Observation.** PARTIAL. The SR-19 run recorded `file.route.get DENIED`, `keys.register SUCCESS` and `file.route.get SUCCESS` for one actor, and the auditor panel rendered real events. Not every operation type was enumerated. [89-security-probes.txt](evidence/2026-12-01-complete-demo/89-security-probes.txt) · [controls-results.json](evidence/2026-12-01-final-demo/controls-results.json)

### SR-24 Audit data minimisation

**Controls and tests.** M-07/M-11 · T15/T17 · AT-14.

**Preconditions and procedure.** Read audit events through the auditor API and compare their fields with the requirement.

**Criteria.** Pass if events contain no original filename and no civil identity of pseudonymous users. Fail on either.

**Observation.** PARTIAL. The auditor API returned only `action`, `actor`, `id`, `outcome`, `resource_id`, `resource_type` and `timestamp`; filenames are encrypted in the browser and never reach the server. Ordinary users were denied the global audit (403). The raw ledger columns were not reviewed event by event. [controls-results.json](evidence/2026-12-01-final-demo/controls-results.json)

### SR-25 Single-use pseudonymous login challenge

**Controls and tests.** M-06 · T12 · AT-05/AT-10.

**Preconditions and procedure.** Use a registered pseudonymous key. 1. Sign in with a fresh challenge. 2. Submit wrong proofs, an expired or tampered challenge and a replay.

**Criteria.** Pass if one valid proof gives one session, the challenge is consumed, and failures stop after the attempt limit. Fail on reuse or unlimited attempts.

**Observation.** PASS for the executed cases. The live signed login succeeded for an existing vault and a new enrolment. Backend tests show that five wrong proofs consume the challenge. Client tests reject challenges with the wrong domain, mode, key, account or expiry before signing. [Final collection](evidence/2026-12-03/INDEX.md) · [results.json](evidence/2026-12-01-final-demo/results.json)

## Appendix B. Earlier evidence collections

The paragraphs below describe earlier runs and are kept for traceability; where they disagree with the final evidence, the final evidence applies.


The [2026-11-30 evidence collection](evidence/2026-11-30/INDEX.md) records 404 backend passes and 25 subtests, 82 frontend passes, 78 infrastructure cases and 25 security cases discovered (20 passed, five skipped). Its 25/25 owner-only integration checks ran against disposable PostgreSQL, MinIO and OpenBao. The collection states its revision had local changes.

The [evidence review](EVIDENCE-REVIEW.md) explains how the December runs supersede these. Earlier attempts that contained a failure (for example the first logout replay check, later traced to the test harness) are kept but do not count as evidence for the final flow.

| Evidence / recorded scope | Recorded result | What it does not establish |
| --- | --- | --- |
| [Crypto integration, 2026-11-27](../../reviews/CRYPTO-INTEGRATION-2026-11-27.md) | 36 frontend Node tests, seven pre-fix failures reproduced, then actual JS upload output accepted by Python schemas/JCS/hash/signature verification; 291 offline backend tests and 24 subtests passed. | Real browser/API orchestration, complete sharing/deletion, audited production Shamir or independently accepted password/KDF parameters. PostgreSQL modules were not rerun for this frontend-only source increment. |
| Lifecycle workers and read path, 2026-11-27 (`backend/tests/test_file_lifecycle_workers.py`, `test_owner_file_service.py`, `test_kms_workloads.py`, `test_audit_checkpoints.py`) | 382 backend tests and 25 subtests passed with disposable PostgreSQL 17; Alembic upgrade/downgrade/upgrade passed. Covers provisioner scope and retry spacing, full owner-only deletion with audit order, unconfirmed KE destruction and cleanup, stale leases, wrong owner, audit failure, tampered stored artifacts and paginated listing. | Real KMS/storage (doubles used), collective deletion, the signed deletion request/route, T25 or T27. |
| Real-service E2E, 2026-11-27 (`infra/e2e-owner-flow.py`) | 21/21 checks against real disposable PostgreSQL, MinIO (TLS) and OpenBao (TLS) with the real migrations, restricted grants and workload policies: partial T01 (API-level), T04 (cross-user), T06/T11-adjacent CSRF denial, T09/T26 owner-only deletion, T17 (web role cannot advance deletion). Found and fixed a privilege bug. | Browser crypto, OIDC login, tampering through the UI, restore/backup (T10), collective sharing/deletion. |
| Isolated file deployment, 2026-11-27 ([infra/FILE-DEMO.md](../../../infra/FILE-DEMO.md)) | Through the HTTPS ingress: upload 202 → provisioner → 201, byte-identical download, test files not served; deletion requested by the web role completed to `DELETED` by the deleter container. | Same browser/OIDC limits; a single-share demo OpenBao is not the project custody model. |
| Live file deployment scenarios, 2026-11-29 (`infra/file-demo.py scenario envelopes` / `worm`) | **Envelopes:** three participants' RSA-encrypted shares Transit-protected under one file KE. Each unwraps only its own; one envelope presented as another participant's is refused by OpenBao; after the deleter destroys the KE, 3/3 envelopes are unreadable. **WORM anchor:** a signed-checkpoint placeholder is written once; rewriting is refused. The MinIO administrator's delete, governance-bypass delete and retention shortening are all refused ("Object is WORM protected"); the original bytes are intact. Backend suite: 404 passed, including the deletion provisioning-grace and KE re-confirmation tests. | That run did not cover real sharing routes/quorum or signed checkpoint verification. Later scoped evidence appears above. |
| [Backend completion, 2026-11-27](../../reviews/BACKEND-COMPLETION-VALIDATION-2026-11-27.md) | 355 backend tests and 24 subtests passed with disposable PostgreSQL, including auth/session tests, concurrency, atomic audit rollback and actual secure-table grants; fresh Alembic upgrade and Linux image build passed. | Live Authentik/browser flow, real MinIO/OpenBao orchestration, provisioner handoff, sharing/deletion or independent human acceptance. |
| [Storage adapter record, 2026-11-25](../05-ai-usage/fabio-interactions/2026-11-25-storage-adapter.md) | 14 isolated tests; recorded real restricted MinIO synthetic put/get/duplicate/delete checks. | Browser encryption, user auth, persistent upload orchestration or full T01. |
| Benedita's Contract branch record, 2026-11-25 | 21 schema/owner-policy tests recorded at Contract 67562b6; modules are also in main's later test aggregate. | Signature verification, streaming parser, OIDC, ORM or complete T04/T20. |
| [Upload recovery record, 2026-11-26](../05-ai-usage/fabio-interactions/2026-11-26-upload-recovery.md) | 23 coordinator recovery cases with simulated interfaces, within the historical 97-test aggregate. | Real database locking/transactions, KMS/S3 crash recovery or full T14/T19. |
| [Branch review, 2026-11-27](../../history/reviews/BRANCH-REVIEW-2026-11-27.md) | Main: 103 backend tests plus 20 subtests; 66 infrastructure tests. Original crypto encoding failed syntax, with additional limited copied-source diagnostics. | An integrated backend/browser workflow; teammate DB-dependent tests were not run in that review. |
| [CI evidence, 2026-11-27](../../../security/CI.md) | Fresh backend dependencies passed 103 tests plus 20 subtests; 23 security tests ran, 22 passed/one Windows symlink skip; six Node gate fixtures passed; lint/static checks and dependency consistency passed. Audits reported no known vulnerabilities at that time. | GitHub/Linux/PostgreSQL service execution, required-check enforcement, complete application JS/crypto tests or absence of all vulnerabilities. |
| Same CI evidence | Gitleaks history scan: 30 commits, no findings; temporary Git-selected current source scan: no findings. The real scoped-exception positive/negative tests ran. | Secrets outside scanned Git content or assurance that credentials leaked elsewhere never existed. |
| [OpenBao recovery record](../../history/planning/OPENBAO-RECOVERY-PLAN.md) and [custody record](../../operations/OPENBAO-CUSTODY-RECORD.md) | Historical recovery/retirement evidence is documented; independent custody is explicitly incomplete. | Fresh live state, human distribution of shares or full T10 restore/destruction coverage. |

Counts are overlapping historical snapshots and must not be added together as independent test totals. Dependency deprecation warnings and the Windows symlink skip remain visible limitations. The later crypto import activates the crypto gate; earlier NOT APPLICABLE results describe the preceding source snapshot, not passed application cryptography tests.

## Appendix C. Execution record template

Each new execution is recorded with the fields below.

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
