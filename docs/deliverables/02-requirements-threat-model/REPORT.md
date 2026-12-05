# Deliverable 2 — Functional and Security Requirements and Threat Model

**Project:** Perdeu-se na Cloud — Secure Cloud File Storage with Advanced Sharing  
**Course:** Computer Systems Security, University of Beira Interior, 2026/27  
**Coordinator:** Matilde  
**Contributors:** Alessandra, Daniel  
**Version:** 2026-12-05

**AI usage declaration:** Fábio used Codex to organise existing requirements and attack analysis into this draft. Fábio also used Claude Code (Anthropic, Claude Opus 5.5) for later edits, analysis and code changes referenced by this document ([record](../05-ai-usage/fabio-interactions/2026-11-27-claude-code-session.md)). This includes the anonymity/traceability analysis that informs FR-02. The requirement IDs below are editorial identifiers for traceability, not additional team-approved functionality. See [Deliverable 5](../05-ai-usage/REPORT.md). Benedita used OpenAI Codex on to compare assignment coverage with the accepted architecture and record her final decision on identity escrow; she reviewed and confirmed the resulting changes as coordinator.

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

## 1. Scope, terminology and assumptions

The full system must meet the cloud-storage scenario, including institutional and pseudonymous authentication, advanced sharing, cryptographic deletion and traceable audit. Owner-only upload/download is the first implementation phase, not the entire assignment scope. The professor's clarification changes the collective opening condition to **at least k participants**.

**Group access.** The assignment defines group access as “um número de utilizadores inferior ou igual a um valor previamente definido”. Read literally as r ≤ k, this condition could allow a group with fewer than `k` users to open the file. We interpret the professor's clarification as requiring r ≥ k, where `r` is the number of distinct users who have provided valid contributions to open the file and `k` is the required threshold. Shamir's k-of-n secret-sharing scheme implements this interpretation: fewer than `k` valid shares cannot reconstruct the secret, while `k` or more can.

**Pseudonymous access (R-D).** “Anonimato com rastreabilidade” means users of the system interact using a persistent pseudonym and their actions can be traced back to that credential. This is not a claim of network anonymity: timing, IP addresses, invitations or external information may still identify a person. The application deliberately holds no civil-identity mapping or escrow mechanism capable of unmasking the credential holder (see [section 6](#6-design-constraints-and-unresolved-items)).

**Professor's clarification.** The [meeting record M04](../../history/meetings/SPRINT-01-MEETING-NOTES.md#requirement-clarification-confirmed-by-the-professor) records that Fábio supplied an image of the professor's clarification, dated 2026-11-21. The email carries no visible date, so this date must be checked against the original correspondence before submission.


An authenticated identity is not automatically authorised for a file. A pseudonym is a persistent cryptographic credential, not a claim of network anonymity or an untraceable civil identity. An active file has passed required validation, storage, persistence and durable audit; pending data must not be accessible through normal file routes.

Threat assumptions:

- Users' browsers and random-number generators behave correctly unless endpoint compromise is explicitly considered.
- Public-key registration, identity-provider configuration, trusted CA roots and verifier trust state are established through authenticated administration.
- The application host, cloud storage and network may be attacked. Some protections limit a compromised service identity; they do not defeat full host/root control.
- Threshold secrecy assumes fewer than `k` participant shares are compromised and no bypass DEK copy exists.
- Deletion assumes no recoverable KE copy or previously released decryption material remains within the claimed boundary.
- Audit verification assumes an independently trusted checkpoint/public-key history. A hash chain alone cannot prove that omitted events ever occurred.

## 2. Functional requirements

| ID | Requirement and acceptance condition | Implementation status |
| --- | --- | --- |
| FR-01 | Institutional users can establish and terminate an application session through the selected OIDC provider; unvalidated callbacks issue no session. | Implemented |
| FR-02 | Invited pseudonymous users can register keys and authenticate by proof of possession; actions remain linked to their persistent credential. | Implemented |
| FR-03 | An owner can upload a locally encrypted file and encrypted filename/MIME; only a completed operation yields an active file. | Implemented |
| FR-04 | An owner can list active file references and retrieve protected metadata/content; the browser recovers identical original bytes. | Implemented |
| FR-05 | A direct authorised recipient can recover the file DEK through their protected wrapper; unrelated users cannot. | Implemented |
| FR-06 | A collective file opens only with at least `k` valid, distinct participant contributions, with 2 ≤ k ≤ n ≤ 10 in the prototype. | Implemented |
| FR-07 | Authorised deletion removes the per-file KE and records final state; collective deletion requires owner plus `k−1` approvals. | Implemented |
| FR-08 | Every in-scope authentication, file-lifecycle, sharing, deletion and audit-administration operation produces an attributable audit record; the resulting history has externally verifiable checkpoints. | Audit mechanisms implemented; complete operation coverage and outage contingency remain incomplete |
| FR-09 | The originator can investigate the status of a logical upload and re-attempt it. Duplicate files will not be activated nor will there be multiple success messages. *Supporting requirement, inferred from the need to allow re-attempts and recovery from uploads.* | Implemented |
| FR-10 | It is possible to re-create a specific local environment and to perform controlled recovery, without exposing administrative credentials in Git. *Supporting requirement, inferred from the need for repeatable environments and controlled recovery.* | Implemented |

## 3. Security requirements

Each security requirement states its origin (assignment requirement R-A to R-E, or the threat it was derived from), the property it protects and its priority. Deliverable 4 maps each one to tests.

| ID | Requirement | Origin | Property | Priority | Statement | Design control |
| --- | --- | --- | --- | --- | --- | --- |
| SR-01 | No plaintext reaches the server | R-A | Confidentiality | High | The system shall prevent file content, original filename, MIME type and plaintext DEKs from being sent to or persisted by the API or storage. | Client-side AES-GCM; protected key wrappers |
| SR-02 | Reject altered content or context | R-A, AT-04 | Integrity | High | The system shall reject altered ciphertext, AAD or signed file context before presenting usable plaintext. | GCM authentication, signed manifest and hashes |
| SR-03 | Authorisation on every file operation | R-A, AT-01 | Confidentiality | High | The system shall check the authenticated identity, access policy and active state for every protected file operation. | Fail-closed authorisation checks |
| SR-04 | Encrypted local private keys | R-A, R-D, AT-04 | Confidentiality | High | The system shall keep private keys encrypted in browser storage and register only authenticated public-key versions with the server. | Local key vault and proof of possession |
| SR-05 | Single-use collective approvals | R-C, AT-05 | Integrity | High | The system shall reject expired or previously consumed collective approvals and prevent their replay. | Context-bound approval, expiry and atomic single-use state |
| SR-06 | CSRF/Origin checks and safe rendering | R-A, AT-02 | Integrity | Medium | The system shall reject state-changing requests without valid CSRF/Origin protections and render untrusted data as text. | CSRF and Origin checks; safe DOM rendering |
| SR-07 | No injection | AT-03 | Integrity | Medium | The system shall ensure that untrusted input cannot be interpreted as SQL, shell commands, source code or arbitrary storage paths. | Bound queries, strict schemas and fixed command arguments |
| SR-08 | Separated service privileges | R-A, AT-11 | Integrity | Medium | Ordinary runtime credentials shall not permit modification of security-critical service configuration or unauthorised key administration. | Separate service identities and explicit grants |
| SR-09 | Deletion survives backups | R-B, AT-07 | Secure deletion | High | The system shall ensure that restoring database or object-store copies alone cannot restore access to a cryptographically deleted file. | Per-file KE destruction and defined recovery boundary |
| SR-10 | Tamper-evident audit | R-E, AT-08 | Auditability | High | The system shall detect alteration, reordering or truncation of audit records through a trusted checkpoint. | Hash chain, signatures and independently retained checkpoints |
| SR-11 | Upload size limits | AT-10 | Availability | Medium | The system shall enforce request, part, count and schema limits while receiving uploads. | Streaming limits and bounded parsing |
| SR-12 | One success per logical upload | AT-09 | Integrity | Medium | The system shall not report successful file activation more than once for the same logical upload. | Idempotency, persistent reservations and worker fencing |
| SR-13 | Authenticated TLS, no exposed services | R-A, AT-11 | Confidentiality | Medium | The system shall authenticate peers on protected connections and prevent unintended public exposure of internal data services. | TLS and network exposure policy |
| SR-14 | No secrets in logs or errors | R-D, R-E, AT-14 | Confidentiality | Medium | The system shall prevent logs and error output from disclosing credentials, private keys or sensitive identity information. | Redaction and safe error handling |
| SR-15 | No threshold bypass | R-C, AT-06 | Confidentiality | High | The system shall provide no owner-only or administrative application path that bypasses a collective sharing threshold. | Share-only DEK representation and signed policy |
| SR-17 | No operation without audit evidence | R-E, AT-15 | Auditability | High | The system shall not complete an auditable operation without durable audit evidence; it shall suspend such operations if audit persistence is unavailable. | Durable outbox and suspension gate |
| SR-18 | Explicit deletion states | R-B, AT-16 | Secure deletion | High | The system shall keep deletion outcomes explicit: expired quorum does not delete, stale approvals are invalidated, and incomplete cleanup remains pending. | Deletion state machine and reconciliation |
| SR-19 | Limited session without keys | R-D, AT-01 | Authenticity | Medium | An institutional session without registered keys shall be limited to key registration and association, and shall not permit file operations. | Limited-session scope check |
| SR-20 | At least k participants (r ≥ k) | R-C, AT-06 | Confidentiality | High | The system shall open a collectively shared file only when at least `k` distinct authorised participants have provided valid contributions (r ≥ k): fewer than `k` shares shall not reconstruct the DEK, and duplicate, forged or mismatched shares shall be rejected. | Shamir `k`-of-`n`, distinct-share validation and distribution binding |
| SR-21 | Persistent pseudonym | R-D, AT-14 | Traceability, anonymity | High | The system shall link each pseudonymous user's operations to one persistent pseudonymous credential without exposing civil identity in the application audit trail. | Persistent pseudonymous key and restricted identity data |
| SR-22 | Validated OIDC login | R-D, AT-05 | Authenticity | High | The system shall validate OIDC state, nonce, PKCE and token claims before issuing an institutional session. | OIDC callback validation |
| SR-23 | Attributable audit records | R-E, AT-08, AT-15 | Auditability, traceability | High | The system shall create an attributable audit record for every in-scope authentication, file access (success or denial), sharing, approval, deletion and audit-administration operation by either identity model, identifying the actor by institutional identity or pseudonymous credential. | Mandatory event creation and actor binding |
| SR-24 | No filenames or civil identity in audit | R-D, R-E, AT-14 | Confidentiality, anonymity | Medium | Audit records shall not contain original filenames or the civil identity of pseudonymous users. | Opaque file references and data minimisation |
| SR-25 | Single-use pseudonymous challenge | R-D, AT-05, AT-10 | Authenticity | High | The system shall authenticate pseudonymous login using a single-use, short-lived challenge bound to the session, and shall limit failed attempts. | Session-bound challenge, expiry, atomic single-use consumption and attempt limit |

Assignment origins (section 4, using the report guide's labels): **R-A**, security by default for file exchange and cloud storage; **R-B**, prevent recovery after cryptographically secure deletion; **R-C**, collective opening at the minimum threshold, as clarified in M04; **R-D**, unified or pseudonymous authentication with traceability; **R-E**, traceability and audit integrity for either identity model. R-E is addressed through detection against trusted checkpoints, with the limitations in AT-08.

For SR-07, SR-11 and SR-12, the origin is the threat indicated (AT-03, AT-10 and AT-09 respectively), not a direct attribution to the assignment text. SR-16 is withdrawn; its former limitation is recorded in the [design constraints](#6-design-constraints-and-unresolved-items).

### 3.1 Coverage

| Assignment requirement | Covered by SRs | Justification |
| --- | --- | --- |
| R-A — “segurança por defeito; troca segura e armazenamento seguro na cloud” | SR-01 to SR-04, SR-06, SR-08, SR-13 | These SRs protect file confidentiality, integrity, key handling, access control and protected communications. SR-07 is threat-derived from AT-03 and supports safe implementation of R-A. |
| R-B — “ficheiros eliminados não podem ser recuperados, de forma criptográfica” | SR-09, SR-18 | SR-09 defines the recovery guarantee; SR-18 requires an unambiguous deletion state and completed cleanup. |
| R-C — “um número de utilizadores inferior ou igual a um valor previamente definido” and professor clarification | SR-05, SR-15, SR-20 | SR-20 states the `k`-of-`n` security condition; SR-15 prevents bypass; SR-05 protects approvals against replay. |
| R-D — “autenticação unificada para uns; anonimato com rastreabilidade para outros” | SR-04, SR-14, SR-19, SR-21, SR-22, SR-24, SR-25 | SR-22 covers OIDC validation; SR-21 defines persistent pseudonymous traceability; SR-25 covers freshness of pseudonymous authentication. The adopted interpretation deliberately excludes civil-identity escrow, as recorded in §6. |
| R-E — “todos os ficheiros e operações rastreáveis e auditáveis com imutabilidade, para ambos os modelos” | SR-10, SR-14, SR-17, SR-23, SR-24 | These SRs cover tamper detection, audit availability, actor attribution for every defined in-scope operation and limits on identifying data in the log. |

The [validation plan](../04-validation-plan/REPORT.md) maps every requirement to test scenarios and reports its result.

## 4. Assets, adversaries and boundaries

| Asset | Security interest | Main exposure |
| --- | --- | --- |
| File plaintext and filename/MIME | Confidentiality and integrity | Browser, unlocked state, recipients' copies |
| DEK, RSA/ECDSA private keys and Shamir shares | Secrecy, correct ownership and lifecycle | Browser vault, weak passphrase, reconstructed secrets |
| Per-file KE and KMS recovery material | Confidentiality, availability and controlled destruction | KMS/host administration, backups, custody |
| Sessions, OIDC state and invitations | Unforgeability, freshness and confidentiality | Browser/ingress/provider and callback flows |
| Registered public keys and access policies | Authenticity, version integrity and correct binding | Registration, key replacement, database rollback |
| Ciphertext, manifest and operation state | Integrity, availability and consistency | Storage tampering, upload/recovery races |
| Audit chain, signing key and independently retained checkpoints | Integrity, freshness and attribution within stated assumptions | Suppression, truncation, forks, compromised signing or verification custody |
| Link between pseudonymous credential and a person | Preserve credential continuity while minimising identifying associations | Ingress IP, request timing, invitations and sharing relationships |

| Adversary | Capabilities | Goal | In scope? |
| --- | --- | --- | --- |
| ADV-1 Network attacker | Observes and modifies traffic before TLS; sends arbitrary requests | Read or alter files; forge sessions | Yes |
| ADV-2 Malicious authenticated user | Valid account and keys; crafts API calls directly | Access other users' files (IDOR), inject code, exhaust resources | Yes |
| ADV-3 Sub-threshold coalition | Up to `k−1` participants of one collective file colluding | Open the file without the required quorum | Yes |
| ADV-4 Credential thief | Stolen session cookie, unlocked device or private-key bundle | Act as the victim | Partially: limited to the victim's rights |
| ADV-5 Curious storage operator | Reads PostgreSQL and MinIO contents and backups | Learn file content or restore deleted files | Yes |
| ADV-6 Compromised backend runtime | Controls FastAPI process and its credentials | Read keys, bypass policy, rewrite audit | Partially: limited by least privilege and client-side encryption |
| ADV-7 Privileged administrator | Host root, KMS operator or external-store administrator | Retain KE copies, suppress audit, change anchors | Partially: stated as residual risk |
| ADV-8 Malicious client delivery | Replaces the JavaScript served to browsers | Exfiltrate plaintext and keys | Out of scope for prevention; stated as a limit |

Full browser compromise and host root control defeat several guarantees; they are kept in the table so that the limit is explicit rather than silently excluded.

Trust boundaries follow [Deliverable 1](../01-technical-description/REPORT.md): browser, public ingress, backend, database, MinIO, KMS, identity provider, signer, independent checkpoint store and verifier. A curious storage operator can observe ciphertext and storage metadata. A compromised runtime, database operator, storage administrator, external anchor administrator and host administrator exercise different privileges. Custody of the checkpoint signing key and the verifier's last trusted observation must be assessed separately.

## 5. Threat scenarios and residual risks

Threats were identified with STRIDE applied to each trust boundary of Deliverable 1 §6, and then refined into concrete attack scenarios (AT-xx). The summary below shows which scenarios cover each STRIDE category.

| STRIDE category | Main boundary | Scenarios |
| --- | --- | --- |
| Spoofing | Browser/backend, backend/IdP, pseudonymous login | AT-04, AT-05, AT-17 |
| Tampering | Storage, audit, client delivery | AT-04, AT-08, AT-12, AT-13 |
| Repudiation | Audit, deletion approvals | AT-08, AT-15, AT-16 |
| Information disclosure | Browser, storage, audit metadata | AT-01, AT-02, AT-06, AT-07, AT-11, AT-14, AT-19 |
| Denial of service | Upload parser, challenges, single host, key loss | AT-10, AT-18 |
| Elevation of privilege | API, service identities | AT-01, AT-03, AT-09, AT-11 |

Priority combines likelihood and impact on a three-level scale. **High**: a realistic attacker in scope (ADV-1 to ADV-6) could break confidentiality, threshold or deletion guarantees. **Medium**: the attack needs privileged access or causes loss of availability or privacy rather than disclosure of file content. These are qualitative judgements, not measured probabilities.

### 5.0 The threats in the running example

Using the scenario of Deliverable 1 §1.2, the main threats are concrete people with concrete goals:

| Who | What they try with `classified-report.txt` | What stops them | Scenario |
| --- | --- | --- | --- |
| A cloud technician with access to MinIO and PostgreSQL | Read the report straight from storage, or restore it from last week's backup after it was destroyed | Only ciphertext and an opaque object name are stored; the per-file KE is destroyed in OpenBao | AT-07, AT-11 |
| Another analyst with a valid account | Change the file ID in the URL to download Fábio's report | The server derives the owner from the session and answers 404, as for a missing file | AT-01 |
| Benedita alone, or Benedita and Fábio together | Open the 3-of-3 annex without the source | Two Shamir shares do not rebuild the key | AT-06 |
| Someone who stole Fábio's session cookie | Open the report | The cookie gives no private key; the vault password is separate | AT-17, AT-05 |
| An insider who wants to find out who the source is | Link `anon-Yj4yOxDZzZWX-VNM` to a real person | No name or e-mail is stored; only IP and timing correlation remain | AT-14 |
| A database administrator who downloaded the report | Delete or edit the audit record of that download | The hash chain breaks and the verifier names the broken record | AT-08 |
| Whoever controls the web server | Serve modified JavaScript that sends the plaintext elsewhere | Not prevented by this design; stated as a residual risk | AT-13 |

The two figures below show two of these attacks failing in the demonstration.

![AT-01: user B, signed in with a valid session, requests user A's file metadata and content. Both requests return 404 with a generic message, so B cannot even learn that the file exists.](../04-validation-plan/evidence/2026-12-01-demo-ui/31-other-user-denied.png)

![AT-14: the database row of a pseudonymous account holds the pseudonym and no e-mail (NULL), while every action of that account is still recorded in the audit log under the same pseudonym.](../04-validation-plan/evidence/2026-12-01-demo-ui/36-pseudonym-audit-trail.png)

| ID | Attack | Priority | Requirements | Tests | Attack and consequence | Controls | Residual risk |
| --- | --- | --- | --- | --- | --- | --- | --- |
| AT-01 | Access another user's file (IDOR) | High | SR-03, SR-19 | T04 | IDOR: user B substitutes user A's file/operation ID. | Scope lookups and key removal to authorised identity; T04. SR-03/SR-19 | A stolen authorised session still acts as that user. |
| AT-02 | Script injection in the UI (XSS) | High | SR-06, SR-14 | T18 | XSS through filenames, labels, errors or unsafe UI rendering steals browser plaintext or acts through the session. | Text-only rendering, no unsafe HTML interpolation, CSP/dependency review; T18. SR-06/SR-14 | HttpOnly cannot stop injected code from acting through a session or reading unlocked plaintext. |
| AT-03 | SQL or command injection | High | SR-07 | T18 | SQL/shell injection in IDs, search fields, labels or diagnostic parameters. | Strict schemas, bound queries, fixed argument arrays and no dynamic evaluation; T18. SR-07 | Each real integration must be tested; framework choice is insufficient evidence. |
| AT-04 | Substitute ciphertext, manifest or key | High | SR-02, SR-04 | T01, T02, T21, T24 | Ciphertext, manifest, key ID or recipient substitution. | Signed canonical context, trusted key versions, hashes, GCM and AAD; T01/T02/T21/T24. SR-02/SR-04 | Compromised registered private keys permit impersonation; public-key directory compromise remains serious. |
| AT-05 | Forge or replay a login or approval | High | SR-05, SR-06, SR-22, SR-25 | T07, T11, T12 | Forged/replayed OIDC callback, pseudonymous challenge or collective approval. | State/nonce/PKCE, token validation, purpose/expiry binding and atomic consumption; T07/T11/T12. SR-05/SR-06/SR-22/SR-25 | Identity-provider compromise and unresolved challenge-consumption design need explicit review. |
| AT-06 | Open a file below the threshold | High | SR-15, SR-20 | T06 | Fewer than k users collude or an owner uses an alternative full DEK wrapper. | Correct Shamir construction, distinct share validation and no threshold bypass; T06. SR-15/SR-20 | k colluding holders can reconstruct; copied secrets cannot be recalled. |
| AT-07 | Restore a destroyed KE from backup | High | SR-09 | T09, T10 | Restore KE snapshots after a claimed deletion. | Review KMS recovery/backups; destroy relevant per-file KE versions; T09/T10. SR-09 | Host or backup administrator may retain copies; deletion is conditional. |
| AT-08 | Rewrite or truncate the audit log | High | SR-08, SR-10, SR-23 | T13, T15 | Edit/truncate/rewrite an audit chain and its local signing material. | Restricted append, signed external checkpoints, independent trusted verifier state; T13/T15. SR-08/SR-10/SR-23 | Events never emitted and the unanchored tail may remain undetectable; external admin trust persists. |
| AT-09 | Race retries to duplicate or revive data | High | SR-12, SR-18 | T14, T19 | Race retries/recovery/deletion to activate stale data or duplicate success. | Unique constraints, persistent reservations, worker fencing and tombstones; T14/T19. SR-12/SR-18 | Transactions do not span S3/KMS/database; reconciliation is essential. |
| AT-10 | Exhaust resources with uploads or challenges | Medium | SR-11, SR-25 | T20, T12 | Oversized/chunked multipart or high-rate challenges exhaust memory/CPU. | Receipt-time and per-part limits, bounded work/rate limiting; T20/T12. SR-11/SR-25 | Deliberate denial of service and a single shared PC remain availability limits. |
| AT-11 | Steal secrets or abuse service privileges | High | SR-08, SR-13, SR-14 | T17 | Steal runtime secrets or exploit excess database/S3/KMS privilege. | Separate runtime/provisioning/deletion roles, no root fallback, protected files; T17. SR-08/SR-13/SR-14 | Host root can read local material; staging all recovery shares on one host is not independent custody. |
| AT-12 | Replay an older revision or key | Medium | SR-02, SR-10 | T08, T15, T21 | Replay an older valid file revision or public-key binding. | Versioned signed manifests and independently trusted latest commitments; T08/T15/T21. SR-02/SR-10 | Without fresh trusted state, valid historical ciphertext may be indistinguishable. |
| AT-13 | Serve malicious JavaScript | High | SR-01, SR-04, SR-06, SR-13 | T22 | Malicious web delivery replaces crypto JavaScript and exfiltrates keys. | Trusted hosting/update pipeline, restricted dependencies and review; T22 supports prevention. SR-01/SR-04/SR-06/SR-13 | Browser encryption alone cannot protect against a compromised application delivering malicious JavaScript. |
| AT-14 | Link a pseudonym to a person | Medium | SR-14, SR-21, SR-24 | T12, T15 | Link pseudonyms through IP addresses, timing, invitations or audit metadata. | Minimise collected fields and restrict audit access; T12/T15 review. SR-14/SR-21/SR-24 | The design offers credential pseudonymity, not traffic-analysis resistance. |
| AT-15 | Act while audit is unavailable | High | SR-17, SR-10, SR-23 | T25 | Make the audit service unavailable, or replay an event ID with altered content, to perform operations that are never recorded. | Durable contingency, suspension of auditable operations, event-ID conflict raised as incident (SR-17); T25. SR-10/SR-17/SR-23 | Events suppressed by an administrator controlling every copy remain undetectable before the next checkpoint. |
| AT-16 | Stall or race a deletion | Medium | SR-18, SR-05, SR-09 | T26 | Stall or race a deletion (expired quorum, stale approvals, partial S3 cleanup) to leave data accessible while it is reported as deleted. | Deletion state machine with `CLEANUP_PENDING` and reconciliation (SR-18); T26. SR-05/SR-09/SR-18 | Copies made before deletion are out of scope. |
| AT-17 | Phish institutional credentials | High | SR-22, SR-04 | T11 | Phish an institutional user's IdP credentials, or compromise the IdP account, to obtain an application session. | OIDC validation (SR-22); the session alone gives no plaintext because the vault password and private keys are separate (SR-04); T11 | MFA depends on the Authentik configuration; an attacker who also obtains the vault password acts as the user. |
| AT-18 | Lose the private key | Medium | SR-04 | T03 | Lose the private key (forgotten vault password, cleared browser storage, lost device), making the user's files permanently unreadable. | Encrypted vault with explicit warning; collective files remain recoverable by other participants; T03. SR-04 | No automatic key recovery exists by design; owner-only files of a user who loses the key are lost. |
| AT-19 | Abuse auditor access | Medium | SR-14, SR-24 | T15, T17 | An administrator or auditor uses legitimate audit access to correlate pseudonymous activity or read sensitive fields. | Role-restricted audit view with reduced fields; no filenames or civil identity stored (SR-14, SR-24); T15/T17 | Actor IDs, timing and resource IDs remain visible to the auditor by design. |

### 5.1 Textual attack trees

The OR/AND structure follows the attack-modelling method in Pedro R. M. Inácio, Lecture 9, PDF page 2 (2026/27). These trees complement the threat table; they do not claim exhaustive attack enumeration.

```text
Goal: obtain usable plaintext without the intended access policy
OR
  1. Compromise an authorised browser
     AND: reach executable UI context; inject/replace code; read unlocked plaintext/key material
  2. Abuse an authorised credential
     OR: steal an active session and unlocked key capability; steal and unlock private-key bundle
  3. Bypass collective access
     OR: obtain at least k distinct valid shares; exploit an unintended complete-DEK wrapper
  4. Substitute recipient keys
     AND: defeat trusted registration/version binding; induce encryption to attacker-controlled key

Goal: recover a file after it was reported as cryptographically deleted
OR
  1. Restore the per-file KE
     OR: restore an OpenBao snapshot taken before deletion; obtain unseal shares and recover KMS state
  2. Reuse material released before deletion
     OR: keep a downloaded plaintext copy; keep an unwrapped RSA envelope AND the recipient's private key
  3. Prevent the deletion from completing
     AND: stall the worker or KMS; have the file shown as deleted while the KE still exists

Goal: act as another user
OR
  1. Institutional identity
     OR: phish IdP credentials; forge or replay an OIDC callback (state/nonce/PKCE); steal a session cookie
  2. Pseudonymous identity
     OR: steal and unlock the private-key bundle; replay a signed challenge; register a substituted public key
  3. Abuse a session
     AND: obtain a valid session; bypass CSRF/Origin checks or inject script in the application origin

Goal: hide a security-relevant change from an independent audit verifier
OR
  1. Suppress the event before any durable record/independent observation exists
  2. Modify the unanchored tail and defeat its available local consistency checks
  3. Rewrite already anchored history
     AND: rewrite chain; defeat signature/trusted-key validation; replace trusted external reference/state
  4. Prevent verification
     AND: make history/checkpoints unavailable; cause the verifier to accept missing/stale evidence
```

Branch 3 of the deletion tree is addressed by the fail-safe state machine: the file stays blocked and is never reported as deleted until KE destruction is confirmed. Branch 2 of the impersonation tree is addressed by atomic, attempt-limited challenge consumption. Branch 4 of the audit tree is addressed by failing verification on missing/stale evidence; an outage must not be displayed as a successful integrity check. Likewise a stolen HTTP session alone does not necessarily reveal file plaintext when the attacker lacks the corresponding local key capability.

### 5.2 Audit and identity scenarios reviewed for validation
<!-- author: Daniel (analysis), text written by Fábio with Codex; reviewer: pending -->

For these scenarios, protected assets include event evidence, the latest externally observed commitment, the signing key/key history, identity-to-public-key bindings, active session authority and the privacy of the relationship between activity and identity. The browser, issuer, application database, signer and external store are distinct trust boundaries. A normal user, a participant or operator with partial access, or a compromised application account can cross different subsets of these boundaries.

| Scenario and objective | Adversary, asset and attack path | Protection and test | Residual risk |
| --- | --- | --- | --- |
| AT-08 — conceal a file read | An administrator with write access to the database wants to remove evidence of a download. The asset is the ordered log. A later inconsistent event, gap or reordering breaks the local chain. A complete replacement can be internally consistent. A truncated prefix can also verify locally. | SR-10/SR-23. M-08 checks ordered records and M-09 compares with the independently observed commitment. T15 separates a middle gap from a missing anchored tail, reordering and complete rewrite. | Evidence after the last trusted checkpoint and operations suppressed before emission can be lost. |
| AT-08/AT-11 — discredit or remove checkpoints | The writer identity has scoped insert access. A privileged store administrator may remove or withhold the reference. A compromised signer can issue apparently valid conflicting commitments. The assets are the signed commitments, trusted public keys and verifier's prior observation. Conflicts can form a fork when verifiers are shown different histories. | SR-08/SR-10. M-07 separates privileges and M-09 checks writer bounds, independently retained latest checkpoints, sequence, missing or stale references, signature/key versions and conflicting commitments. T15/T17 cover expected behaviour for each role. | External administrators can impair availability. Verification with only a newly supplied key or history has weaker assurance. Loss of all known references or lack of observation exchange can leave forgery or equivocation undetected. |
| AT-14 — associate a pseudonym with a person | An observer at the ingress or an insider correlates IP, timing, invitations and sharing activity with auxiliary information. Assets are the link to civil identity and the persistent credential used to attribute operations. | FR-02/SR-14/SR-21/SR-24. M-06 keeps the credential stable and M-07/M-11 restrict visibility and sensitive fields. T12/T15/T17 check legitimate continuity, access denial and metadata handling. | This is application-level pseudonymity. IP, timing, the sharing graph and external information can still reveal identity. |
| AT-04/AT-16 — repudiate a deletion request or approval | A user disputes authorisation, or an operator claims an uncompleted request succeeded. The asset is the signed operation context tied to the active revision, policy and recorded outcome. | SR-02/SR-05/SR-09/SR-10/SR-18. M-02 binds signature and key version, M-05 checks deletion state, M-08/M-09 preserve observable audit context. T07/T09/T15/T26 correlate the signature, request ID, intent and actual outcome. The prototype retains shared deletion signatures with the request or approval and logs linked IDs. | A valid signature attributes an operation to a registered key. A stolen key or unlocked device can act for its holder, and a request record alone does not establish completed deletion. |
| AT-05 — use stale session authority or induce an unauthorised action | A party with stolen session state, obsolete proof or a different web origin targets authenticated operations. The asset is the user's active authority. Replay and an unsolicited cross-origin mutation are separate failure paths. | SR-05/SR-06/SR-22/SR-25. M-06 combines Secure, HttpOnly and SameSite cookies, server-side invalidation, one-time proofs and CSRF/Origin verification. T07/T11/T12/T18 include expiry, logout and denied missing/incorrect context. | A valid stolen session can retain authority until invalidation. In-origin code can act through a session even when HttpOnly protects the cookie from direct script reads. |

**AT-11 storage subcase.** A MinIO operator who can read persisted objects targets plaintext without going through the API. M-01 and M-03 make an S3 read of application objects insufficient to recover the file or plaintext DEK. Operation identifiers, object sizes and timing may remain visible. M-05 limits recovery after deletion only within the controlled-copy/KMS boundary. T01/T17 compare authorised browser recovery with inspection of synthetic object bytes and denied out-of-scope service reads. This differs from the external checkpoint administrator who can affect the availability of audit evidence.

The [attack-to-control and test matrix](../04-validation-plan/REPORT.md#42-threat-to-control-and-negative-test-cross-reference) maps all AT identifiers to requirements, mechanisms and tests.

## 6. Design constraints and unresolved items

The accepted primitive choices are AES-256-GCM, RSA-OAEP/SHA-256, ECDSA P-256/SHA-256, SHA-256 and Shamir. Technologies not explicitly covered in lectures require technical justification; selecting a product does not establish course alignment or correctness.

**Limits of revocation and deletion.** Revocation cannot recall plaintext or decryption keys already copied by an authorised user. Revocation and deletion guarantees apply only within the stated system-controlled boundary, and revocation and rollback protections apply only to future revisions.

**Identity escrow decision (R-D).** The final architecture keeps persistent, traceable pseudonymity and does **not** introduce civil-identity escrow, including threshold-controlled escrow. The application can establish that the same pseudonymous credential performed a set of operations, but it does not hold a mapping that can unmask the person. Benedita confirmed this interpretation on 2026-12-05 because escrow would create an additional high-value identity repository, add custodians and collusion/failure modes, and exceed the traceability mechanism selected in DEC-05. If the lecturer instead requires later civil identification, R-D and the architecture must be explicitly revised rather than presenting pseudonymity as that stronger property.

**Open items.** The following points are not yet decided or verified, and the corresponding guarantees are stated as limits:

- key revocation, rotation and device-migration policy for users' private keys (AT-18);
- custody of the OpenBao unseal shares and KMS backup policy, on which SR-09 depends (AT-07);
- independent administration of the Supabase checkpoint store and automatic checkpoint publication (AT-08);
- complete producer-by-producer audit coverage for the in-scope operations in SR-23 and stored-field minimisation;
- MFA policy at the identity provider (AT-17).

Pseudonymous challenge consumption and the collective request format, open in earlier versions, are now fixed by the implementation and described in Deliverable 3 §5 and §7.3.

## 7. Conclusion

The requirements translate the five assignment requirements into 10 functional and 24 security requirements, each traceable to its origin and to at least one test in Deliverable 4. The threat model covers every STRIDE category across the trust boundaries of Deliverable 1 through 19 attack scenarios and four attack trees. The residual risks that cannot be removed in this design are a malicious server altering the browser client (AT-13), privileged administrators retaining KMS material (AT-07), collusion of `k` participants (AT-06), metadata correlation of pseudonyms (AT-14) and the unanchored tail of the audit log (AT-08).

**Review.** Matilde validates requirement feasibility and authentication/API behaviour; Alessandra checks cryptographic and threshold assumptions; Daniel reviews adversarial cases and residual risks; Benedita checks coverage against the assignment; Fábio and Chloe verify infrastructure and browser boundaries.

## References

- Assignment statement, sections 1.3 and 4, and the professor's clarification on the threshold condition ([M04](../../history/meetings/SPRINT-01-MEETING-NOTES.md#requirement-clarification-confirmed-by-the-professor)).
- P. R. M. Inácio, Computer Systems Security, Lecture 9 (system and attacker modelling, attack trees), UBI, 2026/27.
- A. Shostack, *Threat Modeling: Designing for Security*, Wiley, 2014 (STRIDE).
- Team decisions: [DECISIONS.md](../../architecture/DECISIONS.md), [consolidated decisions](../../history/architecture/Decisoes_Consolidadas.docx), [owner-only contract](../../architecture/OWNER-ONLY-CONTRACT.md).
