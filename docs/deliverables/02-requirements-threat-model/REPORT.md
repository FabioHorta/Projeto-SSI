# Deliverable 2 — Functional and Security Requirements and Threat Model

**Project:** Perdeu-se na Cloud — Secure Cloud File Storage with Advanced Sharing  
**Course:** Computer Systems Security, University of Beira Interior, 2026/27  
**Coordinator:** Matilde  
**Contributors:** Alessandra, Daniel  
**Version:** 2026-12-06

**AI usage declaration:** Fábio used Codex to organise existing requirements and attack analysis into this draft. Fábio also used Claude Code (Anthropic, Claude Opus 5.5) for later edits, analysis and code changes referenced by this document ([record](../05-ai-usage/fabio-interactions/2026-11-27-claude-code-session.md)). This includes the anonymity/traceability analysis that informs FR-02. The requirement IDs below are editorial identifiers for traceability, not additional team-approved functionality. See [Deliverable 5](../05-ai-usage/REPORT.md). Benedita used OpenAI Codex to compare assignment coverage with the accepted architecture and record her final decision on identity escrow; she reviewed and confirmed the resulting changes as coordinator.

## Executive summary

**Scope.** This report turns the five assignment requirements (R-A to R-E) into 10 functional requirements (FR-01 to FR-10) and 25 security requirements (SR-01 to SR-26; SR-16 was withdrawn). Each security requirement cites the assignment sentence or the threat it comes from. It then models eight adversaries (ADV-1 to ADV-8) and 27 attacks (AT-01 to AT-27), each with an asset, an adversary, the requirements and tests that cover it, and its residual risk.

**Method.** STRIDE classifies the threats against a data-flow view with explicit trust boundaries (section 4). Each attack has a scenario sheet (section 5.2) and the main goals have textual attack trees (section 5.3). Ambiguities in the assignment are resolved explicitly. For example, the threshold reads "at least `k`", as clarified by the professor, and identity escrow was rejected (section 6).

**Main finding.** The cryptographic mechanisms hold against adversaries who work on storage and the network. A storage operator sees only ciphertext, another user gets 404, fewer than `k` shares never rebuild the key, and tampered content is refused before any plaintext is released. The serious remaining risks go around the cryptography through trust: in the JavaScript the browser runs (AT-13), in the public keys it is given (AT-20), and in whoever administers the KMS and the audit store (AT-07, AT-08).

**Status of the 27 attacks** (executed evidence in Deliverable 4):

| Outcome | Attacks |
| --- | --- |
| Passed in the executed scenario | AT-01, 02, 03, 04, 05, 06, 08, 09, 10, 11, 12, 15, 16, 20, 21, 24, 25, 26 |
| Accepted limit | AT-07, 13, 14, 18, 19, 22, 23 |
| External dependency | AT-17, 27 (identity provider) |

An accepted limit is not hidden as a pass. AT-07 was executed and showed the limit: restoring a KMS snapshot taken before a deletion brings the deleted key back.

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

**Group access.** The assignment defines group access as "*um número de utilizadores inferior ou igual a um valor previamente definido*". Read literally as r <= k, this condition could allow a group with fewer than `k` users to open the file. We interpret the professor's clarification as requiring r ≥ k, where `r` is the number of distinct users who have provided valid contributions to open the file and `k` is the required threshold. Shamir's k-of-n secret-sharing scheme implements this interpretation: fewer than `k` valid shares cannot reconstruct the secret, while `k` or more can.

**Pseudonymous access (R-D).** "Anonimato com rastreabilidade" means users of the system interact using a persistent pseudonym and their actions can be traced back to that credential. This is not a claim of network anonymity: timing, IP addresses, invitations or external information may still identify a person. The application deliberately holds no civil-identity mapping or escrow mechanism capable of unmasking the credential holder (see [section 6](#6-design-constraints-and-open-decisions)).

**Professor's clarification.** The [meeting record M04](../../history/meetings/SPRINT-01-MEETING-NOTES.md#requirement-clarification-confirmed-by-the-professor) records that Fábio supplied an image of the professor's clarification. The original email is dated 2026-11-20.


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
| FR-06 | A collective file opens only with at least `k` valid, distinct participant contributions, with 2 <= k <= n <= 10 in the prototype. | Implemented |
| FR-07 | Authorised deletion removes the per-file KE and records final state; collective deletion requires owner plus `k−1` approvals. | Implemented |
| FR-08 | Every in-scope authentication, file-lifecycle, sharing, deletion and audit-administration operation produces an attributable audit record; the resulting history has externally verifiable checkpoints. | Audit mechanisms implemented; complete operation coverage and outage contingency remain incomplete |
| FR-09 | The originator can investigate the status of a logical upload and re-attempt it. Duplicate files will not be activated nor will there be multiple success messages. *Supporting requirement, inferred from the need to allow re-attempts and recovery from uploads.* | Implemented |
| FR-10 | It is possible to re-create a specific local environment and to perform controlled recovery, without exposing administrative credentials in Git. *Supporting requirement, inferred from the need for repeatable environments and controlled recovery.* | Implemented |


## 3. Security requirements

SR-17 to SR-19 and AT-15/AT-16 were added on 2026-11-27 from corrected DEC4–DEC6 diagrams. SR-20 to SR-26 and AT-17 to AT-27 were added in later revisions to cover R-C, R-D and R-E explicitly and to close threat-to-requirement gaps, and SR-16 was withdrawn. The demo evidences selected deletion paths and the source has a file-session key gate. Full acceptance of SR-17 to SR-19 is tracked under T25 to T27 in [Deliverable 4](../04-validation-plan/REPORT.md).

| ID and origin | Requirement | Property | Priority | Design control |
| --- | --- | --- | --- | --- |
| SR-01 · R-A — “segurança por defeito; troca segura e armazenamento seguro na cloud” / AT-13 | The system shall prevent file content, original filename, MIME type and plaintext DEKs from being sent to or persisted by the API or storage. | Confidentiality | High | Client-side AES-GCM; protected key wrappers |
| SR-02 · R-A / AT-04 | The system shall reject altered ciphertext, AAD or signed file context before presenting usable plaintext. | Integrity | High | GCM authentication, signed manifest and hashes |
| SR-03 · R-A / AT-01 | The system shall check the authenticated identity, access policy and active state for every protected file operation. | Confidentiality | High | Fail-closed authorisation checks |
| SR-04 · R-A, R-D / AT-04, AT-13 | The system shall keep private keys encrypted in browser storage and register only authenticated public-key versions with the server. | Confidentiality | High | Local key vault and proof of possession |
| SR-05 · R-C / AT-05 | The system shall reject expired or previously consumed collective approvals and prevent their replay. | Integrity | High | Context-bound approval, expiry and atomic single-use state |
| SR-06 · R-A / AT-02, AT-05, AT-13 | The system shall reject state-changing requests without valid CSRF/Origin protections and render untrusted data as text. | Integrity | High | CSRF and Origin checks; safe DOM rendering |
| SR-07 · AT-03 — derived from the injection threat | The system shall ensure that untrusted input cannot be interpreted as SQL, shell commands, source code or arbitrary storage paths. | Integrity | High | Bound queries, strict schemas and fixed command arguments |
| SR-08 · R-A / AT-08, AT-11 | Ordinary runtime credentials shall not permit modification of security-critical service configuration or unauthorised key administration. | Integrity | High | Separate service identities and explicit grants |
| SR-09 · R-B — “ficheiros eliminados não podem ser recuperados, de forma criptográfica” / AT-07 | The system shall ensure that restoring database or object-store copies alone cannot restore access to a cryptographically deleted file. | Secure deletion | High | Per-file KE destruction and defined recovery boundary |
| SR-10 · R-E — “todos os ficheiros e operações rastreáveis e auditáveis com imutabilidade, para ambos os modelos” / AT-08 | The system shall detect alteration, reordering or truncation of audit records through a trusted checkpoint. | Auditability | High | Hash chain, signatures and independently retained checkpoints |
| SR-11 · AT-10 — derived from the resource-exhaustion threat | The system shall enforce request, part, count and schema limits while receiving uploads. | Availability | Medium | Streaming limits and bounded parsing |
| SR-12 · AT-09 — derived from the retry and concurrency threat | The system shall not report successful file activation more than once for the same logical upload. | Integrity | High | Idempotency, persistent reservations and worker fencing |
| SR-13 · R-A / AT-11 | The system shall authenticate peers on protected connections and prevent unintended public exposure of internal data services. | Confidentiality | High | TLS and network exposure policy |
| SR-14 · R-D, R-E / AT-02, AT-11, AT-14 | The system shall prevent logs and error output from disclosing credentials, private keys or sensitive identity information. | Confidentiality | High | Redaction and safe error handling |
| SR-15 · R-C / AT-06 | The system shall provide no owner-only or administrative application path that bypasses a collective sharing threshold. | Confidentiality | High | Share-only DEK representation and signed policy |
| SR-17 · R-E / AT-15 | The system shall not complete an auditable operation without durable audit evidence; it shall suspend such operations if audit persistence is unavailable. A reused event ID with different content shall be rejected as an incident. | Auditability | High | Durable outbox and suspension gate |
| SR-18 · R-B / AT-16 | The system shall keep deletion outcomes explicit: expired quorum does not delete, stale approvals are invalidated, unconfirmed KE destruction keeps the file blocked, and incomplete cleanup remains pending. | Secure deletion | High | Deletion state machine and reconciliation |
| SR-19 · R-D / AT-01 | An institutional session without registered keys shall be limited to key registration and association, and shall not permit file operations. | Authenticity | High | Limited-session scope check |
| SR-20 · R-C — “um número de utilizadores inferior ou igual a um valor previamente definido”, read as r ≥ k per the professor's clarification / AT-06 | The system shall open a collectively shared file only when at least `k` participants listed in the signed file policy have provided valid contributions (r ≥ k). It shall use a construction in which fewer than `k` shares reveal nothing about the DEK, and shall reject duplicate, forged or mismatched shares. | Confidentiality | High | Shamir `k`-of-`n`, distinct-share validation and distribution binding |
| SR-21 · R-D — “anonimato com rastreabilidade” / AT-14 | The system shall link each pseudonymous user's operations to one persistent pseudonymous credential without exposing civil identity in the application audit trail. | Traceability, anonymity | High | Persistent pseudonymous key and restricted identity data |
| SR-22 · R-D — “autenticação unificada” / AT-05 | The system shall validate OIDC state, nonce, PKCE and token claims before issuing an institutional session. | Authenticity | High | OIDC callback validation |
| SR-23 · R-E / AT-08, AT-15 | The system shall create an attributable audit record for every security-relevant operation by either identity model, identifying the actor by institutional identity or pseudonymous credential. | Auditability, traceability | High | Mandatory event creation and actor binding |
| SR-24 · R-D, R-E / AT-14 | Audit records shall not contain original filenames or the civil identity of pseudonymous users. | Confidentiality, anonymity | Medium | Opaque file references and data minimisation |
| SR-25 · R-D / AT-05, AT-10 | The system shall authenticate pseudonymous login using a single-use, short-lived challenge bound to the credential and purpose (signing domain and login or enrolment mode), and shall limit failed attempts (five invalid proofs consume the challenge). | Authenticity | High | Credential- and purpose-bound challenge, expiry, atomic single-use consumption and attempt limit |
| SR-26 · R-D / AT-24 | The system shall issue a new session identifier at authentication and at privilege change, expire sessions after the configured idle and absolute limits, and invalidate the server-side session on logout. | Authenticity | High | Server-side sessions, identifier rotation, bounded lifetime and logout invalidation |

Assignment origins (section 4, using the report guide's labels): **R-A**, security by default for file exchange and cloud storage; **R-B**, prevent recovery after cryptographically secure deletion; **R-C**, collective opening at the minimum threshold, as clarified in M04; **R-D**, unified or pseudonymous authentication with traceability; **R-E**, traceability and audit integrity for either identity model. R-E is addressed through detection against trusted checkpoints, with the limitations in AT-08.

For SR-07, SR-11 and SR-12, the origin is the threat indicated (AT-03, AT-10 and AT-09 respectively), not a direct attribution to the assignment text. SR-16 is withdrawn; its former limitation is recorded in the [design constraints](#6-design-constraints-and-open-decisions).

### 3.1 Coverage

| Assignment requirement | Covered by SRs | Justification |
| --- | --- | --- |
| R-A — "*segurança por defeito; troca segura e armazenamento seguro na cloud*" | SR-01 to SR-04, SR-06, SR-08, SR-13 | These SRs protect file confidentiality, integrity, key handling, access control and protected communications. SR-07 is threat-derived from AT-03 and supports safe implementation of R-A. |
| R-B — "*ficheiros eliminados não podem ser recuperados, de forma criptográfica*" | SR-09, SR-18 | SR-09 defines the recovery guarantee; SR-18 requires an unambiguous deletion state and completed cleanup. |
| R-C — "*um número de utilizadores inferior ou igual a um valor previamente definido*" and professor clarification | SR-05, SR-15, SR-20 | SR-20 states the `k`-of-`n` security condition; SR-15 prevents bypass; SR-05 protects approvals against replay. |
| R-D — "*autenticação unificada para uns; anonimato com rastreabilidade para outros*" | SR-04, SR-14, SR-19, SR-21, SR-22, SR-24, SR-25 | SR-22 covers OIDC validation; SR-21 defines persistent pseudonymous traceability; SR-25 covers freshness of pseudonymous authentication. |
| R-E — "*todos os ficheiros e operações rastreáveis e auditáveis com imutabilidade, para ambos os modelos*" | SR-10, SR-14, SR-17, SR-23, SR-24 | These SRs cover tamper detection, audit availability, complete actor attribution and limits on identifying data in the log. |
 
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

Threats were identified with STRIDE applied to each trust boundary of Deliverable 1, and then refined into concrete attack scenarios (AT-xx). AT-01 to AT-16 come from the initial analysis; AT-17 to AT-27 were added in later reviews of the implemented prototype. The summary below shows which scenarios cover each STRIDE category.
 
| STRIDE category | Main boundary | Scenarios |
| --- | --- | --- |
| Spoofing | Browser/backend, backend/IdP, pseudonymous login, key registry | AT-04, AT-05, AT-17, AT-20, AT-24, AT-27 |
| Tampering | Storage, audit, client delivery, key registry | AT-04, AT-08, AT-12, AT-13, AT-20 |
| Repudiation | Audit, deletion approvals | AT-08, AT-15, AT-16 |
| Information disclosure | Browser, storage, audit metadata, released wrappers | AT-01, AT-02, AT-06, AT-07, AT-11, AT-14, AT-19, AT-22, AT-23 |
| Denial of service | Upload parser, challenges, single host, key loss, key destruction | AT-10, AT-18, AT-21, AT-26 |
| Elevation of privilege | API, service identities, invitations | AT-01, AT-03, AT-09, AT-11, AT-25 |
 
Priority combines likelihood and impact on a three-level scale. High priority means a realistic attacker in scope (ADV-1 to ADV-6) could break confidentiality, threshold or deletion guarantees. Medium priority means the attack needs privileged access or causes loss of availability or privacy rather than disclosure of file content. These are qualitative judgements, not measured probabilities.

### 5.0 The threats in the running example

Using the scenario 1.2 of Deliverable 1, the main threats are concrete people with concrete goals:

| Scenario / priority | What they try with `classified-report.txt` | What stops them (controls, SRs, tests) | Residual risk |
| --- | --- | --- | --- |
| AT-01 / High | IDOR: user B substitutes user A's file/operation ID. | Scope lookups and key removal to authorised identity; T04. SR-03/SR-19. | A stolen authorised session still acts as that user. |
| AT-02 / High | XSS through filenames, labels, errors or unsafe UI rendering steals browser plaintext or acts through the session. | Text-only rendering, no unsafe HTML interpolation, CSP/dependency review; T18. SR-06/SR-14. | HttpOnly cannot stop injected code from acting through a session or reading unlocked plaintext. |
| AT-03 / High | SQL/shell injection in IDs, search fields, labels or diagnostic parameters. | Strict schemas, bound queries, fixed argument arrays and no dynamic evaluation; T18. SR-07. | Each real integration must be tested; framework choice is insufficient evidence. |
| AT-04 / High | Ciphertext, manifest, key ID or recipient substitution. | Signed canonical context, trusted key versions, hashes, GCM and AAD; T01/T02/T21/T24. SR-02/SR-04. | Compromised registered private keys permit impersonation; public-key directory compromise remains serious. |
| AT-05 / High | Forged/replayed OIDC callback, pseudonymous challenge or collective approval. | State/nonce/PKCE, token validation, purpose/expiry binding and atomic consumption; T07/T11/T12. SR-05/SR-06/SR-22/SR-25. | Identity-provider compromise needs explicit review (AT-27). |
| AT-06 / High | `k−1` colluding holders attempt reconstruction, or an owner uses an alternative full DEK wrapper. | Correct Shamir construction, distinct share validation and no threshold bypass; T06. SR-15/SR-20. | `k` colluding holders can reconstruct; copied secrets cannot be recalled. |
| AT-07 / High | Restore KE snapshots after a claimed deletion. | Review KMS recovery/backups; destroy relevant per-file KE versions; T09/T10. SR-09. | Host or backup administrator may retain copies; deletion is conditional. |
| AT-08 / High | Edit/truncate/rewrite an audit chain and its local signing material. | Restricted append, signed external checkpoints, independent trusted verifier state; T13/T15. SR-08/SR-10/SR-23. | Events never emitted and the unanchored tail may remain undetectable; external admin trust persists. |
| AT-09 / High | Race retries/recovery/deletion to activate stale data or duplicate success. | Unique constraints, persistent reservations, worker fencing and tombstones; T14/T19. SR-12/SR-18. | Transactions do not span S3/KMS/database; reconciliation is essential. |
| AT-10 / Medium | Oversized/chunked multipart or high-rate challenges exhaust memory/CPU. | Receipt-time and per-part limits, bounded work/rate limiting; T20/T12. SR-11/SR-25. | Deliberate denial of service and a single shared PC remain availability limits. |
| AT-11 / High | Steal runtime secrets or exploit excess database/S3/KMS privilege. | Separate runtime/provisioning/deletion roles, no root fallback, protected files; T17. SR-08/SR-13/SR-14. | Host root can read local runtime material; the unseal shares are held by three custodians since 2026-12-06. |
| AT-12 / Medium | Replay an older valid file revision or public-key binding. | Versioned signed manifests and independently trusted latest commitments; T08/T15/T21. SR-02/SR-10. | Without fresh trusted state, valid historical ciphertext may be indistinguishable. |
| AT-13 / High | Malicious web delivery replaces crypto JavaScript and exfiltrates keys. | Trusted hosting/update pipeline, restricted dependencies and review; T22 supports prevention. SR-01/SR-04/SR-06/SR-13. | Browser encryption alone cannot protect against a compromised application delivering malicious JavaScript. |
| AT-14 / Medium | Link pseudonyms through IP addresses, timing, invitations or audit metadata. | Minimise collected fields and restrict audit access; T12/T15 review. SR-14/SR-21/SR-24. | The design offers credential pseudonymity, not traffic-analysis resistance. |
| AT-15 / High | Make the audit service unavailable, or replay an event ID with altered content, to perform operations that are never recorded. | Durable contingency, suspension of auditable operations, event-ID conflict raised as incident (SR-17); T25. SR-10/SR-17/SR-23. | Events suppressed by an administrator controlling every copy remain undetectable before the next checkpoint. |
| AT-16 / Medium | Stall or race a deletion (expired quorum, stale approvals, partial S3 cleanup) to leave data accessible while it is reported as deleted. | Deletion state machine with `LIMPEZA_PENDENTE` and reconciliation (SR-18); T26. SR-05/SR-09/SR-18. | Copies made before deletion are out of scope. |
| AT-18 / Medium | Loss of a private key or device makes a user's files unrecoverable, or the key of a lost or stolen device is never revoked. | Encrypted local key vault (SR-04); key-registration, revocation and device-migration policy still to be defined (section 6); T03/T21. | No automatic private-key recovery in the accepted prototype; availability loss for that user is accepted. |
| AT-24 / Medium | Session fixation or theft before login: an attacker plants or captures a pre-authentication session ID and reuses it after the victim authenticates. | Server-side opaque sessions issued with a new random identifier at login, with the previous cookie session revoked on institutional login; pre-authentication state expiring after 5 minutes (Deliverable 3); T11/T11-b. SR-06/SR-22/SR-26. | Rotation at login and at key association is covered by executed tests; expiry runs in the backend suite; a full timed browser matrix (T11-b) is not executed. |
| AT-25 / Medium | Invitation abuse: a leaked or reused invitation lets an attacker enrol a pseudonymous credential, or one person enrols several. | Invitation-restricted enrolment (FR-02); invitations are single-use and expire after 24 hours; T12. SR-21. | Invitations limit enrolment but cannot prevent one person holding several credentials. |
| AT-26 / High | The KMS is unavailable or its recovery material is lost, making all files unreadable. | OpenBao unseal/recovery quorum of 2-of-3 and documented custody (Deliverable 3); T10/T17. SR-09. | Shares held by three custodians since 2026-12-06; losing two is permanent. |
| AT-27 / High | The identity provider is compromised or misconfigured and issues valid-looking tokens for arbitrary institutional identities. | Token validation (SR-22) detects invalid tokens but not a compromised issuer; IdP configuration is a stated trust assumption (section 1); T11. | Outside application control; accepted as a trust assumption. |


The two figures below show two of these attacks failing in the demonstration.

![AT-01: user B, signed in with a valid session, requests user A's file metadata and content. Both requests return 404 with a generic message, so B cannot even learn that the file exists.](../04-validation-plan/evidence/2026-12-01-demo-ui/31-other-user-denied.png)

![AT-14: the database row of a pseudonymous account holds the pseudonym and no e-mail (NULL), while every action of that account is still recorded in the audit log under the same pseudonym.](../04-validation-plan/evidence/2026-12-01-demo-ui/36-pseudonym-audit-trail.png)

### 5.1 Catalogue

The table lists every attack scenario, from AT-01 to AT-27, with the adversary, the security requirements it targets (SR-xx) and a qualitative priority to guide the review. Each identifier links to its scenario sheet in section 5.2.
 
| ID | Attack | Adversary | SR | Priority |
| --- | --- | --- | --- | --- |
| [AT-01](#at-01-idor) | IDOR: B swaps A's file or operation ID | ADV-2 | SR-03, 19 | High |
| [AT-02](#at-02-xss) | XSS through names, labels or errors | ADV-2 | SR-06, 14 | High |
| [AT-03](#at-03-sql-shell-or-path-injection) | SQL, shell or path injection | ADV-1, 2 | SR-07 | High |
| [AT-04](#at-04-substitution-of-ciphertext-manifest-or-wrapper) | Substitution of ciphertext, manifest or wrapper | ADV-5, 6 | SR-02, 04 | High |
| [AT-05](#at-05-forged-or-replayed-callback-challenge-or-approval-and-stale-sessions) | Forged or replayed OIDC callback, challenge or approval; stale sessions | ADV-1, 4 | SR-05, 06, 22, 25 | High |
| [AT-06](#at-06-opening-a-collective-file-below-the-threshold) | Opening a collective file below the threshold | ADV-3 | SR-15, 20 | High |
| [AT-07](#at-07-restoring-the-ke-from-backups) | Restoring the KE from backups | ADV-5, 7 | SR-09 | High |
| [AT-08](#at-08-rewriting-truncating-or-equivocating-the-audit-chain) | Rewriting, truncating or equivocating the audit chain | ADV-6, 7 | SR-08, 10, 23 | High |
| [AT-09](#at-09-races-between-retries-recovery-and-deletion) | Races between retries, recovery and deletion | ADV-2 | SR-12, 18 | High |
| [AT-10](#at-10-resource-exhaustion) | Resource exhaustion through uploads or challenges | ADV-1, 2 | SR-11, 25 | Medium |
| [AT-11](#at-11-stealing-runtime-secrets-or-abusing-privileges) | Stealing runtime secrets or abusing privileges | ADV-6 | SR-08, 13, 14 | High |
| [AT-12](#at-12-replaying-an-old-revision-or-key-binding) | Replaying an old revision or key binding | ADV-5, 6 | SR-02, 10 | Medium |
| [AT-13](#at-13-malicious-javascript-same-origin-and-ngrok) | Serving malicious JavaScript | ADV-8 | SR-01, 04, 06, 13 | High |
| [AT-14](#at-14-linking-a-pseudonym-to-a-person) | Linking a pseudonym to a person | ADV-7 (and an observer at the ingress) | SR-14, 21, 24 | Medium |
| [AT-15](#at-15-operating-while-auditing-is-unavailable) | Operating while auditing is unavailable | ADV-1, 7 | SR-10, 17, 23 | High |
| [AT-16](#at-16-delaying-racing-or-repudiating-a-deletion) | Delaying, racing or repudiating a deletion | ADV-2 | SR-05, 09, 18 | Medium |
| [AT-17](#at-17-phishing-of-institutional-credentials) | Phishing of institutional credentials | ADV-4 | SR-22, 04 | High |
| [AT-18](#at-18-loss-of-the-private-key) | Loss of the private key | legitimate user (accident) | SR-04 | Medium |
| [AT-19](#at-19-abuse-of-auditor-access) | Abuse of auditor access | ADV-7 | SR-14, 24 | Medium |
| [AT-20](#at-20-public-key-substitution) | Public-key substitution (directory, registration, ephemeral key) | ADV-6, 7 | SR-02, 04, 20 | High |
| [AT-21](#at-21-ke-destruction-without-verifiable-authorisation) | KE destruction without verifiable authorisation | ADV-6 | SR-08, 09, 18 | High |
| [AT-22](#at-22-capturing-a-download-and-decrypting-after-deletion) | Capturing a download and decrypting after deletion | ADV-1, 2, 7 | SR-09 | Medium |
| [AT-23](#at-23-local-vault-as-an-oracle-offline-attack-on-the-password) | Unlocked local vault as an oracle; offline attack on the password | ADV-4 (malware, XSS) | SR-04, 06 | Medium |
| [AT-24](#at-24-session-fixation-or-theft-before-login) | Session fixation or theft before login | ADV-1, 4 | SR-06, 22, 26 | Medium |
| [AT-25](#at-25-invitation-abuse) | Invitation abuse | ADV-2 | SR-21 | Medium |
| [AT-26](#at-26-kms-unavailable-or-recovery-material-lost) | KMS unavailable or recovery material lost | ADV-7 (and accidental loss) | SR-09 | High |
| [AT-27](#at-27-identity-provider-compromise) | Identity-provider compromise | ADV-7 (external IdP administrator) | SR-22 | High |
 
The [attack-to-control and test matrix](../04-validation-plan/REPORT.md#43-threat-to-control-and-negative-test-cross-reference) in Deliverable 4 maps every AT identifier to requirements, mechanisms and tests.
 
### 5.2 Scenario sheets
 
#### AT-01: IDOR
 
| | |
| --- | --- |
| Asset and property | A's files: confidentiality and integrity. |
| Adversary | ADV-2: an authenticated user with a valid session and keys who writes requests directly. |
| SR · Tests | SR-03, SR-19 · T04, T05, T27 |
 
**Attack and impact.** B swaps A's file or operation ID in `/files/{id}`, `/content` or `/uploads/{op}`. If this worked, B could read A's encrypted metadata and wrappers, or change state. Without A's key B still gets no plaintext, but would learn that the file exists and how it is structured.
 
**Status and mitigation.** In the prototype the owner always comes from the session, never from the request, and queries are restricted to the owner or recipient and to the active state. A nonexistent file and an inaccessible one get the same 404, and denials are audited with opaque IDs. This was demonstrated in the app: B asked for A's metadata and content and got 404. T04 is only partial, because the combinations with pending, failed and deleted states and with a restricted session are still missing.
 
**Residual risk.** A stolen session acts as its owner.
 
[Back to the catalogue](#51-catalogue)
 
#### AT-02: XSS
 
| | |
| --- | --- |
| Asset and property | Plaintext and unlocked keys in the browser; integrity of the session's actions. |
| Adversary | ADV-2 (shares a file with a script as its name) or any untrusted source of text (pseudonyms, audit entries, errors). |
| SR · Tests | SR-06, SR-14 · T18, T22 |
 
**Attack and impact.** The file name, a label or a message contains HTML/JS (for example `<img src=x onerror=...>`). If it is inserted with `innerHTML`, it runs in the application's origin and can read plaintext, use the session and use the unlocked vault. `HttpOnly` stops the script from reading the cookie directly, but not from acting through the session.
 
**Status and mitigation.** All external text is inserted with `textContent`, and `/` and `\` are stripped from the download name. Names containing markup were displayed as plain text when run in the browser. Beyond that, the mitigation is rendering as text only, CSRF and Origin checks on state-changing requests, and dependency review. The CSP and the review of every rendering point are still incomplete (SR-06 partial).
 
**Residual risk.** A single forgotten injection point, or a compromised dependency, defeats the mitigation. See AT-13 and AT-23.
 
[Back to the catalogue](#51-catalogue)
 
#### AT-03: SQL, shell or path injection
 
| | |
| --- | --- |
| Asset and property | Database, file system and storage: integrity. |
| Adversary | ADV-1/ADV-2: a client that controls IDs, cursor, limit and labels. |
| SR · Tests | SR-07 · T18, T22 |
 
**Attack and impact.** The attacker sends SQL metacharacters, `UNION` or comments, path traversal (raw and encoded) or command-like text in parameters. A successful injection would allow reading or changing data out of scope, executing commands, or reaching other users' objects.
 
**Status and mitigation.** The prototype relies on parameterised queries, strict schemas, fixed arguments and object names derived from UUIDs. Probes against the deployed API (IDs containing SQL, traversal and markup) were rejected with 4xx, with no data returned and no 500, and a cursor or limit containing SQL or command text returned 400. That is a PASS for the API cases that were run.
 
**Residual risk.** Every new integration has to be tested; choosing a framework is not proof.
 
[Back to the catalogue](#51-catalogue)
 
#### AT-04: Substitution of ciphertext, manifest or wrapper
 
| | |
| --- | --- |
| Asset and property | Ciphertext, encrypted metadata, signed manifest: integrity. |
| Adversary | ADV-5 (storage operator) or ADV-6 (compromised backend). |
| SR · Tests | SR-02, SR-04 · T01, T02, T21, T24 |
 
**Attack and impact.** The attacker flips bits in the content, nonce or tag, swaps the ciphertext or wrapper for one from another file or revision, or tampers with the manifest. The user could end up opening a fake or altered file without noticing, or the wrong key could be used.
 
**Status and mitigation.** The design uses AES-GCM with AAD (file, revision, version, purpose), a manifest in JCS signed with ECDSA, hashes of the content, metadata and wrapper, and verification in the browser before decrypting. In 24 offline cases (a bit flipped at the start, middle and end of the content, metadata, signature and envelope; old keys and envelopes, or ones from another file) everything was rejected before any plaintext was released, and the originals still open. In the browser, tampered content was rejected. Still missing are the full nonce/tag/AAD matrix in live mode and an independent canonical test vector.
 
**Residual risk.** Compromised registered private keys allow impersonation. Substitution of the public key itself is covered in AT-20. Old but valid revisions can only be detected with a trust reference (AT-12).
 
[Back to the catalogue](#51-catalogue)
 
#### AT-05: Forged or replayed callback, challenge or approval, and stale sessions
 
| | |
| --- | --- |
| Asset and property | Sessions and approvals: authenticity and freshness; the user's active authority. |
| Adversary | ADV-1 (network) or ADV-4 (holds captured artefacts, a stolen session, or a page from a different origin). |
| SR · Tests | SR-05, SR-06, SR-22, SR-25 · T07, T11, T12, T18 |
 
**Attack and impact.** The attacker replays an OIDC callback (a used code, wrong `state` or `nonce`, no PKCE), replays a signed pseudonymous challenge, or replays or modifies a collective approval (destination, file, revision). A second group uses stale authority: a stolen or obsolete session, or a page from another origin that induces an unwanted action. Replay and unsolicited cross-origin mutation are separate failure paths. The impact is a session without valid authentication, an approval reused to open or delete a file, or an action performed in the victim's name.
 
**Status and mitigation.** The mitigation is full OIDC validation; challenges and approvals bound to purpose, file, revision, policy, destination and expiry, with atomic consumption; Secure, HttpOnly and SameSite cookies; server-side invalidation; and a CSRF token plus an Origin check. Backend tests cover `state`, expired `state`, code replay, PKCE S256 and audience. A pseudonymous challenge is valid for 2 minutes and is consumed by the first valid proof or the fifth invalid one, with the row locked during verification. For approvals, an expired or badly signed request gets 403, a replayed one gets 409 and a duplicate approval gets 409. Writes without a CSRF token or with a foreign Origin get 403, and after logout the old cookie gets 401. PASS for the cases that were run.
 
**Residual risk.** A valid stolen session keeps its authority until it is invalidated. In-origin code can act through the session even though `HttpOnly` hides the cookie. Compromise or misconfiguration of the IdP.
 
[Back to the catalogue](#51-catalogue)
 
#### AT-06: Opening a collective file below the threshold
 
| | |
| --- | --- |
| Asset and property | The collective file's DEK: confidentiality. |
| Adversary | ADV-3: up to `k−1` colluding participants, or the owner using an alternative path. |
| SR · Tests | SR-15, SR-20 · T06, T07 |
 
**Attack and impact.** The attacker combines fewer than `k` shares, replays the same share, mixes shares from different distributions, or uses a full DEK wrapper that the owner kept. Any of these would open the file without the required quorum, violating requirement R-C.
 
**Status and mitigation.** The mitigation is Shamir (reviewed library) with `2 <= k <= n <= 10`, a signed policy, shares protected per participant and then by the KE, and reconstruction only in the browser. There is no full wrapper for collective files (SR-15). In browser runs, 2-of-3 and 3-of-3 only open with the required approvals, and one share (2-of-3) or two (3-of-3) were refused. In an exhaustive 3-of-5 run, all 16 subsets of size 3 to 5 open, the 10 pairs are refused (and fail the content tag even when forcing `k=2`), and the 10 triples with mixed distributions fail.
 
**Residual risk.** `k` colluding holders can reconstruct the DEK and keep it. Plain Shamir does not authenticate shares: a wrong share produces a wrong DEK, and only the signed commitment (it detects substitution, but it is not verifiable secret sharing) and the GCM tag catch it. A malicious owner (dealer) can hand out inconsistent shares.
 
[Back to the catalogue](#51-catalogue)
 
#### AT-07: Restoring the KE from backups
 
| | |
| --- | --- |
| Asset and property | Per-file KE and the KMS recovery material: controlled destruction. |
| Adversary | ADV-5/ADV-7: backup operator, host or KMS administrator. |
| SR · Tests | SR-09 · T09, T10 |
 
**Attack and impact.** The attacker restores an OpenBao snapshot from before the deletion, or obtains the unseal shares and recovers the KMS state, and combines it with an old copy of the ciphertext and envelopes. The deleted file becomes recoverable again and the R-B guarantee falls.
 
**Status and mitigation.** The KE is destroyed per file, and application backups (database and MinIO) do not contain the KE; the KMS backup policy still has to be settled. What was observed: KE destruction, envelopes unreadable afterwards (3/3), and object cleanup. A disposable Raft OpenBao run (T10, [KMS recovery E2E](../04-validation-plan/evidence/2026-12-06-kms-recovery-e2e.txt)) showed that a snapshot taken after the deletion, restored on a rebuilt node, does not bring the KE back, while a snapshot taken before the deletion does and decrypts the old envelope. Deletion is therefore final only once every earlier KMS snapshot has expired. Since 2026-12-06 the three unseal shares are held by three different people (Fábio, Alessandra, Benedita); a ceremony showed that one share leaves the KMS sealed and that two different pairs unseal it, and the local share files were deleted ([custody record](../../operations/OPENBAO-CUSTODY-RECORD.md)).
 
**Residual risk.** High, and accepted: deletion is conditional. A recoverable KE snapshot demonstrates the limit of the guarantee; it is not a passing test.
 
[Back to the catalogue](#51-catalogue)
 
#### AT-08: Rewriting, truncating or equivocating the audit chain
 
| | |
| --- | --- |
| Asset and property | Audit chain, signing key, checkpoints and the verifier's last observation: integrity and freshness. |
| Adversary | ADV-6/ADV-7: an administrator with write access to the database who wants to hide, for example, a download; a store administrator; a compromised signer. |
| SR · Tests | SR-08, SR-10, SR-23 · T13, T15, T16, T17 |
 
**Attack and impact.** There are two paths. **(a) The log:** the attacker edits a record, deletes an event in the middle, reorders, truncates the end, or rewrites the whole chain in an internally consistent way (and, if they control the local key, re-signs it). A later inconsistency, gap or reordering breaks the local chain, but a complete replacement or a truncated prefix can still verify locally. **(b) The checkpoints:** a privileged store administrator removes or withholds the reference, or a compromised signer issues apparently valid but conflicting commitments, which forms a fork when different verifiers are shown different histories. The result is operations with no trace, or with a false one.
 
**Status and mitigation.** The mitigation is a SHA-256 chain, signed ECDSA checkpoints, an insert-only writer, and an independent verifier with the last observation kept outside the application's domain. In a throwaway environment, editing record 2 and deleting record 3 were detected, with the record identified by name, and reordering and a fork diverging after the anchor were rejected against the signed checkpoint. Insert-only Supabase permissions and MinIO Object Lock were tested separately. T15 separates a gap in the middle, a missing anchored tail, reordering and a full rewrite. On 2026-12-06 the real publisher and monitor ran against hosted Supabase and MinIO Object Lock with separate uploader, confirmation and independent verifier identities; tampered, truncated and replayed history was reported (Deliverable 4, T15). Both jobs also ran in their 30-second loop with a Discord freshness alert and recovery. **Missing:** deployment of the monitor on an independently administered host; events after the last checkpoint stay unanchored until the next publication. The implemented formula (`H_i = SHA-256(H_{i-1} || R_i)`) also differs from the DEC-06 design formula, which adds the sequence number and RFC 8785 canonicalisation.

```mermaid
flowchart TB
    %% caption: AT-08, three ways to tamper with the audit chain and where each one is detected or not.
    subgraph LOG[Audit log in the database]
        direction LR
        E1[Event 1] --> E2[Event 2] --> E3[Event 3] --> E4[Event 4] --> E5[Event 5]
    end
    E3 -.->|covered by| CP[Signed checkpoint N, last event 3, hash of event 3, count 3]
    CP --> EXT[(External stores, Supabase and MinIO Object Lock)]
    V[Independent verifier] -->|reads| EXT
    V -->|recomputes the chain| LOG
    A1[Attack 1, edit, delete or reorder a record] -.-> E2
    A1 --> D1[Detected, the hash links no longer match]
    A2[Attack 2, rewrite the whole chain consistently] -.-> LOG
    A2 --> D2[Detected, the history diverges from the signed checkpoint]
    A3[Attack 3, drop events 4 and 5 after the last checkpoint] -.-> E5
    A3 --> R3[Residual risk, a valid prefix cannot show that later events existed]
    A4[Attack 4, replay an older checkpoint] -.-> EXT
    A4 --> D4[Detected, sequence older than the verifier reference]
    classDef attack fill:#fdecec,stroke:#b94a48,color:#5a1a1a
    classDef ok fill:#e8f5ec,stroke:#3c8a55,color:#173d26
    classDef risk fill:#fff4dc,stroke:#c28a00,color:#5a4000
    class A1,A2,A3,A4 attack
    class D1,D2,D4 ok
    class R3 risk
```
 
**Residual risk.** The stretch after the last confirmed checkpoint can be truncated, and events that were never emitted leave no trace. External administrators can impair availability. Verification with only a newly supplied key or history has weaker assurance, and if every known reference is lost, or verifiers never exchange observations, forgery or equivocation can go undetected. Compromising both domains together weakens verification. The guarantee is evidence of tampering, not absolute immutability.
 
[Back to the catalogue](#51-catalogue)
 
#### AT-09: Races between retries, recovery and deletion
 
| | |
| --- | --- |
| Asset and property | State of files and operations: integrity. |
| Adversary | ADV-2 (and partial failures). |
| SR · Tests | SR-12, SR-18 · T13, T14, T19, T26 |
 
**Attack and impact.** The attacker sends concurrent requests, or requests with altered data, under the same idempotency key; makes a stale worker resume after a deletion; or uploads late so that the KE is recreated after the deletion. The consequences are duplicate success, activation of stale data, or the resurrection of a destroyed key.
 
**Status and mitigation.** The mitigation is explicit pending/active/final states, idempotency and reconciliation (there is no global ACID transaction across independent services). The prototype has an idempotency key scoped to the owner, a canonical fingerprint, persistent reservations, worker fencing, and the tombstone and KE generation pinned in a transaction, with a 30 s wait for pending provisioning. The tests against a throwaway PostgreSQL passed. On 2026-12-06, against real PostgreSQL, MinIO and OpenBao, five concurrent retry/provisioning/deletion races all ended `DELETED` with nothing left behind, and losing OpenBao, MinIO or the activation commit never produced a false success ([E2E](../04-validation-plan/evidence/2026-12-06-at09-at15-e2e.txt)).
 
**Residual risk.** Without a distributed transaction, correctness rests on reconciliation; the executed races and dependency losses cover the main paths, not every interleaving.
 
[Back to the catalogue](#51-catalogue)
 
#### AT-10: Resource exhaustion
 
| | |
| --- | --- |
| Asset and property | Service availability. |
| Adversary | ADV-1/ADV-2. |
| SR · Tests | SR-11, SR-25 · T12, T20 |
 
**Attack and impact.** The attacker sends a huge multipart or fragmented upload without `Content-Length`, duplicate or unknown parts, many pseudonymous challenges, or many OIDC login starts. The impact is memory or CPU exhaustion and denial of service.
 
**Status and mitigation.** Limits are enforced while the request is being received, parsing is bounded, and challenges expire and have an attempt limit. A body above 12 MiB and a 13 MiB chunked upload were stopped with 413, duplicate, unknown or missing parts and invalid UTF-8 returned 422, and the user's file count stayed the same. There is also a rate limit on the start of OIDC login (429). Memory and concurrency were not measured.
 
**Residual risk.** Deliberate denial of service against a single shared PC is an availability limit of the prototype.
 
[Back to the catalogue](#51-catalogue)
 
#### AT-11: Stealing runtime secrets or abusing privileges
 
| | |
| --- | --- |
| Asset and property | Database, S3 and KMS credentials; separation of privileges. |
| Adversary | ADV-6: controls the FastAPI process and its credentials; in the storage subcase, a MinIO operator who reads objects without going through the API. |
| SR · Tests | SR-08, SR-13, SR-14 · T01, T17 |
 
**Attack and impact.** The attacker uses the runtime's credentials to change the schema, read or delete out of scope, export or destroy keys, or read objects directly in MinIO. This allows bypassing the policy, deleting keys or data, and rewriting the audit trail.
 
**Status and mitigation.** The mitigation is least privilege, no admin fallback, secrets in protected files that are ignored by Git, and TLS with name verification. Roles are separate: runtime, provisioner and deleter in OpenBao (AppRole), runtime and worker database roles, and a MinIO identity limited to Get/Delete for deletion; the web role can only insert the deletion request. The end-to-end test with real services found and fixed a privilege bug. For the storage subcase, a direct read from MinIO returns only ciphertext with near-random entropy, so an S3 read alone cannot recover the file or the plaintext DEK. Operation identifiers, object sizes and timing remain visible, and recovery after deletion is limited only within the controlled-copy and KMS boundary. This differs from the external checkpoint administrator, who can affect the availability of audit evidence (AT-08). In a disposable OpenBao with the project's workload ACLs, a replacement SecretID was issued, the old one destroyed, and a fresh login with it refused; a stolen runtime token could not delete or read a KE, change ACLs, take a snapshot or mint SecretIDs ([KMS recovery E2E](../04-validation-plan/evidence/2026-12-06-kms-recovery-e2e.txt)). Isolation of the application host is still to be checked.
 
**Residual risk.** Root on the host reads the local runtime material. The unseal shares are no longer on the host: each is held by a different custodian ([custody record](../../operations/OPENBAO-CUSTODY-RECORD.md)). The cleanup's `DeleteObject` also allows deleting active objects (a declared trade-off).
 
[Back to the catalogue](#51-catalogue)
 
#### AT-12: Replaying an old revision or key binding
 
| | |
| --- | --- |
| Asset and property | Freshness of revisions and key versions. |
| Adversary | ADV-5/ADV-6: serves old but valid data. |
| SR · Tests | SR-02, SR-10 · T02, T08, T15, T21 |
 
**Attack and impact.** The attacker responds with an old revision of a file (with a valid signature and GCM), or with an old version of a public key. The user then sees or uses outdated data with no alarm, and a revocation can be rolled back.
 
**Status and mitigation.** Manifests are versioned and signed, and the key and revision versions are part of the signed context, together with the most recent trusted checkpoints. Detection still needs a trust reference for the latest revision. Revocation with re-encryption of future revisions is not available end to end: the server accepts only revision 1, so a new revision cannot be published and T08 cannot run; revocation is done by deleting the file and sharing a new one without the revoked user (T08).
 
**Residual risk.** Without a fresh trust state, valid history is indistinguishable.
 
[Back to the catalogue](#51-catalogue)
 
#### AT-13: Malicious JavaScript (same origin and ngrok)
 
| | |
| --- | --- |
| Asset and property | All plaintext and all keys in the browser. |
| Adversary | ADV-8: whoever controls the web server or the delivery of the code, or the intermediary that terminates TLS. |
| SR · Tests | SR-01, SR-04, SR-06, SR-13 · T22, T23 |
 
**Attack and impact.** The attacker serves a modified version of the cryptographic JavaScript that sends plaintext and keys somewhere else before encrypting. The frontend and the API share the same origin, so whoever controls the backend controls the code that is supposed to "protect" the user. In the remote demonstration, ngrok terminates TLS and sees requests, cookies and metadata. The impact is a total loss of end-to-end confidentiality, without touching anything in storage.
 
**Status and mitigation.** **Not prevented.** It is declared as a limit (honest-but-curious model, not an actively malicious server). Continuous integration with linting, dependency auditing and gitleaks reduces accidental defects, but does not prove the absence of XSS. Possible mitigations, none demonstrated, are a restrictive CSP, SRI, a separate origin for the code, a trusted publishing pipeline, and signing or external verification of the bundle.
 
**Residual risk.** The largest in the system. An actively malicious server defeats the client-side encryption design.
 
[Back to the catalogue](#51-catalogue)
 
#### AT-14: Linking a pseudonym to a person
 
| | |
| --- | --- |
| Asset and property | The link between a pseudonymous credential and a person. |
| Adversary | An observer at the ingress, or an insider with auxiliary information (ADV-7). |
| SR · Tests | SR-14, SR-21, SR-24 · T12, T15, T17 |
 
**Attack and impact.** The attacker correlates IP, timing, the invitation (who issued it and who received it), the sharing graph and audit fields. The impact is de-anonymisation by correlation.
 
**Status and mitigation.** The mitigation is field minimisation, a restricted audit view, and no link to civil identity. The pseudonymous account has no e-mail (NULL) and the audit trail identifies the actor by pseudonym. The auditor view returns only action, actor, id, outcome, resource type and id, and time, and normal users get 403. The review of all event producers and of IP retention is still to be done.
 
**Residual risk.** Classified as an accepted limit. This is pseudonymity at the credential level, not network anonymity: IP, timing, invitations and sharing relationships still allow correlation. The team decided not to add identity escrow (section 6).
 
[Back to the catalogue](#51-catalogue)
 
#### AT-15: Operating while auditing is unavailable
 
| | |
| --- | --- |
| Asset and property | Completeness of the audit record. |
| Adversary | ADV-1 (induced outage) or ADV-7. |
| SR · Tests | SR-10, SR-17, SR-23 · T13, T16, T25 |
 
**Attack and impact.** The attacker makes the audit service unavailable so that operations run unrecorded, or resends an event ID with different content to replace the trace. Critical operations end up with no evidence, or the trace is altered silently.
 
**Status and mitigation.** Transactional auditing is supplemented by a persistent SQLite contingency when `AUDIT_CONTINGENCY_PATH` is configured, enabled in the local demo. Failures caught inside the common writer retain an unconfirmed event; pending events suspend further auditable operations. Recovery checks digests and creates idempotent SQL receipts under the audit lock; identical replay reuses the receipt, conflicting content is an incident. Restart persistence, suspension, recovery and a crash between SQL commit and journal acknowledgement have regression tests. Recovery does not retry the business operation or claim it succeeded. On 2026-12-06 the E2E also failed a transaction at COMMIT after the audit write, and reopened the journal from separate custody after host loss; both kept operations blocked until recovery ([E2E](../04-validation-plan/evidence/2026-12-06-at09-at15-e2e.txt)). T16 alerts fire at their thresholds. Every producer and a journal on a separate host still need validation.
 
**Residual risk.** Events suppressed by whoever controls all the copies before the next checkpoint remain undetectable.
 
[Back to the catalogue](#51-catalogue)
 
#### AT-16: Delaying, racing or repudiating a deletion
 
| | |
| --- | --- |
| Asset and property | Deletion state: a file must not look deleted while it is still recoverable; attribution of the deletion request. |
| Adversary | ADV-2; or a user who disputes an approval, or an operator who claims an uncompleted request succeeded. |
| SR · Tests | SR-05, SR-09, SR-18 · T07, T09, T10, T15, T26 |
 
**Attack and impact.** The attacker lets the quorum expire, changes the revision or policy after the approvals, makes the S3 cleanup fail halfway, or tries to make the KE look destroyed when it is not. A separate path is repudiation: a user disputes having authorised a request, or an operator claims a request completed when it did not. The impact is accessible data being reported as deleted, a file blocked indefinitely, or a dispute over who authorised an irreversible destruction.
 
**Status and mitigation.** The mitigation is explicit states, workers with fencing, re-confirmation that the KE is gone, and auditing of intent and result. The state machine is implemented (`KE_DESTRUCTION_PENDING` → `CLEANUP_PENDING` → `DELETED`). An expired quorum closes as `EXPIRED` without destroying or blocking anything, and old approvals are invalidated. With OpenBao down, the deletion stays pending and the file is blocked; with MinIO down, the KE is destroyed and the request sits in `CLEANUP_PENDING`. Both reach `DELETED` once the service is back. The test found a defect (an expired pending request was blocking new requests) and it was fixed. For attribution, the signed operation context is tied to the revision and policy, and the prototype keeps the shared-deletion signatures with the request or approval and logs linked IDs, so that T07, T09, T15 and T26 can correlate the signature, request ID, intent and actual outcome.
 
**Residual risk.** Copies made before the deletion are out of scope. A valid signature attributes an operation to a registered key; a stolen key or unlocked device can act for its holder, and a request record alone does not establish that the deletion completed. T10 was run on 2026-12-06 (Deliverable 4).
 
[Back to the catalogue](#51-catalogue)
 
#### AT-17: Phishing of institutional credentials
 
| | |
| --- | --- |
| Asset and property | The institutional user's session. |
| Adversary | ADV-4. |
| SR · Tests | SR-22, SR-04 · T11 |
 
**Attack and impact.** The attacker obtains the IdP credentials (phishing, compromised account) and logs in as the victim, getting a valid session in the victim's name.
 
**Status and mitigation.** The session alone does not give access to plaintext: the vault password is separate and the private keys stay in the browser. A session with no registered keys is limited to key association. The mitigation is OIDC validation, vault passwords independent of the IdP, and expiry on inactivity (15 min) and absolute expiry (8 h). The MFA policy depends on the Authentik configuration and is still open.
 
**Residual risk.** Anyone who also gets the vault password can act as the user.
 
[Back to the catalogue](#51-catalogue)
 
#### AT-18: Loss of the private key
 
| | |
| --- | --- |
| Asset and property | Availability of the user's files. |
| Adversary | None: forgetting, clearing browser storage, or losing the device. |
| SR · Tests | SR-04 · T03 |
 
**Attack and impact.** This is an accidental scenario: the user loses the vault or the password. Files that only the owner can open become permanently unreadable.
 
**Status and mitigation.** There is no automatic recovery, by design. The vault is encrypted and shows a warning, and collective sharing works as a form of redundancy: collective files remain recoverable if `k` of the remaining participants cooperate. The explicit warning to the user and the device-migration policy are still to be defined.
 
**Residual risk.** Total loss for owner-only files. It is the price of not having server-side key custody.
 
[Back to the catalogue](#51-catalogue)
 
#### AT-19: Abuse of auditor access
 
| | |
| --- | --- |
| Asset and property | Privacy of the pseudonyms' activity. |
| Adversary | ADV-7: an administrator or auditor with legitimate access. |
| SR · Tests | SR-14, SR-24 · T15, T17 |
 
**Attack and impact.** The attacker uses the audit view to correlate activity or read sensitive fields. This is a loss of privacy and pseudonymity at the hands of someone with legitimate access.
 
**Status and mitigation.** The mitigation is restricted roles, a reduced projection and opaque references. The view returns reduced fields, re-reads the user's role on every request, and contains no file names or civil identity. Normal users get 403.
 
**Residual risk.** Classified as an accepted limit. Actor IDs, timestamps and resources remain visible to the auditor, by design, and the review of AUDITOR accounts and abuse by an administrator are governance controls that the application cannot enforce.
 
[Back to the catalogue](#51-catalogue)
 
#### AT-20: Public key substitution
 
| | |
| --- | --- |
| Asset and property | Authenticity of the RSA/ECDSA public keys and of the ephemeral keys: anything encrypted "for B" only protects B if the key really is B's. |
| Adversary | ADV-6 (compromised backend) and ADV-7 (database or IdP administrator). |
| SR · Tests | SR-02, SR-04, SR-20 · T05, T07, T21 (swapped ephemeral key: [live and unit evidence, 2026-12-06](../04-validation-plan/evidence/2026-12-06-at20-ephemeral/INDEX.md)) |
 
**Attack and impact.** There are three variants. **(a) Directory:** when A shares with B, the server returns B's public key; if it returns the attacker's instead, A encrypts the DEK for the attacker. **(b) Registration:** the attacker registers a key under the victim's ID, or wrongly associates the RSA and ECDSA keys. **(c) Collective opening:** the opening request includes the requester's ephemeral key. If a participant re-encrypts their share to an ephemeral key that the server has swapped, the server receives `k` shares encrypted for itself, reconstructs the DEK and, since it already has the ciphertext, decrypts the file. In all three cases confidentiality is lost without touching the cryptography: the attacker gets in through trust in the keys. In (c) it also bypasses the threshold.
 
**Status and mitigation.** Registered key versions, signed policies and verification of the signed opening request protect registration and ephemeral-key binding. The latest 2026-12-06 hardening additionally requires first-contact confirmation in the UI: both RSA and signing-key SHA-256 SPKI fingerprints are computed locally and must match full values exchanged over an independently authenticated channel. The local confirmed pair is tied to the account ID and checked before sharing, opening or forwarding a share; own directory keys must match the unlocked vault. Previously stored TOFU pins do not count as independent confirmation. Tests refuse an unverified contact, incorrect fingerprints, a substituted signing key and changed account ID. The UI shows fingerprints obtained from each user's local vault. This mitigation still assumes that the contact exchange and client code are trustworthy.

```mermaid
sequenceDiagram
    %% caption: AT-20 variant (c), a backend that swaps the requester's ephemeral key in a collective opening, and the browser check that stops it.
    participant R as Requester browser
    participant S as Compromised backend
    participant P as Participant browser
    R->>S: Open request, signed by the initiator (file, revision, policy, ephemeral key E, expiry)
    S->>P: Forward the request, but with E replaced by the attacker key X
    alt Without request verification (attack succeeds)
        P->>S: Approval, share re-encrypted for X
        S->>S: Collect k shares, rebuild the DEK, decrypt the stored ciphertext
    else With request verification (since 2026-12-06)
        P->>P: Check the initiator signature and the manifest binding
        P-->>S: Signature does not match the altered request, no approval and no share are sent
    end
    Note over R,P: Residual risk, a wrong public key at first contact. Both fingerprints must be confirmed through an independent channel.
```
 
**Residual risk.** An incorrectly authenticated fingerprint exchange or compromised client/local trust state can defeat the confirmation. The directory cannot create an independent human identity binding by itself. Tied to AT-13.
 
[Back to the catalogue](#51-catalogue)
 
#### AT-21: KE destruction without verifiable authorisation
 
| | |
| --- | --- |
| Asset and property | Availability of files; correctness of the deletion flow. |
| Adversary | ADV-6: compromised runtime or database. |
| SR · Tests | SR-08, SR-09, SR-18 · T09, T17, T26 |
 
**Attack and impact.** The attacker inserts deletion requests for other users' files (the web role can only insert requests), or reuses an old approval for a revision or policy that has since changed. KE destruction is irreversible, so the impact is the permanent loss of legitimate files (a destructive denial of service) that looks like a valid deletion.
 
**Status and mitigation.** Deletion workers use separate identities and fencing; the web role cannot advance deletion. Collective deletion requires the owner's and `k−1` participants' signed approvals. The 2026-12-06 hardening stores the canonical owner-only deletion request and signature and re-verifies them in the worker before destroying the KE or cleaning up ciphertext. It checks the registered historical signing key, owner, file, revision, manifest hash and the short validity window at acceptance. Missing or altered proofs, including legacy requests without proof, block destruction. Regression tests use genuine ECDSA signatures, disposable PostgreSQL and a real PostgreSQL/MinIO/OpenBao E2E. Public-key directory integrity and recovery-material custody remain trust assumptions.
 
One asymmetry needs explaining. An owner-only or directly shared file is deleted by the owner alone, whereas a collective one requires a quorum. This is consistent with the requirement, but it means that for direct files the owner can cut off access for every recipient.
 
**Residual risk.** A stolen, unlocked signing key deletes on the owner's behalf.
 
[Back to the catalogue](#51-catalogue)
 
#### AT-22: Capturing a download and decrypting after deletion
 
| | |
| --- | --- |
| Asset and property | The non-recovery guarantee (R-B). |
| Adversary | ADV-1 (intermediary), ADV-2 (a recipient who keeps copies), ADV-7 (someone who can see the backend's memory or logs). |
| SR · Tests | SR-09 · T09, T10 |
 
**Attack and impact.** To deliver the wrapper, the backend asks OpenBao to remove the KE layer, and what comes out is the RSA ciphertext. Whoever captures that response (ngrok in the demonstration, a proxy, the backend's memory or logs, a recipient) ends up with the wrapper. Combined with an old copy of the ciphertext and the holder's private key, they can decrypt after the KE has been destroyed, so the deleted file stays recoverable for whoever held the material outside the controlled boundary.
 
**Status and mitigation.** This is a documented limit (Deliverable 1 §7.6, Deliverable 3 §6): the guarantee covers copies controlled by the system and excludes plaintext, DEKs and wrappers released before the deletion. T10, run on 2026-12-06, confirmed that only a pre-deletion KMS snapshot brings a deleted key back. The mitigation is to not log response bodies, to terminate TLS inside the trust domain, and to not use ngrok outside the demonstration.

```mermaid
flowchart TB
    %% caption: AT-07 and AT-22, what a file deletion guarantees and the two ways material kept from before the deletion escapes that guarantee.
    DEL[Deletion destroys the per-file KE in OpenBao] --> BAK[Backups of the database and MinIO hold only ciphertext and wrapped envelopes]
    BAK --> OK[Blocked, without the KE nobody can unwrap the envelope]
    subgraph OUT[Outside the guarantee]
        direction TB
        S7[AT-07, KMS snapshot taken before the deletion plus the unseal quorum] --> R7[The KE exists again after a restore]
        R7 --> W7[The old envelope can be unwrapped again]
        S22[AT-22, a recipient kept the released RSA wrapper, the ciphertext and a private key] --> W22[The DEK is recovered offline without the KMS]
    end
    DEL -.-> OUT
    POST[A snapshot taken after the deletion] --> NO[The KE is not restored, T10 confirmed this]
    classDef ok fill:#e8f5ec,stroke:#3c8a55,color:#173d26
    classDef risk fill:#fff4dc,stroke:#c28a00,color:#5a4000
    class OK,NO ok
    class W7,W22 risk
```
 
**Residual risk.** Accepted and declared. It also requires the holder's private key, so the attack is weak for third parties and strong for a recipient who keeps everything.
 
[Back to the catalogue](#51-catalogue)
 
#### AT-23: Local vault as an oracle; offline attack on the password
 
| | |
| --- | --- |
| Asset and property | The user's RSA and ECDSA private keys. |
| Adversary | ADV-4: local malware, a malicious extension or XSS (AT-02/AT-13); or whoever copies the IndexedDB. |
| SR · Tests | SR-04, SR-06 · T03, T18 |
 
**Attack and impact.** There are two variants. **(a) Oracle:** with the vault unlocked, code in the page can ask Web Crypto to sign or decrypt without ever reading the key, which allows signing approvals or deletions and decrypting envelopes while the vault is open. **(b) Offline:** the attacker copies the encrypted bundle and tries passwords against PBKDF2 (600,000 iterations), recovering the private key if the password is weak.
 
**Status and mitigation.** The keys are encrypted in IndexedDB (PBKDF2-HMAC-SHA-256 with 600,000 iterations and a 128-bit salt, AES-GCM), the vault password must be at least 12 characters, and in-memory keys are cleared on logout and when the session expires. The mitigation is PBKDF2 with a high iteration count, a password policy and automatic locking. Stronger alternatives, not adopted, are Argon2id in WebAssembly or a hardware key with WebAuthn PRF. T03 passed on 2026-12-06: across a browser restart IndexedDB held only encrypted blobs, wrong passwords and tampered blobs were refused, and PBKDF2 took 78 ms per derivation on the test PC (phones not measured). JavaScript cannot guarantee secure memory erasure.
 
**Residual risk.** Open vault plus malicious code gives an oracle; a weak password plus a copy of the vault gives an offline attack.
 
[Back to the catalogue](#51-catalogue)
 
#### AT-24: Session fixation or theft before login
 
| | |
| --- | --- |
| Asset and property | The application session: authenticity and freshness of the user's authority. |
| Adversary | ADV-1 (network) or ADV-4 (holds a planted or captured pre-authentication identifier). |
| SR · Tests | SR-06, SR-22, SR-26 · T11, T11-b |
 
**Attack and impact.** The attacker plants or captures a session identifier before the victim authenticates and reuses it afterwards. If the identifier survived the login, the attacker would act in the victim's name without ever authenticating.
 
**Status and mitigation.** Sessions are server-side and opaque: a random 256-bit token is returned in the cookie and only its SHA-256 hash is stored, together with a per-session CSRF token (`backend/app/auth/sessions.py`). Every login creates a new random token and never accepts an identifier supplied by the client; on institutional login the previous cookie session is revoked in the same transaction. Sessions expire after 15 minutes of inactivity or 8 hours in total, and logout invalidates the server-side record (Deliverable 3, section 7.2). Pre-authentication state expiring after 5 minutes is a design statement of Deliverable 3. Executed: a new identifier at login and at key association, revocation of the previous session, refusal of an attacker-chosen pre-login cookie, rejection of the old cookie after logout, and backend expiry tests. A full timed browser matrix (T11-b) has not been executed.
 
**Residual risk.** A valid stolen session keeps its authority until it is invalidated or expires (AT-05). Rotation at a privilege change (key association) is covered by the disposable-service E2E (`other participant key association rotates its session`).
 
[Back to the catalogue](#51-catalogue)
 
#### AT-25: Invitation abuse
 
| | |
| --- | --- |
| Asset and property | Enrolment of pseudonymous credentials: authenticity and limited issuance. |
| Adversary | ADV-2 or any holder of a leaked invitation. |
| SR · Tests | SR-21 · T12 |
 
**Attack and impact.** A leaked or reused invitation lets an attacker enrol a pseudonymous credential, or one person enrols several credentials. The impact is an unauthorised account that appears legitimate in the audit trail, or one person acting under several pseudonyms.
 
**Status and mitigation.** An administrator issues an invitation (`infra/file-demo.py invite` in the demo). It is a random secret of which only the SHA-256 hash is stored, it expires after 24 hours (`INVITE_TTL`) and can be redeemed once: redemption consumes the invitation and the challenge together under a row lock, and an expired or consumed invitation gets the same generic 401 as a bad proof (`backend/app/auth/anonymous_router.py`, Deliverable 3 section 7.3).
 
**Residual risk.** Invitations limit enrolment but cannot prevent one person holding several credentials. Whoever receives an invitation before its intended user can enrol first.
 
[Back to the catalogue](#51-catalogue)
 
#### AT-26: KMS unavailable or recovery material lost
 
| | |
| --- | --- |
| Asset and property | Availability of every file: access to the per-file KE and the KMS recovery material. |
| Adversary | ADV-7 (a KMS or host administrator), or an accident: lost shares, a failed host. |
| SR · Tests | SR-09 · T10, T17 |
 
**Attack and impact.** The KMS is down, or the recovery material is lost or withheld. Because every file key depends on the per-file KE, all files become unreadable until the service or the material is back. If too many unseal shares are lost, the loss is permanent (Deliverable 3, section 6).
 
**Status and mitigation.** OpenBao's operator unseal/recovery quorum is 2-of-3 and custody is documented in Deliverable 3. Losing two of the three shares makes the KMS, and with it every file, unrecoverable. The project has no automated backup mechanism. In the T10 run ([KMS recovery E2E](../04-validation-plan/evidence/2026-12-06-kms-recovery-e2e.txt)) the KMS host was destroyed and rebuilt from a Raft snapshot: one original share left it sealed, the new node's own shares were refused, and a different pair of the original shares (2-of-3) restored service.
 
**Residual risk.** High and accepted. Custody is now split across three people (2 of 3 needed), which removes the single-host failure but makes losing two shares the main availability risk. See also AT-07 and section 6.
 
[Back to the catalogue](#51-catalogue)
 
#### AT-27: Identity-provider compromise
 
| | |
| --- | --- |
| Asset and property | The trust in institutional identities issued by the IdP. |
| Adversary | ADV-7: whoever administers or compromises the IdP (Authentik), or a misconfiguration of it. |
| SR · Tests | SR-22 · T11 |
 
**Attack and impact.** The IdP issues validly signed tokens for arbitrary institutional identities. The application cannot tell them from genuine ones and issues a session in the name of the chosen user.
 
**Status and mitigation.** Token validation (state, nonce, PKCE, claims; SR-22) detects invalid tokens but not a compromised issuer. IdP configuration and its public origins are a stated trust assumption (section 1). A session alone does not give plaintext: the vault password is separate and the private keys stay in the browser (AT-17).
 
**Residual risk.** Outside application control; accepted as a trust assumption. The attacker obtains the victim's rights in the application, but not their plaintext without the vault.
 
[Back to the catalogue](#51-catalogue)
 
### 5.3 Textual attack trees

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
     (includes the requester's ephemeral key in a collective opening)
 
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
  4. Use the keys without knowing the password
     OR: unlocked vault used as a signing/decryption oracle by code in the page; copy the encrypted vault and guess a weak password offline
 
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


## 6. Design constraints and open decisions

Three kinds of constraint limit what this report can claim: interpretation choices we made, boundaries of the guarantees, and decisions that are still open.
 
**Interpretation choices.**
 
- **Threshold.** The assignment says "less than or equal to", which would let fewer than `k` users open a file. We follow the lecturer's clarification (M04) and require r >= k distinct valid contributions, which is what Shamir's scheme provides.
- **Pseudonymity.** "Anonymity with traceability" is implemented as a persistent pseudonymous credential. Every action is linked to the pseudonym. The system does not hide the user from the network, and it cannot reveal who the person is.
- **Primitives.** We use AES-256-GCM, RSA-OAEP/SHA-256, ECDSA P-256/SHA-256, SHA-256 and Shamir. Products not covered in the lectures (Authentik, OpenBao, Supabase, JCS) are justified individually in Deliverable 3. Choosing a product does not by itself show that it is correct or aligned with the course.
 
**Boundaries of the guarantees.** Each guarantee holds only inside a stated boundary:
 
- **Revocation** cannot recall plaintext or keys an authorised user already copied. It protects future revisions only.
- **Deletion** covers copies the system controls: database, object storage and backups without the KE. It excludes plaintext, DEKs and wrappers released before deletion (AT-22), and any restorable KMS snapshot (AT-07).
- **Audit** gives tamper evidence relative to a trusted checkpoint, not immutability. The segment after the last confirmed checkpoint, and events never emitted, can be lost (AT-08).
- **Client trust.** All confidentiality assumes an intact browser that received honest JavaScript (AT-13).
 
**Identity escrow decision (R-D).** The final architecture keeps persistent, traceable pseudonymity and does **not** introduce civil-identity escrow, including threshold-controlled escrow. The application can establish that the same pseudonymous credential performed a set of operations, but it does not hold a mapping that can unmask the person. Benedita confirmed this interpretation on 2026-12-05 because escrow would create an additional high-value identity repository, add custodians and collusion/failure modes, and exceed the traceability mechanism selected in DEC-05. If the lecturer instead requires later civil identification, R-D and the architecture must be explicitly revised rather than presenting pseudonymity as that stronger property.

**Open decisions.** Until each one is closed, the corresponding guarantee is stated as a limit.
 

| Open item | Why it matters | Position until closed |
| --- | --- | --- |

| Authenticity of public keys (AT-20) | The UI now requires both independently obtained SPKI fingerprints before first use and compares own keys against the local vault. Signed-request validation and pinning remain in place. | Human fingerprint exchange and integrity of the client/local trust store remain assumptions; TOFU alone is insufficient. |
| Authorisation of owner-only deletion (AT-21) | The worker now re-verifies persisted ECDSA authorization before destruction and cleanup; missing/changed proofs are refused. | This closes reliance on an unsigned request row; simultaneous compromise of trusted public-key history remains a residual risk. |
| KMS custody and backups (AT-07) | SR-09 depends on no recoverable KE copy existing. The unseal shares are held by three different custodians since 2026-12-06. T10 showed that a pre-deletion KMS snapshot restores the KE and a post-deletion one does not. | The deletion guarantee is conditional, as stated above. |
| Audit anchoring and outage (AT-08, AT-15) | Failed-write contingency, suspension and idempotent recovery are implemented with tests. The verifier supports explicit independent freshness and anti-rollback policy. | Commit-time failure and journal relocation after host loss passed in the disposable-service E2E. Automatic external publication/monitoring is still open. |
| Private-key lifecycle (AT-18) | There is no recovery, rotation or device migration. | Loss of the vault means permanent loss of owner-only files. |
| MFA at the IdP (AT-17) | The policy depends on the Authentik configuration. | A phished institutional account obtains a session, but no plaintext without the vault password. |
 
Pseudonymous challenge consumption and the collective request format, open in earlier versions, are now fixed by the implementation and described in Deliverable 3 §5 and §7.3.

## 7. Conclusion and acceptance

We translated the five assignment requirements into 10 functional and 25 active security requirements (SR-01 to SR-15 and SR-17 to SR-26; SR-16 is withdrawn), each traceable to its origin and to at least one test in Deliverable 4. The threat model covers every STRIDE category across the trust boundaries of Deliverable 1, through 27 attack scenarios and four attack trees.
 
Our main finding is that the cryptographic mechanisms withstand the adversaries who work on storage and the network (ADV-1, 2, 3 and 5). A storage operator sees only ciphertext, another user gets 404, fewer than `k` shares never rebuild the key (checked exhaustively for 3-of-5), tampered content is refused before any plaintext is released, and replayed logins and approvals are rejected. The serious remaining risks do not break the cryptography. They go around it through trust: in the code the browser runs (AT-13), in the public keys it is given (AT-20), and in whoever administers the KMS and the audit store (AT-07, AT-08).
 
| Outcome | Attacks | Basis |
| --- | --- | --- |
| Passed in the executed scenario | AT-01, 02, 03, 04, 05, 06, 09, 10, 11, 15, 16, 20, 21, 24, 25, 26 | Probes, browser runs, disposable-service E2E and fault injection in Deliverable 4. Each pass covers the scenario tested, not every variant. |
| Accepted limit | AT-07, 13, 14, 18, 19, 22, 23 | Outside what this design can prevent. AT-07 was demonstrated: restoring a pre-deletion KMS snapshot brings the deleted KE back. |
| External dependency | AT-17, 27 | Depends on the IdP's MFA policy and integrity. |
 
The residual risks that the design cannot remove are:
 
- **A malicious server altering the browser client (AT-13).** The frontend and API share one origin, so whoever controls the backend controls the code that does the encryption. CSP, SRI and a separate code origin would reduce it but not eliminate it.
- **Public-key substitution (AT-20).** The UI now requires both independently obtained fingerprints before cross-user use. An incorrectly authenticated human exchange or compromised client/local trust state can still defeat that check.
- **Administrators retaining KMS material (AT-07).** Deletion is only as strong as the custody of the KE and its backups.
- **Collusion of `k` participants (AT-06).** Shamir cannot stop a qualified coalition from keeping a reconstructed key.
- **Correlation of pseudonyms (AT-14).** Pseudonymity is at credential level. IP, timing, invitations and the sharing graph still allow linking.
- **The unanchored tail of the audit log (AT-08).** Tampering after the last confirmed checkpoint, or events never emitted, may go undetected.
 
We therefore claim security against curious storage operators, network attackers, malicious users and sub-threshold coalitions, with detectable, but not impossible, tampering of the audit log. We do not claim protection against a malicious delivery of the client, against a host administrator controlling every component, or against material a user already copied.

**Web delivery (AT-13).** Browser-side encryption cannot protect users if the application delivers malicious JavaScript. This is accepted as a stated limit, mitigated only by a trusted hosting and update pipeline, restricted dependencies, review and CI checks (T22); no security requirement guarantees it.

**Accepted limits (AT-18, AT-25, AT-26, AT-27).** Loss of a private key or device, invitation abuse, KMS unavailability or custody loss, and identity-provider compromise are modelled as threats but not covered by a dedicated security requirement. They are mitigated only by the controls listed in section 5 and remain residual risks until the key-registration policy, invitation handling and independent KMS custody are defined.

**Limits of revocation and deletion.** Revocation cannot recall plaintext or decryption keys already copied by an authorised user. Revocation and deletion guarantees apply only within the stated system-controlled boundary, and revocation and rollback protections apply only to future revisions.

**Identity escrow (R-D).** This design does not include identity escrow. Each operation is associated with one persistent pseudonymous credential, so the history can be investigated and the credential revoked if necessary, without disclosing a civil identity. Identity escrow would weaken anonymity, increase the data collected and retained about users, require real identities to be provided and verified at registration, and create a stored person-to-pseudonym association that would become a high-value target. Threshold control would reduce but not remove these risks. Decision agreed with Benedita on 2026-12-05.

Before final approval, the team must confirm: actual key-registration/revocation and device-migration policy; exact safe error boundaries; practical KMS backup/custody assumptions; independent checkpoint administration and trusted verifier state; and user-visible behavior during dependencies' outages. MFA policy and exact public IdP/application origins must be stated from actual configuration, not assumed.

### 7.1 Review and acceptance

Matilde validates requirement feasibility and auth/API behavior; Alessandra checks crypto/threshold assumptions; Daniel reviews adversarial cases and residual risks. Benedita checks coverage against the assignment, and Fábio/Chloe verify infrastructure/browser boundaries. Human names, date and accepted amendments must be recorded only after the actual review.

## References

- Assignment statement, sections 1.3 and 4, and the professor's clarification on the threshold condition ([M04](../../history/meetings/SPRINT-01-MEETING-NOTES.md#requirement-clarification-confirmed-by-the-professor)).
- P. R. M. Inácio, Computer Systems Security, Lecture 9 (system and attacker modelling, attack trees), UBI, 2026/27.
- A. Shostack, *Threat Modeling: Designing for Security*, Wiley, 2014 (STRIDE).
- Team decisions: [DECISIONS.md](../../architecture/DECISIONS.md), [consolidated decisions](../../history/architecture/Decisoes_Consolidadas.docx), [owner-only contract](../../architecture/OWNER-ONLY-CONTRACT.md).
