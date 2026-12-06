# Deliverable 2 — Functional and Security Requirements and Threat Model

**Project:** Perdeu-se na Cloud  
**Coordinator:** Matilde; supporting reviewers: Alessandra and Daniel  
**Version:** Working draft, 2026-12-03. Human validation pending.

**AI usage declaration:** Fábio used Codex to organise existing requirements and attack analysis into this draft. Fábio also used Claude Code (Anthropic, Claude Opus 5.5) for later edits, analysis and code changes referenced by this document ([record](../05-ai-usage/fabio-interactions/2026-11-27-claude-code-session.md)). This includes the anonymity/traceability analysis that informs FR-02. The requirement IDs below are editorial identifiers for traceability, not additional team-approved functionality. See [Deliverable 5](../05-ai-usage/REPORT.md). Daniel used OpenAI Codex for drafting and editorial review ([record](../05-ai-usage/2026-12-01-daniel-documentation-review.md)).

## 1. Scope, terminology and assumptions

The full system must meet the cloud-storage scenario, including institutional and pseudonymous authentication, advanced sharing, cryptographic deletion and traceable audit. Owner-only upload/download is the first implementation phase, not the entire assignment scope. The professor's clarification changes the collective opening condition to **at least k participants**.

**Group access.** The assignment defines group access as “um número de utilizadores inferior ou igual a um valor previamente definido”. Read literally as r ≤ k, this condition could allow a group with fewer than `k` users to open the file. We interpret the professor's clarification as requiring r ≥ k, where `r` is the number of distinct users who have provided valid contributions to open the file and `k` is the required threshold. Shamir's k-of-n secret-sharing scheme implements this interpretation: fewer than `k` valid shares cannot reconstruct the secret, while `k` or more can.

**Pseudonymous access (R-D).** “Anonimato com rastreabilidade” means that a user interacts with the system through a persistent pseudonym, so that actions can be linked to the same pseudonymous identity. This does not guarantee that the user's civil identity or network activity cannot be inferred. The current design has no mechanism to reveal a user's civil identity (see [section 6](#6-design-constraints-and-unresolved-items)).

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

| ID | Requirement and acceptance condition | Phase |
| --- | --- | --- |
| FR-01 | Institutional users can establish and terminate an application session through the selected OIDC provider; unvalidated callbacks issue no session. | Initial |
| FR-02 | Invited pseudonymous users can register keys and authenticate by proof of possession; actions remain linked to their persistent credential. | Later design/integration |
| FR-03 | An owner can upload a locally encrypted file and encrypted filename/MIME; only a completed operation yields an active file. | Initial |
| FR-04 | An owner can list active file references and retrieve protected metadata/content; the browser recovers identical original bytes. | Initial |
| FR-05 | A direct authorised recipient can recover the file DEK through their protected wrapper; unrelated users cannot. | Later design/integration |
| FR-06 | A collective file opens only with at least `k` valid, distinct participant contributions, with 2 ≤ k ≤ n ≤ 10 in the prototype. | Later design/integration |
| FR-07 | Authorised deletion removes the per-file KE and records final state; collective deletion requires owner plus `k−1` approvals. | Later design/integration |
| FR-08 | Security-relevant operations produce attributable, verifiable audit records and externally verifiable checkpoints. | Basic audit initial; advanced later |
| FR-09 | The originator can investigate the status of a logical upload and re-attempt it. Duplicate files will not be activated nor will there be multiple success messages. *Supporting requirement, inferred from the need to allow re-attempts and recovery from uploads.* | Initial |
| FR-10 | It is possible to re-create a specific local environment and to perform controlled recovery, without exposing administrative credentials in Git. *Supporting requirement, inferred from the need for repeatable environments and controlled recovery.* | Infrastructure |

## 3. Security requirements

SR-17 to SR-19 and AT-15/AT-16 were added on 2026-11-27 from corrected DEC4–DEC6 diagrams. SR-20 to SR-26 and AT-17 to AT-21 were added in a later revision to cover R-C, R-D and R-E explicitly and to close threat-to-requirement gaps, and SR-16 was withdrawn. The demo evidences selected deletion paths and the source has a file-session key gate. Full acceptance of SR-17 to SR-19 is tracked under T25 to T27 in [Deliverable 4](../04-validation-plan/REPORT.md).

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
| SR-25 · R-D / AT-05, AT-10 | The system shall authenticate pseudonymous login using a single-use, short-lived challenge bound to the credential, purpose and expected origin, and shall limit failed attempts (five invalid proofs consume the challenge). | Authenticity | High | Credential-bound challenge, expiry, atomic single-use consumption and attempt limit |
| SR-26 · R-D / AT-18 | The system shall issue a new session identifier at authentication and at privilege change, expire sessions after the configured idle and absolute limits, and invalidate the server-side session on logout. | Authenticity | High | Server-side sessions, identifier rotation, bounded lifetime and logout invalidation |

Assignment origins (section 4, using the report guide's labels): **R-A**, security by default for file exchange and cloud storage; **R-B**, prevent recovery after cryptographically secure deletion; **R-C**, collective opening at the minimum threshold, as clarified in M04; **R-D**, unified or pseudonymous authentication with traceability; **R-E**, traceability and audit integrity for either identity model. R-E is addressed through detection against trusted checkpoints, with the limitations in AT-08.

For SR-07, SR-11 and SR-12, the origin is the threat indicated (AT-03, AT-10 and AT-09 respectively), not a direct attribution to the assignment text. SR-16 is withdrawn; its former limitation is recorded in the [design constraints](#6-design-constraints-and-unresolved-items).

### 3.1 Coverage

| Assignment requirement | Covered by SRs | Justification |
| --- | --- | --- |
| R-A — “segurança por defeito; troca segura e armazenamento seguro na cloud” | SR-01 to SR-04, SR-06, SR-08, SR-13 | These SRs protect file confidentiality, integrity, key handling, access control and protected communications. SR-07 is threat-derived from AT-03 and supports safe implementation of R-A. |
| R-B — “ficheiros eliminados não podem ser recuperados, de forma criptográfica” | SR-09, SR-18 | SR-09 defines the recovery guarantee; SR-18 requires an unambiguous deletion state and completed cleanup. |
| R-C — “um número de utilizadores inferior ou igual a um valor previamente definido” and professor clarification | SR-05, SR-15, SR-20 | SR-20 states the `k`-of-`n` security condition; SR-15 prevents bypass; SR-05 protects approvals against replay. |
| R-D — “autenticação unificada para uns; anonimato com rastreabilidade para outros” | SR-04, SR-14, SR-19, SR-21, SR-22, SR-24, SR-25, SR-26 | SR-22 covers OIDC validation; SR-21 defines persistent pseudonymous traceability; SR-25 covers freshness of pseudonymous authentication; SR-26 covers session lifecycle. |
| R-E — “todos os ficheiros e operações rastreáveis e auditáveis com imutabilidade, para ambos os modelos” | SR-10, SR-14, SR-17, SR-23, SR-24 | These SRs cover tamper detection, audit availability, complete actor attribution and limits on identifying data in the log. |

All requirements need reviewed validation criteria. The [validation plan](../04-validation-plan/REPORT.md) maps these IDs to scenarios. No row is a claim that a complete implementation currently passes.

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

| Adversary | Capability | Goal | Scope | Threats |
| --- | --- | --- | --- | --- |
| Unauthenticated network client | Arbitrary requests to the public API | Read data or exhaust resources | In scope | AT-03, AT-10 |
| Authenticated malicious user | Valid session; tries other users' IDs | Access others' files | In scope | AT-01, AT-02, AT-04 |
| Coalition with fewer than `k` shares | Up to `k−1` shares | Reconstruct the DEK | In scope | AT-06 |
| Stolen-session or stolen-key holder | A victim's session or unlocked keys | Act as the victim | Partial: acts as the victim until invalidation | AT-01, AT-02 |
| Malicious storage operator | Reads or modifies persisted objects | Read plaintext, tamper | In scope | AT-04, AT-11 |
| Compromised backend runtime | Service credentials | Escalate privileges, rewrite audit | Partial | AT-08, AT-11 |
| Privileged host, KMS or external-store administrator | Root access, backups, snapshots | Recover deleted data, suppress audit | Discussed; full guarantees not claimed | AT-07, AT-08, AT-15 |
| Compromised or malicious identity provider | Issues valid-looking tokens | Impersonate institutional users | Trust assumption; residual risk | AT-05, AT-21 |
| Observer at ingress or ngrok | IP, timing, request metadata | Link a pseudonym to a person | Partial | AT-14 |
| Legitimate participant keeping copies | Plaintext or shares obtained legitimately | Retain or disclose | Out of scope (stated limit) | AT-06, AT-07 |
| Supply-chain or web-delivery attacker | Alters delivered JavaScript or dependencies | Exfiltrate keys | Not defeated; mitigated by review and CI | AT-13 |
| Compromised checkpoint signer | Issues valid-looking conflicting commitments | Forge or fork audit history | Partial | AT-08 |
| Person holding several pseudonymous credentials | Several invitations | Evade accountability | Out of scope (stated limit) | AT-14, AT-19 |

Full browser compromise and host root control exceed several claimed guarantees but must be discussed, rather than excluded silently.

Trust boundaries follow [Deliverable 1](../01-technical-description/REPORT.md): browser, public ingress, backend, database, MinIO, KMS, identity provider, signer, independent checkpoint store and verifier. A curious storage operator can observe ciphertext and storage metadata. A compromised runtime, database operator, storage administrator, external anchor administrator and host administrator exercise different privileges. Custody of the checkpoint signing key and the verifier's last trusted observation must be assessed separately.

## 5. Threat scenarios and residual risks

The following are qualitative assessments of the impact of successful attack if the controls listed were not implemented. They are not estimates of probability or likelihood of occurrence of the threat.

| ID / priority | Attack and consequence | Controls / validation | Residual risk |
| --- | --- | --- | --- |
| AT-01 / High | IDOR: user B substitutes user A's file/operation ID. | Scope lookups and key removal to authorised identity; T04. SR-03/SR-19. | A stolen authorised session still acts as that user. |
| AT-02 / High | XSS through filenames, labels, errors or unsafe UI rendering steals browser plaintext or acts through the session. | Text-only rendering, no unsafe HTML interpolation, CSP/dependency review; T18. SR-06/SR-14. | HttpOnly cannot stop injected code from acting through a session or reading unlocked plaintext. |
| AT-03 / High | SQL/shell injection in IDs, search fields, labels or diagnostic parameters. | Strict schemas, bound queries, fixed argument arrays and no dynamic evaluation; T18. SR-07. | Each real integration must be tested; framework choice is insufficient evidence. |
| AT-04 / High | Ciphertext, manifest, key ID or recipient substitution. | Signed canonical context, trusted key versions, hashes, GCM and AAD; T01/T02/T21/T24. SR-02/SR-04. | Compromised registered private keys permit impersonation; public-key directory compromise remains serious. |
| AT-05 / High | Forged/replayed OIDC callback, pseudonymous challenge or collective approval. | State/nonce/PKCE, token validation, purpose/expiry binding and atomic consumption; T07/T11/T12. SR-05/SR-06/SR-22/SR-25. | Identity-provider compromise need explicit review. |
| AT-06 / High | `k−1` colluding holders attempt reconstruction, or an owner uses an alternative full DEK wrapper. | Correct Shamir construction, distinct share validation and no threshold bypass; T06. SR-15/SR-20. | `k` colluding holders can reconstruct; copied secrets cannot be recalled. |
| AT-07 / High | Restore KE snapshots after a claimed deletion. | Review KMS recovery/backups; destroy relevant per-file KE versions; T09/T10. SR-09. | Host or backup administrator may retain copies; deletion is conditional. |
| AT-08 / High | Edit/truncate/rewrite an audit chain and its local signing material. | Restricted append, signed external checkpoints, independent trusted verifier state; T13/T15. SR-08/SR-10/SR-23. | Events never emitted and the unanchored tail may remain undetectable; external admin trust persists. |
| AT-09 / High | Race retries/recovery/deletion to activate stale data or duplicate success. | Unique constraints, persistent reservations, worker fencing and tombstones; T14/T19. SR-12/SR-18. | Transactions do not span S3/KMS/database; reconciliation is essential. |
| AT-10 / Medium | Oversized/chunked multipart or high-rate challenges exhaust memory/CPU. | Receipt-time and per-part limits, bounded work/rate limiting; T20/T12. SR-11/SR-25. | Deliberate denial of service and a single shared PC remain availability limits. |
| AT-11 / High | Steal runtime secrets or exploit excess database/S3/KMS privilege. | Separate runtime/provisioning/deletion roles, no root fallback, protected files; T17. SR-08/SR-13/SR-14. | Host root can read local material; staging all recovery shares on one host is not independent custody. |
| AT-12 / Medium | Replay an older valid file revision or public-key binding. | Versioned signed manifests and independently trusted latest commitments; T08/T15/T21. SR-02/SR-10. | Without fresh trusted state, valid historical ciphertext may be indistinguishable. |
| AT-13 / High | Malicious web delivery replaces crypto JavaScript and exfiltrates keys. | Trusted hosting/update pipeline, restricted dependencies and review; T22 supports prevention. SR-01/SR-04/SR-06/SR-13. | Browser encryption alone cannot protect against a compromised application delivering malicious JavaScript. |
| AT-14 / Medium | Link pseudonyms through IP addresses, timing, invitations or audit metadata. | Minimise collected fields and restrict audit access; T12/T15 review. SR-14/SR-21/SR-24. | The design offers credential pseudonymity, not traffic-analysis resistance. |
| AT-15 / High | Make the audit service unavailable, or replay an event ID with altered content, to perform operations that are never recorded. | Durable contingency, suspension of auditable operations, event-ID conflict raised as incident (SR-17); T25. SR-10/SR-17/SR-23. | Events suppressed by an administrator controlling every copy remain undetectable before the next checkpoint. |
| AT-16 / Medium | Stall or race a deletion (expired quorum, stale approvals, partial S3 cleanup) to leave data accessible while it is reported as deleted. | Deletion state machine with `LIMPEZA_PENDENTE` and reconciliation (SR-18); T26. SR-05/SR-09/SR-18. | Copies made before deletion are out of scope. |
| AT-17 / Medium | Loss of a private key or device makes a user's files unrecoverable, or the key of a lost or stolen device is never revoked. | Encrypted local key vault (SR-04); key-registration, revocation and device-migration policy still to be defined (section 6); T03/T21. | No automatic private-key recovery in the accepted prototype; availability loss for that user is accepted. |
| AT-18 / Medium | Session fixation or theft before login: an attacker plants or captures a pre-authentication session ID and reuses it after the victim authenticates. | Identifier regenerated after authentication and pre-authentication state expiring after 5 minutes (design in Deliverable 3, not yet demonstrated); T11. SR-06/SR-22/SR-26. | Rotation and expiry are not yet covered by executed tests (T11-b). |
| AT-19 / Medium | Invitation abuse: a leaked or reused invitation lets an attacker enrol a pseudonymous credential, or one person enrols several. | Invitation-restricted enrolment (FR-02); single-use and expiry handling to be confirmed; T12. SR-21. | Invitations limit enrolment but cannot prevent one person holding several credentials. |
| AT-20 / High | The KMS is unavailable or its recovery material is lost, making all files unreadable. | OpenBao unseal/recovery quorum of 2-of-3 and documented custody (Deliverable 3); T10/T17. SR-09. | Independent custody is still pending: all staged shares on one host is not separation of custodians. |
| AT-21 / High | The identity provider is compromised or misconfigured and issues valid-looking tokens for arbitrary institutional identities. | Token validation (SR-22) detects invalid tokens but not a compromised issuer; IdP configuration is a stated trust assumption (section 1); T11. | Outside application control; accepted as a trust assumption. |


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

Goal: hide a security-relevant change from an independent audit verifier
OR
  1. Suppress the event before any durable record/independent observation exists
  2. Modify the unanchored tail and defeat its available local consistency checks
  3. Rewrite already anchored history
     AND: rewrite chain; defeat signature/trusted-key validation; replace trusted external reference/state
  4. Prevent verification
     AND: make history/checkpoints unavailable; cause the verifier to accept missing/stale evidence
```

Branch 4 of the audit tree is addressed by failing verification on missing/stale evidence; an outage must not be displayed as a successful integrity check. Likewise a stolen HTTP session alone does not necessarily reveal file plaintext when the attacker lacks the corresponding local key capability.

### 5.2 Audit and identity scenarios reviewed for validation
<!-- author: Daniel (AI-assisted draft); reviewer: pending -->

For these scenarios, protected assets include event evidence, the latest externally observed commitment, the signing key/key history, identity-to-public-key bindings, active session authority and the privacy of the relationship between activity and identity. The browser, issuer, application database, signer and external store are distinct trust boundaries. A normal user, a participant or operator with partial access, or a compromised application account can cross different subsets of these boundaries.

| Scenario and objective | Adversary, asset and attack path | Protection and test | Residual risk |
| --- | --- | --- | --- |
| AT-08 — conceal a file read | An administrator with write access to the database wants to remove evidence of a download. The asset is the ordered log. A later inconsistent event, gap or reordering breaks the local chain. A complete replacement can be internally consistent. A truncated prefix can also verify locally. | SR-10/SR-23. M-08 checks ordered records and M-09 compares with the independently observed commitment. T15 separates a middle gap from a missing anchored tail, reordering and complete rewrite. | Evidence after the last trusted checkpoint and operations suppressed before emission can be lost. |
| AT-08/AT-11 — discredit or remove checkpoints | The writer identity has scoped insert access. A privileged store administrator may remove or withhold the reference. A compromised signer can issue apparently valid conflicting commitments. The assets are the signed commitments, trusted public keys and verifier's prior observation. Conflicts can form a fork when verifiers are shown different histories. | SR-08/SR-10. M-07 separates privileges and M-09 checks writer bounds, independently retained latest checkpoints, sequence, missing or stale references, signature/key versions and conflicting commitments. T15/T17 cover expected behaviour for each role. | External administrators can impair availability. Verification with only a newly supplied key or history has weaker assurance. Loss of all known references or lack of observation exchange can leave forgery or equivocation undetected. |
| AT-14 — associate a pseudonym with a person | An observer at the ingress or an insider correlates IP, timing, invitations and sharing activity with auxiliary information. Assets are the link to civil identity and the persistent credential used to attribute operations. | FR-02/SR-14/SR-21/SR-24. M-06 keeps the credential stable and M-07/M-11 restrict visibility and sensitive fields. T12/T15/T17 check legitimate continuity, access denial and metadata handling. | This is application-level pseudonymity. IP, timing, the sharing graph and external information can still reveal identity. |
| AT-04/AT-16 — repudiate a deletion request or approval | A user disputes authorisation, or an operator claims an uncompleted request succeeded. The asset is the signed operation context tied to the active revision, policy and recorded outcome. | SR-02/SR-05/SR-09/SR-10/SR-18. M-02 binds signature and key version, M-05 checks deletion state, M-08/M-09 preserve observable audit context. T07/T09/T15/T26 correlate the signature, request ID, intent and actual outcome. The prototype retains shared deletion signatures with the request or approval and logs linked IDs. | A valid signature attributes an operation to a registered key. A stolen key or unlocked device can act for its holder, and a request record alone does not establish completed deletion. |
| AT-05 — use stale session authority or induce an unauthorised action | A party with stolen session state, obsolete proof or a different web origin targets authenticated operations. The asset is the user's active authority. Replay and an unsolicited cross-origin mutation are separate failure paths. | SR-05/SR-06/SR-22/SR-25. M-06 combines Secure, HttpOnly and SameSite cookies, server-side invalidation, one-time proofs and CSRF/Origin verification. T07/T11/T12/T18 include expiry, logout and denied missing/incorrect context. | A valid stolen session can retain authority until invalidation. In-origin code can act through a session even when HttpOnly protects the cookie from direct script reads. |

**AT-11 storage subcase.** A MinIO operator who can read persisted objects targets plaintext without going through the API. M-01 and M-03 make an S3 read of application objects insufficient to recover the file or plaintext DEK. Operation identifiers, object sizes and timing may remain visible. M-05 limits recovery after deletion only within the controlled-copy/KMS boundary. T01/T17 compare authorised browser recovery with inspection of synthetic object bytes and denied out-of-scope service reads. This differs from the external checkpoint administrator who can affect the availability of audit evidence.

The [attack-to-control and test matrix](../04-validation-plan/REPORT.md#43-threat-to-control-and-negative-test-cross-reference) maps all AT identifiers to requirements, mechanisms and tests.

## 6. Design constraints and unresolved items

The accepted primitive choices are AES-256-GCM, RSA-OAEP/SHA-256, ECDSA P-256/SHA-256, SHA-256 and Shamir. Technologies not explicitly covered in lectures require technical justification; selecting a product does not establish course alignment or correctness.

**Web delivery (AT-13).** Browser-side encryption cannot protect users if the application delivers malicious JavaScript. This is accepted as a stated limit, mitigated only by a trusted hosting and update pipeline, restricted dependencies, review and CI checks (T22); no security requirement guarantees it.

**Accepted limits (AT-17, AT-19, AT-20, AT-21).** Loss of a private key or device, invitation abuse, KMS unavailability or custody loss, and identity-provider compromise are modelled as threats but not covered by a dedicated security requirement. They are mitigated only by the controls listed in section 5 and remain residual risks until the key-registration policy, invitation handling and independent KMS custody are defined.

**Limits of revocation and deletion.** Revocation cannot recall plaintext or decryption keys already copied by an authorised user. Revocation and deletion guarantees apply only within the stated system-controlled boundary, and revocation and rollback protections apply only to future revisions.

**Identity escrow (R-D).** This design does not include identity escrow. Each operation is associated with one persistent pseudonymous credential, so the history can be investigated and the credential revoked if necessary, without disclosing a civil identity. Identity escrow would weaken anonymity, increase the data collected and retained about users, require real identities to be provided and verified at registration, and create a stored person-to-pseudonym association that would become a high-value target. Threshold control would reduce but not remove these risks. Decision agreed with Benedita on 2026-12-03.

Before final approval, the team must confirm: pseudonymous challenge consumption/failure semantics; actual key-registration/revocation and device-migration policy; the collective request/wire format; exact safe error boundaries; practical KMS backup/custody assumptions; independent checkpoint administration and trusted verifier state; and user-visible behavior during dependencies' outages. MFA policy and exact public IdP/application origins must be stated from actual configuration, not assumed.

## 7. Review and acceptance

Matilde validates requirement feasibility and auth/API behavior; Alessandra checks crypto/threshold assumptions; Daniel reviews adversarial cases and residual risks. Benedita checks coverage against the assignment, and Fábio/Chloe verify infrastructure/browser boundaries. Human names, date and accepted amendments must be recorded only after the actual review.

Sources: assignment sections 1.3 and 4; professor's threshold clarification supplied by Fábio; [consolidated decisions](../../history/architecture/Decisoes_Consolidadas.docx); [accepted baseline](../../architecture/DECISIONS.md); [owner-only contract](../../architecture/OWNER-ONLY-CONTRACT.md). This traceability must accompany the final bibliography/course references.
