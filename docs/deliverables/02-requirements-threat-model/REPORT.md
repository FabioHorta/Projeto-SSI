# Deliverable 2 — Functional and Security Requirements and Threat Model

**Project:** Perdeu-se na Cloud  
**Coordinator:** Matilde; supporting reviewers: Alessandra and Daniel  
**Version:** Working draft, 2026-11-27. Human validation pending.

**AI usage declaration:** Fábio used Codex to organise existing requirements and attack analysis into this draft. Fábio also used Claude Code (Anthropic, Claude Opus 5.5) for later edits, analysis and code changes referenced by this document ([record](../05-ai-usage/fabio-interactions/2026-11-27-claude-code-session.md)). This includes the anonymity/traceability analysis that informs FR-02. The requirement IDs below are editorial identifiers for traceability, not additional team-approved functionality. See [Deliverable 5](../05-ai-usage/REPORT.md). Daniel used OpenAI Codex for drafting and editorial review. [Deliverable 5](../05-ai-usage/2026-12-01-daniel-documentation-review.md).

## 1. Scope, terminology and assumptions

The full system must meet the cloud-storage scenario, including institutional and pseudonymous authentication, advanced sharing, cryptographic deletion and traceable audit. Owner-only upload/download is the first implementation phase, not the entire assignment scope. The professor's clarification changes the collective opening condition to **at least k participants**. An upper bound alone would allow an arbitrarily small coalition. The [meeting record M04](../../history/meetings/SPRINT-01-MEETING-NOTES.md#requirement-clarification-confirmed-by-the-professor) preserves the interpretation and notes that the date of the email is unavailable.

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
| FR-09 | An initiating owner can query upload state and safely retry the same logical upload without duplicate file activation or success events. | Initial |
| FR-10 | The team can reproduce an isolated local deployment and carry out controlled recovery without distributing administrator secrets through Git. | Infrastructure |

## 3. Security requirements

SR-17 to SR-19 and AT-15/AT-16 were added on 2026-11-27 from corrected DEC4–DEC6 diagrams. The demo evidences selected deletion paths and the source has a file-session key gate. Full acceptance of SR-17 to SR-19 is tracked under T25 to T27 in [Deliverable 4](../04-validation-plan/REPORT.md).

| ID and origin | Requirement | Design control |
| --- | --- | --- |
| SR-01 · R-A | Content, original filename/MIME and plaintext DEKs are not sent to or persisted by the API/storage design. Ciphertext and operational metadata remain observable. | Client AES-GCM; protected wrappers |
| SR-02 · R-A / AT-04 | Altered ciphertext/AAD and inconsistent signed file context are rejected before usable plaintext is presented. | GCM, signed manifest, hashes |
| SR-03 · R-A / AT-01 | Every sensitive lookup and operation checks authenticated identity, ownership/recipient policy and active state; changing an opaque ID grants no access. | Fail-closed API policy |
| SR-04 · R-A/R-D / AT-04 | Private keys are encrypted at rest in browser storage; server registration contains authenticated public-key versions, never plaintext private keys. | Local key vault and proof of possession |
| SR-05 · R-C/R-D / AT-05 | Authentication and collective approvals are fresh, context-bound, expire and cannot be reused to produce duplicate successful effects. | OIDC checks, single-use challenges and transactional state |
| SR-06 · R-A / AT-02/AT-05 | State-changing requests reject missing/wrong CSRF or Origin, and untrusted displayed data cannot execute code. | CSRF validation, safe DOM APIs, CSP strategy |
| SR-07 · R-A / AT-03 | SQL statements use bound parameters/ORM constructs; input cannot become shell commands, source code, SQL syntax or arbitrary storage paths. | Structured APIs and strict validation |
| SR-08 · R-A/R-E / AT-11 | Runtime compromise does not grant schema/IAM administration, audit rewriting or KMS key export/deletion through ordinary runtime credentials. | Separate identities and explicit grants |
| SR-09 · R-B / AT-07 | Deletion claims account for all KE versions/backups and cached decryption material; a database/object restore alone cannot restore deleted access. | Per-file KE destruction and documented boundary |
| SR-10 · R-E / AT-08 | Audit alteration/reordering is detectable, and truncation up to a trusted checkpoint is detectable; unanchored gaps are reported. | Canonical hash chain, signatures, external verifier |
| SR-11 · R-A / AT-10 | Upload parsing enforces total/part/count/schema bounds even without Content-Length; pending/failed resources remain inaccessible. | Streaming body limits and explicit states |
| SR-12 · R-A/R-E / AT-09 | Lost responses, retries, concurrent workers and dependency failures cannot produce false success or duplicate activation. | Idempotency, reservations, transactions and fencing |
| SR-13 · R-A / AT-11 | Public and internal protected connections authenticate the intended peer; data services are not inadvertently public. | HTTPS/TLS and network exposure policy |
| SR-14 · R-A/R-D / AT-14 | Errors, logs, AI records, source and CI output contain no operational tokens, passwords, private keys or sensitive document content. | Safe errors, redaction, secret scanning |
| SR-15 · R-C / AT-06 | Collective policy has no owner-only or administrative application path that silently bypasses the agreed threshold. | Share-only DEK representation and signed policy |
| SR-16 · R-A/R-C / AT-12 | Revocation and rollback protections are versioned; the system does not promise to revoke already copied plaintext or keys. | Re-key/recipher for future revisions and trusted audit references |
| SR-17 · R-E / AT-15 | If audit is unavailable, no auditable operation completes unaudited: events go to a durable contingency, new auditable operations are suspended until it is recovered and validated, and a reused event ID with different content is rejected as an incident (DEC6). | Durable outbox, idempotent event IDs, suspension gate |
| SR-18 · R-B / AT-16 | Deletion never ends in an ambiguous state: an expired quorum closes without destroying or blocking, stale approvals are invalidated, unconfirmed KE destruction keeps the file blocked, and incomplete storage cleanup is marked `LIMPEZA_PENDENTE` until completed (DEC4). | Explicit deletion state machine, intent/result audit, reconciliation |
| SR-19 · R-D / AT-01 | An institutional session without registered keys is limited to key generation and association; it cannot perform file operations (DEC5). | Limited-session scope check |

Assignment origins (section 4, using the report guide's labels): **R-A**, security by default for file exchange and cloud storage; **R-B**, prevent recovery after cryptographically secure deletion; **R-C**, collective opening at the minimum threshold, as clarified in M04; **R-D**, unified or pseudonymous authentication with traceability; **R-E**, traceability and audit integrity for either identity model. R-E is addressed through detection against trusted checkpoints, with the limitations in AT-08.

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

Adversaries include unauthenticated network clients; authenticated malicious users; a coalition with fewer than `k` shares; stolen-session/key holders; malicious storage operators; a compromised backend runtime; and privileged host/KMS/external-store administrators. Full browser compromise and host root control exceed several claimed guarantees but must be discussed, rather than excluded silently.

Trust boundaries follow [Deliverable 1](../01-technical-description/REPORT.md): browser, public ingress, backend, database, MinIO, KMS, identity provider, signer, independent checkpoint store and verifier. A curious storage operator can observe ciphertext and storage metadata. A compromised runtime, database operator, storage administrator, external anchor administrator and host administrator exercise different privileges. Custody of the checkpoint signing key and the verifier's last trusted observation must be assessed separately.

## 5. Threat scenarios and residual risks

The priorities below are qualitative review priorities, not measured probabilities or a completed risk-scoring exercise.

| ID / priority | Attack and consequence | Controls / validation | Residual risk |
| --- | --- | --- | --- |
| AT-01 / High | IDOR: user B substitutes user A's file/operation ID. | Scope lookups and key removal to authorised identity; T04. SR-03/SR-19. | A stolen authorised session still acts as that user. |
| AT-02 / High | XSS through filenames, labels, errors or unsafe UI rendering steals browser plaintext or acts through the session. | Text-only rendering, no unsafe HTML interpolation, CSP/dependency review; T18. SR-06/SR-14. | HttpOnly cannot stop injected code from acting through a session or reading unlocked plaintext. |
| AT-03 / High | SQL/shell injection in IDs, search fields, labels or diagnostic parameters. | Strict schemas, bound queries, fixed argument arrays and no dynamic evaluation; T18. SR-07. | Each real integration must be tested; framework choice is insufficient evidence. |
| AT-04 / High | Ciphertext, manifest, key ID or recipient substitution. | Signed canonical context, trusted key versions, hashes, GCM and AAD; T01/T02/T21/T24. SR-02/SR-04/SR-16. | Compromised registered private keys permit impersonation; public-key directory compromise remains serious. |
| AT-05 / High | Forged/replayed OIDC callback, pseudonymous challenge or collective approval. | State/nonce/PKCE, token validation, purpose/expiry binding and atomic consumption; T07/T11/T12. SR-05/SR-06. | Identity-provider compromise and unresolved challenge-consumption design need explicit review. |
| AT-06 / High | Fewer than k users collude or an owner uses an alternative full DEK wrapper. | Correct Shamir construction, distinct share validation and no threshold bypass; T06. SR-15. | k colluding holders can reconstruct; copied secrets cannot be recalled. |
| AT-07 / High | Restore KE snapshots after a claimed deletion. | Review KMS recovery/backups; destroy relevant per-file KE versions; T09/T10. SR-09. | Host or backup administrator may retain copies; deletion is conditional. |
| AT-08 / High | Edit/truncate/rewrite an audit chain and its local signing material. | Restricted append, signed external checkpoints, independent trusted verifier state; T13/T15. SR-08/SR-10/SR-16. | Events never emitted and the unanchored tail may remain undetectable; external admin trust persists. |
| AT-09 / High | Race retries/recovery/deletion to activate stale data or duplicate success. | Unique constraints, persistent reservations, worker fencing and tombstones; T14/T19. SR-12/SR-18. | Transactions do not span S3/KMS/database; reconciliation is essential. |
| AT-10 / Medium | Oversized/chunked multipart or high-rate challenges exhaust memory/CPU. | Receipt-time and per-part limits, bounded work/rate limiting; T20/T12. SR-05/SR-11. | Deliberate denial of service and a single shared PC remain availability limits. |
| AT-11 / High | Steal runtime secrets or exploit excess database/S3/KMS privilege. | Separate runtime/provisioning/deletion roles, no root fallback, protected files; T17. SR-08/SR-13/SR-14. | Host root can read local material; staging all recovery shares on one host is not independent custody. |
| AT-12 / Medium | Replay an older valid file revision or public-key binding. | Versioned signed manifests and independently trusted latest commitments; T08/T15/T21. SR-02/SR-10/SR-16. | Without fresh trusted state, valid historical ciphertext may be indistinguishable. |
| AT-13 / High | Malicious web delivery replaces crypto JavaScript and exfiltrates keys. | Trusted hosting/update pipeline, restricted dependencies and review; T22 supports prevention. SR-01/SR-04/SR-06/SR-13. | Browser encryption alone cannot protect against a compromised application delivering malicious JavaScript. |
| AT-14 / Medium | Link pseudonyms through IP addresses, timing, invitations or audit metadata. | Minimise collected fields and restrict audit access; T12/T15 review. SR-10/SR-14. | The design offers credential pseudonymity, not traffic-analysis resistance. |
| AT-15 / High | Make the audit service unavailable, or replay an event ID with altered content, to perform operations that are never recorded. | Durable contingency, suspension of auditable operations, event-ID conflict raised as incident (SR-17); T25. SR-10/SR-12/SR-17. | Events suppressed by an administrator controlling every copy remain undetectable before the next checkpoint. |
| AT-16 / Medium | Stall or race a deletion (expired quorum, stale approvals, partial S3 cleanup) to leave data accessible while it is reported as deleted. | Deletion state machine with `LIMPEZA_PENDENTE` and reconciliation (SR-18); T26. SR-09/SR-15/SR-18. | Copies made before deletion are out of scope. |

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
| AT-08 — conceal a file read | An administrator with write access to the database wants to remove evidence of a download. The asset is the ordered log. A later inconsistent event, gap or reordering breaks the local chain. A complete replacement can be internally consistent. A truncated prefix can also verify locally. | SR-10/SR-16. M-08 checks ordered records and M-09 compares with the independently observed commitment. T15 separates a middle gap from a missing anchored tail, reordering and complete rewrite. | Evidence after the last trusted checkpoint and operations suppressed before emission can be lost. |
| AT-08/AT-11 — discredit or remove checkpoints | The writer identity has scoped insert access. A privileged store administrator may remove or withhold the reference. A compromised signer can issue apparently valid conflicting commitments. The assets are the signed commitments, trusted public keys and verifier's prior observation. Conflicts can form a fork when verifiers are shown different histories. | SR-08/SR-10/SR-16. M-07 separates privileges and M-09 checks writer bounds, independently retained latest checkpoints, sequence, missing or stale references, signature/key versions and conflicting commitments. T15/T17 cover expected behaviour for each role. | External administrators can impair availability. Verification with only a newly supplied key or history has weaker assurance. Loss of all known references or lack of observation exchange can leave forgery or equivocation undetected. |
| AT-14 — associate a pseudonym with a person | An observer at the ingress or an insider correlates IP, timing, invitations and sharing activity with auxiliary information. Assets are the link to civil identity and the persistent credential used to attribute operations. | FR-02/SR-14. M-06 keeps the credential stable and M-07/M-11 restrict visibility and sensitive fields. T12/T15/T17 check legitimate continuity, access denial and metadata handling. | This is application-level pseudonymity. IP, timing, the sharing graph and external information can still reveal identity. |
| AT-04/AT-16 — repudiate a deletion request or approval | A user disputes authorisation, or an operator claims an uncompleted request succeeded. The asset is the signed operation context tied to the active revision, policy and recorded outcome. | SR-02/SR-05/SR-09/SR-10/SR-18. M-02 binds signature and key version, M-05 checks deletion state, M-08/M-09 preserve observable audit context. T07/T09/T15/T26 correlate the signature, request ID, intent and actual outcome. The prototype retains shared deletion signatures with the request or approval and logs linked IDs. | A valid signature attributes an operation to a registered key. A stolen key or unlocked device can act for its holder, and a request record alone does not establish completed deletion. |
| AT-05 — use stale session authority or induce an unauthorised action | A party with stolen session state, obsolete proof or a different web origin targets authenticated operations. The asset is the user's active authority. Replay and an unsolicited cross-origin mutation are separate failure paths. | SR-05/SR-06. M-06 combines Secure, HttpOnly and SameSite cookies, server-side invalidation, one-time proofs and CSRF/Origin verification. T07/T11/T12/T18 include expiry, logout and denied missing/incorrect context. | A valid stolen session can retain authority until invalidation. In-origin code can act through a session even when HttpOnly protects the cookie from direct script reads. |

**AT-11 storage subcase.** A MinIO operator who can read persisted objects targets plaintext without going through the API. M-01 and M-03 make an S3 read of application objects insufficient to recover the file or plaintext DEK. Operation identifiers, object sizes and timing may remain visible. M-05 limits recovery after deletion only within the controlled-copy/KMS boundary. T01/T17 compare authorised browser recovery with inspection of synthetic object bytes and denied out-of-scope service reads. This differs from the external checkpoint administrator who can affect the availability of audit evidence.

The [attack-to-control and test matrix](../04-validation-plan/REPORT.md#43-threat-to-control-and-negative-test-cross-reference) maps all AT identifiers to requirements, mechanisms and tests.

## 6. Design constraints and unresolved items

The accepted primitive choices are AES-256-GCM, RSA-OAEP/SHA-256, ECDSA P-256/SHA-256, SHA-256 and Shamir. Technologies not explicitly covered in lectures require technical justification; selecting a product does not establish course alignment or correctness.

Before final approval, the team must confirm: pseudonymous challenge consumption/failure semantics; actual key-registration/revocation and device-migration policy; the collective request/wire format; exact safe error boundaries; practical KMS backup/custody assumptions; independent checkpoint administration and trusted verifier state; and user-visible behavior during dependencies' outages. MFA policy and exact public IdP/application origins must be stated from actual configuration, not assumed.

## 7. Review and acceptance

Matilde validates requirement feasibility and auth/API behavior; Alessandra checks crypto/threshold assumptions; Daniel reviews adversarial cases and residual risks. Benedita checks coverage against the assignment, and Fábio/Chloe verify infrastructure/browser boundaries. Human names, date and accepted amendments must be recorded only after the actual review.

Sources: assignment sections 1.3 and 4; professor's threshold clarification supplied by Fábio; [consolidated decisions](../../history/architecture/Decisoes_Consolidadas.docx); [accepted baseline](../../architecture/DECISIONS.md); [owner-only contract](../../architecture/OWNER-ONLY-CONTRACT.md). This traceability must accompany the final bibliography/course references.
