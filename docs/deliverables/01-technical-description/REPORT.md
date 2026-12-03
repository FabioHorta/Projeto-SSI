# Deliverable 1 — System Technical Description

**Project:** Perdeu-se na Cloud — Secure Cloud File Storage with Advanced Sharing  
**Course:** Computer Systems Security, University of Beira Interior, 2026/27  
**Coordinator:** Benedita; contributors: Fábio and Chloe, with specialist input from the team  
**Version:** Working draft, 2026-11-27. Human review and final submission formatting pending.

**AI usage declaration:** Fábio used Codex to consolidate this draft from the assignment, team decisions and repository documentation. Fábio also used Claude Code (Anthropic, Claude Opus 5.5) for later edits, analysis and code changes referenced by this document ([record](../05-ai-usage/fabio-interactions/2026-11-27-claude-code-session.md)). This document is not evidence of independent human review. Interactions and remaining review are described in [Deliverable 5](../05-ai-usage/REPORT.md). Daniel used OpenAI Codex for drafting and editorial review. [Deliverable 5](../05-ai-usage/2026-12-01-daniel-documentation-review.md).

## 1. Purpose and scope

The proposed system supports an intelligence agency that exchanges sensitive files and stores them in cloud object storage. Security is part of the design: files and sensitive metadata are encrypted in the browser, access is checked by the API, cryptographic keys have separate protection, and operations are recorded for later verification.

The full design covers institutional single sign-on, pseudonymous credentials, individual access, direct sharing, threshold sharing, cryptographic deletion and verifiable audit records. The first implementation increment is narrower: authenticated owner-only encrypted upload and download. Features outside this increment remain requirements of the full design, not abandoned requirements or completed implementation.

The assignment principally requests five design documents and an oral defence. The working application is a team-selected demonstration and source of validation evidence, not a substitute for the required analysis. Submission instructions and any subsequent professor/Moodle amendments must be checked before delivery.

## 2. Users and responsibilities

| Actor | Responsibilities and limits |
| --- | --- |
| Institutional user | Authenticates through the approved identity provider; owns files and may participate in sharing. |
| Pseudonymous user | Proves control of registered keys; actions remain attributable to that credential, without requiring a civil identity. |
| File owner | Defines access policy and participants; cannot bypass the threshold on a collective file. |
| Sharing participant | Holds an individually protected share and authorises a specific collective request. |
| Application service | Checks sessions, authorisation, signed context, state transitions and persistence; receives no plaintext DEK by design. |
| Infrastructure operator | Manages service configuration, credentials, recovery and availability; is an explicit trusted or potentially compromised actor in the threat model. |
| Independent audit verifier | Checks signed checkpoints and available history using separately trusted public keys. |

Team ownership is Benedita (coordination/architecture), Fábio (infrastructure/storage/KMS), Alessandra (cryptography), Matilde (backend/authentication), Chloe (vanilla JavaScript frontend), and Daniel (audit/security validation). Benedita and Fábio lead the AI-assisted product-quality justification. Daniel remains responsible for attack analysis and critical review and disclosed his use of Codex to assist his documentation. The group has yet to confirm the rule applicable to that use. [AI usage and review record](../05-ai-usage/REPORT.md).

## 3. Logical architecture

```mermaid
flowchart LR
    U[User browser: JavaScript and Web Crypto]
    P[Approved HTTPS entry / optional ngrok]
    A[FastAPI application]
    I[Authentik OIDC identity provider]
    D[(PostgreSQL: identities, policies, states, audit)]
    S[(MinIO: ciphertext objects)]
    K[OpenBao Transit: per-file KE protection]
    X[Supabase: signed audit checkpoints]
    V[Independent verifier]
    U -->|HTTPS| P --> A
    U <-->|OIDC browser redirects| I
    A <-->|Code exchange / validation| I
    A --> D
    A -->|Authenticated TLS| S
    A -->|Authenticated TLS| K
    A -.->|Planned restricted uploader| X
    V --> X
```

This is the target architecture. Dotted checkpoint integration is planned; the diagram does not claim that the integrated application or the OIDC browser flow is running. Authentik is the selected provider, superseding older candidate wording in the consolidated decisions. Supabase stores external audit checkpoints, not application files or end-user sessions.

### 3.1 Trust boundaries

1. **Browser boundary:** plaintext content, plaintext metadata, DEKs and unlocked private keys exist here. A compromised browser or malicious delivered JavaScript can access them.
2. **Public entry boundary:** the ingress terminates or forwards HTTPS. ngrok may observe HTTP session data and API metadata at its TLS termination; it is not trusted with file plaintext.
3. **Application boundary:** FastAPI is trusted to enforce permissions and resolve registered public keys. Compromise may expose API-visible metadata and permit abuse of its runtime capabilities.
4. **Data-service boundary:** PostgreSQL, MinIO and OpenBao use service-scoped identities; administration is separate from runtime. Docker networking alone is not protection against a host administrator.
5. **External audit boundary:** a separately administered checkpoint store limits retrospective rewriting by an application-host attacker. Its administrators and trusted verifier state remain explicit assumptions.

## 4. Components and stored information

| Component | Function | Information handled |
| --- | --- | --- |
| HTML/CSS/JavaScript frontend | Login navigation, key unlock, local encryption/decryption, sharing confirmations, safe status display | File plaintext and unlocked keys only while needed in browser memory; encrypted private-key bundles in IndexedDB |
| FastAPI | Authentication integration, access policy, validation, upload orchestration and download | Ciphertext, signed manifests, protected wrappers, opaque identities and operational state |
| PostgreSQL | Durable identity, key-version, permission, operation and audit records | Public keys, encrypted metadata envelopes, signed context and KMS-protected RSA wrappers; no plaintext DEK or original filename/MIME |
| MinIO | Private S3-compatible object storage | Content ciphertext with authentication tag; opaque object identifiers |
| OpenBao Transit | Additional per-file key-encryption layer | Per-file KE and cryptographic processing of RSA ciphertext wrappers; no file plaintext |
| Authentik | Selected OIDC identity provider | Authentication and identity-provider data, isolated from the application database |
| Supabase Storage | Planned external checkpoint destination | Signed audit commitments and sequence context, not document content or plaintext keys |

## 5. Main workflows

### 5.1 Institutional authentication

The browser starts an OIDC Authorization Code flow with PKCE. The backend binds state, nonce and verifier to a short-lived pre-authentication context, exchanges the returned code, validates provider tokens, and establishes an opaque server-side session. The confirmed callback path is **`GET /auth/callback`**; older `/auth/oidc/callback` references are superseded. Exact complete redirect URIs must match the approved reachable origins.

The frontend and API share an origin. Session cookies use Secure, HttpOnly and SameSite=Lax; state-changing requests require a session-bound CSRF token and allowed Origin. The accepted baseline specifies 15 minutes idle expiry, 8 hours absolute expiry and 5 minutes for OIDC pre-authentication. These values require integration tests, not merely configuration inspection.

If an institutional user has no registered keys yet, the backend creates only a **limited session**: it allows generating keys and signing the key association, which is audited and activated before full file operations become available. The current [file-session guard](../../../backend/app/auth/session_dependencies.py) gates access on registered keys. T27 verifies the complete before/after flow.

### 5.2 Owner-only encrypted upload

```mermaid
sequenceDiagram
    participant B as Browser
    participant A as FastAPI
    participant D as PostgreSQL
    participant K as OpenBao
    participant S as MinIO
    B->>B: Generate file ID, DEK, distinct nonces, encrypt content and metadata
    B->>B: RSA-wrap DEK, hash parts, sign canonical manifest
    B->>A: POST /files + session + CSRF + Idempotency-Key
    A->>A: Validate identity, policy, registered keys, signature, hashes and limits
    A->>D: Reserve operation/file revision in pending state
    A->>K: Apply per-file KE layer to RSA wrapper
    A->>S: Store ciphertext under opaque object reference
    A->>D: Persist references, required audit and activate transactionally
    A-->>B: 201 only after completion, otherwise 202 pending or safe error
```

The database, KMS and object store are not a single transaction. Reservations, persistent operation state, fencing and reconciliation must prevent duplicate activation, stale workers and false success after partial failures. The backend completion adds the persistent repository, registered-key cryptographic verification and shared transactional audit binding. Disposable PostgreSQL concurrency/rollback tests passed; actual restricted storage/KMS and the separate KE provisioning handoff remain live integration gates. See [completion evidence](../../reviews/BACKEND-COMPLETION-VALIDATION-2026-11-27.md).

The normative format is [OWNER-ONLY-CONTRACT.md](../../architecture/OWNER-ONLY-CONTRACT.md). The request has exactly five parts: `content`, `encrypted_metadata`, `manifest`, `signature`, `wrapped_key`. The client plaintext ceiling is 10 MiB; the server total-body ceiling is 12 MiB, enforced during receipt. The 2 MiB allowance covers conservative multipart/envelope headroom; it is not AES-GCM overhead or a course-prescribed constant.

### 5.3 Download and recovery of content

The API scopes lookup to the authenticated owner and returns only active files. It authorises access before asking OpenBao to remove the KE layer; the returned value is still RSA ciphertext. The browser verifies the signed manifest, expected identity/file/revision and ciphertext hashes, unwraps the DEK with its local private key, and verifies both GCM tags while decrypting. Invalid checks prevent presentation of usable content. Other users, pending files and deleted files remain inaccessible.

### 5.4 Direct and threshold sharing

Direct sharing protects a DEK for an authorised recipient using that recipient's trusted RSA key and a versioned signed access policy. Collective sharing instead splits the DEK with Shamir into `n` shares with threshold `k`, where the accepted prototype range is **2 ≤ k ≤ n ≤ 10**, including the owner. There must be no separate complete DEK wrapper that lets one participant bypass the threshold.

Following the professor's clarification supplied by the team, opening requires **at least k distinct valid participants**, correcting the reversed inequality in the original proposal. Participants approve a signed, expiring request bound to the file, revision, policy and recipient context. Shares remain recipient-protected; reconstruction occurs in the authorised browser. Exact collective wire formats and replay/concurrency handling still need specialist review.

During a collective opening, each participant's share is **re-encapsulated for the requesting browser**, and each contribution is bound to the collaboration session and the specific request. The server accepts one contribution per participant, from distinct origins with no duplicates; if `k` distinct participants are not reached, the request expires without access. Contributions are delivered still encrypted, and the requesting browser reconstructs the DEK and decrypts locally. For direct sharing, revoking a recipient requires a new DEK and a new revision. The later demo records threshold opening. T07 and T08 track freshness/binding and revocation as separate validation cases.

### 5.5 Pseudonymous authentication

A pseudonymous account uses a persistent opaque identifier and separate RSA and ECDSA keys. Invitation-controlled enrolment binds trusted public-key versions through proof of possession. Later login uses a fresh, purpose-bound, short-lived signed challenge; it proves control of the credential rather than civil identity. Audit events refer to the persistent credential. Invitation expiry of 24 hours and challenge expiry of 2 minutes are baseline prototype values; challenge consumption/failure semantics require reconciliation between source documents before implementation.

### 5.6 Cryptographic deletion

Deleting an object is not the deletion guarantee. The proposal destroys the corresponding per-file KE, preventing recovery of retained RSA wrappers from normal application backups. Individual deletion requires the owner; collective deletion requires the owner plus `k−1` other authorised participants, with signed authorisation, durable intent and result records. It does not require reconstructing the DEK merely to authorise deletion.

Deletion is conditional: it cannot revoke previously copied plaintext, DEKs, unwrapped RSA ciphertext or recoverable historical KE snapshots. Physical cleanup, tombstones, recovery-worker fencing and a tested KMS recovery policy are necessary. **Implementation status:** owner-only deletion is implemented as a separate worker with a `file_deletions` state machine and was exercised against real disposable OpenBao/MinIO; collective deletion, the signed deletion request and its HTTP route are not implemented.

The implemented owner-only states are shown below. Every transition is performed by the separate deletion worker under a fenced lease. The web role can only insert the request.

```mermaid
stateDiagram-v2
    direction LR
    [*] --> KE_DESTRUCTION_PENDING: owner request
    KE_DESTRUCTION_PENDING --> CLEANUP_PENDING: KE destroyed and absence confirmed
    CLEANUP_PENDING --> DELETED: object removed
    DELETED --> [*]
    note right of KE_DESTRUCTION_PENDING
        Access blocked, intent recorded.
        Waits 30 s without provisioning.
        Unconfirmed destruction: stays here and retries.
    end note
    note right of CLEANUP_PENDING
        Re-confirms the KE is absent.
        Incomplete removal: stays here and retries.
    end note
```

The deletion workflow has explicit fail-safe states. If a collective quorum is not valid before its deadline, the request closes **without destroying or blocking** the file. If the revision or policy changed after approvals were collected, those approvals are invalidated and new confirmations are required. Otherwise, one transaction blocks access and records the intent, fixes the tombstone and KE generation, and prevents a late upload from recreating the key. If KE destruction cannot be confirmed, the file stays blocked and is reconciled. If S3 cleanup is incomplete, the file is marked **`LIMPEZA_PENDENTE`** (cleanup pending) and retried; `ELIMINADO` (deleted) is confirmed only after completion is recorded. *(Added from the corrected DEC4 diagram, 2026-11-27, pending review by the DEC owner. The owner-only states — access blocked with the intent, fixed KE generation, unconfirmed destruction kept blocked, `CLEANUP_PENDING`/`LIMPEZA_PENDENTE`, `DELETED` — are implemented; quorum expiry and stale-approval invalidation need collective sharing and are not.)*

### 5.7 Audit and checkpoints
<!-- author: Daniel (AI-assisted draft); reviewer: pending -->

**Observed flow (source baseline 8e5a703).**

1. Authentication and authorisation establish the actor and scope of the operation. Instrumented paths record institutional and pseudonymous login, key registration, upload reservation or completion, authorised metadata/content reads, direct and collective sharing activity, opening request creation, approval and bundle retrieval. Deletion records request, approval/intent and worker outcomes where instrumented. File-session gating records selected denials. The proposed coverage extends to all relevant denials and critical outcomes. The current source establishes coverage only for the instrumented paths.
2. The event writer records UTC time, action, resource type/ID, outcome and internal actor/request IDs where available. File and account IDs are opaque references. The target log excludes original filename/MIME, file content, plaintext keys, credentials and bearer/session secrets. The current schema also permits actor labels, IP addresses and supplementary metadata. The scoped audit view filters fields, but a complete producer-by-producer check of stored values and retention remains part of T15/T17. A stable pseudonymous actor ID supports correlation across sessions while IP addresses, timing and participation can still link activity.
3. PostgreSQL serialises writers with a transaction advisory lock, reads the previous hash and appends the new event. Ordered database row IDs support the prototype verifier. DEC-06 defines an explicit sequence for canonical hashing and binds checkpoint sequence separately from the event ID. Participating state transitions can flush audit alongside the state change in the same transaction. The database, KMS and object store have separate transaction boundaries, so an intent is evidence of a request and the corresponding outcome determines whether it completed.
4. The demo audit view presents a paginated, reduced event projection to active ADMIN/AUDITOR accounts after re-reading the current role. This is an operational view. The verification CLI reads ordered rows and recomputes the chain. For a checkpoint, it signs the chain ID, checkpoint sequence, covered event count, final event ID and digest with ECDSA P-256. A verifier compares those fields with the covered log and an independently trusted public key. DEC-06 publishes a checkpoint after the first of 20 confirmed events or one minute. It retains signed commitments in a separately administered external store. Retaining the latest observed commitment outside the database allows the verifier to detect rollback or an absent reference. The archived runs show locally signed checkpoints and separate write-once storage tests.

Sources: [event writer](../../../backend/app/auth/audit.py), [audit view](../../../backend/app/audit_router.py), [verification guide](../../../backend/docs/AUDIT-VERIFY.md), [recorded verification](../04-validation-plan/evidence/2026-12-01-complete-demo/86-live-audit-chain.txt).

**Target DEC6 flow.** The design uses canonical chained records, authenticated checkpoints and an independent verifier. Critical changes require durable audit and consistent activation; failure cannot generate a false success. External checkpointing targets Supabase with restricted insert-only access and independent read verification. The selected cadence is 20 confirmed events or 1 minute. The unanchored tail and the ability of an administrator to suppress events remain limitations, not immutability guarantees.

Critical operations first record an `INTENCAO` (intent) event and then a linked `RESULTADO` (result) event; non-critical changes record the state change and result in the same transaction. If the audit service is unavailable, the event is kept in a **durable contingency/outbox**, **new auditable operations are suspended**, and the contingency is recovered and validated before resuming. Re-submitting an existing event ID with identical content returns the original receipt; the same ID with different content is rejected and raised as an incident. Checkpoints are marked `PENDENTE` until externally confirmed and then `ANCORADO` (anchored); delays, divergence or an intent without a result raise an alert for reconciliation. The provisional writer and local verifier establish only part of this flow. The independent anchor, outage recovery and alerts are acceptance items in [Deliverable 3](../03-security-mechanisms/REPORT.md#8-audit-integrity-and-independent-verification) and [Deliverable 4](../04-validation-plan/REPORT.md#41-daniels-audit-validation).

## 6. Data lifecycle and API boundary

| Entity | Required semantics |
| --- | --- |
| Account and key version | OIDC issuer/subject or pseudonymous credential; authenticated key binding, version, status and history |
| File and revision | Opaque ID, session-derived owner, encrypted metadata, signed policy/manifest, object reference and explicit lifecycle state |
| Upload operation | Owner-scoped idempotency key, canonical fingerprint, reservation, pending/completed/failed state, reconciliation/fencing context |
| Protected wrapper/share | File/revision/recipient association and KE reference; no plaintext persisted secret |
| Collective request | Purpose, participant set, threshold, expiry, nonce, signatures and consumed/rejected state |
| Audit/checkpoint | Event/chain IDs, sequence, commitment, signer/key version, durable status and external anchoring evidence |

The first API includes authentication/session routes, `POST /files`, `GET /files`, `GET /files/{id}`, `GET /files/{id}/content` and `GET /uploads/{operation_id}`. `GET /files` is paginated (`limit` 1–100, opaque `cursor`, `next_cursor`). Errors have a stable code, safe English message and request ID. Routes for collective sharing/deletion are not frozen by this owner-only report.

## 7. Deployment and operations

The shared demonstration runs on Fábio's PC with Docker Compose. Each member can run an independent local test deployment with separately generated credentials. Database, S3, KMS and administration interfaces stay internal or explicitly loopback-bound. Public API and IdP reachability must be reviewed separately; an isolated ngrok hello-world page is not a deployed application or working callback.

The isolated file demonstration, used for the validation evidence, deploys the following services. Only the ingress is reachable from the browser. Each arrow uses a separate least-privilege identity.

```mermaid
flowchart LR
    B[Browser] -->|HTTPS localhost:18443| N[Nginx ingress]
    N -->|exact identity paths| I[Authentik OIDC]
    N --> A[FastAPI backend]
    A -->|runtime DB role| D[(PostgreSQL)]
    A -->|TLS, ciphertext bucket only| S[(MinIO)]
    A -->|TLS, runtime AppRole: wrap and unwrap| K[OpenBao Transit]
    P[KE provisioner worker] -->|provisioner AppRole: create key| K
    X[Deletion worker] -->|deleter AppRole: read and delete key| K
    X -->|Get and Delete only| S
    P -->|worker DB role| D
    X -->|worker DB role| D
    W[Checkpoint anchor writer] -->|put only| L[(Object Lock bucket, COMPLIANCE)]
```

Runtime database/storage/KMS identities have no infrastructure-administrator fallback. Migrations and key provisioning use separate reviewed contexts. Protected ignored local files supply credentials; examples and reports contain no operational secrets. TLS certificates require hostname validation, trusted CA handling and reviewed renewal; prepared candidates are not active merely because files were generated.

## 8. Implementation snapshot and limitations

**Source-integration update, 2026-11-27:** backend `c7aabe7`, Contract `67562b6` and frontend `993afa5` were combined, followed by the six-fix increment at `7f05408`. The later Fabio-authorised completion implements OIDC, key registration and persistent file-service wiring with isolated verification. Alessandra's newer crypto library at `33e9c46` is selectively imported with documented contract corrections and Node/Python interoperability evidence; actual browser UI/provider/service orchestration remains pending. See [current integration](../../sprints/CURRENT-INTEGRATION.md). The dated branch review below is historical; its statements about separate source trees do not describe the later merged layout.

The [earlier 2026-11-27 branch review](../../history/reviews/BRANCH-REVIEW-2026-11-27.md) records historical commit references and the crypto defects/empty modules at that time. The [later crypto integration](../../reviews/CRYPTO-INTEGRATION-2026-11-27.md) supersedes those implementation findings for the selected new sources. Chloe's UI remains a mock prototype until the library/API adapters are connected. Daniel's separately identifiable audit increment was not found in the earlier review.

**Status update, 2026-11-27 (later).** Separate KE provisioning and owner-only deletion workers, a deletion policy and identities, and an insert-only checkpoint uploader were added. An API-level end-to-end test against real disposable PostgreSQL, MinIO (TLS) and OpenBao (TLS) passes 21/21 checks: key registration, upload pending until the KE exists, activation on retry, byte-identical recovery, cross-user and CSRF denial, storage/database content checks and complete deletion. An isolated persistent file deployment on `https://localhost:18443` runs the same components with least-privilege identities and passed the same flow through its HTTPS ingress. The isolated shared HTTPS authentication demonstration passes automated browser login/logout and human confirmation; it does not expose file operations (`infra/SHARED-HTTPS-DEMO.md`).

The [December demo evidence](../04-validation-plan/EVIDENCE-REVIEW.md) supersedes the November prototype snapshot for browser/OIDC flows, direct and collective opening, pseudonymous re-login and the audit panel. End-to-end independent checkpointing and the DEC6 outage procedure still need evidence. An early browser logout replay assertion failed. The [later browser run](../04-validation-plan/evidence/2026-12-01-final-demo/results.json) rejected the old session after correcting the test's origin scope.

## 9. Source hierarchy and review actions

Use the assignment and professor's clarification for required outcomes; the [accepted sprint baseline](../../architecture/DECISIONS.md) and confirmed later amendments for project choices; the owner-only contract for its specific wire format; and commit/test evidence for implementation claims. Earlier notes retain historical proposals and may be superseded.

Before submission: Benedita reviews the diagrams and full scope; specialist owners check their component descriptions; Matilde confirms API/auth/data consistency; Chloe checks browser flows; Daniel reviews failure assumptions. Fill in the approved public origins, actual runtime versions/commits and final human review record without publishing credentials. The final report must preserve the distinction between design and demonstration.
