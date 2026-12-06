# Deliverable 1 — System Technical Description

**Project:** Perdeu-se na Cloud — Secure Cloud File Storage with Advanced Sharing  
**Course:** Computer Systems Security, University of Beira Interior, 2026/27  
**Coordinator:** Benedita  
**Contributors:** Fábio, Chloe  
**Version:** 2026-12-06

**AI usage declaration:** Benedita used ChatGPT and OpenAI Codex to develop and critically review the architectural decisions and to prepare, translate and consolidate this revision. Fábio used Codex to consolidate the earlier draft from the assignment, team decisions and repository documentation. Fábio also used Claude Code (Anthropic, Claude Opus 5.5) for later edits, analysis and code changes referenced by this document ([record](../05-ai-usage/fabio-interactions/2026-11-27-claude-code-session.md)). This document is not evidence of independent human review. The interactions, limitations and remaining reviews are described in [Deliverable 5](../05-ai-usage/REPORT.md).

## Executive summary

**What the system is.** Perdeu-se na Cloud is a file-storage and sharing service for a fictional intelligence agency. Files are encrypted and decrypted only in the browser; the server, the database and the object store hold ciphertext, opaque references and protected key envelopes, never plaintext or a usable file key.

**How the five assignment requirements are met.**

| Requirement | Design answer |
| --- | --- |
| R-A Secure by default | AES-256-GCM in the browser with AAD bound to file, revision and purpose; the DEK is wrapped with RSA-OAEP-3072 per participant; every request passes a server-side authorisation check. |
| R-B Secure deletion | Each file has its own key (KE) in OpenBao Transit. Destroying it makes every stored envelope of that file unreadable (crypto-shredding), through a separate deletion worker and an explicit state machine. |
| R-C Collective opening | Shamir k-of-n over the DEK. Opening needs signed approvals from at least `k` distinct participants; there is no owner or administrator bypass. |
| R-D Unified authentication | Institutional login through Authentik (OIDC with PKCE) and pseudonymous login through a key-bound challenge. Both identities are traceable without exposing civil identity in the audit trail. |
| R-E Traceability | A serialised SHA-256 audit chain, signed checkpoints published to Supabase and a MinIO Object Lock bucket, and an independent monitor. |

**Architecture.** A FastAPI backend sits behind an Nginx ingress. PostgreSQL stores identities, policies, states and the audit chain; MinIO stores ciphertext; OpenBao stores per-file keys. The runtime, the key-provisioning worker and the deletion worker each use a separate least-privilege identity in every service. Seven architectural decisions (DEC-01 to DEC-07, section 3) justify these choices and the alternatives rejected.

**What was built and shown.** The proof of concept runs end to end on one machine: owner-only upload and download, direct and collective sharing, signed deletion and audit verification. Browser runs and disposable-service tests with real PostgreSQL, MinIO and OpenBao back each claim (Deliverable 4).

**Main limits.** All confidentiality assumes honest JavaScript delivered to the browser. Deletion is final only once every earlier KMS snapshot has expired. The OpenBao unseal shares are held by three different people since 2026-12-06; the audit journal still shares a host with the backend. The live publication of audit checkpoints to Supabase is still pending. Section 6 lists these and the remaining open points.

## Implementation update, 6 December 2026

The current UI adds **Contact key verification** before cross-user cryptographic
operations. Participants exchange both complete SHA-256 SPKI fingerprints through
an independently authenticated channel. Each value is computed in the browser;
the user's own fingerprints come from the unlocked local vault. Unverified or
changed contacts cannot be used for sharing, opening or approval. This requires
an additional user step and does not replace trust in the delivered client.

Owner-only deletion now persists its signed authorization and the worker verifies
it again before destroying the KE and cleaning up ciphertext. Audit verification
also checks record ordering and actual event content. When configured, a separate
persistent contingency journal retains unconfirmed audit-write failures and blocks
new auditable operations pending explicit recovery. The local demo mounts this
journal in `file_demo_audit_contingency`; it is sensitive operational data, not a
public artifact. A commit failure after the audit write is also journaled, and the
freshness alerts fire at their thresholds and are posted to the team's Discord
channel when the health state changes (Deliverable 4, T16). Live dual publication to hosted Supabase and MinIO Object Lock, with the independent
monitor, passed on 2026-12-06; both jobs also ran on their 30-second schedule with alerting; hosting the monitor on an independently administered machine remains open. Details and tests are in Deliverables 3 and 4; older design
discussions below must be read with this dated update.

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

## 1. Context, objectives and scope

Perdeu-se na Cloud is the design of a cloud file-storage and sharing system for a fictional intelligence agency that handles potentially sensitive information. Unauthorised disclosure, unauthorised modification, recovery of deleted documents and an inability to attribute operations to an identity are therefore material risks. The system follows a secure-by-default approach in which data protection is an architectural priority rather than an option that depends on user initiative.

The central objective is to let users store and exchange files without entrusting plaintext information to the storage provider or application service during normal operation. Content is encrypted and decrypted in the browser, while cryptographic mechanisms and server-side authorisation policies complement access management. Document confidentiality should survive disclosure of the database or stored objects, provided that the attacker does not also obtain the required decryption secrets and that the trust assumptions in this report continue to hold.

The solution supports three access modes: owner-only access, direct sharing with authorised recipients and collective sharing subject to a cryptographic threshold. A direct recipient can independently recover the file key. Collective sharing distributes secret shares and requires contributions from at least a minimum number of authorised, distinct participants. Cryptographic deletion, the coexistence of institutional and pseudonymous identities, and verifiable auditing complete the required feature set.

The architecture separates content protection, user identification, operation authorisation, destruction of cryptographic material and accountability. This separation avoids attributing guarantees to mechanisms that do not provide them: encryption alone does not authenticate the author of an operation; authentication does not automatically grant access to every file; and deleting an object does not prove that earlier copies are irrecoverable.

This work primarily concerns security engineering for the proposed system. The application is a proof of concept intended to demonstrate selected mechanisms and produce evidence for the validation plan. It is not a certified operational platform for a real agency, a continuously available service or a claim of resistance to every adversary. Its security properties depend on the threat model, correct mechanisms, service configuration and the test results documented in Deliverable 4.

### 1.1 Objectives and design principles

The design applies least privilege, separation of responsibilities, default denial, minimisation of exposed information, defence in depth and explicit trust boundaries. The server authorises each operation from the authenticated identity, file policy and file state; a client cannot acquire privileges merely by changing an identifier or request field. Cryptographic protection adds a barrier independent of application authorisation because obtaining ciphertext is not equivalent to possessing the key required to decrypt it.

Separating the Data Encryption Key (DEK) from the KMS-managed Key Encryption Key (KE) addresses two different objectives. The DEK protects content and sensitive metadata. The KE protects persisted DEK-recovery material and can invalidate it when a file is deleted. The design avoids one global key for every document because destroying such a key would prevent selective deletion and a compromise would affect multiple files.

Using established mechanisms and specialised components reduces the need to implement cryptographic primitives, identity providers or storage services from scratch. It does not remove integration risk: configuration, key lifecycle, signed-data representation and distributed-failure handling remain system responsibilities.

### 1.2 Running example

The rest of this report and of Deliverables 2–4 uses one scenario, taken from the demonstration application.

- **Fábio** and **Benedita** are analysts of the agency. They log in with their institutional accounts through the identity provider (Authentik).
- **A confidential source** has no institutional account. It was invited once and logs in under the pseudonym `anon-Yj4yOxDZzZWX-VNM`, without ever giving a name or e-mail address.
- Fábio writes `classified-report.txt`, a report on an ongoing operation. He needs three things: to store it so that nobody running the cloud can read it, to let Benedita read it on her own, and to make a second, more sensitive annex openable only if **all three** of them (Fábio, Benedita and the source) agree, a 3-of-3 policy.
- When the operation ends, the system-held report and annex must be destroyed so that restoring database or object-store backups alone cannot recover them. Copies or keys already retained by an authorised recipient remain outside that guarantee. Every step above must remain in an audit log whose later alteration is detectable.

Each of these needs maps to one assignment requirement: storing without exposure (R-A), destroying (R-B), the 3-of-3 annex (R-C), the two kinds of login (R-D) and the audit log (R-E). The application screens below show these steps as they ran in the final demonstration.

![Fábio's view after login: his own encrypted file with the "Decrypt and download" and "Delete (crypto-shredding)" actions, and the forms for direct and collective (k-of-n) sharing. The status line confirms that signature, hashes and GCM tags were verified before release.](../04-validation-plan/evidence/2026-12-01-final-demo/04-owner-upload-download.png)

## 2. Assignment requirements

The five principal requirements in section 4 of the assignment are the starting point for the design. The team labels them R-A to R-E to preserve traceability across deliverables; these labels are not numbering supplied by the lecturer. Deliverable 2 provides the formal functional and security requirements under FR and SR identifiers.

### 2.1 R-A — Secure by default, secure storage and secure file exchange

The assignment requires “secure by default”, “secure file exchange” and “secure storage of files in the cloud”. The system must protect document confidentiality and integrity during transmission, persistence and recovery. Protection must not depend on a user enabling an optional setting. Possession of a storage copy alone must not disclose document content.

### 2.2 R-B — Cryptographically secure deletion

The assignment requires stored cloud files to be deleted in a cryptographically secure manner. Deletion cannot be limited to removing a reference or object because versions and backups may remain available. The intended guarantee is to prevent recovery from copies controlled by the system. Plaintext copies previously exported by users are outside this scope.

### 2.3 R-C — Threshold-controlled collective opening

Some files must open only through the collaboration of a minimum number of distinct authorised users. The lecturer clarified that the assignment's phrase “less than or equal to” should read “greater than or equal to”. Treating the value as a maximum would permit opening with fewer participants and contradict the purpose of a minimum threshold.

### 2.4 R-D — Institutional authentication and traceable pseudonymous identities

The assignment provides for “unified authentication” for some users and “anonymity, without prejudice to [...] traceability” for others. The system must distinguish the identification needs of institutional staff from those of confidential sources while retaining the ability to associate operations with the same persistent identity. The architectural rationale below defines the degree of anonymity and the adopted interpretation of traceability.

### 2.5 R-E — Traceability and auditability of operations

The assignment requires “all files and all operations” to be traceable and auditable, with immutability guarantees. The system must preserve operational evidence, allow history verification and make unauthorised changes to records detectable. DEC-06 distinguishes absolute immutability from tamper evidence and does not claim a stronger guarantee than the solution can provide.

## 3. Architectural decisions and rationale

The server never sees plaintext or file keys. Encryption is done in the browser rather than on the server because server-side encryption would expose every file if the server were compromised.

The architecture results from seven interdependent decisions, DEC-01 to DEC-07, derived from the assignment requirements and consolidated by the team. Its central choice is to reduce the trust placed in the storage provider and application service by keeping content encryption and recovery on the client. The remaining decisions define key recovery, access distribution, destruction of cryptographic material, user identification, operation verification and service isolation without contradicting that principle.

This section justifies the choices at architectural level. Deliverable 2 develops the threat model and unresolved risks; Deliverable 3 specifies algorithms, message formats, parameters and controls; and the conditions below are acceptance criteria to be mapped to Deliverable 4, not new test results. References R-A to R-E retain the mapping established in §2.

### 3.1 DEC-01 — Local file encryption before upload

**Problem and origin (R-A).** An intelligence agency may need to store and exchange documents that the storage operator must not read. If encryption occurs only after a file reaches the backend, that backend receives the original and becomes a mandatory confidentiality trust point. Storage-provider encryption alone also does not prevent the receiving application from reading the data.

**Decision and rationale.** The browser encrypts content before transmission using AES-256-GCM and a random DEK per file. Sensitive metadata, including the original filename and MIME type, is separately encrypted with a nonce distinct from the content nonce. Additional authenticated data binds the file identifier, revision, format version and purpose (`content` or `metadata`) to the ciphertext. A signed manifest associates protected information with the author's cryptographic identity. Integrity and authorship are deliberately separate: a valid GCM tag does not identify who uploaded the file.

**Alternatives and trade-offs.** Server-side or storage-only encryption would simplify key management and server processing but would expose plaintext inside a trust domain the design seeks to limit. TLS alone protects transit only until the connection terminates. CBC and ECB were also considered as modes addressed in the course. CBC does not provide integrity by itself and requires a separate authentication mechanism. ECB reveals patterns because identical plaintext blocks under the same key produce identical ciphertext blocks. AES-GCM provides confidentiality and integrity through authenticated encryption and reduces the complexity and error risk of composing separate mechanisms. Browser encryption can use the Web Crypto API, but it transfers processing and part of the security responsibility to the user's device and may complicate handling large files.

**Limits and validation.** This decision protects ciphertext objects and encrypted metadata from an attacker without the keys. It does not protect against a compromised browser, malicious JavaScript distribution or nonce reuse. File sizes, timing and sharing relationships are not fully concealed. Acceptance requires evidence that network traffic and persistence contain neither the original nor a plaintext DEK, that legitimate recovery reproduces the original bytes, and that changing ciphertext or authenticated context prevents decryption. DEC-02 handles later key recovery, while DEC-07 defines channel protection and client-distribution assumptions.

### 3.2 DEC-02 — Management and protection of cryptographic keys

**Problem and origin (R-A; supporting R-B and R-C).** Local encryption alone does not solve recovery after a user closes the application or shares a file. Persisting a plaintext DEK at the server would defeat DEC-01, while keeping it only in browser memory would prevent later recovery.

**Decision and rationale.** The design distinguishes symmetric data keys, users' asymmetric keys and the KMS-managed deletion KE. The DEK for an individual file is wrapped for the owner with RSA-OAEP; direct sharing creates envelopes for authorised recipients' public keys. Collective files wrap secret shares rather than a complete DEK that one user could recover. Private keys remain in an encrypted client-side vault unlocked by a password-derived key. Public keys are bound to registered identities with key identifiers and version history. DEC-04 defines the outer KE protection for each persisted envelope.

**Alternatives and trade-offs.** A global symmetric key would simplify storage, but one disclosure would compromise many files and selective deletion would be harder. Entrusting all recovery keys to the backend would simplify support but contradict trust separation. ECDH with key derivation is more compact but requires an additional encapsulation protocol; the consolidated design uses RSA-OAEP for integration simplicity and consistency with studied primitives. Local PBKDF2 avoids an additional Argon2id WebAssembly dependency at the cost of lower resistance to some password-search attacks.

**Limits and validation.** The prototype does not assume automatic recovery of a lost private key. A weak password, improper public-key substitution or a compromised client can prevent legitimate recovery or disclose data. Overall security depends on all components and is not the sum of algorithm key strengths. Acceptance requires an authorised user to recover a file after unlocking the vault again, another private key to fail when unwrapping material for the intended holder, and persistence to expose neither private keys nor plaintext DEKs. Recovery and rotation must not create an alternate path around a collective threshold.

### 3.3 DEC-03 — Secure direct and collective sharing with Shamir's Secret Sharing

**Problem and origin (R-C; related to R-A).** Direct sharing lets a recipient open a document independently, but some documents specifically require protection against that autonomy. The lecturer's clarification establishes a minimum threshold of at least `k` participants.

**Decision and rationale.** Direct sharing wraps the DEK for authorised recipients. Collective sharing divides the DEK with Shamir's Secret Sharing. The owner is one of `n` participants, and at least `k` valid, distinct shares are required, under the adopted policy **2 ≤ k ≤ n ≤ 10**. Each share is protected for its holder. During authorised collaboration, contributions are protected for the requester and bound to the request context, and reconstruction occurs on the client. No complete-DEK envelope may persist that would let one participant bypass the threshold. The server coordinates the request but does not reconstruct the secret.

**Alternatives and trade-offs.** A database-only approval policy could control authorisation, but if the server or one person retained a complete recoverable DEK, the threshold would be administrative rather than cryptographic. Successive encryption under multiple holders' keys would impose a fixed combination instead of allowing any `k` of `n`. Shamir provides a flexible threshold in which fewer than `k` shares reveal no information about the secret under the scheme's mathematical and implementation assumptions. Its costs are participant availability and management of requests, expiry, signatures, redistribution and policy changes.

**Limits and validation.** The owner sees the original and DEK during creation and cannot be cryptographically prevented from retaining copies. The design also cannot prevent collusion among `k` holders or retention of a legitimately reconstructed DEK. A valid signature proves the origin of a contribution, not that its share is mathematically correct. Revocation does not erase previously saved shares; policy changes may require redistribution and, for future versions, a new DEK and re-encryption. Acceptance requires rejection of fewer than `k` shares, duplicates and contributions from a different request or distribution, while accepting different combinations of `k` authorised participants and confirming that the owner has no recovery shortcut in persisted state. DEC-04 also applies a quorum to collective deletion.

### 3.4 DEC-04 — Cryptographic file deletion (crypto-shredding)

**Problem and origin (R-B).** Removing a database reference or storage object does not demonstrate that a file is irrecoverable. Storage may retain versions, replicas or backups. A historical copy containing ciphertext and sufficient key material could recover the original after logical deletion.

**Decision and rationale.** Each file has an individual KE managed by OpenBao Transit. Before persistence, that KE adds outer protection to RSA envelopes containing the DEK or Shamir shares. The client still encrypts content with the DEK; the KE layer exists to make system-held recovery material irrecoverable. Deletion blocks new access and collective requests, verifies authorisation, destroys the KE and cleans up unnecessary objects and references. In collective mode, the owner and at least `k−1` other participants approve deletion. Final state is confirmed only after the required effects are verified. Audit evidence is retained without secrets that could recover the file.

**Alternatives and trade-offs.** Physical object deletion or overwriting alone does not guarantee removal of provider-managed replicas. Deleting only the current RSA envelope leaves older envelope copies potentially recoverable. A global KE would prevent selective destruction without affecting other files. A per-file KE enables selective action but creates a critical KMS dependency and requires strict permission, intermediate-state and irreversible-operation management. Separating normal-use and key-destruction identities reduces abusive-deletion risk.

**Limits and validation.** The guarantee covers system-controlled copies only if every persisted recovery path depends on the destroyed KE and no KMS backup, snapshot or recovery mechanism can restore it. It excludes originals, DEKs, released envelopes or sufficient shares retained outside that control. Acceptance requires confirming that a destroyed KE cannot be used, restoring old database and storage copies in a test environment and showing they still lack recoverable key material, rejecting deletion without authorisation or quorum, and recovering safely from incomplete deletion states. KMS backup policy remains a security condition to close in Deliverable 2.

### 3.5 DEC-05 — Institutional authentication and traceable pseudonymous identities

**Problem and origin (R-D; supporting R-E).** The assignment requires unified authentication for one user group and anonymity with traceability for another. Institutional staff have known identities, whereas confidential sources should not necessarily reveal a civil identity to the application. One nominal identity model does not address both cases. The current design does not include identity escrow (see Deliverable 2, section 6).

**Decision and rationale.** Institutional access is delegated to Authentik using OIDC Authorization Code with PKCE. Pseudonymous access uses invitation-based registration and proof of possession of an ECDSA signing key through one-time challenges. A pseudonymous identity has persistent continuity, allowing actions to be attributed to the same entity without requiring a civil-identity mapping. Both methods lead to backend-managed sessions governed by the same file-authorisation policies, separating authentication method from permissions.

**Alternatives and trade-offs.** A custom institutional password system would duplicate identity-provider responsibilities. Fully anonymous access without a persistent credential would prevent operation attribution. Mandatory mapping from a pseudonym to a civil identity would increase identification capability but create a particularly sensitive repository. The design does not include that unmasking mechanism; if traceability is interpreted as later civil identification, the requirement must be explicitly revised. The adopted approach depends on IdP availability and correct configuration for institutional accounts and private-key custody for pseudonymous accounts.

**Limits and validation.** The application provides pseudonymity, not network anonymity. Invitations, access times, network addresses and other metadata may enable external correlation. A stolen session or compromised private credential can produce actions attributed to the legitimate identity. Acceptance requires both authentication flows to work, expired or reused challenges to be rejected, concurrent use of one challenge not to issue multiple sessions, and unauthorised identities not to access other users' files. Logout must invalidate the server-side session; the latest evidence must be interpreted using §10 and Deliverable 4. DEC-06 uses persistent identifiers to attribute audit events.

### 3.6 DEC-06 — Auditing and detection of record tampering

**Problem and origin (R-E).** The agency must trace document operations, including actions by pseudonymous identities. A conventional log table permits queries, but a database administrator could edit or delete records to conceal actions.

**Decision and rationale.** Security events use minimised actor and resource identifiers. SHA-256 chains the events, and a dedicated audit key periodically signs checkpoints of the chain state. The checkpoint job is implemented to publish to both the external Supabase bucket and a separate MinIO Object Lock destination. A checkpoint is confirmed only after read-only views return identical signed bytes and the same single-object sequence inventory. Neither the local MinIO demonstration nor the Supabase project alone proves independent custody of the complete production workflow.

**Alternatives and trade-offs.** Conventional logs or a local chain without an external anchor cannot resist complete rewriting by a storage controller. A blockchain was not selected because the architecture does not require consensus among mutually distrustful writers. A chain with external checkpoints detects changes with lower operational complexity, but depends on an external service, protection of the signing key and a verifier obtaining trusted references. Anchor failure must remain visible rather than being reported as success.

**Limits and validation.** The guarantee is tamper evidence, not absolute immutability or history completeness. The segment after the latest confirmed anchor can be truncated without the same detection guarantee, and an event omitted before logging may leave no chain evidence. Joint compromise of both domains or trusted references weakens verification. Acceptance requires detection of changed or removed checkpoint-covered events, rejection of unauthorised anchor replacement, and explicit identification of unanchored or inconclusive history. Administrative independence and effective retention require separate validation.

### 3.7 DEC-07 — Infrastructure and communication security

**Problem and origin (R-A; supporting R-B and R-E).** Cryptography does not remove risks from exposed internal services, leaked credentials, configuration failure or host compromise. Deployment must limit attack surface and keep each component within its required privileges.

**Decision and rationale.** The reference self-hosted deployment uses Docker Compose, a web frontend, FastAPI, PostgreSQL, MinIO, Authentik and OpenBao. When required, remote demonstration access enters through HTTPS via ngrok. Persistence and key-management services remain on internal networks without direct public exposure. The infrastructure separates credentials and permissions by function, keeps secrets out of source code and uses persistent volumes. Communication and backup configuration must preserve content protection, cryptographic deletion and intended audit independence.

**Alternatives and trade-offs.** Exposing every service directly would simplify development access but increase attack surface and endpoint-configuration responsibility. A distributed, redundant infrastructure could improve availability and administrative separation but exceeds the academic proof-of-concept scope in cost and complexity. A single-machine demonstration is a scope choice, not a high-availability architecture. Section 9 describes the deployment and Deliverable 3 §9 the infrastructure safeguards.

**Limits and validation.** The single host is a failure point and shared compromise domain. Docker network separation is not administrative independence from the host administrator. TLS protects communication to its termination endpoint; a tunnel may still observe metadata and requests and does not provide anonymity. Control of JavaScript distribution is particularly important for DEC-01. Acceptance requires external verification that internal services are not directly reachable, review of protected channels and privileges, partial-failure recovery tests, and confirmation that backup policy cannot restore destroyed KEs. Installed versions, protected channels and observed results must be confirmed in the actual demonstration environment.

### 3.8 Architectural consistency summary

The decisions are complementary rather than interchangeable. DEC-01 protects content but needs DEC-02 for authorised recovery; DEC-03 makes access depend on collaboration; DEC-04 controls recovery of key material after deletion; DEC-05 establishes identities and sessions; DEC-06 provides verifiable operational evidence; and DEC-07 supplies the operating conditions for the others. Together they answer R-A to R-E under the trust assumptions in §6. Each property still requires specified mechanisms, attack scenarios and corresponding acceptance tests without extrapolating results to untested adversaries or environments.

## 4. Actors and responsibilities

Identity is distinct from functional role. An institutional or pseudonymous user may act as owner, direct recipient or collective participant according to each file's policy. The auditor role does not grant document-decryption capability.

| Actor | Responsibilities and limits |
| --- | --- |
| Institutional user | Authenticates through the OIDC provider, creates files and participates in sharing. A session does not grant access to every file. |
| Pseudonymous user | Registers an invitation-controlled credential and authenticates with a signed challenge while retaining a persistent identity. The user need not be civilly identified and has no indiscriminate data access. |
| File owner | Creates the file, defines recipients and sharing policy, and initiates deletion. For a collective file, the owner must not have an alternate envelope that bypasses the threshold; collective deletion requires the defined quorum. |
| Direct recipient | Recovers the DEK envelope for their public key and decrypts locally. This does not grant file-administration or deletion powers. |
| Collective participant | Holds a protected share and may contribute to a specific opening request or approve deletion. One share cannot reconstruct a secret when `k ≥ 2`, and one request does not reveal contributions for another requester. |
| Auditor and verifier | Reads authorised records, verifies the chain and checkpoints, and identifies changes or inconsistencies. No DEK, user private key or plaintext content is required. |
| Infrastructure administrator | Configures and maintains services, credentials, recovery and availability. Ordinary access to plaintext is not required; a host administrator controlling the frontend is outside the trusted-client assumption. |
| Independent anchor administrator | Maintains external storage and its access and retention policies under a separate trust assumption and must not share backend administrative credentials. |
| Application service (FastAPI) | Validates sessions, authorisation, signatures, states and requests and coordinates storage and audit. It processes ciphertext, envelopes and operational metadata without requiring a plaintext DEK. |
| Key-management service (OpenBao) | Applies and removes outer envelope protection and manages the per-file KE lifecycle. It receives neither plaintext content nor user private keys; KE destruction and custody are critical. |
| Identity provider (Authentik) | Authenticates institutional users and supplies verifiable identity claims. It does not manage file DEKs; compromise affects institutional-authentication trust. |

Team ownership is Benedita (coordination/architecture), Fábio (infrastructure/storage/KMS), Alessandra (cryptography), Matilde (backend/authentication), Chloe (vanilla JavaScript frontend), and Daniel (audit/security validation). Benedita and Fábio lead the AI-assisted product-quality justification. Daniel is responsible for attack analysis and critical review.

## 5. Logical architecture

The architecture has three main domains: the client, where content cryptography occurs; the application layer, where access policies are applied and operations coordinated; and persistence/security services, which store ciphertext, metadata and key-management material. Audit anchoring is an additional trust domain.

```mermaid
flowchart LR
    %% caption: Logical architecture: components, trust domains and protected channels.
    U[User browser: JavaScript and Web Crypto]
    P[Approved HTTPS entry / optional ngrok]
    A[FastAPI application]
    I[Authentik OIDC identity provider]
    D[(PostgreSQL: identities, policies, states, audit)]
    S[(MinIO: ciphertext objects)]
    K[OpenBao Transit: per-file KE protection]
    X[Supabase: signed audit checkpoints]
    L[MinIO Object Lock: signed audit checkpoints]
    V[Independent checkpoint monitor]
    W[Provisioning and deletion workers]
    U -->|HTTPS| P --> A
    U <-->|OIDC browser redirects| I
    A <-->|Code exchange / validation| I
    A --> D
    A -->|Authenticated TLS| S
    A -->|Authenticated TLS| K
    A -.->|Restricted publisher| X
    A -.->|Restricted publisher| L
    V --> X
    V --> L
    W -->|Separate AppRoles| K
    W --> D
```

The presentation layer uses HTML, CSS and JavaScript with the Web Crypto API. The browser generates and protects private keys, encrypts files and verifies protected information before presenting plaintext. A DEK is generated locally for each file and is never sent in plaintext. Private keys are stored in an encrypted local vault protected with PBKDF2-HMAC-SHA-256 (600,000 iterations in the prototype) and AES-GCM. The unlock password is separate from institutional authentication. While unlocked, required keys are available in the client context, so security depends on that environment's integrity.

FastAPI receives requests through the HTTPS entry point, establishes session context, validates formats, resolves registered public keys, verifies signatures and enforces authorisation. Ownership comes from the authenticated session rather than a client-supplied claim. Operations depend on file, sharing and approval state.

PostgreSQL stores identities, versioned public keys, policies, object references, manifests, protected envelopes, operation states and audit records. MinIO stores ciphertext under opaque S3-compatible object identifiers. OpenBao manages a KE per file and protects RSA envelopes before persistence. This outer layer covers key/share envelopes rather than MinIO content, which is already encrypted locally with the DEK.

Authentik is the selected institutional identity provider. The application uses server-managed sessions rather than requiring persistent OIDC tokens in JavaScript storage. The pseudonymous module remains independent of Authentik for proof of possession of its signing credential.

Application audit records form a verifiable cryptographic chain. The intended external checkpoint destination is Supabase using restricted insert credentials and independent administration. The repository also contains an S3/MinIO Object Lock adapter with COMPLIANCE-retention evidence. These are distinct controls: retention evidence in the demonstration does not itself establish administrative independence for the intended external destination.

| Component | Function | Information handled |
| --- | --- | --- |
| HTML/CSS/JavaScript frontend | Login navigation, key unlock, local encryption/decryption, sharing confirmations and safe status display | File plaintext and unlocked keys only while required in browser memory; encrypted private-key bundles in IndexedDB |
| FastAPI | Authentication integration, access policy, validation, upload orchestration and download | Ciphertext, signed manifests, protected wrappers, opaque identities and operational state |
| PostgreSQL | Durable identity, key-version, permission, operation and audit records | Public keys, encrypted metadata envelopes, signed context and KMS-protected RSA wrappers; no plaintext DEK or original filename/MIME |
| MinIO | Private S3-compatible object storage | Content ciphertext with authentication tag and opaque object identifiers |
| OpenBao Transit | Additional per-file key-encryption layer | Per-file KE and cryptographic processing of RSA ciphertext wrappers; no file plaintext |
| Authentik | Selected OIDC identity provider | Authentication and identity-provider data isolated from the application database |
| Supabase Storage | Intended external checkpoint destination | Signed audit commitments and sequence context, not document content or plaintext keys |

### 5.1 Rationale for component separation

Responsibilities are distributed across specialised components without requiring separate microservices for every application function. Object storage does not need file-decryption keys; the KMS does not need plaintext content; the identity provider does not manage per-file permissions; and the auditor does not need to recover documents. This reduces the sensitive material available to each service and enables least-privilege technical identities.

A monolithic system retaining keys, plaintext and records in one administrative domain would simplify development but increase the impact of compromise and weaken deletion and audit guarantees. The chosen design adds operational dependencies and can produce partial states across the database, KMS and object storage. Operations therefore distinguish pending, active and final states, use idempotency and reconcile effects that cannot be completed atomically. No global ACID transaction is assumed across independent services.

## 6. Trust boundaries and exposed information

A trust boundary is a transition between entities or domains with different permissions, control levels or security assumptions. Making these boundaries explicit identifies which assets each adversary can reach and establishes the basis for Deliverable 2 scenarios.

| Boundary | Trust, controls and residual exposure |
| --- | --- |
| F1 — User/browser | The intact client is trusted by its user. Plaintext, DEKs, shares and unlocked private keys exist here. Web Crypto, the encrypted vault and safe handling reduce exposure, but malware, extensions, XSS or modified JavaScript can disclose secrets. |
| F2 — Browser/network/HTTPS entry | The network is untrusted. HTTPS authenticates the server and protects transit, while local encryption protects content beyond TLS termination. The entry or tunnel can still observe requests, cookies and application metadata. |
| F3 — Entry/backend | FastAPI is trusted to enforce policy and deliver the legitimate client but does not receive plaintext content during intended operation. Sessions, CSRF, authorisation, signatures and validation apply. An actively malicious backend can alter delivered code or public keys unless additional controls exist. |
| F4 — Backend/Authentik | The application trusts the OIDC issuer and authenticated identity binding. PKCE, state, nonce and token issuer/audience/signature validation apply. IdP compromise or configuration error weakens authentication. |
| F5 — Backend/PostgreSQL and MinIO | Storage is not trusted for content confidentiality. It holds ciphertext, protected envelopes and operational metadata. Local authenticated encryption and least privilege apply, but storage can omit data, deny service, reveal relationships or attempt rollback. |
| F6 — Backend and workers/OpenBao | The KMS is trusted to retain and destroy KEs and apply outer envelope protection. Separate use, creation and deletion identities apply. Historical KE recovery, improper export or custody compromise invalidates deletion claims. |
| F7 — Application/audit anchor | The external destination should remain outside the application attacker's administrative control. Hash chaining, signed checkpoints, insert-only identity and independent verification apply. The unanchored interval and joint compromise of both domains remain risks. |

Under an honest-but-curious passive-server model, the application follows the protocol while observing all information it receives; client-side encryption limits what it can learn. This is not equivalent to an actively malicious server. A compromised backend or frontend distribution path can modify browser code to collect data before encryption or substitute key material. Comprehensive protection against that threat requires additional client-distribution, verification and key-authenticity controls that this prototype does not demonstrate.

TLS does not replace content encryption. TLS is channel-specific and ends at its termination point, while content encryption remains with persisted ciphertext. In the demonstration, ngrok enables remote access but does not provide network anonymity; the tunnel can observe addresses, timing and data visible at TLS termination.

### 6.1 Data classification and location

| Data | Location, protection and residual exposure |
| --- | --- |
| Original content | Exists on the client during selection, encryption and decryption and may be exported by the user. It is not sent in plaintext by the normal protocol; local or exported copies are outside system deletion control. |
| Original filename and MIME type | Exist on the client and are persisted in an encrypted database envelope using AES-GCM with a distinct nonce and purpose. Approximate size and usage patterns remain observable. |
| Plaintext DEK and Shamir shares | Exist on the client during authorised processing. The server does not receive them in plaintext; immediate physical erasure from JavaScript memory is not guaranteed. |
| Private keys | Remain in an encrypted browser vault and are unlocked for operations. Local key derivation and AES-GCM protect them; security depends on the password and device integrity. |
| Public keys and identifiers | Appear in the database, requests and key registry. They are authenticated and versioned. They are not secret, but their integrity is critical. |
| RSA envelopes and contributions | Pass through the application and are persisted with additional KE protection. Confidentiality depends on private keys; deletion depends on the KE and absence of copies outside its protection. |
| Per-file KE | Managed by OpenBao Transit and non-exportable by design. Administration, snapshots and recovery determine irrecoverability. |
| Operational metadata | Processed by the API/database and observable at the network entry. Minimisation and restricted access apply, but identifiers, times, dimensions, policies and sharing relationships may remain visible. |
| Audit events and checkpoints | Retained in the database and anchor store. Minimised fields, hashes and signatures allow records to survive content deletion without retaining keys or original filenames. |

## 7. Main workflows

### 7.0 Expected behaviour per use case

This table states what the system is required to do, independently of how it is built. Each row is the reference for the workflows below, the requirements in Deliverable 2 and the tests in Deliverable 4. The last column points to the demonstration run that shows the behaviour; the application is evidence for the design, not its definition.

| Use case | The system must | It must never | If something fails | Requirements · proof |
| --- | --- | --- | --- | --- |
| UC-01 Institutional login | Authenticate the user at the institutional identity provider and create a session only after the response is validated. | Create a session from an invalid, reused or forged callback. | No session is created; a generic error is shown and the attempt is audited. | FR-01, SR-22 · [browser run](../04-validation-plan/evidence/2026-12-01-final-demo/results.json) |
| UC-02 First use without keys | Let an institutional user without keys only generate keys and sign their association. | Allow any file operation before the keys are associated. | File routes answer 403 and the denial is audited. | SR-19 · [probes](../04-validation-plan/evidence/2026-12-01-complete-demo/89-security-probes.txt) |
| UC-03 Pseudonymous enrolment | Create a pseudonymous account from a one-time invitation, with keys generated in the browser. | Accept a used or expired invitation, or store the private keys unencrypted. | No account is created and the invitation stays unused. | FR-02, SR-04, SR-21 · [browser run](../04-validation-plan/evidence/2026-12-01-final-demo/results.json) |
| UC-04 Pseudonymous login | Log the user in by signing a fresh, single-use challenge with their key. | Accept a replayed challenge or reveal the user's civil identity. | The challenge is consumed after five wrong proofs; the user tries again with a new one. | SR-21, SR-25 · [browser run](../04-validation-plan/evidence/2026-12-01-final-demo/results.json) |
| UC-05 Upload | Encrypt the file and its name in the browser and keep it as active only after storage, keys and audit are complete. | Send the content, filename or file key in clear, or report success for an incomplete upload. | The upload stays pending or fails visibly and can be retried without creating duplicates. | FR-03, FR-09, SR-01, SR-11, SR-12 · [browser run](../04-validation-plan/evidence/2026-12-01-final-demo/results.json) |
| UC-06 Download | Return the encrypted file only to an authorised user; the browser checks integrity and decrypts. | Release usable content after the ciphertext or its context was altered. | The download is refused and nothing is saved. | FR-04, SR-02, SR-03 · [tampering rejected](../04-validation-plan/evidence/2026-12-01-final-demo/results.json) |
| UC-07 Direct sharing | Give each chosen recipient their own protected copy of the file key. | Let a non-recipient or a substituted key open the file. | The request is denied with the same answer as for a missing file. | FR-05, SR-03 · [browser run](../04-validation-plan/evidence/2026-12-01-final-demo/results.json) |
| UC-08 Collective opening | Open a k-of-n file only when at least `k` distinct participants approve a fresh request. | Open with fewer than `k` shares, duplicated shares or an owner-only shortcut. | The request expires without access; approvals cannot be reused. | FR-06, SR-05, SR-15, SR-20 · [3-of-5](../04-validation-plan/evidence/2026-12-01-complete-demo/90-shamir-3of5-exhaustive.txt) |
| UC-09 Deletion | Destroy the file's deletion key (owner alone, or owner plus `k−1` approvals for a collective file) and then the stored object. | Report a file as deleted while it can still be recovered, or let an expired request block the file. | The file stays blocked in an explicit pending state and the deletion resumes when the service returns. | FR-07, SR-09, SR-18 · [controls and fault injection](../04-validation-plan/evidence/2026-12-01-final-demo/controls-results.json) |
| UC-10 Audit | Record every defined in-scope authentication, file-lifecycle, sharing, deletion and audit-administration operation with its actor and make tampering detectable against signed external checkpoints. | Record file content, filenames, keys or the civil identity of pseudonymous users. | Missing or altered history is reported as failed verification, never as valid. Coverage gap: only the listed operations and paths are audited so far; FR-08 and SR-23 are PARTIAL (Deliverable 4). | FR-08, SR-10, SR-23, SR-24 · [reorder/fork](../04-validation-plan/evidence/2026-12-01-complete-demo/91-audit-reorder-fork.txt) |
| UC-11 Logout | End the session on the server and on the browser. | Accept the old session cookie afterwards. | The old cookie receives 401. | SR-22 · [browser run](../04-validation-plan/evidence/2026-12-01-final-demo/results.json) |

### 7.1 Institutional authentication

The browser starts an OIDC Authorization Code flow with PKCE. The backend binds state, nonce and verifier to a short-lived pre-authentication context, exchanges the returned code, validates provider tokens, and establishes an opaque server-side session. The confirmed callback path is **`GET /auth/callback`**; older `/auth/oidc/callback` references are superseded. Exact complete redirect URIs must match the approved reachable origins.

The frontend and API share an origin. Session cookies use Secure, HttpOnly and SameSite=Lax; state-changing requests require a session-bound CSRF token and allowed Origin. The accepted baseline specifies 15 minutes idle expiry, 8 hours absolute expiry and 5 minutes for OIDC pre-authentication. These values require integration tests, not merely configuration inspection.

If an institutional user has no registered keys yet, the backend creates only a **limited session**: it allows generating keys and signing the key association, which is audited and activated before full file operations become available. The current [file-session guard](../../../backend/app/auth/session_dependencies.py) gates access on registered keys. T27 verifies the complete before/after flow.

### 7.2 Owner-only encrypted upload

```mermaid
sequenceDiagram
    %% caption: Owner-only encrypted upload: browser encryption, validation and activation only after storage, KMS and audit complete.
    participant B as Browser
    participant A as FastAPI
    participant D as PostgreSQL
    participant K as OpenBao
    participant S as MinIO
    B->>B: Generate file ID, DEK, distinct nonces, encrypt content and metadata
    B->>B: RSA-wrap DEK, hash parts, sign canonical manifest
    B->>A: POST /files + session + CSRF + Idempotency-Key
    A->>A: Validate identity, policy, registered keys, signature, hashes and limits
    participant W as KE provisioner worker
    A->>D: Reserve operation/file revision in pending state
    A-->>B: 202 pending while the per-file KE does not exist (no storage effect)
    W->>D: Claim pending operation (lease and fence)
    W->>K: Create per-file KE with the provisioner identity
    B->>A: Retry with the same Idempotency-Key
    A->>K: Apply per-file KE layer to RSA wrapper (runtime identity)
    A->>S: Store ciphertext under opaque object reference
    A->>D: Persist references, required audit and activate transactionally
    A-->>B: 201 only after completion; audit failure gives 503 and is journaled
```

The database, KMS and object store are not a single transaction. Reservations, persistent operation state, fencing and reconciliation must prevent duplicate activation, stale workers and false success after partial failures. The backend completion adds the persistent repository, registered-key cryptographic verification and shared transactional audit binding. Disposable PostgreSQL concurrency/rollback tests passed; actual restricted storage/KMS and the separate KE provisioning handoff remain live integration gates. See [completion evidence](../../reviews/BACKEND-COMPLETION-VALIDATION-2026-11-27.md).

The normative format is [OWNER-ONLY-CONTRACT.md](../../architecture/OWNER-ONLY-CONTRACT.md). The request has exactly five parts: `content`, `encrypted_metadata`, `manifest`, `signature`, `wrapped_key`. The client plaintext ceiling is 10 MiB; the server total-body ceiling is 12 MiB, enforced during receipt. The 2 MiB allowance covers conservative multipart/envelope headroom; it is not AES-GCM overhead or a course-prescribed constant.

### 7.3 Download and recovery of content

The API scopes lookup to the authenticated owner and returns only active files. It authorises access before asking OpenBao to remove the KE layer; the returned value is still RSA ciphertext. The browser verifies the signed manifest, expected identity/file/revision and ciphertext hashes, unwraps the DEK with its local private key, and verifies both GCM tags while decrypting. Invalid checks prevent presentation of usable content. Other users, pending files and deleted files remain inaccessible.

### 7.4 Direct and threshold sharing

Direct sharing protects a DEK for an authorised recipient using that recipient's trusted RSA key and a versioned signed access policy. Collective sharing instead splits the DEK with Shamir into `n` shares with threshold `k`, where the accepted prototype range is **2 ≤ k ≤ n ≤ 10**, including the owner. There must be no separate complete DEK wrapper that lets one participant bypass the threshold.

Following the professor's clarification supplied by the team, opening requires **at least k distinct valid participants**, correcting the reversed inequality in the original proposal. Participants approve a signed, expiring request bound to the file, revision, policy and recipient context. Shares remain recipient-protected; reconstruction occurs in the authorised browser.

During a collective opening, each participant's share is **re-encapsulated for the requesting browser**, and each contribution is bound to the collaboration session and the specific request. The server accepts one contribution from each distinct authorised participant identity, with no duplicates; if `k` distinct participants are not reached, the request expires without access. Contributions are delivered still encrypted, and the requesting browser reconstructs the DEK and decrypts locally. For direct sharing, revoking a recipient requires a new DEK and a new revision. Threshold opening is implemented and was exercised in the browser with 2-of-3 and 3-of-3 files (Deliverable 4, SR-20); revocation with re-encryption of future revisions is not available end to end: the server accepts only revision 1, so a new revision cannot be published and T08 cannot run; revocation is done by deleting the file and sharing a new one without the revoked user (Deliverable 4).

**Example.** Fábio shares the annex with Benedita and the source under a 3-of-3 policy. When he asks to open it, Benedita approves; with only two of the three shares the browser refuses to rebuild the key, as shown below. It opens only after the source also approves.

![Collective file 3-of-3 after two approvals: the application states "Only 2 of 3 shares: the key cannot be rebuilt yet" and the file stays closed.](../04-validation-plan/evidence/2026-12-01-final-demo/33-collective-3-two-shares-refused.png)

### 7.5 Pseudonymous authentication

A pseudonymous account uses a persistent opaque identifier and separate RSA and ECDSA keys. Invitation-controlled enrolment binds trusted public-key versions through proof of possession. Later login uses a fresh, purpose-bound, short-lived signed challenge; it proves control of the credential rather than civil identity. Audit events refer to the persistent credential. Invitations expire after 24 hours and challenges after 2 minutes. A challenge is consumed by the first valid proof, or after five invalid proofs; an expired or consumed challenge is always refused, and the database row is locked during verification so that two concurrent proofs cannot both succeed.

### 7.6 Cryptographic deletion

Deleting an object is not the deletion guarantee. The proposal destroys the corresponding per-file KE, preventing recovery of retained RSA wrappers from normal application backups. Individual deletion requires the owner; collective deletion requires the owner plus `k−1` other authorised participants, with signed authorisation, durable intent and result records. It does not require reconstructing the DEK merely to authorise deletion.

Deletion is conditional: it cannot revoke previously copied plaintext, DEKs, unwrapped RSA ciphertext or recoverable historical KE snapshots. Physical cleanup, tombstones, recovery-worker fencing and a tested KMS recovery policy are necessary. **Implementation status.** Deletion runs in a separate worker with a `file_deletions` state machine and was exercised against real disposable OpenBao and MinIO; the validation status is recorded in Deliverable 4 (SR-18). Owner-only deletion (`POST /files/{id}/deletion`) and collective deletion (`POST /shared-files/{id}/deletion-requests` with signed approvals) are both implemented. Both end in the same `file_deletions` state machine, shown below. Every transition is performed by a separate deletion worker under a fenced lease; the web role can only insert the request.

```mermaid
stateDiagram-v2
    %% caption: Deletion state machine implemented by the deletion worker.
    direction LR
    [*] --> KE_DESTRUCTION_PENDING: owner request or quorum reached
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

The deletion workflow has explicit fail-safe states. If a collective quorum is not valid before its deadline, the request closes **without destroying or blocking** the file. If the revision or policy changed after approvals were collected, those approvals are invalidated and new confirmations are required. Otherwise, one transaction blocks access and records the intent, fixes the tombstone and KE generation, and prevents a late upload from recreating the key. If KE destruction cannot be confirmed, the file stays blocked and is reconciled. If S3 cleanup is incomplete, the file is marked **`CLEANUP_PENDING`** and retried; `DELETED` is confirmed only after completion is recorded. A collective request that expires is closed as `EXPIRED` and audited, so it never blocks later requests. These behaviours, including fault injection with OpenBao and MinIO stopped, were exercised in the final controls run (Deliverable 4, SR-18). For owner-only files the owner's signature is verified when the request is recorded, not again by the worker (Deliverable 2, AT-21).

### 7.7 Audit and checkpoints

#### Which operations are recorded

Authentication and authorisation establish the actor and scope of the operation. Instrumented paths record institutional and pseudonymous login, key registration, upload reservation or completion, authorised metadata/content reads, direct and collective sharing activity, opening request creation, approval and bundle retrieval. Deletion records request, approval/intent and worker outcomes where instrumented. File-session gating records selected denials. The target design covers every defined authentication, file-lifecycle, sharing, deletion and audit-administration operation, including denials and outcomes; the current implementation covers only the paths listed above.

#### What each event contains

The event writer records UTC time, action, resource type/ID, outcome and internal actor/request IDs where available. File and account IDs are opaque references. The target log excludes original filename/MIME, file content, plaintext keys, credentials and bearer/session secrets. The current schema also permits actor labels, IP addresses and supplementary metadata. The scoped audit view filters fields, but a complete producer-by-producer check of stored values and retention remains part of T15/T17. A stable pseudonymous actor ID supports correlation across sessions while IP addresses, timing and participation can still link activity.

#### How the chain is written

PostgreSQL serialises writers with a transaction advisory lock, reads the previous hash and appends the new event. Ordered database row IDs support the prototype verifier. DEC-06 defines an explicit sequence for canonical hashing and binds checkpoint sequence separately from the event ID. Participating state transitions can flush audit alongside the state change in the same transaction. The database, KMS and object store have separate transaction boundaries, so an intent is evidence of a request and the corresponding outcome determines whether it completed.

#### How the chain is verified

The demo audit view presents a paginated, reduced event projection to active ADMIN/AUDITOR accounts after re-reading the current role. This is an operational view. The verification CLI reads ordered rows and recomputes the chain. For a checkpoint, it signs the chain ID, checkpoint sequence, covered event count, final event ID and digest with ECDSA P-256. A verifier compares those fields with the covered log and an independently trusted public key. DEC-06 specifies a checkpoint after 20 confirmed events or one minute, whichever comes first, retaining signed commitments in a separately administered external store. Retaining the latest observed commitment outside the database allows the verifier to detect rollback or an absent reference. The archived runs show locally signed checkpoints and separate write-once storage tests.

Sources: [event writer](../../../backend/app/auth/audit.py), [audit view](../../../backend/app/audit_router.py), [verification guide](../../../backend/docs/AUDIT-VERIFY.md), [recorded verification](../04-validation-plan/evidence/2026-12-01-complete-demo/86-live-audit-chain.txt).

#### Target design (DEC-06)

The design uses canonical chained records, authenticated checkpoints and an independent verifier. Critical changes require durable audit and consistent activation; failure cannot generate a false success. The selected external checkpoint destination is **Supabase**, administered separately from the application, with insert-only access for the writer and independent read access for the verifier. The **MinIO Object Lock** bucket is a second, complementary control: it shows that a checkpoint, once written, cannot be changed or deleted even by the storage administrator, but because it runs on the same host it does not provide administrative independence. The selected cadence is 20 confirmed events or 1 minute. Insert-only permissions and the uploader were tested, but automatic publication by the running service is not yet in place (Deliverable 4). The unanchored tail and the ability of an administrator to suppress events remain limitations, not immutability guarantees.

#### Behaviour when the audit service fails

Critical operations first record an `INTENT` event and then a linked `RESULT` event; non-critical changes record the state change and result in the same transaction. If the audit service is unavailable, the event is kept in a **durable contingency/outbox**, **new auditable operations are suspended**, and the contingency is recovered and validated before resuming. Re-submitting an existing event ID with identical content returns the original receipt; the same ID with different content is rejected and raised as an incident. Checkpoints are marked `PENDING` until externally confirmed and then `ANCHORED`; delays, divergence or an intent without a result raise an alert for reconciliation. The provisional writer and local verifier establish only part of this flow. The independent anchor, outage recovery and alerts are acceptance items in [Deliverable 3](../03-security-mechanisms/REPORT.md#8-audit-integrity-and-independent-verification) and [Deliverable 4](../04-validation-plan/REPORT.md#41-daniels-audit-validation).


### 7.8 Client-side user experience and security error handling

All cryptographic operations run in the browser; the user does not see them, but the interface decides when they run and what happens when they fail.

**Login and key vault.** The user chooses institutional login (OIDC) or pseudonymous login. A new pseudonymous user enrols with a one-time invitation; a registered one signs a fresh ECDSA challenge and never supplies a name or e-mail address. After login the user creates or unlocks the local key vault with a separate password of at least 12 characters. While the vault is locked, no file can be opened.

**Upload.** The user selects a file. The browser generates a random DEK, encrypts the content, filename and MIME type with AES-256-GCM and signs the manifest. For a shared file it wraps the DEK for each direct recipient or splits it into Shamir shares. The interface shows the file as ready only after the server confirms that the upload completed. Plaintext content, the original filename and private keys never leave the browser.

**Collective opening.** The requester's browser creates an ephemeral key pair in memory. Each approving participant re-encrypts their share for that ephemeral key, so the file key is never shown to the server. Once `k` approvals arrive, the requester's browser reconstructs the DEK and decrypts the file.

**Download and rendering.** Before decrypting, the browser verifies the manifest signature and the integrity hashes; it removes `/` and `\` from the restored filename. All externally supplied text (filenames, pseudonyms, audit entries) is inserted with `textContent`, never `innerHTML`, to prevent XSS. Deletion asks for confirmation and then sends a signed request.

**Error handling.** On a security failure the interface stops the action and shows a generic message without server details. When the session expires, the in-memory vault is locked and the user returns to the login screen. A failed signature or hash check stops decryption before anything is saved to disk.

## 8. Data lifecycle and API boundary

| Entity | Required semantics |
| --- | --- |
| Account and key version | OIDC issuer/subject or pseudonymous credential; authenticated key binding, version, status and history |
| File and revision | Opaque ID, session-derived owner, encrypted metadata, signed policy/manifest, object reference and explicit lifecycle state |
| Upload operation | Owner-scoped idempotency key, canonical fingerprint, reservation, pending/completed/failed state, reconciliation/fencing context |
| Protected wrapper/share | File/revision/recipient association and KE reference; no plaintext persisted secret |
| Collective request | Purpose, participant set, threshold, expiry, nonce, signatures and consumed/rejected state |
| Audit/checkpoint | Event/chain IDs, sequence, commitment, signer/key version, durable status and external anchoring evidence |

The API routes below are extracted from the routers wired in `backend/app/main.py` (automatic FastAPI documentation routes omitted). The table describes repository code; it does not confirm that each route is active or validated in a deployment. Errors have a stable code, safe English message and request ID. `GET /files` is paginated (`limit` 1–100, opaque `cursor`, `next_cursor`).

| Method | Route | Function and access |
| --- | --- | --- |
| GET | `/` | Basic service response. |
| GET | `/health/db` | Checks the database connection. |
| POST | `/auth/invitations` | Creates a pseudonymous registration invitation; requires an administrator session and CSRF. |
| POST | `/auth/anonymous/challenge` | Creates a pseudonymous registration or login challenge. |
| POST | `/auth/anonymous/login` | Validates the signed proof and establishes a pseudonymous session. |
| GET | `/auth/oidc/login` | Starts the OIDC flow with PKCE. |
| GET | `/auth/callback` | Validates the OIDC callback and establishes an institutional session. |
| GET | `/auth/session` | Returns the current session data and CSRF token. |
| POST | `/auth/logout` | Revokes the server-side session; requires session and CSRF. |
| GET | `/auth/me` | Returns the current user (cookie session in the normal configuration). |
| POST | `/auth/keys/challenge` | Creates a key-association challenge; requires session and CSRF. |
| POST | `/auth/keys` | Registers public keys after verifying the proof; requires session and CSRF. |
| GET | `/auth/keys/directory` | Looks up an account's directory entry; requires session. |
| GET | `/auth/keys/directory/{user_id}` | Returns an account's active public keys; requires session. |
| POST | `/files` | Uploads the owner's encrypted file; requires file session and CSRF. Returns 201 if active, 202 if pending. |
| POST | `/files/{file_id}/deletion` | Submits the owner's signed deletion request; requires file session and CSRF. |
| GET | `/files` | Lists the authenticated owner's active files (`limit`, `cursor`). |
| GET | `/files/{file_id}` | Returns metadata and encrypted envelope of an authorised file. |
| GET | `/files/{file_id}/content` | Downloads the authorised encrypted content. |
| GET | `/uploads/{operation_id}` | Returns the state of the authenticated owner's upload operation. |
| POST | `/shared-files` | Uploads an encrypted file with direct or threshold sharing; requires file session and CSRF. |
| GET | `/shared-files` | Lists active shared files in which the user participates. |
| GET | `/shared-files/{file_id}/metadata` | Returns metadata and policy of an authorised shared file. |
| GET | `/shared-files/{file_id}/content` | Downloads the encrypted content of an authorised shared file. |
| GET | `/shared-files/{file_id}/direct-envelope` | Returns the participant's direct-sharing envelope. |
| GET | `/shared-files/{file_id}/share-envelope` | Returns the participant's share envelope. |
| POST | `/shared-files/{file_id}/open-requests` | Creates a signed collective-opening request; requires participant session and CSRF. |
| GET | `/open-requests` | Lists pending or ready opening requests for the user's files. |
| GET | `/open-requests/{request_id}` | Returns state and approval count, checking participation. |
| POST | `/open-requests/{request_id}/approvals` | Submits a participant's signed approval; requires session and CSRF. |
| GET | `/open-requests/{request_id}/bundle` | Returns the opening bundle when ready; only for the requester. |
| POST | `/shared-files/{file_id}/deletion-requests` | Creates a signed deletion request for a shared file; requires session and CSRF. |
| POST | `/deletion-requests/{request_id}/approvals` | Submits a signed approval for collective deletion; requires session and CSRF. |
| GET | `/audit/events` | Queries audit events; requires an ADMIN or AUDITOR session. |
| POST | `/auth/register` | Local password registration; only when `allow_password_prototype` is enabled. |
| POST | `/auth/login` | Local password login; only when `allow_password_prototype` is enabled. |

With `allow_password_prototype` enabled, that router also replaces the normal `GET /auth/me` handler with the prototype's. The two password routes must be removed or isolated before the design is presented as final (Deliverable 3, section 7.1).

## 9. Deployment and operations

The shared demonstration runs on Fábio's PC with Docker Compose. Each member can run an independent local test deployment with separately generated credentials. Database, S3, KMS and administration interfaces stay internal or explicitly loopback-bound. Public API and IdP reachability must be reviewed separately; an isolated ngrok hello-world page is not a deployed application or working callback.

The isolated file demonstration, used for the validation evidence, deploys the following services. Only the ingress is reachable from the browser. Each arrow uses a separate least-privilege identity.

```mermaid
flowchart LR
    %% caption: Isolated demonstration deployment: only the ingress is reachable and each arrow uses a separate least-privilege identity.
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
    C[Checkpoint publisher] -->|insert only| SB[(Supabase private bucket)]
    C -->|put, COMPLIANCE retention| L[(MinIO Object Lock bucket)]
    SB -->|scoped read/list confirmation| C
    L -->|scoped read/list confirmation| C
    SB -->|independent read/list| V[Checkpoint monitor]
    L -->|independent read/list| V
    V -->|retain monotonic observation| R[(Monitor state)]
    V -->|stale over 180 s, divergence, intent over 300 s| H[Health file, healthcheck and Discord alert on state change]
```

Runtime database/storage/KMS identities have no infrastructure-administrator fallback. Migrations and key provisioning use separate reviewed contexts. Protected ignored local files supply credentials; examples and reports contain no operational secrets. TLS certificates require hostname validation, trusted CA handling and reviewed renewal; prepared candidates are not active merely because files were generated.

## 10. Implementation status

The application is a proof of concept. The table separates what is implemented and exercised from what remains design only; Deliverable 4 gives the evidence for each row.

| Area | Status |
| --- | --- |
| Browser encryption, signed manifest, encrypted key vault | Implemented; exercised in the final browser run |
| Institutional OIDC login with PKCE, limited session without keys, logout | Implemented; exercised |
| Pseudonymous enrolment and challenge login | Implemented; exercised |
| Owner-only upload/download with per-file KE in OpenBao | Implemented; exercised against real PostgreSQL, MinIO and OpenBao over TLS |
| Direct sharing and `k`-of-`n` collective opening | Implemented; exercised with 2-of-3, 3-of-3 and an exhaustive 3-of-5 run |
| Owner-only and collective deletion (crypto-shredding) | Implemented; exercised, including fault injection with OpenBao and MinIO stopped |
| Hash-chained audit, signed checkpoints, auditor view | Implemented; tampering, reordering and forks detected |
| External checkpoint anchoring | Dual publisher/monitor and adapters implemented with 17 focused tests; local MinIO WORM permissions and retention passed. Live dual Supabase+MinIO run with the hosted confirmation and independent verifier identities passed on 2026-12-06 (19/19); both jobs ran on their 30-second schedule with freshness alert and recovery; alert delivery to the team's Discord channel was tested |
| Audit outage contingency (durable outbox and suspension) | Failed-write and commit-time journal, suspension and explicit recovery tested against real services; coverage of every producer and a journal on a separate host remain open |
| Backup/restore test of crypto-shredding; independent custody of OpenBao unseal shares | Executed 2026-12-06: T10 restore test and custody ceremony with three custodians (Deliverable 4) |
| Revocation with re-encryption of future revisions | Not available end to end: the server accepts only revision 1, so revocation is done by deleting the file and sharing a new one (T08 cannot run) |

## 11. Conclusion

The architecture answers the five assignment requirements with separate mechanisms: browser-side authenticated encryption for R-A, per-file KE destruction for R-B, Shamir threshold sharing for R-C, OIDC and pseudonymous proof of possession for R-D, and a signed hash chain with external checkpoints for R-E. Its main trust assumption is an intact browser and an honest delivery of the JavaScript client; its main residual risks are a malicious server altering that client, KMS backups that could restore a destroyed KE, and the unanchored tail of the audit log. Deliverable 2 analyses these threats, Deliverable 3 specifies the mechanisms and Deliverable 4 reports the tests.

## References

- Assignment statement, Computer Systems Security 2026/27, UBI, sections 1.3 and 4, and the professor's clarification on the threshold condition.
- Team decisions: [DECISIONS.md](../../architecture/DECISIONS.md); wire format: [OWNER-ONLY-CONTRACT.md](../../architecture/OWNER-ONLY-CONTRACT.md).
- P. R. M. Inácio, Computer Systems Security lecture notes, Lectures 2, 4, 5 and 9, UBI, 2026/27.
- W3C, *Web Cryptography API*, https://www.w3.org/TR/webcrypto/
- OpenID Foundation, *OpenID Connect Core 1.0*, https://openid.net/specs/openid-connect-core-1_0.html
- A. Shamir, "How to share a secret", *Communications of the ACM*, 22(11), 1979.
- OpenBao, *Transit secrets engine*, https://openbao.org/docs/secrets/transit/
