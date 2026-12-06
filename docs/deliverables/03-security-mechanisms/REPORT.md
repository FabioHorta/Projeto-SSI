# Deliverable 3 — Security Technologies, Mechanisms and Protocols

**Project:** Perdeu-se na Cloud — Secure Cloud File Storage with Advanced Sharing  
**Course:** Computer Systems Security, University of Beira Interior, 2026/27  
**Coordinator:** Alessandra  
**Contributors:** Fábio, Matilde, Daniel  
**Version:** 2026-12-04

**AI usage declaration:** Fábio used Codex to consolidate this mechanism analysis from team decisions and technical documentation. Fábio also used Claude Code (Anthropic, Claude Opus 5.5) for later edits, analysis and code changes referenced by this document ([record](../05-ai-usage/fabio-interactions/2026-11-27-claude-code-session.md)). It does not establish that the described controls are all implemented or independently reviewed. See [Deliverable 5](../05-ai-usage/REPORT.md). Fábio also used OpenAI Codex to write up Daniel's audit and validation analysis ([record](../05-ai-usage/2026-12-01-daniel-documentation-review.md)).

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

## 1. Mechanism selection and traceability

Each mechanism (M-01 to M-11) is listed with the security requirements of Deliverable 2 it satisfies and the section that specifies it.

| Mechanism | Requirements | Design and boundary |
| --- | --- | --- |
| M-01 | SR-01/SR-02 | Browser-side authenticated encryption (section 2). The unlocked browser remains trusted for plaintext. |
| M-02 | SR-02/SR-04 | Canonical, signed context and trusted key versions (sections 3 and 7). The signature binds data to the registered key. |
| M-03 | SR-01/SR-04 | RSA-OAEP and encrypted local vault (section 4). Weak vault passwords remain vulnerable to offline guessing. |
| M-04 | SR-05/SR-15/SR-20 | Shamir, signed share policy and re-key for future revisions (section 5). A qualified coalition can reconstruct and keep the result. |
| M-05 | SR-09/SR-12/SR-18 | Per-file KE and deletion state machine (section 6). Destruction depends on custody of every usable KE copy. |
| M-06 | SR-03/SR-04/SR-06/SR-19/SR-21/SR-22/SR-25/SR-26 | OIDC/PKCE, pseudonym challenge, bounded sessions, CSRF and registered-key guard (section 7). Key control gives credential continuity. |
| M-07 | SR-03/SR-08/SR-13/SR-14 | Least privilege, verified TLS and restricted exposure (section 9). Privileged roles remain distinct trust boundaries. |
| M-08 | SR-10/SR-23 | Serialised, canonical audit chain and transaction binding (section 8). Local consistency has no independent freshness guarantee. |
| M-09 | SR-08/SR-10 | Signed checkpoints, insert-only external publication and independent verification (section 8). Trust depends on the signer and the latest independently retained state. |
| M-10 | SR-10/SR-17/SR-23 | Durable outbox, suspension/recovery and monitoring (section 8). The target control deliberately trades availability for integrity. |
| M-11 | SR-06/SR-07/SR-11/SR-12/SR-14 | Safe rendering, input/receipt bounds, retries and redacted errors/testing (section 9 and Deliverable 1 section 7.8). Gates and tests demonstrate their exercised cases. |

### 1.1 Cryptographic parameters

| Purpose | Algorithm and parameters | Implementation | Reason for the choice |
| --- | --- | --- | --- |
| File content and metadata | AES-256-GCM, 96-bit random nonce, 128-bit tag, AAD = file ID, revision, format version, purpose | Web Crypto API | Authenticated encryption; native in browsers |
| DEK wrapping for a user | RSA-OAEP, 3072-bit modulus, SHA-256, MGF1-SHA-256 | Web Crypto API | Hybrid encryption taught in the course; ~128-bit security |
| Signatures (manifest, approvals, challenges, checkpoints) | ECDSA P-256 with SHA-256, raw 64-byte `r‖s` | Web Crypto API; Python `cryptography` | Short signatures; available on both sides |
| Private-key vault | PBKDF2-HMAC-SHA-256, 600 000 iterations, 128-bit salt; AES-256-GCM | Web Crypto API, IndexedDB | Native; avoids a WebAssembly dependency |
| Threshold sharing | Shamir over GF(256), 2 ≤ k ≤ n ≤ 10 | `shamir-secret-sharing` 0.0.4 | Any `k` of `n`; reviewed library instead of own code |
| Per-file KE (outer layer) | OpenBao Transit `aes256-gcm96`, one key per file | OpenBao | Selective destruction of one file's envelopes |
| Hashing and audit chain | SHA-256; RFC 8785 canonical JSON | Web Crypto; Python `hashlib`, `rfc8785` | Same bytes in JavaScript and Python |
| Transport | TLS with hostname verification | Nginx, MinIO, OpenBao | Authenticated channel to each service |

## 2. Content encryption and authenticated context

Each file receives a fresh random 256-bit DEK. Content and filename/MIME metadata use AES-GCM with separate 96-bit nonces and 128-bit tags. Nonces and tags are stored with ciphertext and are not secret. A nonce must never repeat under the same key. The implementation must enforce context separation, not assume two random values always differ.

AES-GCM provides confidentiality and authentication of ciphertext and AAD. It does not identify the uploading person. Compared with CBC/CFB alone, it avoids needing a separate correctly composed authentication construction. ChaCha20-Poly1305 is a possible alternative, but the accepted Web Crypto prototype and course-oriented design use AES-GCM.

AAD binds `file_id`, `revision`, `format_version` and a distinct `purpose` (`content`/`metadata`). This prevents exchanging authenticated data across purposes or files when checks are correct. It does not independently detect a replayed older valid revision; the client also needs a trusted latest revision reference.

Ciphertext carries its 16-byte tag appended. The initial 10 MiB plaintext ceiling limits browser memory use. The 12 MiB total request ceiling is conservative envelope/multipart headroom, not cryptographic expansion: the content operation itself adds 16 tag bytes, with its nonce sent separately. The exact five-part limits are normative in the owner-only contract.

**Worked example.** When Fábio uploads `classified-report.txt`, the browser sends five parts: the ciphertext, the encrypted filename/MIME envelope, the signed manifest, its signature and the RSA-wrapped DEK. The figure below is what an administrator sees afterwards. The database row has an opaque object key (`files/<file-id>/1/content.bin`) instead of the filename; the metadata column holds a nonce and ciphertext; the key column holds the RSA-wrapped DEK wrapped again by the per-file KE (`vault:v1:…`). The 5 968-byte object in MinIO has an entropy of 7.97 bits/byte, close to random data, and none of the words of the report or its name appear in it.

![What PostgreSQL and MinIO actually store for classified-report.txt: an opaque object name, encrypted metadata, a doubly wrapped key and a random-looking object in which the original words are not found.](../04-validation-plan/evidence/2026-12-01-demo-ui/30-storage-only-ciphertext.png)

## 3. Representation, hashes and signatures

JavaScript and Python must operate on the same bytes. The design uses RFC 8785 JCS for JSON signed/hashed structures, canonical unpadded base64url for binary JSON values and lowercase hexadecimal SHA-256 digests. Duplicate JSON keys, invalid Unicode, unknown fields and unsupported versions are rejected. Plain object sorting is not a full JCS implementation. [RFC 8785](https://www.rfc-editor.org/rfc/rfc8785.html)

The manifest includes owner, file/revision, sharing mode, algorithms/nonces, digest fields and registered key IDs. SHA-256 identifies the received content bytes, canonical encrypted-metadata envelope and decoded RSA wrapper. A digest by itself does not authenticate origin: ECDSA P-256/SHA-256 signs the canonical manifest. The wire signature is 64-byte raw `r || s`; Python DER conversion must be explicit and tested.

Verification resolves a trusted signing-key version for the authenticated owner; accepting a public key submitted with an upload would allow an attacker to sign their own false identity. On download the browser checks the expected context and signature before accepting wrappers/content. The existing [synthetic vector](../../architecture/OWNER-ONLY-CONTRACT.md#synthetic-request-and-response) is reference input, not evidence that incomplete browser/verifier modules are interoperable.

## 4. DEK protection and private-key storage

The accepted wrapping scheme is RSA-OAEP with a 3072-bit modulus, SHA-256 and MGF1-SHA-256. A 32-byte DEK fits within its input limit; the 384-byte RSA ciphertext is represented as 512 unpadded base64url characters. The owner-only contract specifies an empty OAEP label as a reviewable convention. Authentic recipient-key registration is essential; encryption to a substituted public key protects the attacker's access instead.

RSA and ECDSA serve different purposes and use separate key pairs. Private-key bundles are encrypted locally with AES-256-GCM using a password-derived key. The consolidated design selects PBKDF2-HMAC-SHA-256, a random 128-bit salt, a fresh nonce and an initial 600,000 iterations, subject to target-device calibration. This is a prototype baseline, not a measured cost or a guarantee against weak-password attacks. Store salt, KDF parameters, nonce, tag and ciphertext in IndexedDB; never persist plaintext private keys there.

Argon2id via WebAssembly is a memory-hard alternative. Native PBKDF2 was selected to limit dependencies and simplify browser integration, not because it is stronger against offline cracking. Automatic private-key recovery is not part of the accepted initial prototype; loss and device migration need explicit user-facing policy. JavaScript memory management prevents a claim of reliable secure erasure of every copied secret. Web Crypto defines the browser primitive interfaces; target browser support still requires tests. [Web Cryptography](https://www.w3.org/TR/webcrypto/)

## 5. Sharing with a minimum coalition

For direct sharing, the DEK is protected for the authorised recipient's registered RSA key. For threshold sharing, the DEK is divided into n shares using Shamir, with reconstruction threshold k. The accepted application range is 2 ≤ k ≤ n ≤ 10; 3-of-5 is an example, not the only configuration.

Conceptually, Shamir encodes the secret as the constant term of a degree k−1 polynomial over an appropriate finite field, with fresh random remaining coefficients. Each participant receives a distinct nonzero evaluation point. Any k valid shares reconstruct the secret; fewer reveal no information about it under the construction's mathematical assumptions. The library, field and byte encoding are stated in the next paragraph.

Each share is RSA-protected for its participant and additionally protected with the file's KE before persistence. Collective approvals bind participant identity, file/revision, policy version, request purpose, nonce, expiry and authorised destination. Reconstruction takes place locally after sufficient distinct valid contributions. The backend must reject duplicate/mixed/replayed contributions; plain Shamir does not authenticate shares or by itself detect malicious ones.

**Library choice *(agreed by the team)*.** The project rule is to use reviewed libraries and not to write cryptographic primitives. For the threshold path we therefore use `shamir-secret-sharing` **0.0.4**, copied into the repository with its version, licence and SHA-256 recorded (the frontend has no bundler) and used through a small validated adapter (`frontend/crypto/src/shamir-library.js`). Version 0.0.4 is the latest release, under the Apache-2.0 licence. Its documentation reports security audits by Cure53 and Zellic; the team did not inspect those audits, and an audit of the library would not cover our integration. Our own implementation (`sharing.js`) is a small GF(256) teaching prototype with no review, so it stays in the repository for teaching and tests but is not the production path. Like the library, it does not authenticate shares: a wrong or malicious share silently gives a wrong DEK, and only the signed share commitment (which detects substitution, but is not verifiable secret sharing) and the AES-GCM tag of the content catch it.

Each share produced by the library is 33 bytes (32 bytes of share data plus a one-byte evaluation point chosen by the library) and does not contain the threshold. The share bytes are therefore treated as opaque, `share_index` is a label assigned by us (position + 1) in the signed recipient list, and the threshold `k` must come from the signed policy and be passed when combining. The envelope code already treats shares as opaque; only the builder is specific (`buildShareEnvelopesLib`).

**Course notation:** Lecture 4, section 3, PDF pages 3–4, uses `k` for the polynomial degree and therefore requires `k+1` points. This project uses `k` for the reconstruction threshold and a degree `k−1` polynomial. The construction is consistent; the symbol has a different meaning. A 3-of-5 project example therefore uses degree 2, not degree 3.

The owner is one participant and cannot keep an alternative complete DEK wrapper for a collective file. Opening with k participants does not require the owner in every coalition unless policy says so; the accepted **deletion** policy separately requires the owner plus k−1 others. Revocation of a participant for future access requires a reviewed new version/distribution and, where needed, a fresh DEK and reciphering. Previously copied plaintext/shares cannot be recalled.

In a collective opening, each share is re-encapsulated for the requesting browser, and each contribution is bound to the collaboration session and the request. The server validates one contribution per participant from distinct origins before closing the quorum; otherwise the request expires without access. For direct sharing, revocation requires a new DEK and revision. Threshold opening is implemented and was exercised in the browser (Deliverable 4, SR-20). Revocation of future revisions is validated in T08.

The collective opening protocol is shown below for a 2-of-3 file.

```mermaid
sequenceDiagram
    %% caption: Collective opening protocol for a 2-of-3 file.
    participant R as Requester browser
    participant A as FastAPI
    participant P as Participant browser
    R->>R: Generate ephemeral RSA key pair in memory
    R->>A: POST /shared-files/{id}/open-requests (signed: file, revision, policy, ephemeral key, expiry)
    A->>A: Verify signature, policy, participant; store request
    P->>A: GET /open-requests (pending requests)
    P->>A: GET share envelope (KE layer removed by OpenBao)
    P->>P: Unwrap own share, re-encrypt for ephemeral key, sign approval
    P->>A: POST /open-requests/{id}/approvals
    A->>A: Verify signature, distinct participant, not expired, not replayed
    R->>A: GET /open-requests/{id}/bundle (only when k approvals)
    A-->>R: k re-encrypted shares
    R->>R: Decrypt shares, combine, verify GCM tag, decrypt file
```

## 6. KMS layer and cryptographic deletion

OpenBao Transit applies a second encryption layer with a per-file KE to RSA ciphertext wrappers or protected shares. The normal backend can request approved wrap/unwrap operations but has no key-export or key-deletion capability. The backend receives only RSA ciphertext after removing this layer; it does not receive the DEK through this design. Transit performs cryptographic operations while application storage retains the protected payload. [OpenBao Transit](https://openbao.org/docs/secrets/transit/)

Provisioning, runtime, deletion and recovery are distinct operational contexts. A permitted creation path must not become wildcard KMS administration. Real policies, explicit UUID-derived names, token renewal and denied-operation tests are recorded in infrastructure documentation. A third AppRole, `cloud-kms-deleter`, can only read and delete per-file keys (no create, configure, rotate, export or encrypt/decrypt); a separate worker database role and a MinIO identity limited to Get/Delete complete the deletion path, while the web role may only insert a deletion request.

**Envelope binding (implemented 2026-11-29):** each direct or share envelope is Transit-encrypted under the file KE with AES-GCM associated data `file | participant | share index`. OpenBao therefore refuses to unwrap an envelope presented for another participant or file, and destroying the KE invalidates all envelopes at once. The deletion worker re-checks authorisation, waits until no key provisioning can still land (30 s), and re-confirms the KE's absence before cleanup. Audit checkpoints can be anchored in an Object Lock (COMPLIANCE) bucket that even its administrator cannot modify.

The layers protecting one file key are shown below. The browser applies the inner RSA layer, and the backend can only add or remove the outer KE layer through OpenBao. Destroying the KE removes the outer layer's key for every envelope at once.

```mermaid
flowchart TB
    %% caption: Layers protecting one file key: inner RSA-OAEP per participant, outer per-file KE in OpenBao.
    DEK[File DEK, AES-256-GCM, browser only] --> R1[RSA-OAEP-3072 for participant 1]
    DEK --> R2[RSA-OAEP-3072 for participant 2]
    DEK -. threshold sharing .-> SH[Shamir shares, each RSA-wrapped per participant]
    R1 --> T1[Transit encrypt under per-file KE, AD = file, participant 1, index]
    R2 --> T2[Transit encrypt under per-file KE, AD = file, participant 2, index]
    SH --> T3[Transit encrypt under per-file KE, AD per share]
    T1 --> DB[(Stored envelopes)]
    T2 --> DB
    T3 --> DB
    DEL[Deletion worker destroys KE] -. all envelopes unreadable .-> DB
```

**Read path.** Metadata and content are served by separate routes. The metadata endpoint verifies the signed file/owner/revision context and metadata/wrapper digests after removing the KE layer. It does not need to fetch the ciphertext. The conditions are ciphertext-digest verification on every content release and browser validation of the signed context and GCM before releasing plaintext. Each route must independently check the live session, ownership/recipient scope and active revision. Both should report release authorisation with opaque IDs. A metadata audit event is no evidence of a content delivery or client decryption. Keep original name and MIME encrypted to the browser. The service and ingress still observe access identifiers, timing and potentially sizes. A successful metadata read establishes only the integrity of the returned artifacts. It gives no assurance that the separately stored ciphertext is available or intact. Metadata browsing can survive a ciphertext-only storage fault. Missing or corrupt content must be reported when opening the file. KMS or audit failures that prevent a required check must block the corresponding release.

The alternative is to fetch and verify the ciphertext during metadata reads. It detects storage faults earlier but adds work proportional to the file size and a content dependency to metadata browsing, and content verification is still necessary when the object is actually released. The archived benchmark used in-memory service doubles. The regression tests cover the split and reject tampered stored artifacts. [Regression tests](../../../backend/tests/test_owner_file_service.py) · [Decision record](../../architecture/OWNER-ONLY-CONTRACT.md)

Deletion destroys all relevant versions of the per-file KE, then maintains a tombstone and consistent audit/result state and cleans retained objects/shares as appropriate. Setting a flag, revoking a session, rotating a key or deleting only the S3 object is not proof of cryptographic erasure. Ordinary database/object backups must not carry recoverable KE snapshots within the claimed deletion boundary.

The deletion state machine is fail-safe:

- a quorum that is not valid before its deadline closes without destroying or blocking;
- approvals become invalid if the revision or policy changed;
- access blocking, the intent record, the tombstone and the KE generation are fixed in one transaction, and a late upload cannot recreate the key;
- unconfirmed KE destruction keeps the file blocked for reconciliation;
- incomplete S3 cleanup is marked `CLEANUP_PENDING` and retried before `DELETED` is confirmed. Owner-only and collective deletion share this state machine; both were exercised against real OpenBao and MinIO, including fault injection (Deliverable 4, SR-18). The worker re-verifies collective quorums; for owner-only files it relies on the signature check done when the request was recorded (Deliverable 2, AT-21).

The guarantee fails for material already copied outside that boundary: plaintext, DEKs, RSA wrappers returned after removal of the KE layer, private keys combined with those wrappers, and recoverable historical KMS state. Full host administrators can retain material; this academic deployment cannot promise unconditional erasure against them.

**Worked example.** After the deletion of `classified-report.txt` completes, three independent checks give the result below: the deletion row is `DELETED` and the file `TOMBSTONED`; OpenBao answers 404 for `transit/keys/file-<id>`, so the KE no longer exists; and MinIO no longer holds the object. A backup taken before the deletion would contain only the envelope `vault:v1:…`, which nobody can unwrap any more.

![After deletion: the deletion state, the per-file KE (HTTP 404 in OpenBao, destroyed) and the stored object (not found).](../04-validation-plan/evidence/2026-12-01-demo-ui/33-crypto-shredding-proof.png)

OpenBao's operator unseal/recovery quorum is **2-of-3** in the current setup. It is unrelated to application Shamir file thresholds. Independent custody is still pending: all staged shares being on one PC does not establish separation of custodians. Bootstrap-root retirement was recorded after authorised recovery tests; these are historical results, not a fresh live-state check.

## 7. Identity mechanisms: OIDC, sessions and pseudonymous login

This section covers M-06 and supports SR-03, SR-06, SR-19, SR-21, SR-22, SR-25 and SR-26.

### 7.1 Institutional login: OIDC with PKCE

Authentication is delegated to an identity provider that supports OpenID Connect (the selected Authentik instance). The application starts the Authorization Code flow with PKCE: it generates a random `code_verifier` and derives the `code_challenge` from it. When the provider redirects back to `/auth/callback`, the backend validates the response and exchanges the authorisation code for tokens over a direct channel to the provider. The `state` parameter prevents forged authentication requests, and the `nonce` binds the ID Token to the request that was sent. The backend verifies the ID Token signature and its issuer, audience, permitted algorithms and validity, using maintained libraries. Only then does it create a local session. A failed check issues no session (FR-01, SR-22). [OpenID Connect Core](https://openid.net/specs/openid-connect-core-1_0.html)

Allowed complete redirect URIs, IdP reachability and the MFA policy must be stated from the real Authentik integration, not assumed. The prototype password routes (`/auth/register`, `/auth/login`) exist only when `allow_password_prototype` is enabled and must be removed or isolated before the OIDC design is presented as final. MFA policy: to be filled in from the Authentik configuration (not verified here).

### 7.2 Sessions and CSRF

Local sessions use random, unpredictable identifiers that carry no personal data. The identifier is stored in a cookie with the `Secure`, `HttpOnly` and `SameSite=Lax` attributes. A session expires after 15 minutes of inactivity or 8 hours in total; pre-authentication state expires after 5 minutes. The identifier is regenerated after authentication and after relevant privilege changes. On logout the session is invalidated on the server and the cookie is deleted on the client. The [final browser run](../04-validation-plan/evidence/2026-12-01-final-demo/results.json) confirmed that an old cookie is rejected after logout (Deliverable 4, SR-22).

Every state-changing request must be protected against CSRF: the backend checks a CSRF token bound to the session and the `Origin` header. Read requests never change state. `SameSite` is an additional layer and does not replace the token check. `HttpOnly` prevents scripts from reading the cookie but not from acting through the session, so safe rendering and CSP remain separate controls (AT-02, SR-06).

An institutional session for a user without registered keys is limited to key generation and association; file routes reject it (SR-19, T27).

### 7.3 Pseudonymous login

Invited pseudonymous users hold a persistent ECDSA P-256 key pair whose public key was registered through an invitation-limited enrolment (FR-02). Login proves possession of the private key and does not disclose a real name:

1. the client requests a challenge for a credential key ID;
2. the server returns a random challenge, stored with its purpose (`login`), key ID, expected origin and expiry;
3. the client signs the canonical challenge context (raw 64-byte `r || s`);
4. the server verifies the signature under the registered key version, consumes the challenge atomically and then issues a session as described above.

Binding purpose, key ID and origin into the signed context prevents a signature made for one purpose or site from being replayed for another. SR-25 requires a single-use, short-lived challenge and a limit on failed attempts. The audit trail identifies the actor by the persistent credential, never by civil identity (SR-21, SR-24).

**Challenge lifetime and consumption.** An invitation is valid for 24 hours and a login challenge for 2 minutes. A valid proof consumes the challenge; each invalid proof increments a counter, and the fifth invalid proof also consumes it (SR-25). These values and the rule come from the current backend code and its repository tests; they have not been re-executed in the validation evidence (Deliverable 4, T12).

Invitations limit enrolment but do not prevent one person from holding several credentials. A stolen, unlocked key acts as its holder. Credential pseudonymity does not make the user anonymous: IP address, timing and the sharing graph can still allow correlation (AT-14), so access to any mapping between external identity and credential must be restricted and audited (SR-14, SR-21, SR-24).

### 7.4 File authorisation after authentication

Identity is always derived from the validated session, never from a client-supplied field. Every lookup checks ownership or recipient policy and active state. For owner-only files the signed `owner_id` must match the session. Missing and inaccessible resources return the same generic response to limit enumeration (SR-03, AT-01).

## 8. Audit integrity and independent verification
<!-- author: Daniel (analysis), text written by Fábio with Codex; reviewer: pending -->

### 8.1 Hash chain (FR-08, SR-10)

The event writer serialises appends in PostgreSQL and computes SHA-256 over the preceding 32-byte digest followed by the UTF-8 bytes of a deterministically serialised event, starting at an all-zero digest. Local consistency is checked using the same serialiser. **Implemented formula:** H_i = SHA-256(H_(i−1) || R_i), with H_0 = 32 zero bytes and R_i the event serialised as JSON with sorted keys. The order of events is bound by the chain itself. **Design formula (DEC-06):** H_i = SHA-256(i || H_(i−1) || R_i), with `i` an unsigned 64-bit big-endian sequence and R_i in RFC 8785 canonical form; this adds an explicit sequence number and portable canonicalisation and is the target for an independent verifier written in another language. Audit may store labels and IPs. The role-limited view drops raw IPs, actor IDs and event metadata, and hides email-shaped institutional usernames. Validate the wider event producers and retention before making an anonymity or minimisation claim. [Writer](../../../backend/app/auth/audit.py) · [Verifier](../../../backend/app/audit_verify.py)

### 8.2 Signed checkpoints and alternatives

The CLI signs a commitment to chain ID, checkpoint sequence, last event ID/hash and count with ECDSA P-256/SHA-256. A recomputed chain can look internally valid after a local rewrite. Per-row hashes alone leave order and deletion unbound. A signed local-only checkpoint can disappear with the database, and sharing an HMAC signing secret with verifiers would let them issue commitments. The public verification key allows separate read-only verification, with independent custody of the private key and last observed state. A distributed consensus ledger would introduce operational and governance dependencies beyond this design's trust model. The observed local result is real and the external boundary remains a separate test. [Checkpoint verification guide](../../../backend/docs/AUDIT-VERIFY.md)

### 8.3 External store (Supabase)

The independently administered Free project ssi-audit has a private bucket. Its permission test demonstrated insert-only upload, separate read access and intact signed fixture bytes after denied mutation. Production scheduling and freshness remain integration work. [Hosted permission evidence](../04-validation-plan/evidence/2026-12-01-supabase-checkpoints.md). The first of 20 confirmed events or one minute triggers the proposed cadence. Volume-based checkpoints limit the number of unanchored events during bursts. The time bound limits the delay when events are sparse. Both bounds depend on successful external confirmation. Retention until assessment plus 30 days is a proposed operational baseline. Supabase Storage uses RLS to restrict insertion, updates and deletion. This does not confer native WORM retention and an external administrator can change the policies or remove the history. [Supabase Storage access control](https://supabase.com/docs/guides/storage/security/access-control)

### 8.4 Write-once bucket (MinIO Object Lock)

As an alternative or complement to Supabase, checkpoints can be written to a MinIO bucket with Object Lock in COMPLIANCE mode. The anchor writer can only put objects, named `chain/sequence-sha256.json`. In the demonstration, rewriting the checkpoint, deleting the locked version (also with the governance bypass) and shortening the retention were all refused, including for the MinIO administrator, and the original bytes stayed intact (evidence `demo-worm.txt`). This protects against the storage administrator, not against someone who controls the host disks. A later demo verifies separately generated signed checkpoints. The two records do not establish an integrated independently administered writer, cadence or full DEC6 recovery. [Retention evidence](../04-validation-plan/evidence/2026-12-01-complete-demo/85-kms-envelopes-worm.txt) · [Signature evidence](../04-validation-plan/evidence/2026-12-01-complete-demo/86-live-audit-chain.txt)

```mermaid
flowchart LR
    %% caption: Audit checkpoints: signed commitments stored in a write-once bucket and in the external Supabase store.
    E[Audit events, SHA-256 chain] --> C[Signed checkpoint]
    C -->|put only, no overwrite| L[(Object Lock bucket, COMPLIANCE)]
    C -.->|insert only| SB[(Supabase)]
    ADM[Storage administrator] -. delete, overwrite, shorten retention: refused .-> L
    V[Independent verifier] -->|read and verify signature and chain| L
```

### 8.5 Verification

M-09's verifier checks the expected chain ID, event linkage and covered count, signature under a trusted key version, monotonic checkpoint sequence and the hash at a previously observed sequence. Missing, stale, unexpected-key or conflicting checkpoints are reported as such. Availability may still be lost under an external administrator. If the signer is compromised, an attacker can issue new authentic-looking statements. Separately retained pre-compromise observations remain useful detection references, subject to the verifier's key history and custody. Recovery requires key replacement and an explicit trusted continuity reference. This scheme is tamper-evident relative to observed state. In a fully rewritten but locally consistent log, the trust difference comes from the independently retained commitment. Events after that commitment and events never emitted may be impossible to reconstruct or detect.

### 8.6 Behaviour when the audit service fails

Audit availability is designed to be handled fail-closed. The current writer records events transactionally with the operation; the outbox, suspension, receipts, `PENDING`/`ANCHORED` states and monitor below are the target design and were not executed (Deliverable 4, T16 and T25):

- critical operations record an `INTENT` event and a linked `RESULT` event, and execute idempotently;
- if the audit service is unavailable, events go to a durable contingency/outbox and new auditable operations are suspended until the contingency is recovered and validated;
- an existing event ID with identical content returns the original receipt, and with different content it is rejected and raised as an incident;
- checkpoints are signed with the service ECDSA key and stored externally without replacement; they stay `PENDING` until externally confirmed and become `ANCHORED` after confirmation;
- the monitor alerts on delay, divergence or an intent without a result.

For M-10, transient retry alone can discard required evidence on restart, and failing open can allow unrecorded actions. A persisted contingency with explicit suspension is chosen so recovery validates retained records before processing more actions. A scheduled comparison against an independent verifier, with alerting for late checkpoints, unpaired intents and absent heartbeats, is stronger than marking a local upload successful. T16 uses proposed thresholds of three minutes for stale anchoring and five minutes for an orphan intent. These are design values subject to operational review. The availability cost is lost service while the verifier or durable logging cannot establish safety.

This is the SR-17 acceptance contract. The source and evidence show transaction-scoped audit on selected paths, a local verifier and checkpoint-store adapters. Durable contingency, suspension and verified resumption across the complete operation set, external freshness and monitoring are open acceptance cases T13/T15/T16/T25. Continuing without evidence would violate SR-17. Blocking without a durable contingency would satisfy only its suspension part. [Validation plan](../04-validation-plan/REPORT.md#41-daniels-audit-validation)

## 9. Infrastructure and application safeguards

Use explicit database grants and separate migration/runtime identities. Audit tables permit necessary reads/appends, not runtime UPDATE/DELETE. S3 runtime is scoped to the ciphertext bucket; cleanup DeleteObject capability also permits deletion of active objects, a stated tradeoff requiring API checks. KMS runtime has no administrator/root fallback. Store credentials in protected ignored files, with independently generated values per deployment.

Authenticated TLS verifies intended names and trusted issuers for exposed/internal protected services. Restrict forwarded-header trust to the ingress, keep data services internal/loopback and review IdP exposure separately. ngrok's termination is a trust boundary, not end-to-end browser-to-FastAPI TLS secrecy from ngrok itself.

Use parameterised SQL/ORM operations, strict request schemas, safe text rendering and an explicitly reviewed CSP. Do not execute user strings as code/commands. Receipt-time multipart limits, bounded retries and rate limiting reduce resource abuse. Secret scanning and CI lint/tests/dependency audits reduce accidental defects; none proves absence of XSS, injection or cryptographic flaws. See [CI boundaries](../../../security/CI.md).

**Browser-side safeguards.** File content, filename and MIME type are encrypted with the Web Crypto API before any request is sent. Private keys are stored encrypted in IndexedDB and kept unlocked in memory only while needed; they are cleared on logout or session expiry. Externally supplied text (filenames, pseudonyms, audit entries) is rendered with `textContent`, never `innerHTML`, and `/` and `\` are removed from downloaded filenames. Every state-changing request carries the session-bound `X-CSRF-Token` header and is sent same-origin.

## 10. Course alignment and review

The assignment requires alignment with taught cryptographic mechanisms and justified use of additional technologies. The design applies confidentiality/integrity, hybrid encryption, hashes/signatures, threshold sharing, authentication, access control and least privilege. Product choices such as Authentik, OpenBao, Supabase and JCS are implementation decisions that require their own rationale.

Verified course references from the supplied theoretical PDFs (page numbers refer to PDF pages):

| Course source | Relevant foundation | Application / limit |
| --- | --- | --- |
| Pedro R. M. Inácio, Lecture 2, PDF pages 1–3, 2026/27 | Symmetric/asymmetric combination, RSA, OAEP, signatures and key authenticity | Supports hybrid protection and authenticated public-key binding; does not establish that ECDSA P-256 or every selected parameter is prescribed by the course. |
| Pedro R. M. Inácio, Lecture 4, section 3, PDF pages 3–4, 2026/27 | Shamir initialisation, recovery and threshold reasoning | Supports collective DEK recovery; translate degree-vs-threshold notation as explained above. |
| Pedro R. M. Inácio, Lecture 5, section 2, PDF page 5, 2026/27 | Reference monitor, complete mediation, access-control models and audit | Supports checking policy on every protected operation; the application has not been formally proved to satisfy all reference-monitor properties. |
| Pedro R. M. Inácio, Lecture 9, PDF pages 1–2, 2026/27 | System/attacker modelling, requirements and attack trees | Supports explicit boundaries, residual risks and the requirement-to-test matrix. |

These course files remain in the user-supplied materials; they are not redistributed in the repository by this task. Exact further lecture/laboratory references for AES-GCM, password derivation and transport mechanisms still need verification rather than assumed coverage. Alessandra reviews parameters/library choices, Matilde auth/key registration, Daniel audit/adversarial properties and Fábio operational assumptions. Consult the course materials alongside the technical sources above and the [consolidated decisions](../../history/architecture/Decisoes_Consolidadas.docx).

## 11. Conclusion

Every security requirement of Deliverable 2 is covered by at least one mechanism (M-01 to M-11). Confidentiality rests on browser-side AES-256-GCM with RSA-OAEP key wrapping; the threshold rests on Shamir shares that are never combined on the server; deletion rests on destroying the per-file KE in OpenBao; identity rests on OIDC with PKCE and on ECDSA proof of possession; auditability rests on a SHA-256 chain with signed checkpoints stored outside the application. All primitives come from the Web Crypto API, maintained Python libraries or a reviewed Shamir library; the team wrote no cryptographic primitive for the production path. The weakest points are PBKDF2 against offline guessing of weak vault passwords, trust in the delivered JavaScript, and custody of KMS backups.

## References

- P. R. M. Inácio, Computer Systems Security lecture notes, Lectures 2, 4, 5 and 9, UBI, 2026/27.
- W3C, *Web Cryptography API*, https://www.w3.org/TR/webcrypto/
- A. Rundgren, B. Jordan, S. Erdtman, *JSON Canonicalization Scheme (JCS)*, RFC 8785, https://www.rfc-editor.org/rfc/rfc8785.html
- OpenID Foundation, *OpenID Connect Core 1.0*, https://openid.net/specs/openid-connect-core-1_0.html
- A. Shamir, "How to share a secret", *Communications of the ACM*, 22(11), 1979.
- OpenBao, *Transit secrets engine*, https://openbao.org/docs/secrets/transit/
- Supabase, *Storage access control*, https://supabase.com/docs/guides/storage/security/access-control
