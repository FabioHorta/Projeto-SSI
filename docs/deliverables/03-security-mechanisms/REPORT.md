# Deliverable 3 — Security Technologies, Mechanisms and Protocols

**Project:** Perdeu-se na Cloud — Secure Cloud File Storage with Advanced Sharing  
**Course:** Computer Systems Security, University of Beira Interior, 2026/27  
**Coordinator:** Alessandra  
**Contributors:** Fábio, Matilde, Daniel  
**Version:** 2026-12-06

**AI usage declaration:** Fábio used Codex to consolidate this mechanism analysis from team decisions and technical documentation. Fábio also used Claude Code (Anthropic, Claude Opus 5.5) for later edits, analysis and code changes referenced by this document ([record](../05-ai-usage/fabio-interactions/2026-11-27-claude-code-session.md)). It does not establish that the described controls are all implemented or independently reviewed. See [Deliverable 5](../05-ai-usage/REPORT.md). Fábio also used OpenAI Codex to write up Daniel's audit and validation analysis ([record](../05-ai-usage/2026-12-01-daniel-documentation-review.md)).

## Executive summary

**Scope.** This report specifies the eleven security mechanisms (M-01 to M-11) that implement the requirements of Deliverable 2. It maps them to every security requirement (section 1.2) and to every attack (section 1.3), and justifies each technology against the course material (sections 10 and 11).

**Cryptographic core.**

| Purpose | Choice |
| --- | --- |
| Content and metadata | AES-256-GCM in the browser, random 96-bit nonce, AAD bound to file ID, revision, format and purpose |
| File key per participant | RSA-OAEP-3072 with SHA-256 |
| Signatures | ECDSA P-256 over RFC 8785 canonical JSON (manifests, approvals, challenges, deletion requests, checkpoints) |
| Private-key vault | PBKDF2-HMAC-SHA-256 (600 000 iterations) and AES-256-GCM in IndexedDB |
| Collective opening | Shamir k-of-n over GF(256), an audited library rather than own code |
| Secure deletion | One OpenBao Transit key (KE) per file, an outer layer on every envelope, destroyed by a separate worker |
| Audit | SHA-256 hash chain and signed checkpoints in two external stores |

**Protocols.** Owner-only upload with a signed manifest and idempotent activation (section 2). Direct and collective sharing, where collective opening uses an ephemeral key pair, distinct signed approvals and server-side quorum checks (section 5). Deletion through a state machine whose worker re-verifies the owner's signature before destroying the key (section 6). OIDC with PKCE and pseudonymous challenge login, server-side sessions and CSRF (section 7). Audit with a durable contingency journal that blocks operations when an audit write cannot be confirmed (section 8).

**Design choices that matter.** Two key layers separate confidentiality (DEK, browser only) from deletability (KE, KMS). Each service identity can do only its own step: the runtime cannot destroy keys and the deletion worker cannot read files. Auditing deliberately trades availability for integrity: without durable audit evidence, operations stop.

**Limits stated, not hidden.** Honest JavaScript is assumed. PBKDF2 protects weak vault passwords only partly. A KMS snapshot taken before a deletion restores the key, which was demonstrated in the T10 test. The unseal shares are held by three different people since 2026-12-06; losing two of them is permanent. Independent live publication of checkpoints is pending.

## List of Abbreviations

| Term | Meaning |
| --- | --- |
| AAD | Additional authenticated data: context (file ID, revision, purpose) bound to a ciphertext without being encrypted |
| AES-GCM | AES in Galois/Counter Mode: authenticated encryption giving confidentiality and integrity |
| API | Application programming interface |
| CA | Certificate authority: the project CA issues the certificates of the internal services |
| CBC / CFB | Cipher block chaining / cipher feedback: older block-cipher modes that give confidentiality but no integrity by themselves |
| CI | Continuous integration: automated checks (secret scan, linters, security scanners, tests) run on every change |
| CLI | Command-line interface; here `scripts/audit_verify.py`, the audit tool that creates signing keys, signs checkpoints and verifies the chain |
| CSP | Content Security Policy: response header that restricts which scripts, styles and origins a page may load |
| CSPRNG | Cryptographically secure pseudorandom number generator |
| CSRF | Cross-site request forgery: a foreign page making requests with the user's session |
| DEK | Data encryption key: random AES-256 key generated in the browser for one file |
| DER | Distinguished Encoding Rules: the ASN.1 byte encoding some libraries use for ECDSA signatures, in contrast to the raw `r || s` form used here |
| ECDH | Elliptic-curve Diffie–Hellman key agreement |
| ECDSA | Elliptic-curve digital signature algorithm (P-256), used for manifests, approvals, challenges and checkpoints |
| FIPS | Federal Information Processing Standards (US); FIPS 203 specifies ML-KEM |
| GF(256) | Galois field with 256 elements: the byte arithmetic used by Shamir sharing |
| HKDF | HMAC-based key derivation function |
| HMAC | Keyed-hash message authentication code: symmetric authentication without non-repudiation |
| HSTS | HTTP Strict Transport Security: header that tells browsers to use HTTPS only |
| HTTP | Hypertext transfer protocol |
| IDOR | Insecure direct object reference: accessing another user's resource by changing its identifier |
| IdP | Identity provider (Authentik), which authenticates institutional users |
| IP | Internet protocol (address) |
| JCS | JSON canonicalisation scheme (RFC 8785): identical bytes for signing in JavaScript and Python |
| JWT | JSON Web Token |
| KDF | Key derivation function (PBKDF2 here) |
| KE | Per-file key-encryption key held in OpenBao; destroying it makes the file unrecoverable (crypto-shredding) |
| KEM / ML-KEM | Key encapsulation mechanism / the post-quantum KEM standardised in FIPS 203 |
| KMS | Key-management service (OpenBao Transit in this project) |
| MFA | Multi-factor authentication |
| MGF1 | Mask generation function 1, used inside OAEP padding |
| MIME | Media type of a file (for example `application/pdf`) |
| OIDC / PKCE | OpenID Connect login delegated to the identity provider / proof key that binds the login to the browser that started it |
| ORM | Object-relational mapper: builds SQL with bound parameters |
| PBKDF2 | Password-based key derivation function protecting the browser key vault |
| RLS | Row-level security: per-row access policies in PostgreSQL and Supabase |
| RS256 | JWS algorithm: RSA signature with SHA-256, the only ID-token algorithm accepted |
| RSA-OAEP | RSA encryption with optimal asymmetric padding, used to wrap a DEK or share for one user |
| S3 / MinIO | Object-storage interface / the self-hosted S3-compatible server that holds the ciphertext |
| SHA-256 | Cryptographic hash function used for integrity digests and the audit chain |
| Shamir (k-of-n) | Secret sharing in which any `k` of `n` shares rebuild the DEK and fewer reveal nothing |
| SQL | Structured query language |
| STRIDE | Threat categories: spoofing, tampering, repudiation, information disclosure, denial of service, elevation of privilege |
| TLS | Transport Layer Security, the protocol behind HTTPS |
| URI | Uniform resource identifier (as in the OIDC redirect URI) |
| UUID | Universally unique identifier: random 128-bit ID used for files and object keys |
| WORM / Object Lock | Write once, read many: storage that refuses changes or deletion during a retention period |
| XSS | Cross-site scripting: injecting script into a page through untrusted text |
| FR / SR / AT / T / M | Functional requirement, security requirement, attack scenario, test and mechanism identifiers used across Deliverables 2–4 |

## 1. Mechanism selection and traceability

This deliverable maps the security technologies, controls and protocols of the system to the requirements and threats of Deliverable 2 and justifies each choice. Section 1 gives the mechanisms and two traceability tables (requirement to mechanism, and attack to mechanism). Sections 2 to 9 specify the mechanisms. Section 10 justifies every technology that was not taught in the course and lists the alternatives that were rejected, and section 11 places each primitive against the course material.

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
| M-08 | SR-10/SR-23/SR-24 | Serialised audit chain, transaction binding and a role-limited audit view without filenames or civil identity (section 8). Local consistency has no independent freshness guarantee. |
| M-09 | SR-08/SR-10 | Signed checkpoints, insert-only external publication and independent verification (section 8). Trust depends on the signer and the latest independently retained state. |
| M-10 | SR-10/SR-17/SR-23 | Durable outbox, suspension/recovery and monitoring (section 8). The target control deliberately trades availability for integrity. |
| M-11 | SR-06/SR-07/SR-11/SR-12/SR-14 | Safe rendering, input/receipt bounds, retries and redacted errors/testing (section 9 and Deliverable 1 section 5.2). Gates and tests demonstrate their exercised cases. |

### 1.1 Cryptographic parameters

| Purpose | Algorithm and parameters | Implementation | Reason for the choice |
| --- | --- | --- | --- |
| File content and metadata | AES-256-GCM, 96-bit random nonce, 128-bit tag, AAD = file ID, revision, format version, purpose | Web Crypto API | Authenticated encryption; native in browsers |
| DEK wrapping for a user | RSA-OAEP, 3072-bit modulus, SHA-256, MGF1-SHA-256 | Web Crypto API | Hybrid encryption taught in the course; ~128-bit security |
| Signatures (manifest, approvals, challenges, checkpoints) | ECDSA P-256 with SHA-256, raw 64-byte `r‖s` | Web Crypto API; Python `cryptography` | Short signatures; available on both sides |
| Private-key vault | PBKDF2-HMAC-SHA-256, 600 000 iterations, 128-bit salt; AES-256-GCM | Web Crypto API, IndexedDB | Native; avoids a WebAssembly dependency |
| Threshold sharing | Shamir over GF(256), 2 ≤ k ≤ n ≤ 10 | `shamir-secret-sharing` 0.0.4 | Any `k` of `n`; third-party audited library (audit reports not inspected by the team) instead of own code |
| Per-file KE (outer layer) | OpenBao Transit `aes256-gcm96`, one key per file | OpenBao | Selective destruction of one file's envelopes |
| Hashing and audit chain | SHA-256; RFC 8785 canonical JSON | Web Crypto; Python `hashlib`, `rfc8785` | Same bytes in JavaScript and Python |
| Transport | TLS 1.2 or 1.3 with hostname verification | Nginx accepts only TLS 1.2 and 1.3 (ssl_protocols), and OpenBao sets tls_min_version = "tls12". MinIO's minimum is the server default and is not pinned by the project. | Authenticated channel to each service; certificate handling in section 9 |
| Randomness | Web Crypto `crypto.getRandomValues` (CSPRNG) for DEKs, nonces, salts and ephemeral keys; Python `secrets` for server challenges and session identifiers | Browser, Python standard library | No own random generator |

### 1.2 Requirement-to-mechanism traceability 

The following table is the reverse lookup of the mechanism table. It starts from a security requirement of Deliverable 2 (SR-16 is withdrawn there). *Status* combines the implementation state described in this deliverable with the result recorded in Deliverable 4 (PASS for the executed cases, PARTIAL, or NOT EXECUTED). *Tests* are the scenario identifiers of Deliverable 4, section 4.

| SR | Mechanism | Section | Technology | Status | Tests |
| --- | --- | --- | --- | --- | --- |
| SR-01 | M-01, M-03 | 2, 4 | AES-256-GCM, RSA-OAEP, local vault (Web Crypto) | Implemented; PARTIAL | T01 |
| SR-02 | M-01, M-02 | 2, 3 | GCM with AAD, JCS, ECDSA P-256, SHA-256 | Implemented; PARTIAL | T01, T02, T21, T24 |
| SR-03 | M-06, M-07 | 7.4, 9 | Server session, per-route ownership check, FastAPI | Implemented; PARTIAL | T04, T05, T27 |
| SR-04 | M-02, M-03, M-06 | 3, 4, 7 | PBKDF2 vault, key registration with signed association | Implemented; PARTIAL | T03, T05, T12, T21 |
| SR-05 | M-04 | 5 | Signed approvals, expiry, atomic single use (PostgreSQL) | Implemented; PASS (executed cases) | T07 |
| SR-06 | M-06, M-11 | 7.2, 9 | CSRF token and Origin check, `textContent`, CSP | Implemented; PARTIAL | T11, T18 |
| SR-07 | M-11 | 9 | Bound SQL parameters, strict Pydantic schemas | Implemented; PASS (API cases) | T18, T22 |
| SR-08 | M-07, M-09 | 6, 8, 9 | Separate OpenBao AppRoles, database roles, insert-only checkpoint writer | Implemented; PARTIAL | T17 |
| SR-09 | M-05 | 6 | Per-file KE in OpenBao Transit, key deletion | Implemented; PASS (executed cases; a pre-deletion KMS snapshot is an accepted limit) | T09, T10 |
| SR-10 | M-08, M-09, M-10 | 8 | SHA-256 chain, signed checkpoints, Supabase and Object Lock anchors | Partly implemented; PARTIAL | T13, T15, T16 |
| SR-11 | M-11 | 9 | Size and part limits in the parser and Nginx | Implemented; PASS (executed cases) | T19, T20, T24 |
| SR-12 | M-05, M-11 | 6, 9 | Idempotency keys, reservations, worker fencing | Implemented; PARTIAL | T13, T14, T16, T19 |
| SR-13 | M-07 | 9 | TLS, loopback or internal-only Docker networks | Implemented; PASS (executed cases) | T23 |
| SR-14 | M-07, M-11 | 7.3, 9 | Redacted errors, role-limited audit view, secret scanning | Implemented; PARTIAL | T17, T22 |
| SR-15 | M-04 | 5 | Share-only DEK representation, signed policy | Implemented; PARTIAL | T06, T07, T09 |
| SR-17 | M-10 | 8.6 | Durable outbox, suspension, monitoring | PARTIAL: failed-write and commit-time contingency, recovery and T16 alerts tested; coverage of every producer and a separate-host journal open | T25 |
| SR-18 | M-05 | 6 | Deletion state machine, `CLEANUP_PENDING` | Implemented; PASS (executed matrix) | T26 |
| SR-19 | M-06 | 7.2 | Limited-session scope check | Implemented; PASS | T27 |
| SR-20 | M-04 | 5 | Shamir (`shamir-secret-sharing` 0.0.4), r ≥ k check | Implemented; PASS (executed cases) | T06, T07 |
| SR-21 | M-06 | 7.3 | Persistent ECDSA credential | Implemented; PARTIAL | T12 |
| SR-22 | M-06 | 7.1, 7.2 | OIDC Authorization Code with PKCE (Authentik) | Implemented; PASS (executed cases) | T11 |
| SR-23 | M-08, M-10 | 8 | Audit chain written in the operation's transaction | Partly implemented; PARTIAL | T13, T15, T25 |
| SR-24 | M-08 | 8.1, 7.3 | Opaque file references, role-limited audit view | Implemented; PARTIAL | T15, T17 |
| SR-25 | M-06 | 7.3 | Single-use signed challenge, attempt counter | Implemented; PASS (executed cases) | T12, T20 |
| SR-26 | M-06 | 7.2 | Server-side sessions, identifier regeneration, idle and absolute expiry, logout invalidation | Implemented; PARTIAL | T11 |

### 1.3 Attack-to-mechanism traceability

The following table starts from the first attack scenario introduced in the table of Deliverable 2, section 5, and gives the mechanism that answers it and the risk that remains. Deliverable 4, section 4.3 lists the negative tests.

| AT | Requirements | Mechanisms | Residual risk |
| --- | --- | --- | --- |
| AT-01 IDOR | SR-03, SR-19 | M-06, M-07 | Missing and forbidden resources return the same response; a guessed identifier gives no access. |
| AT-02 XSS | SR-06, SR-14 | M-06, M-11 | A script that runs in the page can act through the session (section 7.2). |
| AT-03 Injection | SR-07 | M-11 | Tests cover the API cases, not every future query. |
| AT-04 Substitution of ciphertext, manifest or wrapper | SR-02, SR-04 | M-01, M-02 | Holds only against a trusted key version (see AT-20). |
| AT-05 Forged or replayed callback, challenge or approval | SR-05, SR-06, SR-22, SR-25 | M-02, M-04, M-06 | Application rate limiting is process-local (section 9). |
| AT-06 Opening below the threshold | SR-15, SR-20 | M-04 | A qualified coalition can reconstruct and keep the result. |
| AT-07 Restoring the KE from backups | SR-09 | M-05 | Accepted limit, demonstrated by T10: a pre-deletion KMS snapshot restores the deleted KE; a post-deletion snapshot does not (section 6). |
| AT-08 Audit rewriting or truncation | SR-08, SR-10, SR-23 | M-07, M-08, M-09, M-10 | Events after the last anchored checkpoint and events never emitted can be lost. |
| AT-09 Races between retries, recovery and deletion | SR-12, SR-18 | M-05, M-08, M-11 | Verified: five concurrent retry/provisioning/deletion races on real services all ended `DELETED` with no KE, object or released ciphertext left. |
| AT-10 Resource exhaustion | SR-11, SR-25 | M-06, M-11 | Challenge issuance is limited per client IP in the application (30 per 5 minutes, `backend/app/limits.py`); the limit is process-local (section 9). |
| AT-11 Stolen runtime secrets or abused privileges | SR-01, SR-08, SR-13, SR-14 | M-01, M-03, M-07, M-09 | SecretID rotation was executed on a disposable OpenBao: the retired SecretID is refused and a stolen runtime token cannot delete, read or export a KE, change ACLs or take snapshots. Host isolation is not covered. |
| AT-12 Replay of an old revision or key binding | SR-02, SR-10 | M-02, M-04, M-09 | The client needs a trusted latest-revision reference. |
| AT-13 Malicious JavaScript | SR-01, SR-04, SR-06, SR-13 | M-01, M-03, M-07, M-11 | Accepted: all confidentiality assumes honest JavaScript. |
| AT-14 Linking a pseudonym to a person | SR-14, SR-21, SR-24 | M-06, M-07, M-11 | Accepted limit: IP address, timing and the sharing graph still allow correlation. |
| AT-15 Operating while auditing is unavailable | SR-10, SR-17, SR-23 | M-08, M-10 | Durable failed-write contingency and suspension are implemented; explicit idempotent recovery is tested. A COMMIT-time failure after the audit write is journaled and blocks operations; the journal reopened from separate custody after host loss still blocks until recovery. Custody was simulated on one machine. |
| AT-16 Delaying, racing or repudiating a deletion | SR-05, SR-09, SR-18 | M-04, M-05, M-08 | Accepted limits of section 6. |
| AT-17 Phishing of institutional credentials | SR-04, SR-22 | M-03, M-06 | The IdP's MFA policy is outside the application (section 7.1); the vault password still protects the keys. |
| AT-18 Loss of the private key | SR-04 | M-03 | No recovery: loss is permanent (section 4). |
| AT-19 Abuse of auditor access | SR-14, SR-24 | M-07, M-11 | Accepted limit: auditors see opaque identifiers only; correlation through timing and administrator abuse remain governance issues. |
| AT-20 Public-key substitution | SR-02, SR-04, SR-20 | M-02, M-03, M-04 | The UI requires both locally computed SPKI fingerprints to match independently obtained contact values before sharing, opening or approving. Own keys are checked against the unlocked vault. Correct independent verification and honest client delivery remain assumptions. |
| AT-21 KE destruction without verifiable authorisation | SR-08, SR-09, SR-18 | M-05, M-08 | Since 2026-12-06 the worker re-verifies the persisted owner signature, file/revision and manifest binding before destruction and cleanup (section 6). |
| AT-22 Capturing a download and decrypting after deletion | SR-09 | M-05 | Accepted limit: material released before deletion is outside the guarantee. |
| AT-23 Unlocked vault as an oracle; offline attack on the password | SR-04, SR-06 | M-03, M-11 | PBKDF2 cost on real devices is not measured. |
| AT-24 Session fixation or theft before login | SR-06, SR-22, SR-26 | M-06 | A new random session is issued on login and on key association; a stolen valid session keeps its authority until expiry or logout. |
| AT-25 Reusing an anonymous invitation | SR-21 | M-06 | Single-use, hashed, 24-hour invitations; one person can still hold several credentials. |
| AT-26 KMS unavailable or recovery material lost | SR-09 | M-05, M-07 | T10 rebuilt the KMS from a snapshot with 2 of the 3 original shares; losing two shares is permanent; the three shares are held by three different people since 2026-12-06. |
| AT-27 Identity-provider compromise | SR-22 | M-06 | External dependency: a compromised trusted IdP can issue valid tokens. |

## 2. Content encryption and authenticated context

Each file receives a fresh random 256-bit DEK. Content and filename/MIME metadata use AES-GCM with separate 96-bit nonces and 128-bit tags. Nonces and tags are stored with ciphertext and are not secret. A nonce must never repeat under the same key. Each nonce comes from `crypto.getRandomValues`, and content and metadata are encrypted under different purposes in the AAD, so a collision between two 96-bit random values would not, by itself, allow one ciphertext to be accepted in the other's place. With a fresh DEK per file, only a handful of encryptions happen under any one key, far below the range in which random 96-bit nonces become a concern.

AES-GCM provides confidentiality and authentication of ciphertext and AAD. It does not identify the uploading person. Compared with CBC/CFB alone, it avoids needing a separate correctly composed authentication construction. ChaCha20-Poly1305 is rejected because, as far as we know, the Web Crypto API offers no native implementation of it, so it would need a third-party JavaScript or WebAssembly library in the most sensitive part of the client, while AES-GCM is native in every browser we target. The alternatives are collected in section 10.2.

AAD binds `file_id`, `revision`, `format_version` and a distinct `purpose` (`content`/`metadata`). This prevents exchanging authenticated data across purposes or files when checks are correct. It does not independently detect a replayed older valid revision; the client also needs a trusted latest revision reference.

Ciphertext carries its 16-byte tag appended. The initial 10 MiB plaintext ceiling limits browser memory use. The 12 MiB total request ceiling is conservative envelope/multipart headroom, not cryptographic expansion: the content operation itself adds 16 tag bytes, with its nonce sent separately. The exact five-part limits are normative in the owner-only contract.

**Worked example.** When Fábio uploads `classified-report.txt`, the browser sends five parts: the ciphertext, the encrypted filename/MIME envelope, the signed manifest, its signature and the RSA-wrapped DEK. The figure below is what an administrator sees afterwards. The database row has an opaque object key (`files/<file-id>/1/content.bin`) instead of the filename; the metadata column holds a nonce and ciphertext; the key column holds the RSA-wrapped DEK wrapped again by the per-file KE (`vault:v1:…`). The 5 968-byte object in MinIO has an entropy of 7.97 bits/byte, close to random data, and none of the words of the report or its name appear in it.

![What PostgreSQL and MinIO actually store for classified-report.txt: an opaque object name, encrypted metadata, a doubly wrapped key and a random-looking object in which the original words are not found.](../04-validation-plan/evidence/2026-12-01-demo-ui/30-storage-only-ciphertext.png)

## 3. Representation, hashes and signatures

JavaScript and Python must operate on the same bytes. The design uses RFC 8785 JCS for JSON signed/hashed structures, canonical unpadded base64url for binary JSON values and lowercase hexadecimal SHA-256 digests. Duplicate JSON keys, invalid Unicode, unknown fields and unsupported versions are rejected. Plain object sorting is not a full JCS implementation. [RFC 8785](https://www.rfc-editor.org/rfc/rfc8785.html)

The manifest includes owner, file/revision, sharing mode, algorithms/nonces, digest fields and registered key IDs. SHA-256 identifies the received content bytes, canonical encrypted-metadata envelope and decoded RSA wrapper. A digest by itself does not authenticate origin: ECDSA P-256/SHA-256 signs the canonical manifest. The wire signature is 64-byte raw `r || s`; Python DER conversion must be explicit and tested.

Verification resolves a trusted signing-key version for the authenticated owner; accepting a public key submitted with an upload would allow an attacker to sign their own false identity. On download the browser checks the expected context and signature before accepting wrappers/content. The existing synthetic vector [S4] is reference input, not evidence that incomplete browser/verifier modules are interoperable.

## 4. DEK protection and private-key storage

The accepted wrapping scheme is RSA-OAEP with a 3072-bit modulus, SHA-256 and MGF1-SHA-256. A 32-byte DEK fits within its input limit; the 384-byte RSA ciphertext is represented as 512 unpadded base64url characters. The owner-only contract specifies an empty OAEP label as a reviewable convention. Authentic recipient-key registration is essential, because encryption to a substituted public key gives the attacker access instead (AT-20).

**Key registration (AT-20).** Public keys enter the system through a registration protocol, specified in `backend/docs/KEY-REGISTRATION.md`. An authenticated session with CSRF protection requests a challenge for a new RSA and a new ECDSA public key. The server returns a canonical association (RFC 8785) with the domain `ssi-key-registration-v1`, the challenge ID, the owner ID, the hashed session ID, a random nonce, an expiry and both server-assigned key IDs with their public keys. The client signs it with the new ECDSA private key. The challenge expires after 300 seconds, is bound to the owner and the session, and can be used once. The RSA parameters are checked on the server (3072 bits, exponent 65537) and each owner is limited to 16 active key versions.

The protocol proves possession of the ECDSA signing key and binds the RSA public key to it. It does **not** prove possession of the RSA private key. The 2026-12-06 hardening adds independent first-contact confirmation in `frontend/key-trust.js`: the browser computes SHA-256 SPKI fingerprints for both RSA and signing keys, compares them with complete values obtained independently from the contact, and stores the confirmed pair by account ID. Sharing, opening another owner's file and forwarding approvals require this confirmation; missing, different or unavailable local trust state fails closed. Own directory keys must match the unlocked local vault. The UI displays fingerprints derived from that vault so participants can exchange them outside the server directory. Existing TOFU pins alone are not promoted to independently verified contacts. Participants also verify the opening-request signature and its manifest binding before forwarding shares. The residual assumptions are correct independent fingerprint exchange, integrity of local trust state and honest browser code (AT-13); no protocol can establish an external identity from a compromised directory alone.

RSA and ECDSA serve different purposes and use separate key pairs. Private-key bundles are encrypted locally with AES-256-GCM using a password-derived key. The consolidated design selects PBKDF2-HMAC-SHA-256, a random 128-bit salt, a fresh nonce and an initial 600,000 iterations, subject to target-device calibration. This is a prototype baseline, not a measured cost or a guarantee against weak-password attacks. Salt, KDF parameters, nonce, tag and ciphertext are stored in IndexedDB; plaintext private keys are never persisted there.

Argon2id via WebAssembly is a memory-hard alternative. Native PBKDF2 was selected to limit dependencies and simplify browser integration, not because it is stronger against offline cracking. Automatic private-key recovery is not part of the accepted initial prototype, so the loss of the vault or its password is permanent for the owner-only files it protects (AT-18). 

While the team discussed and considered three recovery options, none was adopted. First, a server-held copy or an escrowed key would give the server the means to decrypt, which contradicts SR-01 and SR-04. Second, an encrypted exported backup moves the secret into a second file protected only by a password, with the same exposure to offline guessing and a new place to lose it. And at last, threshold-split recovery among trusted contacts would need custodians, an enrolment and a recovery protocol that the project did not design or test. Instead, we acknowledge the user-facing consequence, where key loss means data loss, and device migration is not supported. Furthermore, key rotation is limited to registering a new key version and no replacement or revocation endpoint exists. JavaScript memory management prevents a claim of reliable secure erasure of every copied secret. Web Crypto defines the browser primitive interfaces. On a last note, target browser support still requires tests. [Web Cryptography](https://www.w3.org/TR/webcrypto/)

## 5. Sharing with a minimum coalition

For direct sharing, the DEK is protected for the authorised recipient's registered RSA key. For threshold sharing, the DEK is divided into n shares using Shamir, with reconstruction threshold k. The accepted application range is 2 <= k <= n <= 10 (`MAX_PARTICIPANTS` in `backend/app/limits.py`, owner included). We use 3-of-5 as an example, but it's not the only configuration.

Conceptually, Shamir encodes the secret as the constant term of a degree k−1 polynomial over an appropriate finite field, with fresh random remaining coefficients. Each participant receives a distinct nonzero evaluation point. Any k valid shares reconstruct the secret, therefore fewer reveal no information about it under the construction's mathematical assumptions. The library, field and byte encoding are stated in the following paragraphs.

Each share is RSA-protected for its participant and additionally protected with the file's KE before persistence. Collective approvals bind participant identity, file/revision, policy version, request purpose, nonce, expiry and authorised destination. Reconstruction takes place locally after sufficient distinct valid contributions. Because plain Shamir does not authenticate shares or by itself detect malicious ones, the backend rejects duplicate, mixed and replayed contributions. 

**Library choice *(as agreed by the team)*.** The project rule is to use audited third-party libraries and not to write cryptographic primitives. For the threshold path we therefore use `shamir-secret-sharing` **0.0.4**, copied into the repository with its version, licence and SHA-256 recorded (the frontend has no bundler) and used through a small validated adapter (`frontend/crypto/src/shamir-library.js`). Version 0.0.4 is the latest release, under the Apache-2.0 licence. Its documentation reports security audits by Cure53 and Zellic; the team did not inspect those audits, and an audit of the library would not cover our integration. Our own implementation (`sharing.js`) is a small GF(256) teaching prototype with no review, so it stays in the repository for teaching and tests but is not the production path. Like the library, it does not authenticate shares: a wrong or malicious share silently gives a wrong DEK, and only the signed share commitment (which detects substitution, but is not verifiable secret sharing) and the AES-GCM tag of the content catch it.

Each share produced by the library is 33 bytes (32 bytes of share data plus a one-byte evaluation point chosen by the library) and does not contain the threshold. The share bytes are therefore treated as opaque, `share_index` is a label assigned by us (position + 1) in the signed recipient list, and the threshold `k` must come from the signed policy and be passed when combining. The envelope code already treats shares as opaque and only the builder is specific (`buildShareEnvelopesLib`).

**Course notation:** Lecture 4, section 3, PDF pages 3–4, uses `k` for the polynomial degree and therefore requires `k+1` points. This project uses `k` for the reconstruction threshold and a degree `k−1` polynomial. The construction is consistent; the symbol has a different meaning. A 3-of-5 project example therefore uses degree 2, not degree 3.

The owner is one participant and cannot keep an alternative complete DEK wrapper for a collective file. Opening with k participants does not require the owner in every coalition unless policy says so. The accepted deletion policy separately requires the owner plus k−1 others. Revocation of a participant for future access requires a reviewed new version/distribution and, where needed, a fresh DEK and reciphering. Previously copied plaintext/shares cannot be recalled.

In a collective opening, each share is re-encapsulated for the requesting browser, and each contribution is bound to the collaboration session and the request. The server validates one contribution per participant from distinct origins before closing the quorum; otherwise the request expires without access. For direct sharing, revocation requires a new DEK and revision. Threshold opening is implemented and was exercised in the browser (Deliverable 4, SR-20). Revocation of future revisions is not claimed as validated: the server accepts only revision 1, so a new revision cannot be published and T08 cannot run; revocation is done by deleting the file and sharing a new one without the revoked user (Deliverable 4).

The collective opening protocol is shown below for a 2-of-3 file.

```mermaid
sequenceDiagram
    %% caption: Collective opening protocol for a 2-of-3 file.
    participant R as Requester browser
    participant A as FastAPI
    participant P as Participant browser
    R->>R: Generate ephemeral RSA key pair in memory
    R->>A: POST /shared-files/:id/open-requests (signed: file, revision, policy, ephemeral key, expiry)
    A->>A: Verify signature, policy, participant, store request
    P->>A: GET /open-requests (pending requests)
    P->>A: GET share envelope (KE layer removed by OpenBao)
    P->>P: Unwrap own share, re-encrypt for ephemeral key, sign approval
    P->>A: POST /open-requests/:id/approvals
    A->>A: Verify signature, distinct participant, not expired, not replayed
    R->>A: GET /open-requests/:id/bundle (only when k approvals)
    A-->>R: k re-encrypted shares
    R->>R: Decrypt shares, combine, verify GCM tag, decrypt file
```

## 6. KMS layer and cryptographic deletion

OpenBao Transit applies a second encryption layer with a per-file KE to RSA ciphertext wrappers or protected shares. The normal backend can request approved wrap/unwrap operations but has no key-export or key-deletion capability. The backend receives only RSA ciphertext after removing this layer; it does not receive the DEK through this design. Transit performs cryptographic operations while application storage retains the protected payload. [OpenBao Transit](https://openbao.org/docs/secrets/transit/)

Provisioning, runtime, deletion and recovery are distinct operational contexts. A permitted creation path must not become wildcard KMS administration. Real policies, explicit UUID-derived names, token renewal and denied-operation tests are recorded in infrastructure documentation. A third AppRole, `cloud-kms-deleter`, can only read and delete per-file keys (no create, configure, rotate, export or encrypt/decrypt); a separate worker database role and a MinIO identity limited to Get/Delete complete the deletion path, while the web role may only insert a deletion request.

**Envelope binding (implemented 2026-11-29):** each direct or share envelope is Transit-encrypted under the file KE with AES-GCM associated data `file | participant | share index`. OpenBao therefore refuses to unwrap an envelope presented for another participant or file, and destroying the KE invalidates all envelopes at once. The deletion worker waits until no key provisioning can still land (30 s) and re-confirms the KE's absence before cleanup. The API verifies the ECDSA signature of the signed deletion request under the owner's registered key (`backend/docs/FILE-DELETION-API.md`). Since the 2026-12-06 hardening, the owner-only canonical request and signature are persisted and the worker independently verifies them before destruction and cleanup, checking ownership, file/revision, manifest hash and validity at acceptance. Missing or altered proofs fail closed, including legacy requests without stored proof. Collective files retain their signed-request/quorum verification. This still assumes trusted registered public-key history; simultaneous compromise of the directory and database remains outside this control. Audit checkpoints can be anchored in an Object Lock (COMPLIANCE) bucket under its retention policy.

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

**Read path.** Metadata and content are served by separate routes. The metadata endpoint verifies the signed file/owner/revision context and metadata/wrapper digests after removing the KE layer. It does not need to fetch the ciphertext. The conditions are ciphertext-digest verification on every content release and browser validation of the signed context and GCM before releasing plaintext. Each route independently checks the live session, the ownership or recipient scope and the active revision, and each reports its release authorisation with opaque IDs. A metadata audit event is no evidence of a content delivery or client decryption. The original name and MIME type stay encrypted to the browser. The service and ingress still observe access identifiers, timing and potentially sizes. A successful metadata read establishes only the integrity of the returned artifacts. It gives no assurance that the separately stored ciphertext is available or intact. Metadata browsing can survive a ciphertext-only storage fault. Missing or corrupt content must be reported when opening the file. A KMS or audit failure that prevents a required check blocks the corresponding release.

The alternative is to fetch and verify the ciphertext during metadata reads. It detects storage faults earlier but adds work proportional to the file size and a content dependency to metadata browsing, and content verification is still necessary when the object is actually released. The archived benchmark used in-memory service doubles. The regression tests cover the split and reject tampered stored artifacts. Regression tests [S5], Decision record [S6]

Deletion destroys all relevant versions of the per-file KE, then maintains a tombstone and consistent audit/result state and cleans retained objects/shares as appropriate. Setting a flag, revoking a session, rotating a key or deleting only the S3 object is not proof of cryptographic erasure. Ordinary database and object backups carry no recoverable KE snapshot within the claimed deletion boundary.

The deletion state machine is fail-safe:

- a quorum that is not valid before its deadline closes without destroying or blocking;
- approvals become invalid if the revision or policy changed;
- access blocking, the intent record, the tombstone and the KE generation are fixed in one transaction, and a late upload cannot recreate the key;
- unconfirmed KE destruction keeps the file blocked for reconciliation;
- incomplete S3 cleanup is marked `CLEANUP_PENDING` and retried before `DELETED` is confirmed. Owner-only and collective deletion share this state machine; both were exercised against real OpenBao and MinIO, including fault injection (Deliverable 4, SR-18).

The guarantee fails for material already copied outside that boundary: plaintext, DEKs, RSA wrappers returned after removal of the KE layer, private keys combined with those wrappers, and recoverable historical KMS state. Full host administrators can retain material, and this academic deployment cannot promise unconditional erasure against them.

**Worked example.** After the deletion of `classified-report.txt` completes, three independent checks give the result below: the deletion row is `DELETED` and the file `TOMBSTONED`; OpenBao answers 404 for `transit/keys/file-<id>`, so the KE no longer exists; and MinIO no longer holds the object. A backup taken before the deletion would contain only the envelope `vault:v1:…`, which nobody can unwrap any more.

![After deletion: the deletion state, the per-file KE (HTTP 404 in OpenBao, destroyed) and the stored object (not found).](../04-validation-plan/evidence/2026-12-01-demo-ui/33-crypto-shredding-proof.png)

**Backups (AT-07).** The project has no automated backup mechanism. The persistent state lives in four Docker volumes: PostgreSQL (`postgres_data`), MinIO (`minio_data`), Authentik (`authentik_database`, `authentik_data`) and OpenBao (`openbao_data`). Any copy of the first two holds only ciphertext and `vault:v1:…` envelopes, which are useless once the KE is destroyed. The OpenBao volume holds the KEs and is therefore *excluded* from any application backup; the application adapter has no snapshot, backup or export call (`backend/KMS.md`). A snapshot of `openbao_data` taken before a deletion and restored together with the unseal shares would bring the KE back, so such snapshots are outside the claimed deletion boundary. The T10 exercise on a disposable Raft OpenBao confirmed this: the pre-deletion snapshot decrypted the old envelope, while a post-deletion snapshot restored on a rebuilt node did not bring the KE back ([KMS recovery E2E](../04-validation-plan/evidence/2026-12-06-kms-recovery-e2e.txt)).

OpenBao's operator unseal/recovery quorum is **2-of-3** in the current setup (note that it is unrelated to application Shamir file thresholds). This has two consequences: losing two of the three shares makes the KMS, and with it every file, unrecoverable, and two colluding custodians holding a volume copy could revive keys that were not yet deleted. Since 2026-12-06 the three unseal shares are held by three different people (Fábio, Alessandra, Benedita); a ceremony showed that one share leaves the KMS sealed and that two different pairs unseal it, and the local share files were deleted ([custody record](../../operations/OPENBAO-CUSTODY-RECORD.md)). Bootstrap-root retirement was recorded after authorised recovery tests, but these are historical results, and not a fresh live-state check.


## 7. Identity mechanisms: OIDC, sessions and pseudonymous login

This section covers M-06 and supports SR-03, SR-06, SR-19, SR-21, SR-22 and SR-25.

### 7.1 Institutional login: OIDC with PKCE

Authentication is delegated to an identity provider that supports OpenID Connect (the selected Authentik instance). The application starts the Authorization Code flow with PKCE: it generates a random `code_verifier` and derives the `code_challenge` from it. When the provider redirects back to `/auth/callback`, the backend validates the response and exchanges the authorisation code for tokens over a direct channel to the provider. The `state` parameter prevents forged authentication requests, and the `nonce` binds the ID Token to the request that was sent. The backend verifies the ID Token signature and its issuer, audience, algorithm and validity, using maintained libraries (Authlib and joserfc). Only `RS256` is accepted. The client refuses a provider that does not advertise it and decodes tokens with that single algorithm, which rules out algorithm-substitution attacks. Discovery, authorisation, token and key endpoints must share the configured issuer origin, and provider responses cannot redirect and are limited to 128 KiB. Only then does the backend create a local session. A failed check issues no session (FR-01, SR-22). [OpenID Connect Core](https://openid.net/specs/openid-connect-core-1_0.html)

The redirect URI is a single exact value, `PUBLIC_ORIGIN/auth/callback`, registered with the provider (`backend/docs/OIDC.md`), and the deployment notes require callback query strings, cookies and token bodies to be redacted in proxy and monitoring logs. 

**MFA (AT-17).** Multi-factor authentication is a policy of the identity provider, not of this application: the checks above do not require an authentication-strength claim, so the application accepts whatever the IdP configuration lets through. We do not enforce or test an MFA policy in Authentik for the demonstration. The mitigation is structural: a phished institutional session gives access to the application but not to plaintext, because every file key stays behind the vault password in the browser (Deliverable 2, AT-17). The earlier password and bearer-JWT prototype route is not mounted unless `allow_password_prototype` is set, and the default is off (`backend/docs/password-jwt-retirement.md`).

### 7.2 Sessions and CSRF

Local sessions use random, unpredictable identifiers that carry no personal data. The identifier is stored in a cookie with the `Secure`, `HttpOnly` and `SameSite=Lax` attributes. A session expires after 15 minutes of inactivity or 8 hours in total; pre-authentication state expires after 5 minutes. The identifier is regenerated after authentication and after relevant privilege changes. On logout the session is invalidated on the server and the cookie is deleted on the client. The final browser run [S7] confirmed that an old cookie is rejected after logout (Deliverable 4, SR-22).

Every state-changing request is protected against CSRF: the backend checks a CSRF token bound to the session and the `Origin` header. Read requests never change state. `SameSite` is an additional layer and does not replace the token check. `HttpOnly` prevents scripts from reading the cookie but not from acting through the session, so safe rendering and CSP remain separate controls (AT-02, SR-06).

An institutional session for a user without registered keys is limited to key generation and association; file routes reject it (SR-19, T27).

### 7.3 Pseudonymous login

Invited pseudonymous users hold a persistent ECDSA P-256 key pair whose public key was registered through an invitation-limited enrolment (FR-02). Login proves possession of the private key and does not disclose a real name:

1. the client requests a challenge for a credential key ID;
2. the server returns a random challenge, a canonical payload that carries the domain `ssi-anonymous-login-v1`, the challenge ID, a 256-bit random nonce, the expiry, the mode (`login` or `enrol`) and, for a login, the user ID and the registered ECDSA public key, and stores it with its expiry;
3. the client signs the canonical payload (RFC 8785 bytes, raw 64-byte `r || s`);
4. the server locks the challenge row, checks that it is unexpired, unconsumed, below the attempt limit and that the stored payload still has its canonical form, verifies the signature under the registered key, marks the challenge consumed and then issues a session as described above.

The domain string separates this signature from the key-registration signature (`ssi-key-registration-v1`), and the nonce and challenge ID make every challenge unique. The payload does not contain the site origin, and it cannot be bound to a session, because none exists before login. Replay across sites is limited in practice because the private key lives in the vault of one origin and the signing happens only in that origin's page, but this is a browser property and not a protocol binding. This differs from the key-registration challenge, which is bound to the authenticated session (section 4); SR-25 requires a single-use, short-lived challenge and a limit on failed attempts, which the next paragraph shows. The audit trail identifies the actor by the persistent credential, never by civil identity (SR-21, SR-24).

An invitation is a random secret of which only the SHA-256 hash is stored. It is valid for 24 hours and can be redeemed once; redeeming it consumes the invitation and the challenge together and creates a server-generated `anon-…` pseudonym.

**Challenge consumption.** A challenge lives for 2 minutes, and a valid proof consumes it immediately. Each invalid proof increments a counter and the fifth invalid proof consumes it (`MAX_CHALLENGE_ATTEMPTS = 5`). However, there is no application-level limit on how many challenges one address may request. In the shared demo Nginx limits the authentication routes to 30 requests per minute per client address (burst 30). Because the row is locked during verification, two concurrent proofs for one challenge cannot both create a session, and a replayed proof always finds the challenge consumed (T12).

Invitations limit enrolment but do not prevent one person from holding several credentials. A stolen, unlocked key acts as its holder. It is important to note that credential pseudonymity does not make the user anonymous, as IP address, timing and the sharing graph can still allow correlation (AT-14), so access to any mapping between external identity and credential must be restricted and audited (SR-14, SR-21, SR-24).

### 7.4 File authorisation after authentication

Identity is always derived from the validated session, never from a client-supplied field. Every lookup checks ownership or recipient policy and active state. For owner-only files the signed owner_id must match the session. Missing and inaccessible resources return the same generic response to limit enumeration (SR-03, AT-01).

## 8. Audit integrity and independent verification


### 8.1 Hash chain (FR-08, SR-10)

The event writer serialises appends in PostgreSQL and computes SHA-256 over the preceding 32-byte digest followed by the UTF-8 bytes of a deterministically serialised event, starting at an all-zero digest. Local consistency is checked using the same serialiser. 
**The implemented formula, that Deliverable 4 tests,** is H_i = SHA-256(H_(i−1) || R_i), with H_0 = 32 zero bytes and R_i the event serialised as JSON with sorted keys and compact separators. The order of events is bound by the chain itself. 
**The design formula (DEC-06), a future migration that is not implemented,** is H_i = SHA-256(i || H_(i−1) || R_i), with `i` an unsigned 64-bit big-endian sequence and R_i in RFC 8785 canonical form; this adds an explicit sequence number and portable canonicalisation and is the target for an independent verifier written in another language. The audit store may hold labels and IPs. The role-limited view drops raw IPs, actor IDs and event metadata, and hides email-shaped institutional usernames, and file references are opaque IDs, which is how SR-24 is met. The wider set of event producers and the retention period have not been reviewed, so this report will not claim more than this view. Writer [S8], Verifier [S9]

### 8.2 Signed checkpoints and alternatives

Each checkpoint is a commitment to the chain ID, the checkpoint sequence, the last event ID and hash, and the event count, signed with ECDSA P-256/SHA-256 by the audit command-line tool (CLI, `scripts/audit_verify.py`). The chain alone is not enough, since someone with write access can rewrite the log and recompute every hash, and the result still looks internally valid, while per-row hashes by themselves leave neither the order nor the deletion of records bound. The signed checkpoint closes that gap only if it survives outside the database, because a checkpoint kept next to the log disappears with it. For the same reason the commitment is signed with an asymmetric key and not an HMAC, so verifiers who shared an HMAC secret could also issue valid commitments. With a public verification key, anyone can verify the log read-only, while the private key and the last observed state stay in independent custody. A distributed consensus ledger would protect the history too, but it would add operational and governance dependencies that this design's trust model does not require. The dual publisher and monitor have focused synthetic tests; the local MinIO WORM boundary also passed its live demo scenario. The hosted Supabase confirmation identity and a live dual-destination run remain unvalidated (see the checkpoint verification guide, S10).

### 8.3 External store (Supabase)
The external store is a private bucket in an independently administered Supabase Free project, `ssi-audit`. Its permission test showed that the uploader can insert but not change anything, that a separate identity can read, and that a signed fixture kept its exact bytes after every attempt to modify it was denied (hosted permission evidence, source S11). The new dual job also requires a read-only confirmation identity distinct from both the uploader and the independent monitor; that additional hosted identity has not yet been provisioned. Production scheduling and checkpoint freshness remain integration work. The proposed cadence creates a checkpoint at the first of 20 confirmed events or one minute. The event count limits how many events stay unanchored during bursts, and the time bound limits the delay when events are sparse, although both depend on the external store confirming each upload. Retention until the end of the assessment plus 30 days is proposed as an operational baseline. Supabase Storage restricts insertion, updates and deletion through row-level security (RLS), but it gives no native WORM retention, so an external administrator could still change the policies or remove the history ([Supabase Storage access control](https://supabase.com/docs/guides/storage/security/access-control)).

### 8.4 Write-once bucket (MinIO Object Lock)

MinIO Object Lock in COMPLIANCE mode complements Supabase in the dual-target implementation. The anchor writer can only put objects, which are named `chain/sequence-sha256.json`; distinct read-only identities confirm publication and monitor the independent reference. The local demonstration verified that the writer cannot read or list, readers cannot write or delete, duplicate writes are refused, and the MinIO administrator cannot delete the locked version (including with governance bypass) or shorten retention; the original bytes remained intact. The policy refresh also detaches a broader legacy writer policy before applying least privilege. This protects against the storage administrator but not someone who controls the host disks. These local checks and the synthetic dual-store tests do not establish the hosted Supabase confirmation identity, a live dual-destination run, production scheduling or independently administered host custody.


```mermaid
flowchart LR
    %% caption: Dual checkpoint publication, read-only confirmation and independent monitoring; live hosted pairing remains pending.
    E[Audit events, SHA-256 chain] --> P[Publisher signs and publishes checkpoint]
    P -->|insert only| SB[(Supabase private bucket)]
    P -->|put, COMPLIANCE retention| L[(MinIO Object Lock bucket)]
    SB -->|scoped read/list confirmation| P
    L -->|scoped read/list confirmation| P
    SB -->|independent read/list| V[Checkpoint monitor]
    L -->|independent read/list| V
    V -->|retain monotonic observation| R[(Monitor state)]
    V -->|stale over 180 s or divergent evidence| H[Health file, healthcheck and Discord alert on state change]
    ADM[Storage administrator] -. delete, overwrite, shorten retention: refused .-> L
```
### 8.5 Verification


The verifier of M-09 checks the expected chain ID, the linkage of the events and the covered count. It also checks the signature under a trusted key version, that the checkpoint sequence only moves forward, and the hash at a sequence observed earlier. The dual-store reader requires byte-identical objects and matching single-object inventories in both destinations. Checkpoints that are missing, stale, signed by an unexpected key or in conflict with each other are reported as such.

The scheme is tamper-evident relative to observed state. If a log is fully rewritten but stays locally consistent, the difference comes from the commitment retained independently of it, which the verifier can compare against. What the scheme cannot do is recover events written after the last commitment, or events that were never emitted, which may be impossible to reconstruct or even detect. Availability may also be lost if an external administrator withholds the checkpoints. If the signer is compromised, an attacker can issue new, authentic-looking statements, so observations kept from before the compromise remain useful as references, subject to the verifier's key history and custody. Recovery then needs a replacement key and an explicitly trusted continuity reference.

### 8.6 Behaviour when the audit service fails

The current writer records selected critical events in the operation's SQL transaction. When `AUDIT_CONTINGENCY_PATH` is configured, an audit append/commit failure caught inside the writer persists an unconfirmed event in a separate SQLite journal with synchronous durable writes. Pending events or conflicting IDs suspend new calls through the common audit writer. The local demo mounts this journal in a persistent volume shared by backend and lifecycle workers. `python -m scripts.recover_audit --journal PATH`, with an explicit reviewed `AUDIT_DATABASE_URL`, validates pending digests and creates idempotent recovery receipts under the audit advisory lock. Identical event replays reuse the receipt; conflicting content raises an incident. Recovery records use `ERROR` and `operation_result=UNCONFIRMED`: they do not retry or certify the original business operation. A crash after the SQL receipt commits but before the journal acknowledgement is covered by a regression test. The dual publisher and monitor implementations have synthetic coverage; deploying their schedule, and hosted confirmation identity remains operational work; alert delivery to a Discord channel on each health-state change is implemented and tested.

For M-10, simple retries can lose required evidence on a restart, and failing open can let actions go unrecorded. A persisted contingency with explicit suspension was therefore chosen, because recovery then validates the retained records before any further action is processed. A scheduled comparison against an independent verifier, with alerts for late checkpoints, unpaired intents and missing heartbeats, is stronger than treating a local upload as success. T16 uses proposed thresholds of three minutes for stale anchoring and five minutes for an orphan intent, and these are design values subject to operational review. The cost is availability, since the service stops while the verifier or the durable log cannot establish that it is safe to continue.

SR-17 is partially implemented and tested, not fully accepted across every producer and failure boundary. The contingency captures failures raised inside the common writer; a later commit failure in an enclosing caller transaction is not automatically captured by this hook. Host loss or a host administrator controlling both journal and database is outside its independent-custody guarantee. The verifier now supports expected chain identity, minimum independently retained sequence, exact trusted anchored hash and maximum checkpoint age, rejecting old, conflicting or future-dated references when that policy is supplied. Independent deployment/custody of the monitor reference and scheduling of publication remain operational requirements; alert delivery is implemented (T13, T15, T16 and T25).

## 9. Infrastructure and application safeguards

This section covers M-07 and M-11 and supports SR-06, SR-07, SR-08, SR-11, SR-13 and SR-14. It describes the privileges and secrets of the services (9.1), the container and network settings (9.2), transport, ingress and response headers (9.3), input bounds and rate limiting (9.4), supply-chain controls (9.5), randomness, key versions and crypto-agility (9.6) and the browser-side safeguards (9.7).

### 9.1 Privileges and secrets

Database access uses explicit grants and separate migration and runtime identities. The audit tables allow the runtime role the reads and appends it needs, not UPDATE or DELETE. The S3 runtime identity is scoped to the ciphertext bucket. The cleanup identity needs DeleteObject, which also allows it to delete active objects, so this trade-off has to be covered by checks in the API. The KMS runtime has no administrator or root fallback. Credentials are kept in protected, Git-ignored files with values generated independently for each deployment. The OpenBao SecretIDs of the runtime and provisioner roles do not expire (`secret_id_ttl=0`), while the tokens they obtain are short-lived (3 600 s for the runtime, 900 s for the provisioner). A rotation procedure is written down in `infra/SECRETID-ROTATION.md`. It was executed on 2026-12-06 against a disposable OpenBao with the project's real role and policy definitions: the retired SecretID is refused and the new one keeps exactly the runtime policy (Deliverable 4, kms-recovery E2E). It has not been run on the live demo roles.

### 9.2 Containers and networks

The backend container runs as the non-root user `10001:10001` with a read-only root file system, `cap_drop: ALL`, `no-new-privileges`, a 128-process limit, 512 MB of memory and a `noexec` tmpfs for `/tmp`. The OpenBao image is pinned by digest. The only root container is a one-shot volume initialiser with no network and only the CHOWN and FOWNER capabilities. The `kms` Docker network is `internal: true`, so OpenBao has no route to the outside, and every published port is bound to `127.0.0.1`. Together these settings give container-level evidence for SR-08 and SR-13, although they do not replace the role separation of section 6.

### 9.3 Transport, ingress and response headers

Clients verify the intended names and trusted issuers of the protected services, and the local Nginx accepts only TLS 1.2 and 1.3. MinIO uses a certificate from the project CA (`infra/MINIO-TLS.md`), its expiry is checked by `infra/check-certificates.py`, and renewal follows `infra/CERTIFICATE-RENEWAL.md`. In the shared demo, Nginx also verifies the Authentik upstream certificate against a dedicated CA (`proxy_ssl_verify on`). Trust in forwarded headers is restricted to the ingress, the data services stay on internal or loopback addresses, and the exposure of the identity provider is reviewed separately.

In the shared demo, ngrok terminates public TLS and therefore becomes a trust boundary. It sees all HTTP traffic in clear, including session cookies, CSRF tokens and the JavaScript that is delivered, and it could alter that JavaScript (AT-13). It never sees file plaintext or DEKs, because encryption happens in the browser before any request is sent. Its traffic policy also replaces any client-address headers supplied by the caller.

The two reverse proxies set slightly different response headers, as the table shows.

| Header | Shared demo (`infra/shared-demo/nginx.conf.template`) | Local stack (`infra/file-demo.py`) |
| --- | --- | --- |
| Content-Security-Policy | `default-src 'self'; script-src 'self'; style-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'` | `default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'`, omitted on `/identity/` so that Authentik's own pages work |
| Strict-Transport-Security | `max-age=3600` (demo value) | `max-age=300` (demo value) |
| X-Content-Type-Options / Referrer-Policy | `nosniff` / `no-referrer` | `nosniff` / `no-referrer` |
| Request body limit | 16 KiB (authentication routes only) | 13 MiB |

Both HSTS values are deliberately short for a demonstration, and a production deployment would use a much longer period. The CSP forbids inline script and style and every external origin, which backs the safe-rendering rule of section 9.7 with a browser control.

### 9.4 Input bounds, injection and rate limiting

SQL goes through the ORM or bound parameters, request bodies are validated by closed Pydantic schemas (`extra="forbid"`, canonical base64url decoders), and object keys are derived from UUIDs (`files/<file-id>/<revision>/content.bin`), so user text is not concatenated into a query, a shell command or a storage path. Size limits keep requests bounded. Authentication bodies may not exceed 16 KiB, a file is limited to 10 MiB of plaintext (10 MiB plus 16 bytes of ciphertext), encrypted metadata to 16 KiB, the manifest to 32 KiB and a whole upload request to 12 MiB, and a list returns at most 100 items per page. Requests over these limits are rejected on receipt.

Rate limiting exists at two levels. The application limiter (`backend/app/auth/rate_limit.py`) keeps its counters in process memory, in a bounded table of at most 10 000 keys with a sliding window, and it protects the OIDC start route (10 attempts per 5 minutes per address) and the password prototype route, which is switched off. Because this state is local to one process, the limit is not shared between instances and resets on restart. The pseudonymous login routes have no application limiter and rely on the per-challenge attempt cap and, in the shared demo, on Nginx (`limit_req` at 30 requests per minute per address with a burst of 30). Scaling beyond one instance would need a shared store or a limit at the ingress.

### 9.5 Supply chain and secrets in the repository

Gitleaks scans the Git history in CI, and a pre-commit hook scans each change before it is published. CI also runs Ruff, ESLint, Bandit (high severity and high confidence), `pip-audit` and `npm audit --audit-level=high`, and a scanner failure fails the build. The Shamir library is copied into the repository at version 0.0.4 with its licence and the SHA-256 of each file, and a test checks the hashes (`frontend/crypto/vendor/shamir-secret-sharing/VENDOR.md`). These controls reduce accidental defects and leaked secrets, but none of them proves the absence of XSS, injection or cryptographic flaws (`security/CI.md`).

### 9.6 Randomness, key versions and crypto-agility

All keys, nonces, salts and ephemeral keys come from the browser CSPRNG, and server challenges, nonces and session identifiers from Python's `secrets`. Public keys are versioned. A new registration adds a key version with a new ID and older versions are kept so that history can still be verified, but there is no endpoint to replace or revoke a key. Per-file KEs are never rotated during a file's life and are destroyed at the end of it, and service credentials follow the rotation procedure of section 9.1.

RSA-OAEP and ECDSA P-256 would not withstand a large quantum computer, and an adversary can store ciphertext today in order to decrypt it later ("harvest now, decrypt later"). The exposure is smaller than for a plain RSA design, because every stored envelope is also encrypted under the per-file AES-256 KE and that key is destroyed on deletion, but wrappers delivered to a browser or copied before deletion remain RSA-only. The format is versioned (`format_version` is part of the AAD), which leaves room for a hybrid scheme (a post-quantum KEM such as ML-KEM, FIPS 203, combined with the current RSA wrap) and a post-quantum signature in a later version. This is a migration path and not an implemented control, and the Web Crypto API does not provide these algorithms natively.

### 9.7 Browser-side safeguards

File content, filename and MIME type are encrypted with the Web Crypto API before any request is sent. Private keys are stored encrypted in IndexedDB and are unlocked in memory only while needed, then cleared on logout or session expiry. Externally supplied text such as filenames, pseudonyms and audit entries is rendered with `textContent` and never `innerHTML`, and `/` and `\` are removed from downloaded filenames. Every state-changing request carries the session-bound `X-CSRF-Token` header and is sent same-origin.

## 10. Justification of the technologies and rejected alternatives

The course teaches the cryptographic primitives and the infrastructure around them is a set of products that the course does not cover. This section justifies each of those products (10.1) and collects the alternatives that were rejected (10.2). The justifications are the team's design decisions, and each states what the product does not give.


### 10.1 Products and libraries outside the course

**OpenBao (KMS).** Crypto-shredding needs a key that the application can use but not export, and that can be destroyed selectively. OpenBao Transit provides per-file `aes256-gcm96` keys that are non-exportable, a policy language that lets us give the runtime only encrypt and decrypt on `file-<uuid>` names and a deleter role only read and delete, and real key deletion. HashiCorp Vault offers the same model, but its licence changed to the Business Source License in 2023; OpenBao is the open-source fork under the Linux Foundation. A cloud KMS was rejected because it needs an external provider account and, as far as we know, usually imposes a waiting period before a key is destroyed, which conflicts with immediate erasure. It does not give protection against a host administrator, a custody solution for the unseal shares or any backup guarantee (section 6).

**Authentik (identity provider).** The assignment needs unified authentication for institutional users. Authentik is a self-hosted OpenID Connect provider that supports the Authorization Code flow with PKCE, so the same application code would work against the university's own provider; in the prototype it stands in for that provider. Keycloak is a comparable alternative, and a hosted provider would add an external dependency and take the demonstration out of our control. Authentik does not give an MFA policy by itself (section 7.1) and its exposure needs separate review.

**MinIO (object storage).** The ciphertext needs an S3-compatible store that we can run ourselves, with Object Lock for checkpoints. MinIO supports versioning and Object Lock in COMPLIANCE mode (section 8.4) and runs with TLS and a least-privilege identity. A public S3 service was rejected because it needs an external account, and a plain file system gives no write-once retention. Object Lock protects against the storage administrator, not against whoever controls the host disks.

**PostgreSQL (metadata and state).** The design relies on transactions and row locks: `SELECT … FOR UPDATE` serialises challenge consumption and key registration, approvals are single-use through atomic state changes, and separate roles make the audit tables append-only for the runtime. SQLite has no row-level locking and is used only for functional tests. A database administrator can still change rows, which is why the audit chain is anchored outside the database (section 8).

**Supabase (independent checkpoint store).** The audit chain needs a witness that the application's administrator does not control. A separate Supabase project with row-level security gives insert-only upload and separate read access, administered independently of our hosts (section 8.3). It has no native WORM retention, and an external administrator can change its policies, so it complements the MinIO Object Lock bucket instead of replacing it.

**FastAPI (application server).** FastAPI binds each route to a typed, closed request schema, which supports SR-07 and SR-11, and its dependency injection puts the session and CSRF checks in front of every protected route (SR-03, SR-06). Django or Flask could do the same; the choice rests on strict validation with little code and on the Python `cryptography` library for the verifier. The framework gives no security by itself.

**Nginx (reverse proxy).** Nginx serves the static client, terminates TLS locally, sets the headers of section 9.3 and applies request-size and request-rate limits. Caddy or Traefik would also work. Its limits are per address and do not replace application authorisation.

**ngrok (public ingress for the demonstration).** The shared demo must be reachable from outside without opening ports on a personal PC. ngrok provides a public HTTPS name and a traffic policy that sets the client address. It is a trust boundary that sees all HTTP traffic, including cookies and the delivered JavaScript, though never plaintext or keys (section 9.3). It is accepted for the demonstration only; a production deployment would terminate TLS on infrastructure under the operator's control.

**JCS, RFC 8785 (canonical JSON).** Signatures and hashes need identical bytes in JavaScript and Python. Sorting object keys with `JSON.stringify` or `json.dumps` gives different results for numbers, Unicode and escaping, so a standard was needed; RFC 8785 is the one for JSON, with the Python library `rfc8785`. An ad hoc serialisation would reintroduce the interoperability risk of section 3. The audit chain currently uses sorted compact JSON instead of JCS and moves to JCS only in the DEC-06 migration (section 8.1).

**`shamir-secret-sharing` 0.0.4 and the Web Crypto, `cryptography` and Authlib libraries.** The rule is to write no primitive of our own. Section 5 gives the reasons for the Shamir library and its limits; the others are the browser's native API and maintained Python packages.

### 10.2 Alternatives considered and rejected

| Decision | Chosen | Rejected alternative | Reason |
| --- | --- | --- | --- |
| Key wrapping | RSA-OAEP 3072 | ECDH with HKDF | RSA-OAEP is the scheme taught in Lecture 2 and is native in Web Crypto as one operation. ECDH would give smaller keys but needs an extra derivation step and a hybrid construction to design and review. The cost accepted is larger keys. |
| Content cipher | AES-256-GCM | CBC or CFB alone | They give no integrity without a separate, correctly composed authentication step. |
| Content cipher | AES-256-GCM | ChaCha20-Poly1305 | As far as we know, not native in Web Crypto; it would need a third-party library in the client. |
| Signatures | ECDSA P-256 | HMAC | A shared secret gives no non-repudiation, and anyone who can verify can also forge (section 8.2). |
| Password hashing for the vault | PBKDF2-HMAC-SHA-256, 600 000 iterations | Argon2id | Argon2id resists offline guessing better but needs WebAssembly; PBKDF2 is native. The weakness is stated (section 4). |
| Authentication | OIDC with PKCE and server-side cookie sessions | Password plus a JWT in `localStorage` | A script-readable token is stolen by any XSS, and a JWT cannot be revoked at logout without server state. The prototype route is off by default. |
| Where encryption happens | In the browser | On the server | Server-side encryption lets the server and its administrators read plaintext (SR-01). |
| Collective access | Shamir k-of-n | Chained encryption by each participant | A chain needs every participant (n-of-n), so one absent person blocks opening, and it gives no flexible threshold. |
| Key custody | No server copy of a complete key | A trusted server holding the full DEK | It would let one compromised or malicious component bypass the threshold (SR-01, SR-15). |
| Deletion | Destroy the per-file KE | Overwrite or "secure delete" | Overwriting cannot be guaranteed on SSDs, object stores and backups; key destruction does not depend on locating every copy. |
| Audit integrity | Hash chain plus signed external checkpoints | A blockchain or consensus ledger | It would add operational and governance dependencies that the trust model does not justify. |
| Pseudonymity | Persistent pseudonym, no escrow | Reversible de-anonymisation or identity escrow | An escrow is a new high-value repository with custodians and collusion risk; We, as a team, confirmed on 2026-12-05 that none is introduced (Deliverable 2, section 6). |
| Threshold sharing | Third-party audited library | Our own GF(256) code | Own cryptographic code is unreviewed; it stays only as a teaching prototype (section 5). |
| KMS | OpenBao | HashiCorp Vault, cloud KMS | Licence and external dependency (section 10.1). |

## 11. Course alignment

The assignment originally expects the mechanisms to be aligned with what was taught and any other technology to be justified. The following table gives, for each primitive or protocol, where the supplied theoretical material covers it. Page numbers refer to PDF pages of Pedro R. M. Inácio's Lectures 2, 4, 5 and 9 (2026/27). Where the supplied PDFs give no coverage, the item is treated as outside the course and justified in section 10.

| Primitive, protocol or practice | Taught in | If not taught: justification |
| --- | --- | --- |
| Hybrid encryption (symmetric plus asymmetric), RSA, OAEP | Lecture 2, PDF pages 1–3 | Taught; RSA-OAEP is used for DEK wrapping. |
| Digital signatures and key authenticity | Lecture 2, PDF pages 1–3 | The concept is taught. The curve ECDSA P-256 is not prescribed: chosen for short signatures and native support in Web Crypto and Python `cryptography`. |
| Shamir secret sharing | Lecture 4, section 3, PDF pages 3–4 | Taught; the notation difference is explained in section 5. |
| Reference monitor, complete mediation, access control, audit | Lecture 5, section 2, PDF page 5 | Taught; the application is not formally proved to satisfy every property. |
| System and attacker modelling, requirements, attack trees | Lecture 9, PDF pages 1–2 | Taught; used in Deliverable 2. |
| AES-GCM | Not taught explicitly in the lectures | Standard authenticated encryption, native in Web Crypto, preferred to CBC and CFB (section 10.2). |
| SHA-256 | Lecture 1, PDF pages 14–15; Practical 1, PDF page 5 | Hash/HMAC foundation is taught; the project uses SHA-256 for digests, signatures and the audit chain. |
| PBKDF2 | Practical 3, PDF pages 1–2 | Password-based derivation is exercised through OpenSSL; the project uses the browser-native PBKDF2-HMAC-SHA-256 construction. |
| TLS | Practical 3, PDF pages 2–4 | TLS/SSL connections, certificates, versions and HTTPS are exercised with OpenSSL. |
| OIDC and PKCE | Not taught in the lectures | Standard delegated login for institutional users (section 7.1). |
| AES block cipher modes (CBC, CFB, GCM) | Practical 1, PDF pages 2–4 (AES/ECB/CBC/CTR); GCM is not explicit | The course covers the block-cipher and mode background; GCM is the project’s additional authenticated-encryption choice (sections 2 and 10.2). |
| Hash chains | Lecture 1, PDF pages 14–15 (hash/HMAC foundation) | The chained audit construction is a project design built from the taught hash/MAC primitives (section 8.1). |
| PKI, certificates and the project CA (TLS) | Practical 3, PDF pages 2–4 | Certificate chains, verification and TLS are exercised; the project CA and service identities are implementation choices (sections 9.1 and 9.3). |
| JCS (RFC 8785) | Not taught in the lectures | Needed for identical signed bytes in two languages (section 10.1). |

The course slides are not redistributed with the repository. Beyond them, the technical sources are the standards listed in the references.

## 12. Conclusion

Every security requirement of Deliverable 2 (SR-01 to SR-26, 25 active requirements with SR-16 withdrawn) appears in the table of section 1.2 against at least one mechanism (M-01 to M-11), together with its implementation status and the tests that cover it. Confidentiality rests on browser-side AES-256-GCM with RSA-OAEP key wrapping, and the collective threshold on Shamir shares that are never combined on the server. Deletion rests on destroying the per-file KE in OpenBao, identity on OIDC with PKCE and ECDSA proof of possession, and auditability on a SHA-256 chain with signed checkpoints stored outside the application. All primitives come from the Web Crypto API, maintained Python libraries or a third-party audited Shamir library, and the team wrote no cryptographic primitive for the production path.

The design nevertheless has clear weak points. PBKDF2 offers limited protection against offline guessing of weak vault passwords, and every guarantee depends on honest JavaScript delivery. The new contact verification requires a correct independent exchange of fingerprints; it cannot provide that human trust channel itself. Custody of KMS backups and unseal shares is not yet independent. Durable failed-write audit contingency is implemented, but outer-transaction commit failures, a live dual Supabase+MinIO run, scheduled independent anchoring, timed alerts and full operational recovery still require acceptance work.

## References

- P. R. M. Inácio, Computer Systems Security lecture notes, Lectures 2, 4, 5 and 9, UBI, 2026/27.
- W3C, *Web Cryptography API*, https://www.w3.org/TR/webcrypto/
- A. Rundgren, B. Jordan, S. Erdtman, *JSON Canonicalization Scheme (JCS)*, RFC 8785, https://www.rfc-editor.org/rfc/rfc8785.html
- OpenID Foundation, *OpenID Connect Core 1.0*, https://openid.net/specs/openid-connect-core-1_0.html
- A. Shamir, "How to share a secret", *Communications of the ACM*, 22(11), 1979.
- OpenBao, *Transit secrets engine*, https://openbao.org/docs/secrets/transit/
- Supabase, *Storage access control*, https://supabase.com/docs/guides/storage/security/access-control
