# Accepted technical decisions

Date: 2026-11-21. Status: accepted design baseline, following Fábio's explicit approval ("its all okay now write this in sprint details"). Moved from the former sprint filename into the current architecture folder on 2026-11-27; links were updated. Historical meeting notes remain sources, not current implementation status. These are prototype choices requiring validation, not a statement of completed implementation. Recording approval does not itself install services, publish code or create cloud resources. Exact service releases/configuration and account/budget details still require the reviews identified below.

Previously approved: allocation, consolidated OIDC/ECDSA authentication with Authentik and institutional login first, configurable collective threshold 2 <= k <= n <= 10 including owner, collective deletion owner + k-1, OpenBao Transit, Supabase checkpoint storage with declared administrator trust, owner-only upload structure and size limits. Those decisions remain in the meeting notes.

## 1 Upload retries and operation status

Purpose: make retries safe when storage succeeds but the response is lost. The operation key identifies one upload, while the request fingerprint prevents it being reused with different content. Pending status separates work in progress from success. Backoff reduces repeated requests during outages. Persistent operation state and reconciliation address partial effects across the database, S3 and audit service; they do not make those services one atomic transaction.

- Client generates one `Idempotency-Key` UUID per logical upload; the server scopes it to the authenticated user. Retry the same file ID and encrypted bytes, without regenerating nonces/signatures/ciphertext for that operation.
- Atomically reserve the key, file ID/revision and a request fingerprint. Compare validated canonical manifest/signature/key material and received encrypted-part hashes, not raw multipart boundaries. Reuse with different data returns 409.
- Completed retry returns the existing resource/result without a duplicate object or success event. A still-processing operation returns 202 with operation ID/status; it is not a successful file creation.
- Add GET `/uploads/{operation_id}`. Only its owner can query it. After completion it identifies the resource; failed/pending results have safe codes and no secrets.
- Keep terminal idempotency results at least 24 hours; do not expire unresolved operations. Persistent unique file IDs/revisions prevent duplicate resources even after idempotency cache expiry. Clients must not reuse old keys for new uploads.
- Automatically retry only transient transport/server failures, at most three retries with approximately 1, 2 and 4 seconds delay plus small jitter. Respect Retry-After for 429/503; do not retry validation/authorisation/conflict errors blindly. Poll status every 2 seconds for up to 30 seconds, then offer a manual status check rather than claiming failure/success prematurely.
- Persist operation state before external effects; incomplete resources stay inaccessible. Fábio/Matilde define compensation and reconciliation, with Daniel defining intent/result audit events. This does not promise exactly-once execution across independent services.

Owners: Fábio and Matilde, with Chloe for retry UI and Daniel for audit semantics. Tests: concurrent identical requests, changed payload, lost response, partial failure, status access by another user and recovery after restart.

## 2 Exact message representation

Purpose: JavaScript and Python must sign, hash and verify identical bytes. JSON objects with different whitespace/order can mean the same thing while producing different byte-level signatures; canonicalisation defines the common bytes. Base64url represents binary data in JSON but does not encrypt it. AAD binds context such as file/revision/purpose without concealing it. Nonces support safe encryption; tags detect adulteration; signatures bind manifests to registered keys. None replaces backend authorisation. Shared vectors verify actual cross-language compatibility.

- Propose RFC 8785 JCS for canonical JSON before hashing/signing, using interoperable implementations and shared vectors rather than a custom sorting approximation. Reject duplicate JSON keys and unknown schema fields. UTF-8 encoding; no implicit Unicode normalisation of signed strings.
- Initial format version 1, UUID identifiers as strings, revision as a bounded positive integer, binary JSON fields as unpadded base64url, and SHA-256 digests as 64 lowercase hexadecimal characters.
- AES-GCM content: ciphertext followed by its 16-byte tag. Nonce is separately represented as 12 bytes (16 base64url characters). Metadata envelope: version, nonce and base64url ciphertext with appended tag, within the approved 16 KiB bound.
- AAD is canonical JSON with format_version, file_id, revision and a distinct purpose (`content` or `metadata`). Both operations use distinct nonces under the file DEK. The same exact AAD bytes must be reconstructed for decryption.
- Owner-only manifest fields: format_version, file_id, revision, sharing_mode, owner_id, encryption_algorithm, content_nonce, metadata_nonce, content_sha256, metadata_sha256, wrapped_key_sha256, rsa_key_id and signing_key_id. Define content digest over binary ciphertext+tag, metadata digest over JCS bytes of the transmitted metadata envelope, and wrapped-key digest over decoded RSA ciphertext bytes.
- Signature is external to the manifest and covers its canonical bytes; signing-key ID and owner identity remain inside the signed object. Resolve trusted/versioned keys from registration history, never trust a submitted key as identity proof. ECDSA P-256 signature: raw 64-byte r||s; backend conversion to DER is explicit if needed.
- The initial encrypted metadata plaintext schema contains filename and MIME only. Propose filename at most 255 UTF-8 bytes, MIME at most 127 ASCII bytes, with no HTML interpretation. MIME is a client claim, not reliable file-type detection. Server cannot validate concealed plaintext fields; client decrypt/validate before display.
- Publication of shared positive/negative vectors and exact request/response examples is required before callers integrate. Unknown versions fail safely. Direct/threshold envelopes are separate extensions and do not silently change this owner-only contract.

Owners: Benedita maintains the normative schema; Alessandra validates cryptographic bytes; Matilde/Fábio validate server handling; Chloe implements caller integration.

## 3 Sessions and authentication timing

Purpose: authentication establishes control of a recognised identity; sessions preserve that identity between requests. Idle expiry reduces exposure of unattended browsers, absolute expiry bounds session age, and short OIDC/challenge windows constrain unfinished login attempts. Secure limits cookies to HTTPS, HttpOnly prevents direct JavaScript cookie reading, and SameSite reduces some cross-site use. XSS can still act through the user's session, so these flags do not replace XSS prevention. CSRF tokens/origin checks protect state-changing requests. Logout must invalidate the server-side session, not merely hide the screen.

- Server-managed opaque session IDs in Secure, HttpOnly cookies, with SameSite=Lax for the initial same-origin deployment. Application UI/API share an origin; the IdP may have its own approved HTTPS origin. The OIDC callback uses top-level GET navigation; a different response mode requires cookie review. On 2026-11-25 Fabio confirmed the callback path as `GET /auth/callback`, superseding the earlier `/auth/oidc/callback` proposal. The complete redirect URI awaits the approved application HTTPS origin.
- Proposed application limits: 15 minutes idle and 8 hours absolute. Renew the session ID on authentication/privilege change. POST logout invalidates server-side state and clears the cookie and frontend session state.
- Require a session-bound CSRF token in a custom header for state-changing application requests, plus configured Origin validation. Tokens are not URLs/log fields; do not persist bearer or OIDC tokens in localStorage. OIDC provider tokens stay server-side.
- OIDC pre-authentication state/nonce/PKCE expires after 5 minutes. Exact registered redirect URIs, explicit issuer/audience/allowed algorithms and single-use pre-authentication; use a maintained OIDC implementation, not handwritten token verification logic.
- Proposed later pseudonymous challenge expiry: 2 minutes; invitation expiry: 24 hours. Validate session/context/signature/expiry, then atomically consume the challenge before issuing a session. Concurrent successful responses must issue at most one session. Document/rate-limit failed attempts without inconsistent consumption rules.
- Existing password/JWT routes must not remain as an undocumented alternative in the integrated demo. Matilde proposes removal or explicit isolated test-only mode, retaining useful throttling/safe-error logic. API response language is English.

Owners: Matilde with Chloe/Alessandra. Fábio confirms proxy trust. Tests include logout/replay, CSRF, wrong issuer/nonce, callback expiry, concurrent challenges and the absence of token leakage.

## 4 Deployment and key lifecycle

Purpose: reproduce the tested services and restrict the impact of compromised credentials. Authentik authenticates identities, FastAPI applies application rules, PostgreSQL stores records, MinIO stores ciphertext, and OpenBao supplies the additional KE layer. Pinning versions/digests records what was tested, while reviewed updates remain necessary. Secret files still need host protection; mounting them does not encrypt them or defeat a host administrator. Application backups support recovery, but recoverable historical KE snapshots can invalidate deletion claims, so KMS recovery has its own policy and tests.

- Preserve existing PostgreSQL/MinIO development work. Add Authentik and OpenBao using reviewed Compose configuration, service-scoped credentials and persistent volumes. Use official vendor-supported images, explicit versions and recorded digests; select the exact compatible releases after review, not invented version numbers or `latest`.
- Authentik uses its own database and role, isolated from the application role. Follow the selected release's official service requirements. No Docker socket mount or automatic outpost management unless independently justified and approved.
- Use an application entry network and internal data network, restricting participating services. Browser/API entry alone is exposed for the demo; PostgreSQL, S3, OpenBao and administration stay private or loopback-only as explicitly needed for development. The IdP's login endpoint must be reachable through a separately reviewed HTTPS route; do not silently expose its admin interface.
- OpenBao: persistent single-node integrated storage for this academic prototype, not development/in-memory mode and not a high-availability claim. Use authenticated TLS for KMS connections. Keep bootstrap/root credentials outside the backend; normal, deletion and administration identities have separate policies. Explain initialisation, seal/unseal and recovery material handling before startup.
- Mount protected local secret files, ignore them in Git, and separate runtime from migration/admin credentials. Trust forwarded headers only from the actual ingress peer, never arbitrary client headers. Review ports against host listeners before binding.
- Propose daily encrypted database/object backups while actively developing, with a documented isolated restore test. Do not assume this frequency or backup retention proves crypto-shredding. Separate KMS recovery policy is a blocking requirement before a deletion guarantee: no automatic KE snapshots/exports in ordinary app backups, no recoverable historical KE allowed within the claimed guarantee. If recoverable host/KMS snapshots cannot be ruled out, label deletion conditional.
- Explain each concrete Compose/ACL parameter before applying it. No public tunnel, identity provider or KMS installation follows automatically from adopting this baseline.

Owners: Fábio deploys, Matilde validates auth/DB compatibility, Alessandra reviews KMS/deletion, Daniel reviews exposure and restore evidence.

## 5 Supabase checkpoint configuration

Purpose: keep an independently protected reference against which the application's audit history can be checked. Separate administration and insert-only credentials reduce what a compromised application host can rewrite. Signatures, trusted key history and sequence checks authenticate that reference; private storage or filenames alone do not. Frequent checkpoints reduce the final unanchored segment, but do not prove that an event was originally logged. Retention keeps evidence available for assessment; Supabase project-administrator control remains an explicit trust limitation.

- The separate project `ssi-audit` is active in Frankfurt on the RJ Industries Free plan. Daniel holds the management and independent verifier custody. The private `audit-checkpoints` bucket is configured. The application end-user authentication remains Authentik/ECDSA; Supabase authentication here is only for dedicated service access.
- The scoped Auth uploader can insert only in its assigned chain. The independent Auth verifier can list and read. The live permission test used separate synthetic identities in the same project and verified insertion, denial of mutation and byte preservation. The application host receives only the production uploader login and the publishable key. [Configuration and evidence](../../security/supabase/README.md).
- Object path: chain_id/zero-padded-sequence-checkpoint-digest.json, containing a signed canonical checkpoint. No upsert, UPDATE or DELETE for the uploader. Policies must reject replacement/duplicate paths; issuer/verifier check chain/sequence/signature and detect forks rather than assuming path naming proves truth.
- Independent verifier has scoped read/list access and trusted audit public keys obtained separately from the backend. Do not use an unsigned `latest.json` as the source of truth. Require monotonic trusted references and report missing/stale/inconsistent evidence.
- Operational retention: until the official assessment date plus 30 calendar days. The official date was not located. Cleanup scheduling stays open. Project administrators retain control over the objects and policies. Do not store document content or plaintext keys here.
- Keep the consolidated checkpoint cadence of 20 confirmed events or 1 minute; retry pending submissions and use its proposed freshness/heartbeat alerts. Distinguish durable local audit from externally anchored audit, including during outages.
- The creation quote was zero per month and only Free resources were created. The permission run covers the hosted Storage boundary. Verification of the production publisher, independently retained latest state and the integrated external outage path remains separate.

Owners: Daniel administers/verifies; Fábio connects the restricted uploader; Matilde/Daniel integrate durable event and pending-checkpoint behaviour. The administrator trust limitation remains explicit in the report.

## 6 Sprint commitment and integration checkpoints

Purpose: avoid individually working modules that fail when connected. The midpoint checks actual caller/callee boundaries and agreed fixtures before the final demonstration. A task is complete only with implementation, relevant positive/negative results, human review and documentation. Review dates and available capacity must be supplied by the team; they cannot be inferred from technical approval.

- Core deliverable: authenticated owner-only encrypted upload/download, another user's access denied, tampering rejected, durable basic audit and documented results. Institutional OIDC first; pseudonymous ECDSA preparation in parallel, not falsely reported complete.
- Keep threshold/direct sharing, crypto-shredding and advanced monitoring as later phase work unless the team explicitly accepts additional capacity. No missing KMS/anchoring feature may be described as implemented.
- Propose a mid-sprint integration checkpoint and an end-sprint review. Dates and available hours must come from the team, not be invented. At the midpoint, require one shared API/crypto fixture and successful calls across the real component boundary.
- Pair reviews: Matilde/Benedita on contracts and access policy; Chloe/Alessandra on browser crypto; Matilde/Fábio on DB/storage; Matilde/Daniel on audit integration. Fábio/Benedita maintain AI records; other members independently review without directly using AI for project tasks.
- Done requires code, documented interface, meaningful positive/negative test evidence, human review and relevant deliverable updates. A draft PR being unmergeable does not establish required-check protection; validate the actual repository rule separately.
- Track owner, blocker and next action for incomplete items. Preserve completed work and avoid recreating config/db/auth modules already present in `backend/app/`.

## Approval and evidence

All six groups above were explicitly accepted by Fábio after the parameter/purpose explanations. Record later amendments in the meeting notes. Exact service releases, cloud account/budget, backup feasibility and calendar dates still require factual confirmation; acceptance is not evidence of a successful deployment or test. Implementation must follow the agreed review boundaries.

References: [JCS RFC 8785](https://www.rfc-editor.org/rfc/rfc8785), [Authentik Compose installation](https://docs.goauthentik.io/install-config/install/docker-compose/), [OpenBao integrated storage](https://openbao.org/docs/configuration/storage/raft/), and the product/security references already recorded in the meeting notes.
