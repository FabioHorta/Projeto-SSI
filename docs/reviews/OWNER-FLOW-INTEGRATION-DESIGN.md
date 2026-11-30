# Owner-only browser flow integration

Date: 2026-11-27. Status: explicitly approved by Fabio in chat on 2026-11-27; implementation connection of the accepted v1 contract. This does not change the threshold/sharing/deletion decisions.

## Outcome and existing components

A dedicated non-admin user signs in through the existing HTTPS/OIDC flow, unlocks locally encrypted keys, uploads a locally encrypted and signed file, sees pending/active status, downloads the encrypted bundle and recovers the identical original bytes in the browser. A second user cannot access it. The UI must show the real server outcome, never a simulated success.

Reuse the owner-only schemas/router/service/repository, trusted key registration, AES-GCM/RSA-OAEP/ECDSA modules and existing restricted storage/Transit adapters. Keep the current authentication demo available until the new profile passes its own tests. Existing project databases, accounts and keys are preserved.

## Approaches

1. Connect the existing browser and backend in an isolated local test deployment, then publish only the reviewed owner routes. Recommended: real boundaries and failures can be tested before extending public exposure.
2. Enable file routes immediately on the public authentication profile. Deferred because that profile intentionally lacks file-table grants, storage/KMS credentials and file routes.

Proposed choice: approach 1. Fabio requested continuation toward the complete owner-only flow; this document makes the deployment additions reviewable before applying them.

## Browser connection

Use plain JavaScript, preserving Chloe's source history. Add focused session/API, IndexedDB key-vault, owner-upload/download and UI modules; replace the prototype entry only after browser checks pass. No React or new crypto algorithm.

Keys are generated in the browser. Only encrypted private-key blobs and non-secret server key IDs/public keys are persisted in IndexedDB, scoped by origin and authenticated user. Unlock uses a separate local password and the existing reviewed KDF/encryption format. Do not store the password or unlocked keys persistently. Logout/account changes clear in-memory key references and transient file buffers; JavaScript garbage collection is not guaranteed secure erasure. Losing the vault/password can lose file access; no silent server recovery or automatic key replacement.

Registration verifies the signed canonical association context, session/owner, submitted public keys and returned references before persisting the usable association. Persist encrypted keys and public JWKs before requesting a challenge; after validating its association, durably stage challenge/returned IDs and registration phase in one IndexedDB transaction before sending the proof POST. Add owner-authenticated `GET /auth/keys/{key_id}` returning only active trusted `{id, purpose, public_jwk, fingerprint}` with no-store; malformed/missing/wrong-owner/revoked IDs share a 404 response; database failures or stored-key corruption return 503 without public details. After a lost registration response, reconcile both staged IDs/public keys against this trusted lookup and reuse them if registered. If unresolved, keep the staged vault and report recovery/pending; never silently overwrite it or generate another pair. If both IDs are authoritatively missing after a definitively expired challenge, offer explicit retry using the same staged pair; a network/503 response is not evidence of absence. Explicitly starting a new registration after expiry requires retaining old key versions needed for files. Upload follows the exact v1 manifest/AAD/multipart contract. One operation retains identical ciphertext, nonces and signature on retry; do not create a new encryption each time. In-memory pending uploads survive retry in the current page only; reload displays an honest incomplete/reselect state instead of manufacturing success.

Download verifies the manifest/key bindings, hashes, ECDSA signature and AES-GCM authentication before making a local download available. Filenames are rendered with textContent and never interpreted as HTML or used as paths. Blob URLs are revoked after use. No private key, password, plaintext DEK, plaintext document or plaintext metadata is submitted to the backend.

## Separate provisioning boundary

The web backend retains only the existing-key runtime KMS identity. It must never receive provisioner/root credentials. A separate bounded provisioner consumes only verified durable owner-upload reservations and provisions the deterministic per-file KE while the file is still pending. It checks reservation/owner/file identity and current state before and after the external effect. It never accepts an arbitrary browser-supplied KMS path and never provisions an ACTIVE, failed or deleted file.

Owner-only validation runs with deletion disabled and no deleter credential. Provisioner outages/unknown outcomes keep uploads pending and inaccessible. Do not report a working upload until retry/continuation reaches the existing audited activation transaction. A later deletion implementation requires a stronger concrete quiescence/capability protocol: pre/post checks alone cannot prove that a crashed worker has no delayed KMS request. This increment makes no crypto-shredding claim.

### Concrete queue and permissions

Use the existing `encrypted_upload_operations` pending rows as the durable queue; the browser cannot enqueue before the coordinator verifies schema, digests, signature and trusted owner/key context. No plaintext upload body is placed in a job. A single dedicated worker polls every two seconds, at most one candidate per pass, ordered by updated_at, using FOR UPDATE OF encrypted_upload_operations SKIP LOCKED. Candidate rows must have a matching PENDING encrypted-file row, active owner, revision one, no protected envelope and no tombstone. The worker acquires a DB-clock lease on the operation (same token/expiry columns as the upload coordinator), checks file/operation identity and rechecks the live lease before/after KMS. Busy/changed/expired rows are skipped. Release only its own token; never mark a file ACTIVE or an upload completed. The browser retains exact encrypted parts and repeats the existing upload; that retry alone performs wrapping/storage/audited activation.

Initial synthetic limits proposed by the implementer: lease 120 seconds, at most three pending and 20 total reserved/active files per user. The worker's KMS request timeout is ten seconds; transient failures are retried no faster than once per minute per candidate. These are bounded demo choices, not classroom-prescribed production numbers. Confirm measured timeout behaviour in validation.

Create a distinct `cloud_file_provisioner` DB role: CONNECT/schema USAGE; SELECT a security-barrier candidate view exposing only eligible identifiers/fingerprint, plus the minimal operation identity/lease/cooldown columns; UPDATE only operation lease_token, lease_expires_at, provision_attempted_at and updated_at. No access to encrypted artifacts, auth session/state tables, user password fields, INSERT/DELETE, audit mutation, schema creation or role management. The query/adapter must use this projection rather than loading whole ORM models. The web runtime remains `cloud_app` on the isolated database with reviewed minimum table grants.

The provisioner gets only its AppRole profile and public CA; web runtime only its separate runtime AppRole profile. Retain the reviewed KE metadata `deletion_allowed=true` from KeyProvisioner: eligibility is not deletion authority. Neither service gets DELETE, export, rotate or root capabilities. No deletion route or worker runs in this increment. Unknown KMS create outcomes remain pending; retries first inspect the existing deterministic key and validate its safe configuration. This increment cannot be carried into a deletion-enabled lifecycle unchanged. Keep work private until fresh synthetic positive, replay/concurrency and dependency-failure cases pass.

## Isolated runtime and deployment gate

Use a separate synthetic file-demo PostgreSQL and storage/KMS deployment (distinct Compose project, persistent volumes, bucket and Transit namespace), generated restricted service credentials, validated TLS and explicit quotas. Retain the existing hard-coded restricted runtime identities cloud_app/cloud_app_storage within these isolated instances rather than weakening their guards. Never repurpose or migrate the existing project database. Create a separate staging OAuth client with strict callback `https://localhost:18443/auth/callback`; preserve the working public authentication client and its callback. Staging OIDC state/session belongs only to its own backend database. Serve a dedicated localhost TLS certificate through the private ingress; automated HTTP probes trust only its explicit CA. A real browser test requires an explicit scoped certificate trust setup; do not silently install a system-wide CA or bypass certificate errors. Source tests can proceed before that live browser gate. The final public file-profile activation will use a separately reviewed exact public client/issuer mapping and its own OIDC state, not a session copied from staging. No public database/storage/KMS or administration port.

Public activation is a final reviewable step: enumerate only the necessary key/file/status routes and static modules, retain CSRF and strict Host/proxy trust, use the existing 12 MiB total upload bound and per-part limits, and preserve safe errors/no secret-bearing logs. Do not merely flip FILE_SERVICE_ENABLED on the authentication-only container.

## Acceptance

- Real browser local key creation, registration and encrypted IndexedDB reload/unlock; wrong password and account-switch isolation.
- Real API/database/storage/KMS upload, activation, list, metadata/content download and byte-identical local recovery.
- Cross-user denial, malformed signature/hash/context, missing key, tampered ciphertext, CSRF failure, expired session and dependency outage.
- Same operation retry retains bytes; changed reuse conflicts; no false success when pending or audit fails.
- Inspect persisted/request evidence without printing secrets: no plaintext document, filename, private key or pre-Transit wrapper in durable server storage.
- Final source review, regression checks and English operations/AI records; no automatic commit or push.

Sharing, pseudonymous enrolment, cryptographic deletion and external audit anchoring remain separate work. Approval of this document authorises the described synthetic integration, not changes to those protocols or deletion of existing data.

## Builder check

A separate read-only reviewer checked the design against the source. Incorporated: concrete queue/lease/column grants, deletion eligibility versus authority, lost-registration recovery, dedicated staging callback/database state, and a separate OpenBao instance because the adapter fixes the Transit mount name. Polling/quotas are explicit implementer choices, adjustable after synthetic measurements. Live browser certificate trust remains an explicit deployment gate rather than an insecure default.

Implementation refinement: a nullable provision_attempted_at timestamp persists the one-minute cooldown across restarts. A security-barrier view evaluates owner/file eligibility without granting the worker direct access to artifacts or user/auth tables. Migration d63f204b18e9 adds only that timestamp and view; tested against a disposable PostgreSQL instance.
