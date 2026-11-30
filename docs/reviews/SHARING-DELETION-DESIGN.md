# Direct/threshold sharing and cryptographic deletion — proposed implementation

Date: 2026-11-27. Fabio requested both remaining tracks, starting with shared HTTPS. HTTPS authentication now has real protocol and isolated Chromium evidence; Fabio also confirmed login/logout in his browser. This is the concrete second-track design to review **before** introducing a new sharing wire format or destructive worker privileges.

## Existing decisions and implementation gap

The accepted design requires `2 <= k <= n <= 10`, includes the owner among participants, opens a threshold file with any **at least k distinct participants**, and deletes it only with the owner plus at least `k-1` other participants. Professor clarification and Lecture 4 threshold reasoning support this condition; a k-participant threshold corresponds to polynomial degree `k-1`.

Current version-1 files are owner-only. Their schema, parser and signatures must remain unchanged. The imported Shamir implementation (`frontend/crypto/src/sharing.js`) is kept as the base for this work; it was briefly removed on 2026-11-27 as unused and restored the same week because threshold sharing is required and the implementation is Alessandra's ongoing work. Existing KMS runtime cannot provision or delete keys. Real encrypted upload/browser key-vault and separate provisioning still need integration before a full sharing demonstration can be exercised.

## Approach and library

Recommended: add a **separate version-2 shared-file contract** and create new shared files with fresh DEKs. Keep version-1 owner-only files compatible. Retrofitting a threshold policy onto an existing owner-only wrapper would leave the owner with a full-key bypass, so it is not proposed as an invisible conversion.

Replace the custom Shamir primitive in the production path with pinned `shamir-secret-sharing` **0.0.4**, using a committed lockfile and a small validated async adapter. Official npm metadata was checked; its [primary repository README](https://raw.githubusercontent.com/privy-io/shamir-secret-sharing/main/README.md) links Cure53 and Zellic audit reports, supports browsers/Node and explicitly requires caller validation/integrity checks. Those audits do not certify this project's integration or imply every release/configuration is covered. Preserve the original teaching prototype in reasoning history if replaced.

Alternative: keep only owner-only/direct sharing for the demo and document collective mechanisms. This is less implementation work but does not demonstrate the threshold/deletion features Fabio requested. Retaining custom unaudited arithmetic as production is not recommended.

## Wire format and storage

Introduce closed v2 schemas and a separate `POST /shared-files` receipt-time bounded multipart route. Reuse the 10 MiB plaintext/12 MiB request bounds and canonical/base64url/hash/signature rules. Metadata remains encrypted; the backend never receives plaintext DEKs, raw shares or private keys.

The signed manifest binds file/revision/owner, mode, immutable policy UUID/digest, participants and their server-assigned public-key UUID versions. A signed recipient envelope list binds each recipient ID, RSA key ID, unique share index, wrapper digest and raw-share commitment for threshold files. For direct sharing, each authorised recipient receives a protected full DEK wrapper; for threshold sharing, **only individual shares exist as stored recipient envelopes**, including the owner's. A threshold file must not retain an owner-only/full-DEK wrapper.

Use the library's share bytes as opaque material inside a versioned, purpose-bound envelope. Validate declared policy/threshold/participant/share index and duplicate inputs before combining. Do not assume our former custom byte layout matches the library. Observed with 0.0.4 on a temporary install (one run): shares are 33 bytes, carry no threshold, and the last byte looked random rather than 1..n. Therefore `share_index` is a label assigned by us (position + 1) in the signed recipient list, and `k` comes from the signed policy and is passed to the adapter (`frontend/crypto/src/shamir-library.js`, `buildShareEnvelopesLib`). Share commitments signed by the uploader detect substituted/mixed shares after decryption; they are not a verifiable-secret-sharing proof that a malicious uploader constructed a valid polynomial.

RSA-OAEP/SHA-256 protects each share. Extend RSA key generation/import usages deliberately to support encrypt/decrypt as well as DEK wrap/unwrap, preserving the same approved RSA-3072 algorithm. Keep existing private-key backup compatibility. A recipient's raw share is checked against its signed commitment after decryption. Local private-key storage/UI and trusted registration history remain necessary caller components.

New persistent tables record immutable policies/recipient envelopes, collective requests, approvals and worker jobs. Use additive migrations, foreign keys, unique `(request_id, participant_id)` approvals, DB-clock expiry and transaction/row locks. Runtime grants remain separate from migration, provisioner and deletion identities.

**Mandatory KE layer:** every direct-DEK RSA envelope and threshold-share RSA envelope must be Transit-encrypted under the file's unique KE **before persistence/activation**. Retain no recoverable pre-Transit wrapper in alternative tables, jobs, logs or ordinary backups. Otherwise deleting the KE would not protect all access paths.

## Opening a threshold file

1. An authorised participant creates an opening request with a fresh UUID, a proposed **five-minute** expiry and an ephemeral RSA public key generated locally. A registered ECDSA signature binds initiator, file/revision/policy digest, action, nonce, expiry and ephemeral key. This five-minute operational choice is a proposal, not a classroom requirement.
2. Each participant explicitly reviews the named initiator/file/action in their client, obtains only their own still-RSA-encrypted share through owner/participant ACL checks, decrypts locally and verifies the uploader's signed commitment.
3. The participant encrypts that share to the request's authenticated ephemeral public key and signs a purpose-bound approval containing request/file/revision/policy, participant/key ID, share index/commitment, forwarded-wrapper digest and expiry. The server verifies the stable registered signature, session/CSRF, membership, expiry, uniqueness and current file state.
4. At least `k` distinct approvals make the request ready; the initiator's own contribution counts once. The initiator obtains only RSA-encrypted forwarded shares, checks all signatures/contexts/commitments and reconstructs/decrypts locally. The backend never reconstructs a DEK.
5. Retrieval is bound to the initiator and exact operation context. Retain an idempotent result until expiry rather than making a lost HTTP response permanently consume access. Fresh actions, expired requests and changed policies require fresh approvals. Tombstoned/pending files and other users' requests remain inaccessible.

The expiry controls server acceptance/release, not cryptographic expiration of already delivered material. Recipients retaining shares or an initiator retaining a DEK can cooperate or decrypt later without a new server request. The implementation must not claim that signatures/time limits erase those copies.

Suggested routes: `POST /shared-files/{id}/open-requests`, `POST /open-requests/{id}/approvals`, `GET /open-requests/{id}` and initiator-only `GET /open-requests/{id}/bundle`. Request/control bodies are limited separately to 16 KiB. Approvals cannot be reused as deletion consent.

## Cryptographic deletion

Deletion has its own signed, fresh, purpose-bound request, proposed five-minute approval window and permanent operation UUID. Owner-only/direct deletion requires the owner's approval. Threshold deletion requires the owner's signature plus at least `k-1` other **distinct** participants from the exact committed policy. The service never counts repeated sessions/keys for one user as multiple participants.

After verified quorum, commit deletion intent/audit and a permanent `DELETE_PENDING` fence in one database transaction. Immediately deny reads and provisioning/recovery; stale upload workers must fail their post-effect fence checks. Do not destroy a KE before durable authorisation/intent exists.

A separate deletion worker independently verifies the signed authorisation context, consumes a fenced job, and uses a short-lived **deletion-only** OpenBao identity. The normal web backend receives no deletion/provisioner/root credential. KMS destruction is outside the database transaction: unknown outcomes remain pending and require scoped reconciliation, not false success or key recreation.

The worker verifies the original signed immutable manifest/policy against trusted registration history, exact participant quorum, deterministic target KE identifier and durable operation/fence. It never trusts an unsigned DB policy flag/job target alone. Its KMS policy permits only metadata read/absence confirmation and deletion of scoped file keys, not creation/configuration/encryption/export. The separate provisioner configures non-exportable, deletion-eligible keys before activation.

Approval expiry governs receipt of signatures and the atomic transition to `DELETE_PENDING`. Once that transition/audit commits while approvals are valid, authorisation is durable for retries/reconciliation of that exact operation; an outage beyond five minutes must not strand an authorised permanently fenced file merely by expiring its execution ticket.

**Provisioning race gate:** a post-effect DB check alone cannot prevent an already-issued stale create from reaching the KMS after deletion. Serialize lifecycle ownership per file and permit provisioning only before initial activation; no create/ensure operation is permitted after activation/deletion intent. Activation and final deletion require durable confirmation that all previously issued provisioning attempts have settled. Unknown in-flight create outcomes remain blocked, not assumed drained. The implementation plan must choose/test a concrete one-shot provisioning protocol and capability boundary before granting destructive permissions. A test must pause a provisioning call before its KMS effect, attempt deletion, then resume it: deletion cannot be reported complete while that call could still recreate the key. A DB lock that disappears on process crash is insufficient by itself.

After confirmed KE absence, transactionally commit the completion audit and permanent TOMBSTONED state. Retrying the same operation is idempotent. Optional ciphertext cleanup follows confirmed cryptographic deletion; retain non-secret tombstone/audit evidence and never reuse the file ID. Only fresh synthetic demo files/keys are destroyed by automated validation; real user data requires the application's explicit approval flow.

This does not revoke copied plaintext, DEKs, raw shares, previously released RSA ciphertext or recoverable historical KE snapshots. Host/KMS administrators remain a trust boundary. The [pending recovery custody record](../operations/OPENBAO-CUSTODY-RECORD.md) and a tested KMS backup/recovery policy prevent an unconditional erasure claim. A compromised deletion credential can bypass application approvals; separation reduces its exposure but is not a hardware-enforced multi-party KMS.

## Integration order and acceptance

1. Review this v2 contract with Benedita/Matilde/Alessandra; pin and test the Shamir adapter without public endpoints.
2. Complete owner-only browser upload/download, encrypted local key storage, session/key-registration adapter and reservation-aware separate KE provisioning on synthetic data.
3. Add direct/threshold upload and participant ACLs; preserve v1 routes and regression vectors.
4. Add signed opening requests/approvals and client-only reconstruction; test all 4-of-5 subsets, fewer/duplicate/wrong-user/mixed/stale approvals, malformed shares, wrong ephemeral binding, tampering and offline copies.
5. Add deletion state/fences/worker identity and replay/concurrency/failure reconciliation; prove owner+k-1, deny insufficient/wrong-action consent, audit rollback and stale resurrection. Test conditional erasure with app-only restore and explicitly document the historical-KMS-snapshot limitation.
6. Review human-visible workflows and audit evidence. Create distinct non-admin demo accounts; several sessions belonging to one account never form a quorum. Do not replace the authentication-only public profile with new file capabilities until their own acceptance gates pass.

Status: proposed; no new shared-file API, deletion privilege, package installation or KE destruction is authorised merely by writing this document. Existing accepted mathematical/policy decisions are preserved; the concrete wire/worker design above still needs Fabio's review.
