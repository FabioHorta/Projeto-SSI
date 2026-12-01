# Crypto

Owner: Alessandra.

Source imported from Alessandra's `origin/crypto` commit `33e9c4670f08c2d88738a17e8b25802046ae97af` on 2026-11-27. Original module author/license headers are retained. Fabio-authorised integration corrections are separately recorded in the [integration review](../../docs/reviews/CRYPTO-INTEGRATION-2026-11-27.md).

## Delivered library scope

| Module | Available behaviour |
| --- | --- |
| `src/encoding.js` | Strict Base64url, UTF-8 and canonical JSON for the contract's safe-integer/plain-JSON subset. Malformed Unicode, sparse arrays and non-JSON object types are rejected. |
| `src/files.js` | AES-256-GCM content/metadata encryption and decryption with file/revision/purpose AAD. Initial owner-only revision is 1; metadata uses `format_version`. |
| `src/key-vault.js` | RSA-OAEP/SHA-256 wrapping, PBKDF2/AES-GCM private-key protection, public export and local fingerprints. Persistence/unlock UI is the caller's responsibility. |
| `src/signatures.js` | SHA-256 digests and raw P-256 ECDSA signing/verification of canonical owner-only manifests. |
| `src/sharing-params.js` | Common threshold/participant bounds shared by both Shamir implementations. |
| `src/sharing.js` | Shamir secret sharing over GF(256) (Lecture 4), with parameter/header checks and tests. Base for the collective-sharing work (Alessandra); not yet wired into the application. Kept as the teaching prototype. The production path is the audited `shamir-secret-sharing` library, agreed by the team (see `src/shamir-library.js` and `docs/reviews/SHARING-DELETION-DESIGN.md`). |
| `src/shamir-library.js` | Validated adapter over `shamir-secret-sharing` 0.0.4 (pinned): `splitDekLib` (33-byte opaque shares) and `combineDekLib(shares, k)`. Shares carry no threshold, so `k` comes from the signed policy; fewer than `k` shares are refused here because the library would return wrong bytes silently. The library is copied into `vendor/shamir-secret-sharing/` (version, licence and SHA-256 in `VENDOR.md`), because the frontend has no bundler; no `npm install` needed. |
| `src/direct-policy.js` | Closed direct-sharing policy and its digest, binding one complete wrapped DEK per recipient. |
| `src/collective-policy.js` | Closed collective-policy object of a v2 threshold file (`threshold_k`, `total_n`, recipients ordered by `share_index`) and `policy_digest` = SHA-256 of its JCS bytes, as decided by Benedita. `../shared-flow.js` authenticates the policy digest in the owner's signed v2 manifest. |
| `src/key-store.js` | Local vault persistence: IndexedDB store (and an in-memory twin for tests) holding only password-encrypted private-key blobs, public JWKs and server key IDs. `create` never overwrites an existing vault. |
| `src/owner-flow.js` | Owner-only browser flow on top of the modules above: `registerNewKeyPair`, `hasKeyVault`, `unlockKeyVault`, `lockKeyVault`, `fileToUploadInput`, `prepareOwnerOnlyUpload` (+ `buildUploadRequest`) and `openOwnerOnlyDownload`. No new algorithm and no network access: `registerNewKeyPair` calls the two `api` callbacks (`requestKeyChallenge`, `submitKeyProof`) that the frontend API client injects. |
| `src/share-envelopes.js` | Per-participant protection of Shamir shares: RSA-OAEP-3072/SHA-256 envelopes of exactly 384 bytes (context bound through the OAEP label), share commitments, and `buildShareEnvelopes` (sharing.js, indexes 1..n, max 10) and `buildShareEnvelopesLib` (library; `share_index` is a label we assign). Treats shares as opaque bytes, so it works with both. The browser implements signed request/approval handling in `../shared-flow.js`; see the [format design](../../docs/reviews/QUORUM-SIGNED-FORMATS-PROPOSAL.md). |

Use a modern browser with Web Crypto in a secure context. Tests run on Node 24's Web Crypto; they are not real-browser execution. Canonicalization uses `String.prototype.isWellFormed()` and is a validated schema subset, not claimed as a general RFC 8785 implementation for every JSON number/type.

## Backend integration contract

- Export registration public keys with `exportRegistrationJwk()`: minimal RSA `kty/n/e` or EC `kty/crv/x/y`. Submit these with session/CSRF to the key-registration challenge endpoint; sign the exact decoded association bytes using `sign()`. The HTTP adapter lives in `../api/client.js`; `../main.js` connects it to the browser UI.
- Use the **server-assigned UUIDs** as `rsa_key_id` and `signing_key_id`. `keyFingerprint()` hashes SPKI for local use; it is neither a server ID nor the server's canonical-JWK fingerprint. SPKI export alone is not accepted by registration.
- Encrypt metadata using `format_version` **before** hashing/signing. Renaming fields after signing invalidates the manifest. Private-key backup blobs have their own local `version` field and are not metadata envelopes.
- `verifyManifest()` checks a signature using the key supplied by the caller. The caller must resolve that key from trusted registration history, verify expected owner/file/UUID references and recompute received ciphertext/envelope/wrapper digests. Merely verifying a manifest signature does not verify arbitrary downloaded bytes.
- Retain the same encrypted bytes, nonces, signature, IDs and operation UUID when retrying an upload. The browser UI retries prepared uploads through the API client.

## Tests and remaining work

Run `npm test` from `frontend/`, plus `npm run check:crypto` and `npm run lint` from the repository root. `backend/tests/test_javascript_crypto_interop.py` generates actual JS encrypted/signed output and checks it against Python schemas, JCS and cryptographic verification. No private key or DEK leaves the synthetic JS fixture.

Shamir does not authenticate shares, their originating set or users. Mixed shares with compatible headers can produce a wrong key; later GCM authentication detects incorrect decryption. The custom primitive remains a teaching artifact; active threshold sharing uses the reviewed library adapter. `../shared-flow.js` connects share wrapping and approval handling to the UI/API, while `src/deletion.js` creates owner-signed deletion authorizations. These browser operations do not by themselves prove server-side deletion or full end-to-end behavior. `owner-flow.js` and `key-store.js` are tested in Node (in-memory store, fake registration API); the IndexedDB store was additionally exercised with `fake-indexeddb` outside the repository, not in a real browser or against the live backend. Lost-registration-response reconciliation (design doc) and the trusted `GET /auth/keys/{id}` lookup are not implemented.