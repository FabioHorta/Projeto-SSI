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
| `src/sharing.js` | Shamir secret sharing over GF(256) (Lecture 4), with parameter/header checks and tests. Base for the collective-sharing work (Alessandra); not yet wired into the application. Whether the final threshold path keeps this implementation or switches to the audited `shamir-secret-sharing` library is a team decision recorded in `docs/reviews/SHARING-DELETION-DESIGN.md`. |

Use a modern browser with Web Crypto in a secure context. Tests run on Node 24's Web Crypto; they are not real-browser execution. Canonicalization uses `String.prototype.isWellFormed()` and is a validated schema subset, not claimed as a general RFC 8785 implementation for every JSON number/type.

## Backend integration contract

- Export registration public keys with `exportRegistrationJwk()`: minimal RSA `kty/n/e` or EC `kty/crv/x/y`. Submit these with session/CSRF to the key-registration challenge endpoint; sign the exact decoded association bytes using `sign()`. The UI/API adapter is still to be implemented.
- Use the **server-assigned UUIDs** as `rsa_key_id` and `signing_key_id`. `keyFingerprint()` hashes SPKI for local use; it is neither a server ID nor the server's canonical-JWK fingerprint. SPKI export alone is not accepted by registration.
- Encrypt metadata using `format_version` **before** hashing/signing. Renaming fields after signing invalidates the manifest. Private-key backup blobs have their own local `version` field and are not metadata envelopes.
- `verifyManifest()` checks a signature using the key supplied by the caller. The caller must resolve that key from trusted registration history, verify expected owner/file/UUID references and recompute received ciphertext/envelope/wrapper digests. Merely verifying a manifest signature does not verify arbitrary downloaded bytes.
- Retain the same encrypted bytes, nonces, signature, IDs and operation UUID when retrying an upload. Integration with the live UI/API is not implemented here.

## Tests and remaining work

Run `npm test` from `frontend/`, plus `npm run check:crypto` and `npm run lint` from the repository root. `backend/tests/test_javascript_crypto_interop.py` generates actual JS encrypted/signed output and checks it against Python schemas, JCS and cryptographic verification. No private key or DEK leaves the synthetic JS fixture.

Shamir does not authenticate shares, their originating set or users. Mixed shares with compatible headers can produce a wrong key; later GCM authentication detects incorrect decryption. The custom primitive needs the team's reviewed library decision before use. Share wrapping/distribution, multi-user approval/access policy, cryptographic deletion and a complete local key-vault UI are **not delivered** by these isolated modules.
