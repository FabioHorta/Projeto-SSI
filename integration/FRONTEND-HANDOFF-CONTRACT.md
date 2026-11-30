# Frontend crypto and API handoff contract

Status: version 1 candidate for joint sign-off before dependent coding. Scope: the Sprint 01 authenticated owner-only upload and download flow. Direct sharing, threshold sharing, pseudonymous authentication and cryptographic deletion are not part of this interface version.

Reconciliation basis: Benedita aligned this candidate on 2026-11-30 with `origin/crypto` at `95b144e`. The current `main` implementation includes the top-level `lockKeyVault`, keeps `fetch` and `createKeyRegistrationApi` out of `owner-flow.js`, and uses the two API callbacks defined below. Recording that implementation alignment does not replace Alessandra's review and sign-off of the boundary or Chloe's implementation/confirmation of the corresponding API-client adapter.

This contract closes two integration boundaries:

1. Chloe calls browser cryptography supplied by Alessandra.
2. Chloe calls authenticated HTTP routes coordinated with Matilde. Fábio may implement the file router under the current task allocation, but the client-facing route and error behaviour remains this shared contract.

After sign-off, exported names, field names, encodings, routes and public error codes must not change without a reviewed version 2. Internal implementation details may change while the interface and test vectors continue to pass.

## Sources of truth

- The exact owner-only wire format, cryptographic parameters and request limits are defined in [the owner-only file contract](../docs/architecture/OWNER-ONLY-CONTRACT.md).
- Backend validation types are defined in [`backend/app/files/schemas.py`](../backend/app/files/schemas.py).
- Owner-only access rules are defined in [`backend/app/files/permissions.py`](../backend/app/files/permissions.py).
- If this document conflicts with those normative fields or limits, integration stops until Benedita, Alessandra and Matilde resolve the conflict. Callers must not silently adapt one side.

## Boundary 1 Chloe and Alessandra

### Public browser module

Chloe imports the following reviewed boundary from `frontend/crypto/src/owner-flow.js`. The signatures below, including the top-level `lockKeyVault`, match the current crypto implementation. Alessandra may reorganise internal modules, but these public signatures must not change after sign-off without a reviewed version 2.

```js
export async function registerNewKeyPair({ userId, password, store, api })
export async function hasKeyVault({ userId, store })
export async function discardUnregisteredVault({ userId, store })
export async function unlockKeyVault({ userId, password, store })
export function lockKeyVault(vault)
export async function fileToUploadInput(file)
export async function prepareOwnerOnlyUpload({ vault, bytes, filename, mime })
export function buildUploadRequest(prepared, { csrfToken })
export async function openOwnerOnlyDownload({
  vault, fileId, bundle, content, resolveSigningKey
})
```

`store` is the IndexedDB implementation returned by `createIndexedDbKeyStore()` from `frontend/crypto/src/key-store.js`; tests may inject its in-memory equivalent. The authenticated `id` returned by `GET /auth/session` is named `userId` at this crypto boundary and is stored as `ownerId` inside an unlocked vault and as `owner_id` on the wire.

The crypto module uses the browser Web Crypto API and IndexedDB. It must not define or call `fetch`, construct endpoint URLs, update the DOM, display notifications or decide HTTP retry behaviour. For first-use registration, Chloe supplies the `api` object from `frontend/api/client.js` with exactly these two callbacks:

```js
{
  requestKeyChallenge(body), // POST /auth/keys/challenge
  submitKeyProof(body)       // POST /auth/keys
}
```

The callbacks may perform HTTP, but their implementation, CSRF/session handling and safe HTTP errors remain in Chloe's API client. `createKeyRegistrationApi` is therefore not part of the crypto boundary, is absent from the current `owner-flow.js` implementation and must remain outside that module.

### `registerNewKeyPair({ userId, password, store, api })`

This first-use helper returns:

```js
{
  userId,
  rsaKeyId,
  signingKeyId
}
```

It creates the RSA-OAEP and ECDSA pairs locally, stores the private keys only as password-encrypted blobs, asks the injected API callbacks to register the public JWKs and marks the local record `registered` only after the backend returns the same two key IDs. A staged record is never silently overwritten or replaced with newly generated keys after an uncertain response. The optional `now` clock used by tests is not a view-layer input.

### `discardUnregisteredVault({ userId, store })`

This recovery helper may delete a local vault only while it is still `staged` and no server-issued RSA key ID has been stored. It returns `true` after deleting that record and `false` when no local record exists. If key IDs may already have been issued, the function throws `FormatError`; Chloe must preserve the vault and reconcile its state with the backend instead of discarding it or generating a replacement key pair.

### `unlockKeyVault({ userId, password, store })`

The function selects the IndexedDB record bound to `userId` and returns the unlocked `vault` object itself:

```js
{
  ownerId,            // equals userId from GET /auth/session
  registered,
  rsaKeyId,
  signingKeyId,
  rsaPublicKey,
  rsaPrivateKey,
  signingPublicKey,
  signingPrivateKey,
  lock()
}
```

The key fields are Web Crypto `CryptoKey` handles, not exported PKCS8 bytes. Chloe treats the returned object as opaque, passes it only to the crypto functions below and never stores it persistently. Private keys are imported as non-extractable when supported. A wrong password, corrupt encrypted bundle or mismatched public/private pair throws `AuthenticationError` without a more specific UI message that would reveal which check failed.

### `lockKeyVault(vault)`

The required top-level helper invalidates the supplied vault, including all four key references and `registered`, and may delegate to the existing `vault.lock()` method. Chloe calls it and removes her own reference on logout, `401`, account switch and page teardown. This is reference invalidation, not a claim of guaranteed physical zeroisation of JavaScript memory.

### `fileToUploadInput(file)`

This conversion helper returns `{bytes, filename, mime}`, where `bytes` is a `Uint8Array`. Chloe passes that result unchanged to `prepareOwnerOnlyUpload` together with the unlocked vault.

### `prepareOwnerOnlyUpload({ vault, bytes, filename, mime })`

The function returns the current implementation shape:

```js
{
  fileId,
  operationId,
  parts: {
    content,             // Uint8Array: ciphertext followed by the GCM tag
    encrypted_metadata,  // closed metadata envelope object
    manifest,            // closed owner-only v1 manifest object
    signature,           // 86-character base64url raw ECDSA r||s
    wrapped_key          // 512-character base64url RSA ciphertext
  }
}
```

Required behaviour:

1. Reject a locked, unregistered or malformed vault and use its bound `ownerId`; do not accept a second caller-supplied owner identifier.
2. Generate a fresh UUID `fileId`, UUID `operationId`, 32-byte AES DEK and two distinct 12-byte nonces.
3. Encrypt file bytes and `{filename, mime}` separately with AES-256-GCM.
4. Use the exact JCS AAD fields and purposes defined by the owner-only contract.
5. Wrap the DEK with the registered 3072-bit RSA-OAEP public key using SHA-256 and MGF1-SHA-256.
6. Construct the closed version 1 manifest, calculate its three SHA-256 fields and sign its JCS bytes using ECDSA P-256 with SHA-256.
7. Return one prepared object. Chloe retains that exact object, including its `operationId`, for every retry of the same logical upload.
8. Never log file bytes, filename, MIME, DEK, key material, password or decrypted metadata.

`buildUploadRequest(prepared, {csrfToken})` may package those already prepared values into `FormData` and return `{headers, body}`. It must not call `fetch`, regenerate the operation ID, re-encrypt or retry. Chloe's API client performs the HTTP request.

### `openOwnerOnlyDownload({ vault, fileId, bundle, content, resolveSigningKey })`

Inputs:

```js
{
  vault,                        // unlocked registered vault
  fileId,                       // UUID selected by the UI, not trusted from the reply
  bundle: {
    encrypted_metadata,
    manifest,
    signature,
    wrapped_key
  },                            // parsed GET /files/{id} response
  content,                      // Uint8Array from GET /files/{id}/content
  resolveSigningKey             // optional trusted lookup for an older signing key ID
}
```

Output only after every verification and decryption succeeds:

```js
{
  fileId,
  filename,
  mime,
  bytes
}
```

Required verification order:

1. Reject a locked, unregistered or malformed vault.
2. Validate the closed manifest and require the requested file ID, vault owner and RSA key ID to match.
3. Require the encrypted-metadata nonce to match the signed manifest.
4. Verify the SHA-256 digests of content, encrypted metadata and wrapped key.
5. Resolve the manifest signing key from the current vault or the optional trusted key-history callback, then verify the ECDSA signature over JCS bytes.
6. Unwrap the DEK locally with the vault's RSA private key.
7. Reconstruct the exact AAD and authenticate/decrypt metadata and content with AES-256-GCM.
8. Return no partial plaintext or usable `Blob` after any failure. Chloe creates a download only from the successful output.

The server never receives the plaintext DEK, password or private keys through this interface.

### Stable crypto errors

The current crypto implementation exposes typed errors rather than the earlier unimplemented `error.code` catalogue. Chloe maps only the error class and operation context to fixed safe UI text; she never displays `error.message` directly.

| Error class | Meaning | Safe UI action |
| --- | --- | --- |
| `LimitError` | File or metadata exceeds a crypto limit | Ask for a smaller/valid file |
| `AuthenticationError` | Password, stored key pair, digest, signature, RSA unwrap or AES-GCM authentication failed | Show one generic verification/unlock failure and return no file |
| `FormatError` | Input, vault state, encoding, identifier, manifest or key reference is malformed/unavailable | Reject the operation with a generic invalid-data/key-state message |
| `UnsupportedVersionError` | Stored or received format version is unsupported | Stop and request a supported version/recovery path |

An unknown failure becomes a generic crypto-operation failure at the UI boundary. Chloe must not infer success from a partially returned value or parse browser-specific exception wording.

## Boundary 2 Chloe and Matilde

### Session routes

| Method and route | Successful result | Notes |
| --- | --- | --- |
| `GET /auth/oidc/login` | `302` to Authentik | Chloe navigates the browser; do not call as JSON `fetch` |
| `GET /auth/callback` | `303` back to `/` | Backend validates state, nonce, PKCE and tokens |
| `GET /auth/session` | `200` JSON below, `Cache-Control: no-store` | `401` with body `{"detail":"Not authenticated."}` when no valid application session exists (authentication routes do not use the file API `code` format) |
| `POST /auth/logout` | `204`, empty body | Requires allowed Origin and `X-CSRF-Token`; invalidates the server session and clears the cookie |

Locked `GET /auth/session` response:

```json
{
  "id": "7f3eb910-73d7-4ac8-b846-2cb9aae7c001",
  "pseudonym": null,
  "role": "USER",
  "csrf_token": "opaque-session-bound-token"
}
```

`GET /auth/me` is not part of this interface: it belongs to the earlier password/JWT prototype and does not read the OIDC application session. `id` is the authenticated account UUID. Chloe passes it as `userId` to the crypto boundary; the unlocked vault exposes the same value as `ownerId`, and the wire manifest uses `owner_id`. `pseudonym` may be `null` for the institutional demonstration account. The frontend must not infer file permission from `role`; every file route still enforces ownership and active state on the backend.

The session cookie is `Secure`, `HttpOnly` and unavailable to JavaScript. Chloe keeps `csrf_token` only in current page memory, sends credentials with same-origin requests and clears all user-scoped UI state on logout or `401`.

### First-use key setup

An authenticated user without a usable local key-vault bundle cannot upload or decrypt owner-only files. Chloe creates one IndexedDB `store`, builds the two-method `api` adapter over her API client and calls `hasKeyVault`, `registerNewKeyPair` or `unlockKeyVault` as appropriate. The browser sends only public keys and proof of possession:

1. Select the IndexedDB bundle strictly by the authenticated `id`. If an active bundle exists, unlock it; never reuse another account's bundle.
2. If no bundle exists for this account, `registerNewKeyPair({userId, password, store, api})` generates a 3072-bit RSA-OAEP key pair and an ECDSA P-256 signing pair. It keeps both private keys local and persists them only inside the encrypted staged vault record.
3. The helper calls `api.requestKeyChallenge({rsa_jwk, signing_jwk})`; Chloe's adapter sends `POST /auth/keys/challenge` with the application session cookie, allowed `Origin` and `X-CSRF-Token`.
4. The crypto helper validates and decodes the returned canonical `association`, signs those exact bytes with the newly generated ECDSA private key and calls `api.submitKeyProof({challenge_id, proof})`; Chloe's adapter sends `POST /auth/keys`.
5. Mark the local bundle `registered` only after the response returns the same `rsa_key_id` and `signing_key_id`. A failed or uncertain registration must leave a staged record and must not silently generate another pair or enable file operations.

The current API has no key-recovery or active-key discovery route. A missing local bundle for an account that previously registered keys is therefore not automatic first use: the UI must stop and explain that registering a new pair does not recover files encrypted for an unavailable old private key.

| Method and route | Request | Successful result |
| --- | --- | --- |
| `POST /auth/keys/challenge` | `{"rsa_jwk":<RSA public JWK>,"signing_jwk":<EC public JWK>}` | `challenge_id`, canonical base64url `association`, `expires_at`, `rsa_key_id`, `signing_key_id` |
| `POST /auth/keys` | `{"challenge_id":"<uuid>","proof":"<86-char raw ECDSA signature>"}` | `rsa_key_id` and `signing_key_id` |

Both routes require the application session, CSRF header and allowed Origin. Expected safe failures are `400` invalid or expired proof, `401` missing session, `403` failed CSRF/Origin, `429` registration limit and `503` unavailable dependency. Their current FastAPI body uses a safe `detail` string rather than the file API's `code/message/request_id` object; the frontend maps status locally and never displays an unreviewed raw response.

### File routes

| Method and route | Successful result | Client behaviour |
| --- | --- | --- |
| `POST /files` | `201` `FileRef`, or `202` pending status | Send five multipart parts and one `Idempotency-Key` UUID |
| `GET /uploads/{operation_id}` | `200` pending, completed or failed status | Poll pending every 2 seconds for at most 30 seconds |
| `GET /files?limit=&cursor=` | `200 {"files":[FileRef...],"next_cursor":<string or null>}` | Use `limit` 1-100, default 50; treat an empty list as valid and pass the opaque cursor unchanged |
| `GET /files/{file_id}` | `200` encrypted metadata, manifest, signature and wrapped key | Do not display filename before local verification/decryption |
| `GET /files/{file_id}/content` | `200 application/octet-stream` | Read as `ArrayBuffer`; never interpret as plaintext |

`FileRef` contains exactly:

```json
{
  "file_id": "1f950a66-c7e7-4f1b-9d2c-ebc0be9bd6a0",
  "revision": 1,
  "sharing_mode": "owner_only"
}
```

Pagination is oldest first. `next_cursor: null` means there are no more pages. A non-null cursor is opaque: Chloe passes it back unchanged and must not decode it, derive ownership from it or reuse it after changing account. Every page request reapplies the authenticated-owner filter. Invalid `limit` or `cursor` returns `400 INVALID_REQUEST`.

### Multipart construction and retry

`prepareOwnerOnlyUpload` returns one operation UUID together with the prepared parts. Chloe retains the whole prepared result unchanged until a terminal result:

```js
{
  fileId,
  operationId,
  parts
}
```

Construct `POST /files` with exactly these parts:

| Part | Value supplied by `prepared.parts` |
| --- | --- |
| `content` | `content`, `application/octet-stream`, filename `content.bin` |
| `encrypted_metadata` | JCS serialisation of `encrypted_metadata`, `application/json`, filename `metadata.json` |
| `manifest` | JCS serialisation of `manifest`, `application/json`, filename `manifest.json` |
| `signature` | `signature` ASCII text |
| `wrapped_key` | `wrapped_key` ASCII text |

`buildUploadRequest(prepared, {csrfToken})` performs only this deterministic packaging and returns the headers and `FormData`. Headers include `Idempotency-Key: <prepared.operationId>` and the session-bound `X-CSRF-Token`. The browser sets the multipart boundary; Chloe must not set the complete `FormData` request's `Content-Type` manually.

On a transient retry, reuse the same operation ID and the same prepared bytes. Do not call `prepareOwnerOnlyUpload` again. Retry at most three times with approximately 1, 2 and 4 seconds plus jitter, respecting `Retry-After` for retryable `429` or `503 SERVICE_UNAVAILABLE` responses.

### Shared API error object

Every JSON API failure uses:

```json
{
  "code": "NOT_FOUND",
  "message": "The requested resource was not found.",
  "request_id": "d8c74430-6298-4b8a-811b-66537cea2385"
}
```

Chloe may show the safe `message` and a shortened request ID. The UI must not display raw HTML from an error response or expose stack traces, tokens, SQL, bucket names or internal hostnames.

| HTTP | Code | Retry | Required frontend behaviour |
| --- | --- | --- | --- |
| `400` | `INVALID_REQUEST` | No | Reject an invalid file-list `limit` or `cursor` without retrying |
| `401` | `AUTH_REQUIRED` | No | Clear user state and offer real login |
| `403` | `REQUEST_FORBIDDEN` | No | Show a generic denied/security-check message |
| `404` | `NOT_FOUND` | No | Treat missing and inaccessible resources identically |
| `409` | `UPLOAD_CONFLICT` | No | Stop; never reuse that operation ID for new bytes |
| `413` | `PAYLOAD_TOO_LARGE` | No | Ask for a smaller file |
| `422` | `INVALID_UPLOAD` | No | Show invalid upload and request ID |
| `429` | `TOO_MANY_REQUESTS` | Only after `Retry-After` | Keep the UI pending, not successful |
| `503` | `SERVICE_UNAVAILABLE` | Yes, bounded | Reuse the same prepared request |
| `503` | `UPLOAD_FAILED` | No | Terminal failure for that operation ID |

Network timeout or lost response is an unknown outcome, not a failed upload. Retry the same prepared request or query its operation status. After the polling window, show `Status unknown` with a manual status action; do not claim success or failure.

## Browser API client functions

Chloe's `frontend/api/client.js` exposes these names to the view layer:

```js
export function beginLogin()
export async function getCurrentSession()
export async function logout(csrfToken)
export async function createKeyRegistrationChallenge(body, csrfToken)
export async function registerKeys(body, csrfToken)
export async function listFiles({ limit = 50, cursor = null } = {})
export async function uploadPreparedFile(preparedUpload, csrfToken)
export async function getUploadStatus(operationId)
export async function getFileMetadata(fileId)
export async function getFileContent(fileId)
```

`beginLogin()` navigates to `/auth/oidc/login`. All request methods use same-origin URLs and `credentials: "same-origin"`. Chloe adapts `createKeyRegistrationChallenge` and `registerKeys` to the `requestKeyChallenge(body)` and `submitKeyProof(body)` callbacks passed to `registerNewKeyPair`; the crypto module contains no endpoint or `fetch` implementation. `uploadPreparedFile` uses `buildUploadRequest` and sends its returned body and headers without changing the prepared parts or operation ID. File API failures become an `ApiError` with `status`, `code`, `message`, `requestId` and optional `retryAfterMs`. Until the authentication error format is unified, key-registration failures use the documented safe status mapping and no fabricated file error code. The client does not translate crypto errors or manipulate the DOM.

## Shared acceptance fixture

The interface is ready for integration only when the same synthetic fixture passes across the real boundary:

1. The real OIDC entry route returns through `/auth/callback`, and `/auth/session` returns the locked `id`, `pseudonym`, `role` and `csrf_token` shape.
2. A first-use account registers its browser-generated RSA/ECDSA public keys through the challenge/proof routes without sending private keys.
3. Alessandra's helper prepares one small file and publishes the exact expected canonical bytes, hashes and signature.
4. Backend/Python verifies the manifest signature and all three digests.
5. Chloe uploads the prepared bytes without transforming them and receives `201` or a truthful `202` followed by completed status.
6. The owner downloads and restores byte-identical content.
7. Pagination returns at most the requested limit, preserves owner scoping and terminates with `next_cursor: null`.
8. One changed ciphertext byte produces `DIGEST_MISMATCH` or `DECRYPTION_FAILED` and no usable file.
9. One changed manifest field produces `SIGNATURE_INVALID` or `MANIFEST_INVALID`.
10. A second user receives the same `404 NOT_FOUND` shape as a missing file.
11. Repeating the same operation ID and prepared bytes creates no duplicate resource; changing bytes under that ID returns `409 UPLOAD_CONFLICT`.

## Sign-off

Sign-off means the person has checked the interface against their implementation responsibilities and accepts it as the version 1 boundary. Record the date and commit or pull request after review.

| Boundary | Reviewer | Status | Date | Commit or PR |
| --- | --- | --- | --- | --- |
| Browser calls and UI states | Chloe | Pending |  |  |
| Cryptographic functions and byte encodings | Alessandra | Pending |  |  |
| Session routes, errors and backend integration | Matilde | Pending |  |  |
| File-route feasibility | Fábio | Pending |  |  |
| Contract consistency and coordination | Benedita | Prepared | 2026-11-30 | Contract branch |

Coding that depends on this boundary should begin only after the first three pending reviews are resolved. Rejected fields or functions must be amended here once, with the shared fixture updated at the same time.
