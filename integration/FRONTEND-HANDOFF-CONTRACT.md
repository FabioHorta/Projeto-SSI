# Frontend crypto and API handoff contract

Status: version 1 candidate for joint sign-off before dependent coding. Scope: the Sprint 01 authenticated owner-only upload and download flow. Direct sharing, threshold sharing, pseudonymous authentication and cryptographic deletion are not part of this interface version.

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

Chloe imports only the following public functions. The implementation modules live under `frontend/crypto/src/` (the current orchestration entry point is `frontend/crypto/src/owner-flow.js`); Alessandra may reorganise internal modules, but these reviewed public exports remain stable.

```js
export async function unlockKeyVault(input)
export function lockKeyVault(vaultSession)
export async function prepareOwnerOnlyUpload(input)
export async function openOwnerOnlyDownload(input)
```

The module uses the browser Web Crypto API. It must not send network requests, update the DOM, display notifications or decide retry behaviour. Those are Chloe's responsibilities.

### `unlockKeyVault(input)`

Input:

```js
{
  ownerId,            // authenticated UUID from GET /auth/me
  password
}
```

Output:

```js
{
  ownerId,            // vault session is bound to this authenticated account
  vaultSession,       // opaque session object; no private-key bytes exposed
  rsaKeyId,           // lowercase hyphenated UUID
  signingKeyId        // lowercase hyphenated UUID
}
```

Rules:

- Select only the IndexedDB bundle bound to `ownerId`; never reuse a previous user's bundle after a session change.
- Unlock the locally encrypted RSA-OAEP and ECDSA P-256 private keys.
- Import private keys as non-extractable `CryptoKey` objects when supported.
- Do not return passwords, PKCS8 bytes or plaintext private-key material.
- A wrong password rejects with `KEY_UNLOCK_FAILED` and no distinction that helps offline guessing.

### `lockKeyVault(vaultSession)`

- Remove module references to unlocked keys and invalidate the opaque session.
- Chloe must remove her reference on logout or user switch.
- The implementation must not claim guaranteed physical zeroisation of JavaScript memory.

### `prepareOwnerOnlyUpload(input)`

Input:

```js
{
  file,               // browser File, at most 10 MiB plaintext
  ownerId,            // authenticated account UUID from GET /auth/me
  vaultSession        // returned by unlockKeyVault
}
```

Output:

```js
{
  fileId,                    // UUID generated before encryption
  revision,                  // integer 1
  contentBytes,              // Uint8Array: ciphertext followed by 16-byte GCM tag
  encryptedMetadataBytes,    // Uint8Array: canonical UTF-8 JSON envelope
  manifestBytes,             // Uint8Array: RFC 8785 JCS UTF-8 manifest
  signatureBase64url,        // 86 characters, raw 64-byte ECDSA r||s
  wrappedKeyBase64url        // 512 characters, 384-byte RSA ciphertext
}
```

Required behaviour:

1. Confirm the vault session belongs to `ownerId`.
2. Generate a new UUID `fileId`, 32-byte AES DEK and two distinct 12-byte nonces.
3. Encrypt file bytes and `{filename, mime}` separately with AES-256-GCM.
4. Use the exact JCS AAD fields and purposes defined by the owner-only contract.
5. Wrap the DEK with the registered 3072-bit RSA-OAEP public key using SHA-256 and MGF1-SHA-256.
6. Construct the closed version 1 manifest, calculate its three SHA-256 fields and sign its JCS bytes using ECDSA P-256 with SHA-256.
7. Return prepared immutable bytes. Chloe keeps this result together with one operation UUID for every retry of the same logical upload.
8. Never log the file bytes, filename, MIME, DEK, private keys, password or decrypted metadata.

The helper does not create `FormData`, call `fetch`, generate the idempotency key or retry a request.

### `openOwnerOnlyDownload(input)`

Input:

```js
{
  ownerId,                    // authenticated account UUID
  fileId,                     // UUID selected by the UI
  revision,                   // integer 1
  contentBytes,               // Uint8Array from GET /files/{id}/content
  encryptedMetadata,         // parsed object from GET /files/{id}
  manifest,                  // parsed object from GET /files/{id}
  signatureBase64url,
  wrappedKeyBase64url,
  vaultSession
}
```

Output only after every verification succeeds:

```js
{
  bytes,              // Uint8Array plaintext
  filename,           // validated UTF-8 string
  mime,               // validated ASCII string
  fileId,
  revision
}
```

Required verification order:

1. Confirm the vault session belongs to `ownerId`.
2. Validate the closed manifest/envelope schemas, requested file ID, owner ID, revision and key IDs.
3. Canonicalise the manifest with RFC 8785 JCS and verify the ECDSA signature against the trusted registered signing key.
4. Verify the content, encrypted-metadata and wrapped-key SHA-256 digests.
5. Unwrap the DEK locally with the RSA private key.
6. Reconstruct the exact AAD and decrypt metadata and content with AES-256-GCM.
7. Treat a failed GCM operation as authentication failure. Return no partial plaintext or usable `Blob`.
8. Validate filename and MIME after decryption. Chloe creates a download only from the successful output.

The server never receives the plaintext DEK or private keys through this interface.

### Stable crypto errors

All public functions reject with an error containing a stable `code`. Chloe maps only the code to safe UI text.

| Code | Meaning | UI action |
| --- | --- | --- |
| `FILE_TOO_LARGE` | Plaintext exceeds 10 MiB | Ask for a smaller file |
| `INVALID_METADATA` | Filename or MIME violates the contract | Reject before upload |
| `KEY_VAULT_LOCKED` | Operation needs an unlocked vault | Ask the user to unlock |
| `KEY_UNLOCK_FAILED` | Password or local encrypted bundle cannot be opened | Show a generic unlock failure |
| `KEY_NOT_REGISTERED` | Required key ID/version is unavailable | Stop and request key setup |
| `UNSUPPORTED_FORMAT` | Format version or algorithm is unsupported | Do not attempt decryption |
| `MANIFEST_INVALID` | Manifest fields/context are invalid | Reject the download |
| `SIGNATURE_INVALID` | ECDSA verification failed | Reject and report tampering |
| `DIGEST_MISMATCH` | Received material does not match signed hashes | Reject and report tampering |
| `KEY_UNWRAP_FAILED` | RSA-OAEP could not recover the DEK | Reject without exposing details |
| `DECRYPTION_FAILED` | AES-GCM tag/AAD/key validation failed | Reject without creating a file |

Unknown crypto failures map to `CRYPTO_OPERATION_FAILED` at the UI boundary. Chloe must not infer success from a partially returned value.

## Boundary 2 Chloe and Matilde

### Session routes

| Method and route | Successful result | Notes |
| --- | --- | --- |
| `GET /auth/oidc/login` | `302` to Authentik | Chloe navigates the browser; do not call as JSON `fetch` |
| `GET /auth/callback` | `303` back to `/` | Backend validates state, nonce, PKCE and tokens |
| `GET /auth/me` | `200` JSON below | `401 AUTH_REQUIRED` when no valid application session exists |
| `POST /auth/logout` | `204`, empty body | Requires allowed Origin and `X-CSRF-Token`; invalidates the server session and clears the cookie |

Locked `GET /auth/me` response:

```json
{
  "id": "7f3eb910-73d7-4ac8-b846-2cb9aae7c001",
  "pseudonym": null,
  "role": "USER",
  "csrf_token": "opaque-session-bound-token"
}
```

`id` is the authenticated account UUID and is the `ownerId` used by the browser crypto boundary. `pseudonym` may be `null` for the institutional demonstration account. The frontend must not infer file permission from `role`; every file route still enforces ownership and active state on the backend.

The session cookie is `Secure`, `HttpOnly` and unavailable to JavaScript. Chloe keeps `csrf_token` only in current page memory, sends credentials with same-origin requests and clears all user-scoped UI state on logout or `401`.

### First-use key setup

An authenticated user without a usable local key-vault bundle cannot upload or decrypt owner-only files. The browser performs key setup locally and sends only public keys and proof of possession:

1. Select the IndexedDB bundle strictly by the authenticated `id`. If an active bundle exists, unlock it; never reuse another account's bundle.
2. If no bundle exists for this account, generate a 3072-bit RSA-OAEP key pair and an ECDSA P-256 signing pair in the browser. Keep both private keys local and persist them only inside the encrypted pending vault bundle.
3. `POST /auth/keys/challenge` with the public RSA and ECDSA JWKs, the application session cookie, allowed `Origin` and `X-CSRF-Token`.
4. Decode the returned canonical `association`, sign those exact bytes with the newly generated ECDSA private key, and `POST /auth/keys` with `challenge_id` and the 86-character raw-signature `proof`.
5. Mark the local bundle active only after the registration response returns the same `rsa_key_id` and `signing_key_id`. A failed or uncertain registration must not silently generate another pair or enable file operations.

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

For one prepared result, Chloe generates one operation UUID and stores both together until a terminal result:

```js
{
  operationId,
  preparedUpload
}
```

Construct `POST /files` with exactly these parts:

| Part | Value supplied by Alessandra's helper |
| --- | --- |
| `content` | `contentBytes`, `application/octet-stream`, filename `content.bin` |
| `encrypted_metadata` | `encryptedMetadataBytes`, `application/json`, filename `metadata.json` |
| `manifest` | `manifestBytes`, `application/json`, filename `manifest.json` |
| `signature` | `signatureBase64url` ASCII text |
| `wrapped_key` | `wrappedKeyBase64url` ASCII text |

Headers include `Idempotency-Key: <operationId>` and the session-bound `X-CSRF-Token`. The browser sets the multipart boundary; Chloe must not set the complete `FormData` request's `Content-Type` manually.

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
export async function createKeyRegistrationChallenge(publicKeys, csrfToken)
export async function registerKeys(challengeId, proof, csrfToken)
export async function listFiles({ limit = 50, cursor = null } = {})
export async function uploadPreparedFile(operationId, preparedUpload, csrfToken)
export async function getUploadStatus(operationId)
export async function getFileMetadata(fileId)
export async function getFileContent(fileId)
```

`beginLogin()` navigates to `/auth/oidc/login`. All request methods use same-origin URLs and `credentials: "same-origin"`. File API failures become an `ApiError` with `status`, `code`, `message`, `requestId` and optional `retryAfterMs`. Until the authentication error format is unified, key-registration failures use the documented safe status mapping and no fabricated file error code. The client does not translate crypto errors or manipulate the DOM.

## Shared acceptance fixture

The interface is ready for integration only when the same synthetic fixture passes across the real boundary:

1. The real OIDC entry route returns through `/auth/callback`, and `/auth/me` returns the locked `id`, `pseudonym`, `role` and `csrf_token` shape.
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
