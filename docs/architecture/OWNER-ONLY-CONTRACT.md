# Owner-only file contract

**Sprint 01 · Format version 1 · Owner: Benedita · Draft for team review**

This contract covers encrypted upload, listing, metadata, download and upload status for the authenticated owner. It specifies the first institutional OIDC demo. Wire details that still need review are marked as proposals. [Accepted technical baseline](DECISIONS.md) · [Approved request limits](../history/meetings/SPRINT-01-MEETING-NOTES.md#owner-only-upload-field-limits-approved)

## Session and permissions

- The API and frontend share an HTTPS origin. The server identifies the caller from its application session cookie (`Secure`, `HttpOnly`, `SameSite=Lax`). `POST /files` also requires the session-bound CSRF token and an allowed `Origin`. `X-CSRF-Token` is the proposed header name.
- Scope every file and operation lookup to the authenticated owner. List and read only active files. Pending, failed and otherwise inactive files stay inaccessible through file routes. An upload-status lookup is available to the initiating owner while their upload is pending.
- `owner_id` in the signed manifest is a consistency check against the authenticated account ID. The server assigns the stored owner from the session and rejects a mismatch. Resolve both key IDs through the owner's trusted, versioned key registrations.
- The browser keeps the original file, original filename and MIME, plaintext file DEK and private keys local. Before activation, the backend persists the RSA-wrapped DEK with the OpenBao Transit per-file KE layer applied. After authorising metadata access, it removes only that layer and returns the RSA-wrapped value. A KMS failure cannot produce an active file or a successful metadata response with the wrapper.

## Upload request

`POST /files` accepts `multipart/form-data` and requires `Idempotency-Key`, one client-generated UUID per logical upload. Generate `file_id` before encryption and use `revision: 1`. The client enforces a 10 MiB (10,485,760 byte) plaintext limit. The server enforces a 12 MiB (12,582,912 byte) total body limit during receipt, including multipart framing.

Each of these five parts occurs exactly once. The per-part media types below specify the proposed browser/API convention.

| Part | Wire representation | Bound |
| --- | --- | --- |
| `content` | `application/octet-stream`, raw ciphertext followed by the AES-GCM tag | 16–10,485,776 bytes, including the 16-byte tag |
| `encrypted_metadata` | `application/json`, UTF-8 metadata envelope | At most 16,384 bytes for the entire part payload |
| `manifest` | `application/json`, UTF-8 manifest object | At most 32,768 bytes for the entire part payload |
| `signature` | `text/plain` or no part media type, ASCII base64url | Exactly 86 characters encoding 64 bytes |
| `wrapped_key` | `text/plain` or no part media type, ASCII base64url | Exactly 512 characters encoding 384 bytes |

Reject unknown, duplicate and missing parts. Enforce part and total limits during parsing even if `Content-Length` is absent. The browser may use the fixed multipart filenames `content.bin`, `metadata.json` and `manifest.json` for blobs. The API does not use part filenames as domain data or storage paths. Send the original filename and MIME inside the encrypted envelope.

## Canonical representation and cryptography

- Canonicalise the parsed manifest, the encrypted metadata envelope and each AAD object with JCS. The canonical result is UTF-8. Reject duplicate JSON keys, invalid Unicode, missing fields and fields outside the defined schemas. Preserve Unicode as provided in signed strings. Parse and validate before canonicalising. [RFC 8785](https://www.rfc-editor.org/rfc/rfc8785.html#section-3)
- Encode binary JSON values as canonical unpadded base64url. SHA-256 digest fields are exactly 64 lowercase hexadecimal characters. UUIDs use the lowercase hyphenated form in the proposed wire convention. The `file_id` is generated in the browser as a UUID v4 under that convention.
- Generate a fresh 32-byte AES DEK per file. Encrypt content and metadata under `AES-256-GCM` using distinct 12-byte nonces and append the 16-byte tag to each ciphertext. Each AAD is the JCS object with exactly `file_id`, `format_version`, `purpose` and `revision`, where `purpose` is `content` or `metadata` respectively. [Web Cryptography AES-GCM](https://www.w3.org/TR/webcrypto/#aes-gcm-operations)
- The encrypted metadata envelope has exactly `format_version` (integer `1`), `nonce` (16 base64url characters, identical to the manifest's `metadata_nonce`) and `ciphertext` (base64url ciphertext with its tag appended). The decrypted UTF-8 JSON contains `filename` and `mime` only. Proposed maxima are 255 UTF-8 bytes for `filename` and 127 ASCII bytes for `mime`. The browser validates these values before encryption and after decryption. Display the filename as text and treat MIME as a client claim.
- Wrap the raw DEK with the registered owner's `RSA-OAEP` public key (3072-bit modulus, SHA-256 with MGF1-SHA-256). This draft uses an empty OAEP label, for review with Alessandra. Sign the canonical manifest bytes directly with ECDSA P-256 and SHA-256. Send the signature separately as 32-byte `r` followed by 32-byte `s`. Convert to ASN.1 DER explicitly if the Python verifier requires it.

### Manifest fields

All fields are required. Version 1 accepts the initial revision only.

| Field | Value or type |
| --- | --- |
| `format_version` | Integer `1` |
| `file_id`, `owner_id` | File UUID and authenticated account UUID |
| `revision` | Integer `1` in this sprint |
| `sharing_mode` | `owner_only` |
| `encryption_algorithm` | `AES-256-GCM` |
| `content_nonce`, `metadata_nonce` | Distinct 12-byte nonces, each 16 base64url characters |
| `content_sha256` | SHA-256 of the binary `content` part, including the tag |
| `metadata_sha256` | SHA-256 of the JCS UTF-8 bytes of the transmitted metadata envelope |
| `wrapped_key_sha256` | SHA-256 of the decoded RSA ciphertext, before the KMS layer |
| `rsa_key_id`, `signing_key_id` | UUIDs of the owner's registered RSA and ECDSA key versions |

Before accepting an upload, check the owner, key registrations, nonce consistency, lengths and digests, and verify the signature against the registered signing key. The server can verify the ciphertext hashes and manifest signature. The browser checks the GCM tags during decryption. On download the browser checks the signed manifest against the requested file ID, revision and owner, verifies the signature and the three digests, and opens the DEK and ciphertexts locally. A failed check prevents presentation of a usable download.

## API responses

The routes and principal success statuses follow the sprint decisions. JSON response fields, error codes and `Location` are proposals for review. `FileRef` below means a JSON object containing exactly `file_id`, `revision` and `sharing_mode`, with the same types and values as the manifest.

| Request | Successful response |
| --- | --- |
| `POST /files` | `201 Created` with `FileRef` and `Location: /files/{id}` once storage, metadata, durable audit and activation have succeeded. While processing, `202 Accepted` with `{"operation_id":"<uuid>","status":"pending"}` and `Location: /uploads/{operation_id}`. |
| `GET /uploads/{operation_id}` | `200 OK`. The JSON object contains `operation_id` and `status`. For `pending`, these are the only fields. For `completed`, add `file` containing `FileRef`. For `failed`, add `error_code` with the safe terminal failure code. |
| `GET /files?limit=&cursor=` | `200 OK` with `{"files":[...],"next_cursor":<string or null>}`: one page of `FileRef` objects for the caller's active files, oldest first (`created_at`, then `id`). `limit` is 1–100, default 50. `next_cursor` is an opaque value to pass back as `cursor` for the next page; `null` means no more files. An empty list is `{"files":[],"next_cursor":null}`. An invalid `limit` or `cursor` returns `400 INVALID_REQUEST`. A cursor only positions the page; ownership is always re-applied. |
| `GET /files/{id}` | `200 OK` with `encrypted_metadata` and `manifest` as JSON objects, and `signature` and `wrapped_key` as base64url strings using their upload representations. Before release, the server verifies the stored manifest/metadata canonical form, metadata and wrapper digests and the ECDSA signature against the trusted keys. It does not fetch the ciphertext: `content_sha256` is verified by `GET /files/{id}/content` and again by the browser. Daniel confirmed keeping the split on 2026-12-01. Alessandra's confirmation is pending. |
| `GET /files/{id}/content` | `200 OK`, `Content-Type: application/octet-stream`, exactly the ciphertext and tag bytes from upload. |

Daniel's decision preserves independent authorisation on both routes, the ciphertext digest check on every content release and client validation before opening. A successful metadata response gives no assurance about the current availability or integrity of the file ciphertext. Content failures are reported during opening. Reading the full object during metadata queries would add I/O and would still require revalidation on download. The joint decision date remains open until Alessandra confirms. [Mechanism rationale](../deliverables/03-security-mechanisms/REPORT.md#6-kms-layer-and-cryptographic-deletion).

The client reuses the same operation UUID, file UUID, encrypted bytes, manifest, signature and wrapper when retrying. The server atomically reserves the operation key scoped to the authenticated owner, the file ID/revision and a fingerprint of the validated manifest, signature, wrapper and encrypted parts. Canonical JSON and decoded binary values define the fingerprint inputs independently of multipart framing. Reusing an operation key with different data returns `409`. An identical retry returns the existing pending state or terminal result, with no duplicate resource or success audit event. Keep terminal idempotency results for at least 24 hours, retain unresolved operations and enforce file ID/revision uniqueness independently of idempotency retention.

Retry transient transport or service failures at most three times with backoff of approximately 1, 2 and 4 seconds plus jitter. Respect `Retry-After` on `429` and transient `503` responses. For `202`, poll every 2 seconds for up to 30 seconds, then offer a manual status check. An unresolved outcome stays pending until reconciliation. Treat `UPLOAD_FAILED` as terminal and stop retrying that operation.

### Errors

The error body uses `code`, `message` (safe English text) and `request_id` (server-generated correlation ID). Return the same generic response for inaccessible and missing resources under the proposed `404` convention. Avoid echoing submitted values, credentials or infrastructure details.

| Status | Proposed code | Condition |
| --- | --- | --- |
| `400` | `INVALID_REQUEST` | Invalid `limit` or `cursor` on `GET /files` |
| `401` | `AUTH_REQUIRED` | Session missing or expired |
| `403` | `REQUEST_FORBIDDEN` | CSRF or Origin check fails, or the manifest owner differs from the session owner |
| `404` | `NOT_FOUND` | File or upload operation missing or inaccessible to this caller |
| `409` | `UPLOAD_CONFLICT` | Idempotency key reused with different data or file ID/revision already reserved by another logical upload |
| `413` | `PAYLOAD_TOO_LARGE` | Total body or part exceeds its size ceiling |
| `422` | `INVALID_UPLOAD` | Invalid multipart, `Idempotency-Key`, schema, version, key binding, digest or signature |
| `429` | `TOO_MANY_REQUESTS` | Request throttled |
| `503` | `SERVICE_UNAVAILABLE` | A required dependency is unavailable and the request cannot return a pending operation |
| `503` | `UPLOAD_FAILED` | Confirmed terminal failure of a reserved upload. A retry of that operation key returns the terminal result. |

## Synthetic request and response

The example assumes a session for `7f3eb910-73d7-4ac8-b846-2cb9aae7c001` with the fixture's public keys registered under the manifest key IDs. The browser supplies its session cookie, session-bound CSRF token, origin and multipart boundary. All fixture data below is synthetic. The fixed test DEK is the byte sequence from 0 to 31 inclusive. It is used only to check the fixture's AES decryption independently of the ephemeral RSA private key used to create the wrapper.

```http
POST /files HTTP/1.1
Host: ssi.example.invalid
Origin: https://ssi.example.invalid
Cookie: <application session cookie>
X-CSRF-Token: <session-bound token>
Content-Type: multipart/form-data; boundary=ssi-fixture
Idempotency-Key: d8c74430-6298-4b8a-811b-66537cea2385
```

Use the five values below as multipart part payloads in the order shown. Decode the example's `content` hex to raw bytes. Send the two JSON objects as UTF-8 and send the base64url strings without surrounding quotes or a trailing line break.

`content` (hex representation of 32 bytes)

```text
14519f3b84a78b3beb28efffc49b1d67b538f404c1583a08164a27e57620965a
```

`encrypted_metadata`

```json
{
  "format_version": 1,
  "nonce": "DA0ODxAREhMUFRYX",
  "ciphertext": "49wPsRMTkjJaT2rvs-1PnyF2n4vYCUPeuY7YjY3NpdgW1R5AmbEJEXOSZzzM0Q2cHePiys4itwoLU1ttk8k"
}
```

`manifest` (one possible wire representation)

```json
{
  "format_version": 1,
  "file_id": "1f950a66-c7e7-4f1b-9d2c-ebc0be9bd6a0",
  "revision": 1,
  "sharing_mode": "owner_only",
  "owner_id": "7f3eb910-73d7-4ac8-b846-2cb9aae7c001",
  "encryption_algorithm": "AES-256-GCM",
  "content_nonce": "AAECAwQFBgcICQoL",
  "metadata_nonce": "DA0ODxAREhMUFRYX",
  "content_sha256": "c27a60d3ec8f9a7b21910c34d0dad84f6bb700a380faad3415c107406305274e",
  "metadata_sha256": "c4d73527498cea1e5b638ddae01a647fa2c29d1e902ebc7e6178e54be09b914f",
  "wrapped_key_sha256": "66d0a9804612e26ee4d5e4bc41045db9259476e81e51339b6a3820e09cbead42",
  "rsa_key_id": "8a21a86a-7e04-43b5-95d5-0101c406a001",
  "signing_key_id": "9eb43d67-7662-4629-9d43-0101c406a002"
}
```

`signature`

```text
3qHBJJzuYaSyxQAsy5WmC7s6L-bfqKGuTCuXx76F2Xp1yawLl7uQhh92Xn1oCBrYe1OL8y8oLH7l-F6eyGAH1A
```

`wrapped_key`

```text
bmFaiX_2Q2QnXCylzC7Aobs4W7LmB-WQ3WZ9Z1QgulwjEHqJBOXk_aEELLvo9IKXWoOYgxULoH30fpXYiCjzoLM5Mczw4HzY1nvX3fGfk4SeyQEcnAGUJ1fryIQ7CD8Crj4-eb0KRooRMKwiY6tOEEkdCkO5Uocq7HxDpipWSTGmybulpKpfbP15soVP_ltLv8hMBqiwgTN8_H2l3uLu2iei6TGk1BErXUT9sQdTDXKuYQgceyZixsczU1EfKgiFGSX5Ewwpk4HvAC95WyzCSj4RyX1VM06wOXcEuWJ2IiM92j0yUW9HbohWpyhfE8wAkoWmkrsxlGghi3dHIkmsQNgldD3sesPnQfF89Qr2FiS1Pf_wax6WN934-tRCQ1daFvGF332MzIBHompUkE9gKY8sr_z5ZfXwCJj5zbqo2j4tv3PHk1ALdSriFBG4bHjFu4sX7SQAcJeEKuW0AG33lGc3Lx91VIhqZ8XVLA8Fu--4Y4NMVMUVgE-VkWq0Sbp0
```

### Expected responses

```http
HTTP/1.1 201 Created
Content-Type: application/json
Location: /files/1f950a66-c7e7-4f1b-9d2c-ebc0be9bd6a0

{"file_id":"1f950a66-c7e7-4f1b-9d2c-ebc0be9bd6a0","revision":1,"sharing_mode":"owner_only"}
```

For example, changing a byte in `content` before submitting a new upload causes a digest mismatch.

```http
HTTP/1.1 422 Unprocessable Content
Content-Type: application/json

{"code":"INVALID_UPLOAD","message":"The upload is invalid.","request_id":"a9135316-9ff0-4e19-909d-ef701b93d683"}
```

On download, `GET /files/{id}` returns the four named JSON fields from the fixture and `GET /files/{id}/content` returns its 32 raw bytes. The client should recover the UTF-8 file bytes `SSI ABI fixture` followed by LF, and the metadata `{"filename":"fixture.txt","mime":"text/plain"}` when using the synthetic test DEK.

### Shared signature and AAD vector

Verify the fixture's `signature` against the following public JWK. Install the fixture key under the `signing_key_id` shown in the manifest in the test registration store.

```json
{
  "kty": "EC",
  "crv": "P-256",
  "x": "8J4acZxcVQT6-cVUohEex7qNBAz4QvYg5rOGNCxRzFw",
  "y": "_YROBNqQ48dE69jN5K4sjR83RS2_To7WKp5vsyilwJc"
}
```

Use this public JWK for the fixture's `rsa_key_id` in the test registration store.

```json
{
  "kty": "RSA",
  "n": "ld8leu3eA0Hrzhgb415q1WJxnxO4F82BKRD2OpWUVBKWg_TJdBmwPPFg_5bVh1SeDIJV8emHeJNPJ5bhzjFiCyCJBS8zzeFEqGuQIczZR6U3Iwv6I00whIHi26Xo1vv3sebgmJPVztgKASW4Kd50Y_So1OLT4SqUYvJ810eGSMfsNnwcIOLL-gP8Q28Z2uRXdvXZjhQRyc0dPnT_oQMzTVOM9gvhXZAT3OdcrKhHEKh44L2UJ5erzBooWA_JBHGKSv2-6bTscWnvlIvqmYmPsDZ4odBFasMe6bOG3R8OxcFTMoC3D2Zw-dETJRwaM6lnf4rDp-urjrcrOP1xDej42ZRwtiLx65ZT95ngqXX8x3XnJZDEc0xvDeHL6RlPX4LAsmtg6bxubA7rM-Ak9DV2Gh5L6NSLkfszHq6QVb2v4l7gFSZbMunfdIb8i8dFyGY5YtuTxPRxmlCVbqm1vDucwJbwgUZQPjbvnHPPBfRGk7r7QyQVEVru6gjPWtvyTw0_",
  "e": "AQAB"
}
```

Expected canonical manifest bytes (UTF-8 with no trailing LF)

```json
{"content_nonce":"AAECAwQFBgcICQoL","content_sha256":"c27a60d3ec8f9a7b21910c34d0dad84f6bb700a380faad3415c107406305274e","encryption_algorithm":"AES-256-GCM","file_id":"1f950a66-c7e7-4f1b-9d2c-ebc0be9bd6a0","format_version":1,"metadata_nonce":"DA0ODxAREhMUFRYX","metadata_sha256":"c4d73527498cea1e5b638ddae01a647fa2c29d1e902ebc7e6178e54be09b914f","owner_id":"7f3eb910-73d7-4ac8-b846-2cb9aae7c001","revision":1,"rsa_key_id":"8a21a86a-7e04-43b5-95d5-0101c406a001","sharing_mode":"owner_only","signing_key_id":"9eb43d67-7662-4629-9d43-0101c406a002","wrapped_key_sha256":"66d0a9804612e26ee4d5e4bc41045db9259476e81e51339b6a3820e09cbead42"}
```

Expected AAD (one UTF-8 JSON value per purpose, with no trailing LF)

```text
{"file_id":"1f950a66-c7e7-4f1b-9d2c-ebc0be9bd6a0","format_version":1,"purpose":"content","revision":1}
{"file_id":"1f950a66-c7e7-4f1b-9d2c-ebc0be9bd6a0","format_version":1,"purpose":"metadata","revision":1}
```

Signature verification succeeds for the fixture, including after reordering JSON properties before canonicalisation. It fails if a signed value or signature byte changes. Changing a ciphertext byte fails the digest check. Changing AAD fails the corresponding GCM authentication check.

## Review before implementation handoff

- **Matilde and Benedita** confirm the account and key-registration interfaces, module paths, CSRF header and proposed denial behaviour. Check that the database can preserve ownership and encrypted metadata without storing the original filename or MIME.
- **Alessandra** reviews canonical bytes, base64url, AAD and the OAEP label, and verifies the vector through the project browser and Python implementations.
- **Fábio and Chloe** review multipart media types, response fields, `Location`, error codes, status polling and the end-to-end metadata and content retrieval. Fábio and Matilde confirm the persistent operation fingerprint, compensation and reconciliation details.
- **Daniel** reviews the owner/other-user denial cases, invalid fields and tampering, retry after a lost response and the requirement for a durable success audit record before `201`.
- **Benedita** links this contract from the architecture diagrams and the consolidated document's Annex A once the team has reviewed the format. Keep those references aligned with the published contract.
