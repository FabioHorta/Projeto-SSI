# Shared-file API (v2, provisional wire contract)

This document describes the sharing backend endpoints and the v2 multipart upload
implemented in `app.files.sharing_router`. Crypto parameters follow
`frontend/crypto/src/params.js` (AES-256-GCM, 12-byte nonces, RSA-OAEP-3072,
64-byte raw ECDSA signatures). The signed request shapes follow
`docs/reviews/QUORUM-SIGNED-FORMATS-PROPOSAL.md`.

The signed formats for direct policies, v2 manifests, and approval requests are
implemented as closed schemas here, but the proposal still requires team review.
The client crypto package does not yet build or sign the complete v2 upload. Do
not treat this draft as a final interoperable protocol until the team confirms
the policy and manifest fields.

All routes require an authenticated session with a registered file key. Mutating
routes also require the existing CSRF protection. Responses that contain keys or
approval bundles use `Cache-Control: no-store`; the backend stores recipient RSA
envelopes only after wrapping them with the per-file Transit key.

## Create a shared file

`POST /shared-files` accepts a bounded `multipart/form-data` body with exactly
these parts:

| Part | Contents |
| --- | --- |
| `content` | AES-GCM ciphertext, 16 bytes through 10 MiB + tag |
| `encrypted_metadata` | Existing encrypted metadata object |
| `manifest` | Signed v2 manifest JSON |
| `signature` | Base64url raw ECDSA P-256 `r || s` signature (86 characters) |
| `policy` | Closed direct or collective policy JSON |
| `recipient_envelopes` | JSON array of 384-byte RSA-OAEP envelopes and their bindings |

The owner signs RFC 8785 bytes of the v2 manifest. `policy_digest` is SHA-256
over the canonical complete policy JSON. The service validates registered signing
and recipient keys, reserves the file, and returns `202 PENDING_KEY`. The isolated
provisioner creates its file key. Retrying the identical request wraps the
recipient envelopes, stores ciphertext, and activates the file (`201 ACTIVE`).
An identical retry after activation returns `200 ACTIVE`.
Each Transit envelope is also bound with associated data to its file, participant,
and (for threshold sharing) share index; moving a database envelope to another
participant or share position makes OpenBao reject its unwrap.

## Read a shared file

- `GET /shared-files/{id}/metadata` returns the signed manifest, encrypted
  metadata, and policy to a listed recipient.
- `GET /shared-files/{id}/content` returns the ciphertext to a listed recipient.
- `GET /shared-files/{id}/direct-envelope` returns that recipient's full DEK
  envelope for a direct policy. Direct recipients can open without approvals.
- `GET /shared-files/{id}/share-envelope` returns that recipient's encrypted
  Shamir share and its signed-policy bindings for a threshold policy.

## Threshold opening approvals

- `POST /shared-files/{id}/open-requests` records a signed
  `ssi-open-request-v1` request with a five-minute maximum expiry.
- `POST /open-requests/{id}/approvals` records a member's signed
  `ssi-open-approval-v1` and protects the forwarded RSA envelope with Transit.
  The request becomes `READY` at `threshold_k` distinct approvals.
- `GET /open-requests/{id}` reports state and approval count to a listed recipient.
- `GET /open-requests/{id}/bundle` gives the initiator the verified request,
  signatures, and forwarded envelopes after quorum.

The approval signer must bind the request ID, file revision, policy digest,
share index, commitment, and request expiry. The server verifies signatures and
never receives plaintext shares or the DEK.

## Collective deletion

- `POST /shared-files/{id}/deletion-requests` records the owner's signed
  `ssi-delete-request-v1`. A direct-policy file is authorized by the owner
  request alone.
- `POST /deletion-requests/{id}/approvals` records distinct non-owner signed
  `ssi-delete-approval-v1` approvals. A threshold file is authorized at
  `threshold_k - 1` such approvals in addition to the owner request.

Authorization tombstones the file and queues the existing isolated deletion
worker. The worker rechecks the manifest, policy, owner signature, and quorum
before destroying the per-file key, then removes ciphertext and envelope records.
