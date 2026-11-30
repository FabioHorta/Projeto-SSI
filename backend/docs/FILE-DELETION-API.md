# Owner-only file deletion request

`POST /files/{file_id}/deletion` requires the normal authenticated session cookie
and `X-CSRF-Token`. It accepts a closed JSON body with a detached signature:

```json
{
  "signed_request": {
    "domain": "ssi-delete-request-v1",
    "request_id": "<lowercase UUID>",
    "action": "delete",
    "file_id": "<lowercase UUID>",
    "revision": 1,
    "owner_id": "<lowercase UUID>",
    "signing_key_id": "<registered ECDSA key UUID>",
    "file_manifest_sha256": "<64 lowercase hex characters>",
    "nonce": "<32 random bytes, unpadded base64url>",
    "expires_at": "<UTC ISO-8601 timestamp ending in +00:00>"
  },
  "signature": "<unpadded base64url raw ECDSA r||s, 86 characters>"
}
```

The signature covers RFC 8785 canonical JSON bytes of `signed_request`, using
ECDSA P-256 with SHA-256. The request must match the authenticated owner, route
file ID, current revision and stored canonical manifest digest. The key must be
active and registered to that owner. The database clock must be before
`expires_at`, which may be at most five minutes ahead.

A valid request records the signed request ID, signing key ID and manifest digest
in the audit event, tombstones the file, and inserts the existing deletion state
row in one transaction. The route returns `202 Accepted` with state
`KE_DESTRUCTION_PENDING`; the separate deleter worker destroys the file KE,
confirms its absence, then removes ciphertext and advances the state. The route
does not call KMS or delete storage itself.

The field format follows the signed-request/approval proposal in
`docs/reviews/QUORUM-SIGNED-FORMATS-PROPOSAL.md`, adapted to bind a v1 owner-only
manifest instead of a v2 sharing policy. Alessandra's explicit confirmation of
this owner-only adaptation is still pending.
