# Ciphertext storage increment

> Historical reasoning/evidence retained on 2026-11-27. This is not current operational guidance; use the [documentation index](../../README.md).

Date: 2026-11-25. Owner: Fabio. Scope approved by Fabio: storage.py with isolated MinIO tests, independent of pending application migrations.

## Design and interfaces

Use the standard boto3 S3 client with explicit runtime credentials, fixed bucket, path-style addressing and signature v4. Do not create another Settings class or modify Matilde's configuration. The caller injects the existing Settings values after integration. No administrator credentials or ambient AWS credential fallback.

CiphertextStorage exposes put(file_id, ciphertext), get(file_id), delete(file_id). UUID-based keys are files/<uuid>/1/content.bin; revision 1 matches this increment. Original names/MIME never become object paths or S3 metadata. Put accepts bytes from 16 through 10,485,776 bytes. Conditional IfNoneMatch=* prevents silent replacement. Get checks size and closes its response body on success/failure. Delete is idempotent and only for explicitly authorized caller workflows; the adapter cannot infer upload ownership/state.

Failures become safe StorageUnavailable, StorageConflict or StoredObjectMissing exceptions. A network error does not prove an upload failed; callers retain pending state and reconcile rather than deleting blindly. The API's durable idempotency, session authorization, signatures/hashes, KMS and audit remain outside this module. Single PUT, no bucket administration or object listing. In-memory bounded payloads are an explicit first-increment tradeoff, not a global concurrency/memory limit.

Transport defaults: connect timeout 5 seconds, read timeout 15 seconds, one total SDK attempt (no automatic retry), TLS verification enabled. Plain HTTP is accepted only for loopback development endpoints. HTTPS remote endpoints need trusted certificates. These client timeouts do not constitute a whole-request deadline.

## Steps

- [x] Pin boto3 in a separate backend/requirements-storage.txt; do not overwrite Matilde's requirements.
- [x] Add backend/tests/test_storage.py covering conditional writes, UUID paths, size bounds, closed bodies and safe failures; run before implementing.
- [x] Add backend/app/storage.py and verify offline tests.
- [x] Add an opt-in integration script: restricted-credential round trip, duplicate-write refusal, cleanup and missing object. Use synthetic bytes only; not a claim of AES encryption or API authorization.
- [x] Run local MinIO integration and document exact results and handover.

Validation on 2026-11-25: 14 isolated tests passed; the real MinIO round trip, original-byte preservation after a rejected duplicate write, repeated deletion and missing-key checks passed with restricted credentials. Synthetic content was removed. Integration target and remaining API/KMS/configuration duties are documented in backend/STORAGE.md. No existing backend-branch files were overwritten and no commit/push was performed.

Reference: [AWS S3 put_object](https://docs.aws.amazon.com/boto3/latest/reference/services/s3/client/put_object.html), [get_object](https://docs.aws.amazon.com/boto3/latest/reference/services/s3/client/get_object.html). Compare conditional-write behavior against the actual MinIO instance, not only AWS documentation.
