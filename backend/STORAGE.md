# Ciphertext storage adapter

Owner: Fabio. The independent module is ready for review and handover to Matilde's backend branch. It does not include file routes, migrations or another Settings class.

Update 2026-11-26: native MinIO TLS is active. Use the optional explicit `ca_bundle` argument and the separately generated TLS runtime environment; see [TLS runbook](../infra/MINIO-TLS.md). Existing HTTP-only operator/persistence tools refuse the TLS deployment. The examples below require the corresponding reviewed Settings wiring, not administrative credentials.

## Interface and parameters

```python
from uuid import UUID
from app.storage import create_storage

# Values come from the existing Settings class after Matilde integrates these fields.
storage = create_storage(
    endpoint=settings.minio_endpoint,
    access_key=settings.minio_access_key,
    secret_key=settings.minio_secret_key,
    bucket=settings.minio_bucket,
    ca_bundle=settings.minio_ca_bundle,
)
storage.put(file_id, ciphertext_bytes)
ciphertext_bytes = storage.get(file_id)
storage.delete(file_id)
```

The example is an integration target, not a claim those settings exist yet. SecretStr settings must be explicitly unwrapped for the SDK without logging them. Use the restricted MINIO_ACCESS_KEY/MINIO_SECRET_KEY from .env.backend; never fall back to root credentials. Factory parameters are required and the client does not consult ambient credentials. Keep one reusable client per process; these synchronous operations must not block an async event loop (use sync FastAPI handlers or an appropriate thread offload).

| Parameter or behavior | Meaning |
| --- | --- |
| endpoint | S3 origin; HTTPS with certificate verification, or loopback HTTP for development only |
| ca_bundle | Optional readable CA certificate file path for HTTPS; no boolean verification bypass. Absent means normal system verification |
| access_key / secret_key | Explicit restricted application credentials, not browser credentials |
| bucket | Fixed provisioned bucket; the adapter cannot choose buckets per operation |
| file_id | Python UUID, from validated server state; raw paths and filenames are rejected |
| object path | files/<uuid>/1/content.bin, revision 1; no original filename or MIME |
| put bound | 16 through 10,485,776 bytes: AES-GCM tag minimum and approved 10 MiB plaintext plus 16-byte tag maximum |
| IfNoneMatch=* | Conditional single PUT, refusing replacement of an existing object |
| timeout | 5-second connection and 15-second read timeout; not an overall operation deadline |
| retry policy | One total SDK attempt; caller owns durable idempotency and reconciliation |
| addressing/signature | Path-style S3 and SigV4 for the MinIO endpoint |
| SDK checksums | Optional automatic checksum negotiation limited to when required; application manifest hashes/signatures remain mandatory above this layer |

`get` reads at most the approved limit plus one byte, checks the response size and closes its body on success or failure. Payloads are bounded in-memory bytes; enforce concurrency/request limits above this adapter. The storage layer cannot establish that bytes are properly encrypted, signed or authorized.

## Safe errors and integration duties

- StorageConflict: existing object or concurrent conditional write. Do not overwrite/delete it to retry. Resolve through the API's operation record and validated fingerprint.
- StoredObjectMissing: NoSuchKey from a read. The API must authorize first and apply its common missing/inaccessible-resource response policy.
- StorageUnavailable: dependency/permission/network/read failure with safe text. A failed PUT may have reached the server; keep an unresolved operation pending and reconcile, rather than unconditionally deleting.
- ValueError: invalid internal inputs; the API validates client input before calling the adapter.

Callers must apply session/owner policy, multipart and total-body limits, crypto verification, KMS wrapping, persistence/activation and durable audit. Never use S3 listing to implement user-visible file lists. The adapter stores only content bytes: encrypted metadata/manifests/wrappers follow the shared database/API contract. Deleting ciphertext is not cryptographic key destruction. Private bucket access also does not replace API authorization.

## Verification

From backend/ with the selected Python virtual environment:

```powershell
python -m pip install -r requirements-storage.txt
python -m unittest discover -s tests -p test_storage.py
python scripts/check_storage.py
```

The explicit integration script reads the generated repository-root .env.backend (or --env-file), creates a fresh UUID object of synthetic random bytes and removes it afterwards. It checks exact-byte round trip, conditional duplicate-write rejection, preservation of the original bytes, idempotent deletion and a missing-object result. It does not run application migrations or use administrator access. If the initial PUT outcome is unknown, it intentionally avoids blind compensation.

On 2026-11-25 the real local MinIO test passed with restricted credentials. Tests do not establish browser encryption, authentication, KMS, upload operation idempotency or a complete API flow. Dependencies must be merged with Matilde's requirements during integration; do not replace her dependency file.

References: [S3 conditional writes](https://docs.aws.amazon.com/boto3/latest/reference/services/s3/client/put_object.html), [S3 download response](https://docs.aws.amazon.com/boto3/latest/reference/services/s3/client/get_object.html). Conditional-write behavior was also checked against the actual local MinIO instance.
