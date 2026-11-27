# Ciphertext storage adapter implementation

Date: 2026-11-25. Direct AI user: Fabio. Human review/corrections: pending review of generated implementation.

## Prompt and scope

The assistant proposed implementing storage.py with isolated storage tests while database migrations remained pending. Fabio replied "okay podes". Scope: a reusable backend storage module and tests, not API routes or replacing Matilde's configuration.

## AI response and implementation

Added backend/app/storage.py, backend/tests/test_storage.py, an opt-in backend/scripts/check_storage.py, a separate pinned boto3 dependency file, implementation plan and English integration documentation. Explicit injected restricted credentials/bucket, UUID-derived keys, 16 to 10,485,776-byte bounds, conditional writes, safe dependency errors and response cleanup. Explained these boundaries before implementation. No root fallback, bucket administration, alternate Settings class or database engine.

## Actual evidence and corrections

The initial tests failed before the module existed. After implementation, tests passed. A further test exposed an unhandled error while closing a response; that error was sanitized, then all 14 tests passed. Real local MinIO integration using the restricted identity passed put/get with exact bytes, duplicate-write rejection, original content preservation, repeated deletion and missing-object behavior. Synthetic content was removed. The test uses random synthetic bytes and is not evidence of browser AES encryption.

## Limitations and review

Matilde must integrate settings/dependencies and reuse this module from the authorized file router. No routes, migration execution, session checks, signature validation, KMS, durable operation idempotency or audit activation were implemented in this increment. Failed PUT outcomes may be unknown; caller reconciliation is required. Storage uses bounded in-memory payloads, so API concurrency/memory limits remain necessary. Review exception mapping, SDK parameters and cleanup/state ownership before integration. No commit or push was performed.

Primary references: [AWS S3 put_object](https://docs.aws.amazon.com/boto3/latest/reference/services/s3/client/put_object.html), [get_object](https://docs.aws.amazon.com/boto3/latest/reference/services/s3/client/get_object.html). Local compatibility was verified against this project's actual MinIO, not inferred solely from AWS documentation.
