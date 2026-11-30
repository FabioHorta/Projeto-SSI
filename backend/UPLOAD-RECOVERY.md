# Upload coordination and client-assisted recovery

Owner: Fabio. Implemented against mandatory interfaces on 2026-11-26. No persistent adapter, real cryptographic verifier, audit writer, wrapping gateway deployment or router binding is supplied by this increment. Production defaults are deliberately absent.

## Modules and entry point

- app/files/upload_coordinator.py: UploadCoordinator.upload(owner_id, operation_id, parts) returns the existing UploadResult or raises a safe FileServiceError.
- app/files/upload_ports.py: typed internal records and mandatory repository/crypto/wrapping/storage interfaces. These are not ORM models or new normative wire schemas.
- tests/upload_fakes.py: synthetic test doubles only; application code never imports them.

The coordinator implements only the upload method, not the entire FileService. A future concrete request-scoped service must compose this coordinator with owner-scoped read/list/status/metadata methods and the existing router. No changes were made to Benedita's schemas, Matilde's models/config/main/migrations, Alessandra's crypto or Daniel's audit implementation.

## Flow and invariants

1. Copy/revalidate the parsed payload, verify manifest owner against the authenticated UUID and obtain actual JCS bytes through the injected crypto interface.
2. Bind returned canonical bytes to the parsed values and compute a versioned SHA-256 fingerprint over length-prefixed canonical manifest, canonical encrypted metadata, content bytes, decoded signature and decoded RSA wrapper. Multipart framing is excluded. This internal fingerprint is not a signature or replacement for JCS.
3. Look up the owner-scoped operation. Different structurally valid data on an existing key returns UPLOAD_CONFLICT/409 before digest/signature checks; malformed schemas still fail before lookup. Identical completed/failed retries return the cached outcome with no new signature/key lookup, wrapping, writes or success event. Canonicalisation is still required to compare the fingerprint.
4. For new/pending work, check content, canonical metadata and RSA-wrapper hashes, then invoke actual trusted versioned-key/signature verification. Invalid new input returns INVALID_UPLOAD/422. Detect accidental payload mutation by the crypto dependency before proceeding.
5. Obtain confirmed atomic reservation, then a current fenced lease. No KMS/storage side effect occurs before confirmed reservation. If reservation commit is unknown, return SERVICE_UNAVAILABLE/503, not an unconfirmed accepted operation.
6. Reuse the stored KMS envelope, or protect the 384-byte RSA wrapper through a trusted live-reservation gateway and checkpoint only the KE-protected envelope. Never persist the raw RSA wrapper here. Unknown wrap/checkpoint results remain pending.
7. Probe bounded storage: matching existing ciphertext allows continuation; missing content permits conditional creation. An unknown PUT result or conflict remains pending for a later read. Different content requests durable terminal failure/quarantine, never overwrite/delete.
8. Request one fenced transaction that stores encrypted artifacts, writes the unique durable audit event, activates the file and completes the operation. Only a validated completed record with an ACTIVE owner-only file permits a successful UploadResult.
9. Release the lease best-effort, without releasing a newer worker's lease. Expiring persistent leases are mandatory for crash recovery; no real expiry mechanism is implemented by the coordinator.

## Failure matrix

| Failure | Result | Recovery |
| --- | --- | --- |
| Owner mismatch | 403, no reservation/KMS/storage effect | Correct the authenticated request |
| Invalid new signature/hash/key binding | 422, no new reservation/KMS/storage effect | Correct upload; do not substitute a fake verifier |
| Same known operation with different parsed data | 409 | Original logical upload must retain its exact original parts |
| New reservation acknowledgement lost | 503, no KMS/storage effect | Retry same operation; authoritative lookup finds any committed reservation |
| Another worker holds the lease | Pending | Later retry/status check; never steal a live lease |
| KMS, storage read/write or envelope checkpoint unavailable/unknown after reservation | Pending | Same-payload retry reads the recorded checkpoint/storage before acting |
| Ciphertext saved, PUT response lost | Pending | Existing matching bytes complete later without another PUT |
| Audit/activation unavailable | Pending, no confirmed success | Fenced transactional retry; audit and activation must be atomic |
| Activation committed but response lost | Pending response is allowed | Next retry finds completed result; no second success audit |
| Existing different ciphertext | UPLOAD_FAILED after durable failure/quarantine | Preserve object/evidence; no automatic cleanup or key deletion |
| Old worker fence no longer valid | Pending, no allowed DB progression | Adapter rejects stale checkpoint/activation/release; current worker owns progress |

No automatic retry/backoff/sleep loop is added. Frontend retry/poll limits remain those in the owner-only contract. A pending response does not grant download access. In particular, the internal UploadRecord may contain an envelope, but routes must serialize only the normative status fields, never this internal record wholesale.

## Required persistent adapter: Matilde and Fabio

Implement UploadRepository with the existing SQLAlchemy engine/migration history:

- reserve: atomic owner/operation identity and fingerprint comparison; independent permanent file/revision uniqueness and deletion tombstones; quotas; no operation-key race between workers.
- lookup: scope every query to the authenticated owner, not to an untrusted manifest account. Do not leak another owner's record.
- acquire: bounded persistent lease using the database clock and a new fencing token, atomically granted only for pending operations. Agree the actual lease duration against measured dependency timeouts before deployment; this increment sets no numeric lease TTL.
- checkpoint_envelope, complete, fail: compare current token, expiry, owner/operation/file identity and pending state in the transaction. Reject stale work, never recreate deleted identities.
- release: condition on the same token; no stale worker may clear a newer lease. A lost release must eventually expire.
- retain unresolved operations; retain terminal results at least 24 hours; keep file uniqueness/tombstones independently. Do not silently reuse audit identities when operation records expire.

In-memory test locking is not proof of database concurrency, process-crash durability or real lease expiration. Apply migrations/review the real adapter before binding the router.

## Audit handover: Daniel and Matilde

complete must atomically persist the encrypted artifacts, append the shared durable success event, set the file ACTIVE and mark the operation completed. Use the same database transaction and Daniel's existing/planned writer, not a second chain or a callback after commit. Bind event idempotency to the logical upload (owner, operation and file/revision), not a globally assumed unique client operation UUID. fail similarly records the required failure event and terminal/quarantine state; unavailable audit cannot be treated as successful durable failure logging.

The coordinator deliberately does not prescribe Daniel's canonical audit bytes or create his event schema. If audit cannot share the activation transaction, the team must first design/review an equivalent durable protocol; calling two independent writes is insufficient.

## Crypto/wrapping handover: Alessandra and Fabio

UploadCrypto.canonicalize supplies actual RFC 8785 JCS for the exact validated manifest/envelope. UploadCrypto.verify checks the registered owner's versioned RSA/ECDSA key associations and actual signature/bindings. A key lookup failure raises UploadDependencyUnavailable, not success. Synthetic ASCII fixture serialization is test-only and is not a production JCS implementation.

ReservedKeyWrapping.protect must verify the live reservation/fence and tombstone before authorizing the per-file key operation. Existing KMS runtime/provisioner adapters are building blocks; this gateway is not yet implemented. Provisioning credentials stay in a separate trusted context. An uncertain wrap may be safely repeated only with the original wrapper and a still-authorized existing key, never blind key recreation. Production-like persistence receives the KE envelope, not the raw RSA ciphertext.

## Client/UI and recovery limitation

Chloe must retain/reuse the same operation UUID, file UUID and encrypted parts for retries, and display pending without claiming a successful upload. The coordinator currently needs those original parts again. It cannot independently resume all work after a browser crash: no autonomous worker or durable full-payload staging is shipped. Losing the original parts before a sufficient checkpoint may require operator resolution; unresolved reservations are retained.

Benedita reviews the state/error contract and integration. File sharing, threshold sessions and cryptographic deletion remain separate phase-2 work. This coordinator has no delete/rotate/export capability and intentionally performs no garbage collection.

## Evidence

The 23 recovery cases passed together with all existing backend tests: 97 tests plus 12 subtests passed. One existing Starlette/httpx deprecation warning remains; no dependency change was made for it. A read-only AI review found no important issue; its error-precedence ambiguity was resolved with a failing-then-passing test. Review did not exercise real infrastructure or constitute human approval of the adapters.

Run from backend/:

```powershell
python -m pytest tests/test_upload_coordinator.py tests/test_file_policies.py tests/test_file_router.py -q
```
