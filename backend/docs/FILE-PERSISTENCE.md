# Owner-only encrypted file persistence

`app.files.persistence_models` adds `encrypted_files` and
`encrypted_upload_operations` to the existing SQLAlchemy metadata. Legacy
plaintext `files` rows are neither read nor rewritten. Files default to PENDING;
only ACTIVE rows are returned by owner-scoped file read/list methods. IDs remain
reserved permanently, including failed and tombstoned files. No cleanup, key
provisioning, object deletion or automatic recovery worker is implemented.

`SqlUploadRepository` requires explicit positive lease, pending quota and active
quota configuration. Reservations lock the owner's user row before checking
limits; pending reservations also consume future active capacity. The global
file primary key and operation file uniqueness prevent reuse across owners or
operations. Operations use the owner and operation UUID as their composite key.
Identical retries return their stored record; changed fingerprints or identities
conflict. All unresolved and terminal operation rows are retained indefinitely.

Acquisition and progress lock the operation and resource rows. Production lease
time comes from PostgreSQL `clock_timestamp()`, including after lock acquisition;
every checkpoint, activation, failure and live-reservation check compares owner,
operation, fingerprint, file, token, pending state, expiry and tombstone state.
An expired token cannot progress. Release checks the token and full identity so
that an old worker cannot clear a newer lease. Checkpointed KE envelopes are
immutable and validated by the existing Transit envelope validator. Raw RSA
wrappers, plaintext metadata and filenames are never persisted here.

Activation writes canonical encrypted artifacts, calls the shared
`app.auth.audit.record_audit_event(..., commit=False)`, and marks both file and
operation complete in one transaction. Failure similarly appends the shared
failure event and marks the resource FAILED. Audit failure rolls the whole
transaction back. The operation row lock and pending-state transition prevent
a repeated completion from appending a second event; completed retries use
owner-scoped lookup. Audit metadata binds the owner actor, operation UUID,
resource UUID and revision without copying submitted contents into the log.
The shared audit writer remains the team's provisional writer and format.

SQLAlchemy failures are translated to safe dependency exceptions. Reservation
constraint races are reconciled using authoritative owner-scoped operation and
permanent file lookups; unconfirmed outcomes remain unavailable.

## Verification boundary

`tests/test_file_repository.py` uses SQLite solely as an isolated unit fixture,
with an explicitly injected synthetic clock and audit writer. The production
default rejects SQLite and always uses the shared PostgreSQL audit writer.
Tests cover ownership, conflicts, quotas, checkpoint validation/immutability,
leases and expiry, stale release, tombstones, terminal failure, completion
replay and a real SQL audit insert rolled back with failed activation.

These SQLite tests do **not** validate PostgreSQL locking or durability.
`test_postgres_owner_repository.py` additionally runs only with an explicit
disposable PostgreSQL `*_test` database: eight competing reservations/acquisitions,
shared audit rollback/activation, owner quotas and actual per-table grant checks.
The latter creates a temporary role inside a rolled-back transaction.

The [completion validation](../../docs/reviews/BACKEND-COMPLETION-VALIDATION-2026-11-27.md)
records the real disposable PostgreSQL run and fresh Alembic upgrade. These cases
do not establish crash/power-loss durability, cross-process stress, lost commit
acknowledgement reconciliation or production-service integration.
