# File lifecycle workers: KE provisioning, cryptographic deletion and checkpoint upload

Date: 2026-11-27. Owner: Fábio. Status: implemented and tested against a disposable PostgreSQL and in-memory KMS/storage doubles. Not deployed, and not exercised against the real OpenBao, MinIO or Supabase.

These components run **outside** the web backend, each with its own credentials. The web runtime keeps only its existing encrypt/decrypt KMS identity.

## KE provisioning (`app/files/provisioner.py`)

A verified upload reservation is a `pending` row in `encrypted_upload_operations`. The worker:

1. Leases the oldest such row whose file is `PENDING`, not tombstoned, has an active owner and has no protected envelope. It uses `FOR UPDATE SKIP LOCKED` and the database clock.
2. Re-checks the live lease, calls `KeyProvisioner.ensure_key`, then re-checks the lease again.
3. Releases its own lease.

It never marks a file `ACTIVE`: the browser repeats the same upload, and that retry performs the wrapping, storage and audited activation. A KMS failure keeps the lease until it expires (120 s), which spaces out retries for that file.

## Cryptographic deletion (DEC4) (`SqlUploadRepository` deletion methods, `app/files/deletion.py`)

`request_owner_deletion(owner, file)` runs in one transaction. It writes the `file.delete.intent` audit event, sets the file to `TOMBSTONED` (inaccessible immediately) and inserts a `file_deletions` row that fixes the KE version read from the envelope. If the audit write fails, nothing changes.

The deletion worker advances one confirmed step at a time:

| State | Step | Confirmation before advancing |
| --- | --- | --- |
| `KE_DESTRUCTION_PENDING` | `KeyDestroyer.destroy` deletes every version of `file-<uuid>` | `GET` on the key returns 404 |
| `CLEANUP_PENDING` (`LIMPEZA_PENDENTE`) | Delete the ciphertext object | A read returns "missing" |
| `DELETED` (`ELIMINADO`) | Final state; stored envelope, manifest, metadata and signature are cleared | — |

Each transition writes its audit event in the same transaction (`file.delete.ke_destroyed`, `file.delete.completed`). If a step cannot be confirmed, the file stays blocked in its current state and is retried once the lease expires. A stale lease cannot advance a step.

**Owner-only route:** `POST /files/{id}/deletion` now accepts an authenticated, CSRF-protected
`SignedOwnerDeletion` body. The closed `signed_request` is canonicalised with RFC 8785 and must
contain `domain: ssi-delete-request-v1`, `action: delete`, the file/revision/owner, the registered
signing-key ID, a random 32-byte nonce, an expiry no more than five minutes ahead, and the SHA-256
digest of the stored canonical owner manifest. The detached signature is base64url raw ECDSA
P-256 `r || s` (64 bytes). The backend resolves the public key from that owner's active key
registry, verifies the signature and context, then calls `request_owner_deletion` with audit
metadata. A successful response is `202` with `KE_DESTRUCTION_PENDING`; the existing separate
deleter worker performs the irreversible work asynchronously. This owner-only format follows the
repository's signed-request proposal and still needs Alessandra's explicit confirmation.

**Not covered yet:**

- **Collective deletion** (owner + k−1 approvals, quorum deadline, invalidating stale approvals) remains unsupported until sharing policy, request and approval tables exist.

## Checkpoint upload (DEC6) (`app/audit_checkpoints.py`)

`SupabaseCheckpointStore.put(chain_id, sequence, document)` POSTs a signed document under `<chain-id>/<12-digit-sequence>-<sha256>.json` with `x-upsert: false`, over HTTPS without redirects. The publishable key and the scoped uploader session are distinct inputs. An existing object raises `CheckpointAlreadyStored` for the verifier to compare. Any unconfirmed write raises `CheckpointUnavailable` and the checkpoint stays `PENDENTE`. The writer handles signing and status tracking. [Hosted configuration and credential handoff](../../security/supabase/README.md).

## Sharing envelopes (`app/files/envelopes.py`)

`EnvelopeProtection.protect(lease, envelopes)` Transit-encrypts each participant's 384-byte RSA
ciphertext under the file's KE while the upload reservation is live.

- **Direct sharing:** the ciphertext is one DEK wrapper per recipient.
- **Threshold sharing:** the ciphertext is one Shamir share per participant, with `share_index` 1..n.
- **Binding:** each envelope is bound through AES-GCM associated data to `file | participant | share index`.
  Presenting one participant's envelope as another's, or under another file, fails in OpenBao.
- **Unwrapping:** `unwrap(file_id, participant_id, share_index, protected)` removes only that layer.
  The caller must check membership first.
- **Deletion:** destroying the KE makes every envelope of the file unrecoverable.
- **Requires:** `TransitKms.wrap/unwrap(..., associated_data)`.
  Verified on OpenBao 2.7.3 (`infra/file-demo.py scenario envelopes`).

## Deletion safety

- **Authorisation:** before destroying a KE, the worker calls `DeletionAuthorization`.
  - Owner-only files: requester must equal owner, and the file must be `TOMBSTONED`.
  - `direct`/`threshold` files: refused until a `quorum_verifier(context)` is supplied.
    It must re-verify the stored signed request and the owner + k−1 approvals.
- **Provisioning grace:** the worker waits until no upload operation of the file had activity in the
  last 30 s, which is longer than the provisioner's 10 s KMS timeout. A delayed key creation therefore
  cannot land after destruction.
- **Re-confirmation:** the cleanup step re-confirms that the KE is absent, destroying it again if needed.

## Dual write-once checkpoint anchors (`app/audit_checkpoints.py`)

`DualCheckpointStore` publishes identical signed bytes to both destinations:

- `SupabaseCheckpointStore`: private Storage bucket, insert-only uploader session and publishable key.
- `ObjectLockCheckpointStore`: S3/MinIO bucket with Object Lock in COMPLIANCE mode.

The verifier reads and lists both destinations for the checkpoint sequence. A missing copy,
different bytes, different object inventories, or more than one object for the sequence fails closed.
Retries after a partial write keep the signed bytes pending; an existing content-addressed object is
accepted only after both read-only views confirm the same bytes and a single-object sequence.

Objects are named `<chain_id>/<12-digit sequence>-<sha256>.json`. The independent verifier still
keeps its own public key and monotonic state. Dual storage detects destination drift; it does not
protect against an administrator who can change both storage policies or the trusted verifier key.

The file demo's `cloud_audit_anchor` writer has only PutObject/PutObjectRetention. Separate
`cloud_audit_confirm` and `cloud_audit_verifier` identities have GetObject/ListBucket only, scoped to
the audit chain prefixes. In `scenario worm`, the read-only verifier checks exact bytes and sequence
inventory; the MinIO administrator still cannot delete the object, bypass retention or shorten it.

## Independent audit checkpoint jobs

`scripts.run_audit_checkpoint_job publisher` and `scripts.run_audit_checkpoint_job monitor` are
separate long-running processes. Run them under separate operating-system identities and with
separate durable state directories. The publisher state contains pending signed bytes and the last
confirmed object; the monitor state is its independently retained reference. The monitor also needs
read-only access to the publisher state and the audit database. Do not mount either state directory
into the web application. Each process writes `health.json` beside its `AUDIT_JOB_STATE`, so use
different directories.

Optional: `AUDIT_ALERT_WEBHOOK_FILE` is the absolute path of a protected file, outside Git, holding an
HTTPS webhook URL (for example a Discord channel webhook). When set, each health-state change (OK to
problem, and back) posts one short message with the mode, time and the sanitised problem text. A repeated
failure sends nothing new, and a delivery failure is recorded as `alert_delivery` in `health.json`
without stopping the job. The URL is a credential: anyone holding it can post to the channel.

Both processes require `AUDIT_JOB_STATE`, `AUDIT_CHAIN_ID`, `AUDIT_DATABASE_URL`,
`AUDIT_MINIO_ENDPOINT`, `AUDIT_MINIO_BUCKET`, `AUDIT_MINIO_CA_FILE`,
`AUDIT_SUPABASE_URL`, `AUDIT_SUPABASE_BUCKET`, and `AUDIT_SUPABASE_PUBLISHABLE_KEY`.
The publisher requires MinIO write credentials (`AUDIT_MINIO_WRITE_ACCESS_KEY`,
`AUDIT_MINIO_WRITE_SECRET_KEY`), a distinct read-only confirmation identity
(`AUDIT_MINIO_CONFIRM_READ_ACCESS_KEY`, `AUDIT_MINIO_CONFIRM_READ_SECRET_KEY`), Supabase uploader
and read-only confirmation token files (`AUDIT_SUPABASE_UPLOADER_TOKEN_FILE`,
`AUDIT_SUPABASE_CONFIRM_TOKEN_FILE`), and `AUDIT_SIGNING_KEY_FILE`.
The monitor instead requires its own read-only MinIO identity (`AUDIT_MINIO_READ_ACCESS_KEY`,
`AUDIT_MINIO_READ_SECRET_KEY`), its independently held Supabase verifier token
(`AUDIT_SUPABASE_VERIFIER_TOKEN_FILE`), `AUDIT_PUBLIC_KEY_FILE`, and `AUDIT_PUBLISHER_STATE`.
The publisher's confirmation identities cannot mutate either store; its private signing key remains
exclusive to the publisher. The monitor's credentials and trusted key must remain separate.
Both storage buckets must exist before starting the jobs.

Install the storage extra in the backend environment with `pip install -r requirements-storage.txt`.
Set the process variables from the reviewed secret manager, then start each process from `backend/`:

```powershell
python -m scripts.run_audit_checkpoint_job publisher
python -m scripts.run_audit_checkpoint_job monitor
```

For a one-shot check use `--once`; the process exits nonzero when the job reports a problem. The
monitor rejects missing or altered bytes, divergent sequence inventories, forks, stale checkpoints,
sequence/anchor rollback, conflicts with its prior reference, and successful deletion intents with
no matching completion within 300 seconds. It refreshes its independent reference only after
verifying both stores; an overdue deletion is still alerted after the valid reference is retained.
The health check is available to a process supervisor with `--healthcheck`; it reports healthy only
while the corresponding `health.json` is less than 90 seconds old. Alert on nonzero exits,
`ok: false`, or a failed health check. These jobs are not yet wired into the main Compose stack or an
external alerting service.

## Credentials and deployment

Realised in the isolated file demo ([infra/FILE-DEMO.md](../../infra/FILE-DEMO.md)), where both workers run with these identities. The project's own OpenBao/MinIO/PostgreSQL were not changed.

| Worker | KMS policy | Database | Storage |
| --- | --- | --- | --- |
| provisioner | `cloud-kms-provisioner` (exists) | Dedicated role: `SELECT` on users/files/operations and `UPDATE` of operation lease columns | None |
| deleter | `cloud-kms-deleter` (policy defined in `infra/kms-workloads.py`; **not yet created in OpenBao**) | Dedicated role: `SELECT`/`UPDATE` on `file_deletions`, `UPDATE` of artifact columns on `encrypted_files` | A credential with `DeleteObject` on the ciphertext bucket only |

The web runtime role (`cloud_app`) receives only `SELECT, INSERT` on `file_deletions`.

Start a worker with `python -m scripts.run_lifecycle_worker provisioner|deleter` (from `backend/`). It reads only the explicit variables listed in that script. Creating the deleter AppRole, the two database roles and the storage deleter credential are operational steps that still need to be performed and reviewed.
