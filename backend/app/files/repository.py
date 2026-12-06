"""Transactional reservations and fenced progress using the database clock."""

from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import hashlib
import re
from uuid import UUID, uuid4

import rfc8785
from cryptography.exceptions import InvalidSignature
from sqlalchemy import func, or_, select, tuple_
from sqlalchemy.exc import SQLAlchemyError

from app.auth.audit import record_audit_event
from app.auth.key_registry import resolve_historical_public_key, verify_raw_signature
from app.kms import _ciphertext
from app.models import User, AuditOutcome
from app.storage import object_key
from .interfaces import FileListItem, FileListPage
from .permissions import ResourceNotAccessible
from .persistence_models import EncryptedFile, FileDeletion, UploadOperation
from .upload_ports import (
    DeletionContext,
    DeletionLease,
    UploadIdentity,
    UploadRecord,
    UploadLease,
    UploadDependencyUnavailable,
    UploadReservationConflict,
    SharedProvisioningLease,
    SharedActivationLease,
)
from .sharing_models import (
    CollectiveDeletionApproval, CollectiveDeletionRequest, SharedFile,
    SharedFileDeletion, SharedRecipient,
)
from .sharing_schemas import (
    CollectivePolicy, DeleteApprovalObject, DeleteRequestObject, DirectPolicy, SharedManifest,
)


class SqlUploadRepository:
    def __init__(
        self, session_factory, *, lease_seconds, max_pending, max_active, audit_writer=record_audit_event, clock=None
    ):
        if any(type(n) is not int or n <= 0 for n in (lease_seconds, max_pending, max_active)) or not callable(
            audit_writer
        ):
            raise ValueError("Explicit positive upload limits and an audit writer are required.")
        self.sessions = session_factory
        self.lease_seconds, self.max_pending, self.max_active = lease_seconds, max_pending, max_active
        self.audit_writer, self.clock = audit_writer, clock

    @contextmanager
    def _transaction(self):
        try:
            with self.sessions() as db:
                if self.clock is None and db.bind.dialect.name != "postgresql":
                    raise UploadDependencyUnavailable()
                with db.begin():
                    yield db
        except SQLAlchemyError:
            raise UploadDependencyUnavailable() from None

    def _now(self, db):
        value = self.clock(db) if self.clock else db.scalar(select(func.clock_timestamp()))
        return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value

    @staticmethod
    def _operation(db, owner, operation, lock=False):
        query = select(UploadOperation).where(
            UploadOperation.owner_id == owner, UploadOperation.operation_id == operation
        )
        return db.scalar(query.with_for_update() if lock else query)

    @staticmethod
    def _identity(op):
        return UploadIdentity(op.owner_id, op.operation_id, op.file_id, op.fingerprint, op.revision)

    def _record(self, db, op):
        file = db.get(EncryptedFile, op.file_id) if op.status == "completed" else None
        if file is not None:
            db.expunge(file)
        return UploadRecord(self._identity(op), op.status, op.protected_envelope, file, op.error_code)

    def lookup(self, owner_id, operation_id):
        with self._transaction() as db:
            op = self._operation(db, owner_id, operation_id)
            return self._record(db, op) if op else None

    get_operation = lookup

    def reserve(self, identity):
        if (
            identity.revision != 1
            or not all(isinstance(v, UUID) for v in (identity.owner_id, identity.operation_id, identity.file_id))
            or not re.fullmatch("[0-9a-f]{64}", identity.fingerprint)
        ):
            raise UploadReservationConflict()
        try:
            with self._transaction() as db:
                owner = db.scalar(select(User).where(User.id == identity.owner_id).with_for_update())
                if owner is None or not owner.is_active:
                    raise UploadReservationConflict()
                op = self._operation(db, identity.owner_id, identity.operation_id, True)
                if op:
                    if self._identity(op) != identity:
                        raise UploadReservationConflict()
                    return self._record(db, op)
                # Shared and owner-only files share KMS key and object names, so one id may exist in one table only.
                if db.get(EncryptedFile, identity.file_id) is not None or db.get(SharedFile, identity.file_id) is not None:
                    raise UploadReservationConflict()
                pending = db.scalar(
                    select(func.count())
                    .select_from(EncryptedFile)
                    .where(EncryptedFile.owner_id == identity.owner_id, EncryptedFile.status == "PENDING")
                )
                active = db.scalar(
                    select(func.count())
                    .select_from(EncryptedFile)
                    .where(EncryptedFile.owner_id == identity.owner_id, EncryptedFile.status == "ACTIVE")
                )
                if pending >= self.max_pending or pending + active >= self.max_active:
                    raise UploadReservationConflict()
                file = EncryptedFile(
                    id=identity.file_id, owner_id=identity.owner_id, revision=1, object_key=object_key(identity.file_id)
                )
                db.add(file)
                db.flush()
                op = UploadOperation(
                    owner_id=identity.owner_id,
                    operation_id=identity.operation_id,
                    file_id=identity.file_id,
                    revision=1,
                    fingerprint=identity.fingerprint,
                )
                db.add(op)
                db.flush()
                return self._record(db, op)
        except UploadDependencyUnavailable:
            # An integrity race is resolved only by authoritative owner-scoped reads;
            # all other unknown outcomes remain unavailable.
            existing = self.lookup(identity.owner_id, identity.operation_id)
            if existing is not None:
                if existing.identity != identity:
                    raise UploadReservationConflict() from None
                return existing
            with self._transaction() as db:
                if db.get(EncryptedFile, identity.file_id) is not None:
                    raise UploadReservationConflict() from None
            raise

    def acquire(self, identity):
        with self._transaction() as db:
            op = self._operation(db, identity.owner_id, identity.operation_id, True)
            if op is None or self._identity(op) != identity:
                raise UploadReservationConflict()
            file = db.scalar(select(EncryptedFile).where(EncryptedFile.id == identity.file_id).with_for_update())
            now = self._now(db)
            expiry = op.lease_expires_at
            if expiry is not None and expiry.tzinfo is None:
                expiry = expiry.replace(tzinfo=timezone.utc)
            if (
                op.status != "pending"
                or file.status != "PENDING"
                or file.tombstoned_at is not None
                or (expiry is not None and expiry > now)
            ):
                return None
            op.lease_token, op.lease_expires_at = uuid4(), now + timedelta(seconds=self.lease_seconds)
            op.updated_at = now
            return UploadLease(self._record(db, op), op.lease_token)

    def claim_for_provisioning(self):
        """Lease the oldest pending upload still needing its per-file KE, or None; only verified rows exist.
        A failed worker keeps the lease until expiry, which spaces out retries of the same file."""
        with self._transaction() as db:
            now = self._now(db)
            op = db.scalar(
                select(UploadOperation)
                .join(EncryptedFile, EncryptedFile.id == UploadOperation.file_id)
                .join(User, User.id == UploadOperation.owner_id)
                .where(
                    UploadOperation.status == "pending",
                    UploadOperation.revision == 1,
                    UploadOperation.protected_envelope.is_(None),
                    or_(UploadOperation.lease_expires_at.is_(None), UploadOperation.lease_expires_at <= now),
                    EncryptedFile.status == "PENDING",
                    EncryptedFile.tombstoned_at.is_(None),
                    User.is_active.is_(True),
                )
                .order_by(UploadOperation.updated_at, UploadOperation.operation_id)
                .limit(1)
                .with_for_update(of=UploadOperation, skip_locked=True)
            )
            if op is None:
                return None
            op.lease_token, op.lease_expires_at = uuid4(), now + timedelta(seconds=self.lease_seconds)
            op.updated_at = now
            return UploadLease(self._record(db, op), op.lease_token)

    def claim_shared_for_provisioning(self):
        """Lease one v2 shared upload reservation for the isolated key provisioner."""
        with self._transaction() as db:
            now = self._now(db)
            row = db.scalar(
                select(SharedFile)
                .where(
                    SharedFile.status == "PENDING_KEY",
                    SharedFile.provisioning_token.is_(None)
                    | (SharedFile.provisioning_expires_at <= now),
                )
                .order_by(SharedFile.created_at, SharedFile.file_id)
                .limit(1)
                .with_for_update(skip_locked=True)
            )
            if row is None:
                return None
            row.provisioning_token = uuid4()
            row.provisioning_expires_at = now + timedelta(seconds=self.lease_seconds)
            row.updated_at = now
            return SharedProvisioningLease(row.file_id, row.provisioning_token)

    def assert_shared_activation_live(self, lease: SharedActivationLease):
        """Fence envelope protection to the currently live shared-upload activation."""
        with self._transaction() as db:
            row = db.get(SharedFile, lease.file_id, with_for_update=True)
            now = self._now(db)
            expiry = row.activation_expires_at if row is not None else None
            expiry = self._utc(expiry) if expiry is not None else None
            if (row is None or row.status != "ACTIVATING" or row.activation_token != lease.token
                    or expiry is None or expiry <= now):
                raise UploadDependencyUnavailable()

    def assert_shared_provisioning_live(self, lease):
        with self._transaction() as db:
            row = db.get(SharedFile, lease.file_id, with_for_update=True)
            now = self._now(db)
            if (row is None or row.status != "PENDING_KEY" or row.provisioning_token != lease.token
                    or row.provisioning_expires_at is None or row.provisioning_expires_at <= now):
                raise UploadDependencyUnavailable()

    def finish_shared_provisioning(self, lease):
        with self._transaction() as db:
            row = db.get(SharedFile, lease.file_id, with_for_update=True)
            now = self._now(db)
            if (row is None or row.status != "PENDING_KEY" or row.provisioning_token != lease.token
                    or row.provisioning_expires_at is None or row.provisioning_expires_at <= now):
                raise UploadDependencyUnavailable()
            row.status = "KEY_READY"
            row.provisioning_token = row.provisioning_expires_at = None
            row.updated_at = now

    def release_shared_provisioning(self, lease):
        with self._transaction() as db:
            row = db.get(SharedFile, lease.file_id, with_for_update=True)
            if row is not None and row.status == "PENDING_KEY" and row.provisioning_token == lease.token:
                row.provisioning_token = row.provisioning_expires_at = None
                row.updated_at = self._now(db)

    def _live(self, db, lease):
        i = lease.record.identity
        op = self._operation(db, i.owner_id, i.operation_id, True)
        if op is None or self._identity(op) != i:
            raise UploadDependencyUnavailable()
        file = db.scalar(
            select(EncryptedFile)
            .where(EncryptedFile.id == i.file_id, EncryptedFile.owner_id == i.owner_id)
            .with_for_update()
        )
        expiry = op.lease_expires_at
        if expiry is not None and expiry.tzinfo is None:
            expiry = expiry.replace(tzinfo=timezone.utc)
        if (
            op.status != "pending"
            or op.lease_token != lease.token
            or expiry is None
            or expiry <= self._now(db)
            or file is None
            or file.status != "PENDING"
            or file.tombstoned_at is not None
        ):
            raise UploadDependencyUnavailable()
        return op, file

    def assert_live(self, lease):
        with self._transaction() as db:
            self._live(db, lease)

    def checkpoint_envelope(self, lease, envelope):
        try:
            _ciphertext(envelope)
        except ValueError:
            raise UploadDependencyUnavailable() from None
        with self._transaction() as db:
            op, file = self._live(db, lease)
            if op.protected_envelope is not None and op.protected_envelope != envelope:
                raise UploadReservationConflict()
            op.protected_envelope = envelope
            op.updated_at = self._now(db)

    def _audit_file_event(self, db, owner_id, file_id, action, outcome, metadata):
        """Write the audit row inside the caller's transaction; an audit failure aborts the change."""
        try:
            owner = db.get(User, owner_id)
            self.audit_writer(
                db,
                actor_id=owner_id,
                actor_label=owner.pseudonym if owner else None,
                action=action,
                resource_type="encrypted_file",
                resource_id=file_id,
                outcome=outcome,
                event_metadata=metadata,
                commit=False,
            )
        except Exception:
            raise UploadDependencyUnavailable() from None

    def _audit(self, db, op, success):
        self._audit_file_event(
            db, op.owner_id, op.file_id,
            "file.upload.completed" if success else "file.upload.failed",
            AuditOutcome.SUCCESS if success else AuditOutcome.ERROR,
            {"operation_id": str(op.operation_id), "revision": op.revision},
        )

    def complete(self, lease, artifacts):
        with self._transaction() as db:
            op, file = self._live(db, lease)
            if op.protected_envelope is None or op.protected_envelope != artifacts.envelope:
                raise UploadReservationConflict()
            if not all(
                isinstance(v, bytes) and v
                for v in (artifacts.canonical_manifest, artifacts.canonical_metadata, artifacts.signature)
            ):
                raise UploadDependencyUnavailable()
            self._audit(db, op, True)
            self._live(db, lease)
            file.canonical_manifest, file.canonical_metadata, file.signature = (
                artifacts.canonical_manifest,
                artifacts.canonical_metadata,
                artifacts.signature,
            )
            file.protected_envelope, file.status, file.activated_at = artifacts.envelope, "ACTIVE", self._now(db)
            op.status, op.completed_at = "completed", self._now(db)
            op.updated_at = op.completed_at
            op.lease_token = op.lease_expires_at = None
            db.flush()
            return self._record(db, op)

    def fail(self, lease):
        with self._transaction() as db:
            op, file = self._live(db, lease)
            self._audit(db, op, False)
            self._live(db, lease)
            file.status, op.status, op.error_code = "FAILED", "failed", "UPLOAD_FAILED"
            op.completed_at = op.updated_at = self._now(db)
            op.lease_token = op.lease_expires_at = None
            db.flush()
            return self._record(db, op)

    def release(self, lease):
        with self._transaction() as db:
            i = lease.record.identity
            op = self._operation(db, i.owner_id, i.operation_id, True)
            if op and self._identity(op) == i and op.lease_token == lease.token:
                op.lease_token = op.lease_expires_at = None
                op.updated_at = self._now(db)

    def get_file(self, owner_id, file_id):
        with self._transaction() as db:
            file = db.scalar(
                select(EncryptedFile).where(
                    EncryptedFile.owner_id == owner_id, EncryptedFile.id == file_id, EncryptedFile.status == "ACTIVE"
                )
            )
            if file:
                db.expunge(file)
            return file

    def database_now(self):
        """Return the database clock used for expiring signed file operations."""
        with self._transaction() as db:
            return self._now(db)

    def list_files(self, owner_id, *, after=None, limit):
        if type(limit) is not int or limit <= 0:
            raise ValueError("A positive page limit is required.")
        f = EncryptedFile
        query = select(f.id, f.owner_id, f.status, f.revision, f.sharing_mode, f.created_at).where(
            f.owner_id == owner_id, f.status == "ACTIVE"
        )
        if after is not None:
            query = query.where(tuple_(f.created_at, f.id) > tuple_(*after))
        with self._transaction() as db:
            rows = db.execute(query.order_by(f.created_at, f.id).limit(limit + 1)).all()
        items = [FileListItem(**row._mapping) for row in rows[:limit]]
        more = len(rows) > limit
        return FileListPage(items, (items[-1].created_at, items[-1].id) if more else None)


    # ---- Owner-only cryptographic deletion (DEC4) -------------------------------------------

    _DELETION_NEXT = {"KE_DESTRUCTION_PENDING": "CLEANUP_PENDING", "CLEANUP_PENDING": "DELETED"}
    _DELETION_AUDIT = {"KE_DESTRUCTION_PENDING": "file.delete.ke_destroyed", "CLEANUP_PENDING": "file.delete.completed"}

    @staticmethod
    def _utc(value):
        """Normalize database timestamps before comparing signed UTC expiries."""
        return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value

    def request_owner_deletion(self, owner_id, file_id, *, authorization=None, request_expires_at=None,
                               canonical_authorization=None, authorization_signature=None):
        """Block access, record intent and fix the KE generation in one transaction; idempotent per file.
        The caller must have verified the owner's signed request; collective files need sharing first."""
        with self._transaction() as db:
            # Lock the owner's file row, not the deletion row: the web runtime may INSERT deletions
            # but has no UPDATE on file_deletions, which PostgreSQL requires for FOR UPDATE.
            file = db.scalar(
                select(EncryptedFile)
                .where(EncryptedFile.id == file_id, EncryptedFile.owner_id == owner_id)
                .with_for_update()
            )
            if file is None:
                raise ResourceNotAccessible
            now = self._now(db)
            if request_expires_at is not None and now >= request_expires_at:
                raise UploadReservationConflict()
            existing = db.get(FileDeletion, file_id)
            if existing is not None:
                return existing.state
            if file.status != "ACTIVE" or file.sharing_mode != "owner_only":
                raise ResourceNotAccessible
            version = re.fullmatch(r"vault:v([1-9][0-9]{0,8}):.+", file.protected_envelope or "")
            if version is None:
                raise UploadDependencyUnavailable()
            self._audit_file_event(
                db, owner_id, file_id, "file.delete.intent", AuditOutcome.SUCCESS,
                {"revision": file.revision, "key_version": int(version.group(1)),
                 **(authorization or {})},
            )
            file.status, file.tombstoned_at = "TOMBSTONED", now
            db.add(FileDeletion(
                file_id=file_id, owner_id=owner_id, revision=file.revision, key_version=int(version.group(1)),
                state="KE_DESTRUCTION_PENDING", requested_at=now, updated_at=now,
                canonical_authorization=canonical_authorization,
                authorization_signature=authorization_signature,
            ))
            db.flush()
            return "KE_DESTRUCTION_PENDING"

    def deletion_state(self, owner_id, file_id):
        with self._transaction() as db:
            row = db.get(FileDeletion, file_id)
            return row.state if row is not None and row.owner_id == owner_id else None

    def claim_deletion(self):
        """Lease the oldest unfinished deletion step; a failed step is retried after its lease expires."""
        with self._transaction() as db:
            now = self._now(db)
            row = db.scalar(
                select(FileDeletion)
                .where(
                    FileDeletion.state.in_(tuple(self._DELETION_NEXT)),
                    or_(FileDeletion.lease_expires_at.is_(None), FileDeletion.lease_expires_at <= now),
                )
                .order_by(FileDeletion.updated_at, FileDeletion.file_id)
                .limit(1)
                .with_for_update(skip_locked=True)
            )
            if row is None:
                return None
            row.lease_token, row.lease_expires_at = uuid4(), now + timedelta(seconds=self.lease_seconds)
            row.updated_at = now
            return DeletionLease(row.file_id, row.owner_id, row.state, row.key_version, row.lease_token)

    def claim_shared_deletion(self):
        """Lease one quorum-authorized shared-file deletion step."""
        with self._transaction() as db:
            now = self._now(db)
            row = db.scalar(
                select(SharedFileDeletion)
                .where(
                    SharedFileDeletion.state.in_(tuple(self._DELETION_NEXT)),
                    or_(SharedFileDeletion.lease_expires_at.is_(None),
                        SharedFileDeletion.lease_expires_at <= now),
                )
                .order_by(SharedFileDeletion.updated_at, SharedFileDeletion.file_id)
                .limit(1)
                .with_for_update(skip_locked=True)
            )
            if row is None:
                return None
            row.lease_token = uuid4()
            row.lease_expires_at = now + timedelta(seconds=self.lease_seconds)
            row.updated_at = now
            return DeletionLease(row.file_id, row.owner_id, row.state, row.key_version,
                                 row.lease_token, source="shared")

    def _live_shared_deletion(self, db, lease):
        row = db.get(SharedFileDeletion, lease.file_id, with_for_update=True)
        expires = row.lease_expires_at if row is not None else None
        if expires is not None and expires.tzinfo is None:
            expires = expires.replace(tzinfo=timezone.utc)
        if (row is None or row.state != lease.state or row.lease_token != lease.token
                or expires is None or expires <= self._now(db)):
            raise UploadDependencyUnavailable()
        file = db.get(SharedFile, lease.file_id, with_for_update=True)
        if (file is None or file.status != "DELETE_PENDING" or file.tombstoned_at is None
                or file.owner_id != row.owner_id or file.key_version != row.key_version):
            raise UploadDependencyUnavailable()
        return row, file

    def shared_deletion_context(self, lease):
        with self._transaction() as db:
            row, file = self._live_shared_deletion(db, lease)
            return DeletionContext(
                file_id=row.file_id, requested_by=row.owner_id, file_owner=file.owner_id,
                sharing_mode=file.sharing_mode, file_status="TOMBSTONED", state=row.state,
            )

    def verify_shared_deletion_quorum(self, context):
        """Re-verify persisted owner authorization and distinct participant signatures in the worker."""
        try:
            with self._transaction() as db:
                deletion = db.get(SharedFileDeletion, context.file_id)
                file = db.get(SharedFile, context.file_id)
                if (deletion is None or file is None or file.status != "DELETE_PENDING"
                        or deletion.state not in self._DELETION_NEXT
                        or deletion.owner_id != file.owner_id):
                    return False
                operation = db.get(CollectiveDeletionRequest, deletion.request_id)
                if (operation is None or operation.state != "AUTHORIZED"
                        or operation.file_id != file.file_id or operation.owner_id != file.owner_id):
                    return False
                if hashlib.sha256(rfc8785.dumps(file.policy_payload)).hexdigest() != file.policy_digest:
                    return False
                manifest = SharedManifest.model_validate(file.manifest_payload)
                canonical_manifest = rfc8785.dumps(manifest.model_dump(mode="json"))
                if (canonical_manifest.decode("utf-8") != file.canonical_manifest
                        or manifest.file_id != file.file_id or manifest.owner_id != file.owner_id
                        or manifest.revision != file.revision or manifest.sharing_mode != file.sharing_mode
                        or manifest.policy_id != file.policy_id or manifest.policy_digest != file.policy_digest
                        or hashlib.sha256(file.canonical_metadata).hexdigest() != manifest.metadata_sha256):
                    return False
                manifest_key = resolve_historical_public_key(
                    db, file.owner_id, manifest.signing_key_id, "ecdsa-signing"
                )
                if manifest_key is None:
                    return False
                verify_raw_signature(manifest_key, file.manifest_signature, canonical_manifest)
                if file.sharing_mode == "threshold":
                    policy = CollectivePolicy.model_validate(file.policy_payload)
                    required = policy.threshold_k - 1
                elif file.sharing_mode == "direct":
                    policy = DirectPolicy.model_validate(file.policy_payload)
                    required = 0
                else:
                    return False
                if (policy.file_id != manifest.file_id or policy.revision != manifest.revision
                        or policy.owner_id != manifest.owner_id or policy.policy_id != manifest.policy_id
                        or policy.sharing_mode != manifest.sharing_mode):
                    return False
                recipients = db.scalars(select(SharedRecipient).where(
                    SharedRecipient.file_id == file.file_id
                )).all()
                stored_recipients = {row.participant_id: row for row in recipients}
                if len(stored_recipients) != len(policy.recipients):
                    return False
                for declared in policy.recipients:
                    stored = stored_recipients.get(declared.participant_id)
                    if (stored is None or stored.rsa_key_id != declared.rsa_key_id
                            or stored.envelope_sha256 != declared.envelope_sha256
                            or getattr(declared, "share_index", stored.share_index) != stored.share_index
                            or getattr(declared, "share_commitment", stored.share_commitment) != stored.share_commitment):
                        return False
                request = DeleteRequestObject.model_validate(operation.payload)
                canonical = rfc8785.dumps(request.model_dump(mode="json"))
                if (canonical.decode("utf-8") != operation.canonical_payload
                        or request.request_id != operation.id or request.file_id != file.file_id
                        or request.owner_id != file.owner_id or request.revision != file.revision
                        or request.policy_digest != file.policy_digest or request.action != "delete"
                        or request.domain != "ssi-delete-request-v1"):
                    return False
                request_expiry = datetime.fromisoformat(request.expires_at)
                operation_created = operation.created_at
                operation_created = self._utc(operation_created)
                stored_expiry = self._utc(operation.expires_at)
                if (request_expiry != stored_expiry or request_expiry <= operation_created
                        or request_expiry > operation_created + timedelta(minutes=5)):
                    return False
                owner_key = resolve_historical_public_key(db, file.owner_id,
                                                          request.owner_signing_key_id, "ecdsa-signing")
                if owner_key is None:
                    return False
                verify_raw_signature(owner_key, operation.signature, canonical)
                approvals = db.scalars(select(CollectiveDeletionApproval).where(
                    CollectiveDeletionApproval.request_id == operation.id
                )).all()
                participants = set()
                allowed = {row.participant_id for row in policy.recipients}
                for approval in approvals:
                    signed = DeleteApprovalObject.model_validate(approval.payload)
                    data = rfc8785.dumps(signed.model_dump(mode="json"))
                    if (approval.canonical_payload != data.decode("utf-8")
                            or signed.request_id != operation.id or signed.file_id != file.file_id
                            or signed.revision != file.revision or signed.policy_digest != file.policy_digest
                            or signed.participant_id != approval.participant_id
                            or signed.participant_id == file.owner_id
                            or signed.participant_id not in allowed
                            or signed.expires_at != request.expires_at
                            or self._utc(approval.created_at) > request_expiry
                            or signed.participant_id in participants):
                        return False
                    key = resolve_historical_public_key(db, signed.participant_id,
                                                        signed.participant_signing_key_id, "ecdsa-signing")
                    if key is None:
                        return False
                    verify_raw_signature(key, approval.signature, data)
                    participants.add(signed.participant_id)
                return len(participants) >= required
        except (ValueError, TypeError, KeyError, InvalidSignature, UploadDependencyUnavailable):
            return False

    def _live_deletion(self, db, lease):
        row = db.get(FileDeletion, lease.file_id, with_for_update=True)
        expiry = row.lease_expires_at if row is not None else None
        if expiry is not None and expiry.tzinfo is None:
            expiry = expiry.replace(tzinfo=timezone.utc)
        if (
            row is None
            or row.state != lease.state
            or row.lease_token != lease.token
            or expiry is None
            or expiry <= self._now(db)
        ):
            raise UploadDependencyUnavailable()
        return row

    def verify_owner_deletion_authorization(self, context):
        from .owner_deletion_proof import verify_owner_deletion_proof

        with self._transaction() as db:
            row = db.get(FileDeletion, context.file_id)
            file = db.get(EncryptedFile, context.file_id)
            if row is None or file is None or row.owner_id != context.requested_by:
                return False
            return verify_owner_deletion_proof(
                canonical=row.canonical_authorization, signature=row.authorization_signature,
                owner_id=file.owner_id, file_id=file.id, revision=file.revision,
                manifest=file.canonical_manifest, accepted_at=row.requested_at,
                resolve_key=lambda owner, identifier: resolve_historical_public_key(
                    db, owner, identifier, "ecdsa-signing"),
            )

    def deletion_context(self, lease):
        """Facts the deletion authoriser re-checks before any irreversible KMS step."""
        if lease.source == "shared":
            return self.shared_deletion_context(lease)
        with self._transaction() as db:
            row = self._live_deletion(db, lease)
            file = db.get(EncryptedFile, row.file_id)
            return DeletionContext(
                file_id=row.file_id,
                requested_by=row.owner_id,
                file_owner=file.owner_id if file else None,
                sharing_mode=file.sharing_mode if file else None,
                file_status=file.status if file else None,
                state=row.state,
            )

    def provisioning_quiet(self, file_id, grace_seconds):
        """True when no KE provisioning lease is live or ended under `grace_seconds` ago; the grace must exceed the KMS timeout.
        Otherwise an in-flight OpenBao create could land after the KE was destroyed and recreate it."""
        with self._transaction() as db:
            horizon = self._now(db) - timedelta(seconds=grace_seconds)
            busy = db.scalar(
                select(func.count())
                .select_from(UploadOperation)
                .where(
                    UploadOperation.file_id == file_id,
                    # Any recent activity counts: a delayed create can land just after activation.
                    or_(UploadOperation.lease_expires_at > horizon, UploadOperation.updated_at > horizon),
                )
            )
            shared_busy = db.scalar(select(func.count()).select_from(SharedFile).where(
                SharedFile.file_id == file_id,
                or_(SharedFile.provisioning_expires_at > horizon,
                    SharedFile.activation_expires_at > horizon,
                    SharedFile.updated_at > horizon),
            ))
            return busy == 0 and shared_busy == 0

    def advance_deletion(self, lease):
        """Record the confirmed step and move to the next state; DELETED also drops the stored artifacts."""
        if lease.source == "shared":
            return self.advance_shared_deletion(lease)
        with self._transaction() as db:
            row = self._live_deletion(db, lease)
            self._audit_file_event(
                db, row.owner_id, row.file_id, self._DELETION_AUDIT[row.state], AuditOutcome.SUCCESS,
                {"key_version": row.key_version},
            )
            now = self._now(db)
            row.state = self._DELETION_NEXT[row.state]
            row.lease_token = row.lease_expires_at = None
            row.updated_at = now
            if row.state == "DELETED":
                row.completed_at = now
                file = db.get(EncryptedFile, row.file_id, with_for_update=True)
                file.protected_envelope = file.canonical_manifest = file.canonical_metadata = file.signature = None
            return row.state

    def advance_shared_deletion(self, lease):
        with self._transaction() as db:
            row, file = self._live_shared_deletion(db, lease)
            now = self._now(db)
            owner = db.get(User, row.owner_id)
            if row.state == "KE_DESTRUCTION_PENDING":
                row.state = "CLEANUP_PENDING"
                action = "file.delete.ke_destroyed"
            elif row.state == "CLEANUP_PENDING":
                row.state = "DELETED"
                row.completed_at = now
                file.status = "DELETED"
                from sqlalchemy import delete
                db.execute(delete(SharedRecipient).where(SharedRecipient.file_id == file.file_id))
                action = "file.delete.completed"
            else:
                raise UploadDependencyUnavailable()
            row.lease_token = row.lease_expires_at = None
            row.updated_at = now
            record_audit_event(
                db, actor_id=row.owner_id, actor_label=owner.pseudonym if owner else None,
                action=action, resource_type="shared_file", resource_id=file.file_id,
                outcome=AuditOutcome.SUCCESS,
                event_metadata={"request_id": str(row.request_id), "state": row.state},
                commit=False,
            )
            return row.state
